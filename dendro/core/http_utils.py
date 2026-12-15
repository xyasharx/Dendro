"""Shared strict-HTTPS transport primitives for bounded remote reads."""

from __future__ import annotations

import ssl
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any, Final
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import (
    BaseHandler,
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    ProxyHandler,
    UnknownHandler,
    build_opener,
    getproxies,
)

_DEFAULT_REDIRECT_BODY_BYTES: Final[int] = 64 * 1024
_DEFAULT_MAX_REDIRECTS: Final[int] = 3
_REDIRECT_COUNT_ATTR: Final[str] = "_dendro_redirect_count"
_SENSITIVE_HEADERS: Final[frozenset[str]] = frozenset(
    {"authorization", "cookie", "proxy-authorization"}
)


def _strip_sensitive_headers(request: urllib.request.Request) -> None:
    """Remove credential-bearing headers regardless of capitalization."""
    for mapping in (request.headers, request.unredirected_hdrs):
        for key in [k for k in mapping if k.casefold() in _SENSITIVE_HEADERS]:
            mapping.pop(key, None)


def _default_https_url_validator(url: str) -> str:
    raw = str(url or "")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise URLError("Refusing redirect containing control characters")
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError as exc:
        raise URLError("Refusing malformed redirect URL") from exc
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise URLError("Refusing non-HTTPS redirect")
    if any(ch.isspace() for ch in parsed.netloc):
        raise URLError("Refusing malformed redirect URL")
    if parsed.username is not None or parsed.password is not None:
        raise URLError("Refusing redirect containing embedded credentials")
    return raw


class BoundedRedirectBody:
    """Wrap HTTP 30x error streams so oversized redirect bodies cannot stall."""

    def __init__(
        self,
        stream: Any,
        *,
        max_bytes: int = _DEFAULT_REDIRECT_BODY_BYTES,
        cancellation: threading.Event | None = None,
        deadline: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_cancelled: Callable[[], Exception] | None = None,
        on_timeout: Callable[[], Exception] | None = None,
        on_overflow: Callable[[], Exception] | None = None,
    ) -> None:
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        self._stream = stream
        self._max_bytes = max_bytes
        self._cancellation = cancellation
        self._deadline = deadline
        self._clock = clock
        self._on_cancelled = on_cancelled
        self._on_timeout = on_timeout
        self._on_overflow = on_overflow
        self._bytes_read = 0
        self._closed = False

    def _check_active(self) -> bool:
        if self._cancellation is not None and self._cancellation.is_set():
            self.close()
            if self._on_cancelled is not None:
                raise self._on_cancelled()
            return False
        if self._deadline is not None and self._clock() > self._deadline:
            self.close()
            if self._on_timeout is not None:
                raise self._on_timeout()
            return False
        return True

    def _handle_overflow(self) -> bytes:
        self.close()
        if self._on_overflow is not None:
            raise self._on_overflow()
        return b""

    def read(self, amount: int | None = None) -> bytes:
        if self._bytes_read > self._max_bytes:
            return self._handle_overflow()
        if amount is not None and amount >= 0:
            if amount == 0:
                return b""
            if not self._check_active():
                return b""
            remaining = self._max_bytes - self._bytes_read
            if remaining == 0:
                probe = self._stream.read(1)
                if not probe:
                    return b""
                self._bytes_read += len(probe)
                return self._handle_overflow()
            chunk = self._stream.read(min(amount, remaining + 1))
            if not chunk:
                return b""
            self._bytes_read += len(chunk)
            if self._bytes_read > self._max_bytes:
                return self._handle_overflow()
            return bytes(chunk)
        while self._bytes_read <= self._max_bytes:
            if not self._check_active():
                return b""
            to_read = min(16 * 1024, self._max_bytes + 1 - self._bytes_read)
            chunk = self._stream.read(to_read)
            if not chunk:
                return b""
            self._bytes_read += len(chunk)
        return self._handle_overflow()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._stream.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class HttpsOnlyRedirectHandler(HTTPRedirectHandler):
    """Bound HTTP redirects strictly to validated HTTPS targets.

    Redirect hop counts are tracked per request chain rather than on the
    handler instance, so a single handler may be safely reused across
    sequential or concurrent requests.
    """

    # Defer loop/count rejection to redirect_request() so on_too_many_redirects
    # stays authoritative even when max_redirects exceeds stdlib defaults.
    max_redirections = sys.maxsize
    max_repeats = sys.maxsize

    def __init__(
        self,
        *,
        cancellation: threading.Event | None = None,
        deadline: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_redirects: int = _DEFAULT_MAX_REDIRECTS,
        max_redirect_body_bytes: int = _DEFAULT_REDIRECT_BODY_BYTES,
        url_validator: Callable[[str], str] | None = None,
        strip_sensitive_headers: bool = True,
        resolve_relative_urls: bool = False,
        on_cancelled: Callable[[], Exception] | None = None,
        on_timeout: Callable[[], Exception] | None = None,
        on_too_many_redirects: Callable[[], Exception] | None = None,
        on_redirect_body_cancelled: Callable[[], Exception] | None = None,
        on_redirect_body_timeout: Callable[[], Exception] | None = None,
        on_redirect_body_overflow: Callable[[], Exception] | None = None,
    ) -> None:
        if max_redirects < 0:
            raise ValueError("max_redirects must be non-negative")
        if max_redirect_body_bytes < 0:
            raise ValueError("max_redirect_body_bytes must be non-negative")
        super().__init__()
        self._cancellation = cancellation
        self._deadline = deadline
        self._clock = clock
        self._max_redirects = max_redirects
        self._max_redirect_body_bytes = max_redirect_body_bytes
        self._url_validator = url_validator or _default_https_url_validator
        self._strip_sensitive_headers = strip_sensitive_headers
        self._resolve_relative_urls = resolve_relative_urls
        self._on_cancelled = on_cancelled
        self._on_timeout = on_timeout
        self._on_too_many_redirects = on_too_many_redirects
        self._on_redirect_body_cancelled = on_redirect_body_cancelled
        self._on_redirect_body_timeout = on_redirect_body_timeout
        self._on_redirect_body_overflow = on_redirect_body_overflow

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        bounded: Any = (
            BoundedRedirectBody(
                fp,
                max_bytes=self._max_redirect_body_bytes,
                cancellation=self._cancellation,
                deadline=self._deadline,
                clock=self._clock,
                on_cancelled=self._on_redirect_body_cancelled,
                on_timeout=self._on_redirect_body_timeout,
                on_overflow=self._on_redirect_body_overflow,
            )
            if fp is not None
            else None
        )
        try:
            return super().http_error_302(req, bounded, code, msg, headers)
        except HTTPError:
            raise
        except BaseException:
            if bounded is not None:
                bounded.close()
            raise

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if self._cancellation is not None and self._cancellation.is_set():
            raise (
                self._on_cancelled()
                if self._on_cancelled is not None
                else URLError("Request cancelled")
            )
        if self._deadline is not None and self._clock() > self._deadline:
            raise (
                self._on_timeout()
                if self._on_timeout is not None
                else URLError("Request timed out")
            )
        previous_count = (
            int(getattr(req, _REDIRECT_COUNT_ATTR, 0)) if req is not None else 0
        )
        next_count = previous_count + 1
        if next_count > self._max_redirects:
            raise (
                self._on_too_many_redirects()
                if self._on_too_many_redirects is not None
                else URLError("Too many HTTP redirects")
            )
        candidate = (
            urljoin(req.full_url, newurl)
            if self._resolve_relative_urls and req is not None
            else str(newurl)
        )
        validated = self._url_validator(candidate)
        redirected = super().redirect_request(req, fp, code, msg, headers, validated)
        if redirected is not None:
            setattr(redirected, _REDIRECT_COUNT_ATTR, next_count)
            if self._strip_sensitive_headers:
                _strip_sensitive_headers(redirected)
        return redirected


class _HttpsOnlySchemeHandler(BaseHandler):
    """Reject non-HTTPS URL schemes before any protocol handler executes."""

    handler_order = 0

    def default_open(self, req: urllib.request.Request) -> Any:
        if req.type.casefold() != "https":
            raise URLError(f"Refusing non-HTTPS URL scheme: {req.type!r}")
        return None


def _create_strict_tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def build_strict_https_opener(
    redirect_handler: HttpsOnlyRedirectHandler,
    *,
    opener_builder: Callable[..., OpenerDirector] = build_opener,
) -> OpenerDirector:
    """Construct a TLS-verified HTTPS-only opener using the system CA store.

    When using the default builder, plaintext ``http``, ``ftp``, ``file``, and
    ``data`` handlers are omitted so callers cannot accidentally open non-HTTPS
    URLs even on the initial request.
    """
    https_handler = HTTPSHandler(context=_create_strict_tls_context())
    if opener_builder is not build_opener:
        return opener_builder(redirect_handler, https_handler)
    https_proxies = {
        scheme.casefold(): proxy_url
        for scheme, proxy_url in getproxies().items()
        if scheme.casefold() == "https"
    }
    opener = OpenerDirector()
    for handler in (
        _HttpsOnlySchemeHandler(),
        ProxyHandler(https_proxies),
        UnknownHandler(),
        HTTPDefaultErrorHandler(),
        redirect_handler,
        https_handler,
        HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def read_bounded_stream(
    response: Any,
    *,
    max_bytes: int,
    chunk_size: int = 64 * 1024,
    cancellation: threading.Event | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_cancelled: Callable[[], Exception] | None = None,
    on_timeout: Callable[[], Exception] | None = None,
    on_overflow: Callable[[], Exception] | None = None,
) -> bytes:
    """Read an HTTP response body up to ``max_bytes`` with cancel/deadline checks."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    chunks: list[bytes] = []
    total = 0
    while True:
        if cancellation is not None and cancellation.is_set():
            raise (
                on_cancelled()
                if on_cancelled is not None
                else RuntimeError("Cancelled")
            )
        if deadline is not None and clock() > deadline:
            raise (
                on_timeout()
                if on_timeout is not None
                else TimeoutError("Timed out reading HTTPS response")
            )
        chunk = response.read(min(chunk_size, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise (
                on_overflow()
                if on_overflow is not None
                else ValueError("HTTPS response exceeded size limit")
            )
        chunks.append(chunk)
    return b"".join(chunks)


__all__ = (
    "BoundedRedirectBody",
    "HttpsOnlyRedirectHandler",
    "build_strict_https_opener",
    "read_bounded_stream",
)
