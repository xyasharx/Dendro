"""Shared strict-HTTPS transport primitives for bounded remote reads."""

from __future__ import annotations

import ssl
import threading
import time
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.error import URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    build_opener,
)

_DEFAULT_REDIRECT_BODY_BYTES = 64 * 1024
_DEFAULT_MAX_REDIRECTS = 3


def _default_https_url_validator(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise URLError("Refusing non-HTTPS redirect")
    if parsed.username is not None or parsed.password is not None:
        raise URLError("Refusing redirect containing embedded credentials")
    return str(url)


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
        self._stream = stream
        self._max_bytes = max_bytes
        self._cancellation = cancellation
        self._deadline = deadline
        self._clock = clock
        self._on_cancelled = on_cancelled
        self._on_timeout = on_timeout
        self._on_overflow = on_overflow

    def read(self, amount: int | None = None) -> bytes:
        if amount is not None:
            return self._stream.read(amount)
        remaining = self._max_bytes + 1
        while remaining > 0:
            if self._cancellation is not None and self._cancellation.is_set():
                self.close()
                if self._on_cancelled is not None:
                    raise self._on_cancelled()
                return b""
            if self._deadline is not None and self._clock() > self._deadline:
                self.close()
                if self._on_timeout is not None:
                    raise self._on_timeout()
                return b""
            chunk = self._stream.read(min(16 * 1024, remaining))
            if not chunk:
                return b""
            remaining -= len(chunk)
        self.close()
        if self._on_overflow is not None:
            raise self._on_overflow()
        return b""

    def close(self) -> None:
        self._stream.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class HttpsOnlyRedirectHandler(HTTPRedirectHandler):
    """Bound HTTP redirects strictly to validated HTTPS targets."""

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
        self._redirect_count = 0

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
        return super().http_error_302(req, bounded, code, msg, headers)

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
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise (
                self._on_too_many_redirects()
                if self._on_too_many_redirects is not None
                else URLError("Too many HTTP redirects")
            )
        candidate = (
            urljoin(req.full_url, newurl)
            if self._resolve_relative_urls
            else str(newurl)
        )
        validated = self._url_validator(candidate)
        redirected = super().redirect_request(req, fp, code, msg, headers, validated)
        if redirected is not None and self._strip_sensitive_headers:
            redirected.remove_header("Authorization")
            redirected.remove_header("Cookie")
        return redirected


def build_strict_https_opener(
    redirect_handler: HttpsOnlyRedirectHandler,
    *,
    opener_builder: Callable[..., OpenerDirector] = build_opener,
) -> OpenerDirector:
    """Construct a TLS-verified HTTPS opener using the system CA store."""
    return opener_builder(
        redirect_handler,
        HTTPSHandler(context=ssl.create_default_context()),
    )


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
