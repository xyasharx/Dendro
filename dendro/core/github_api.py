# dendro/core/github_api.py
"""GitHub REST API client helpers, rate-limit tracking, and secure PAT storage.

Uses GitHub REST API version ``2026-03-10`` with ``Authorization: Bearer``
headers restricted strictly to ``api.github.com``, ``If-None-Match`` ETag
caching so unchanged endpoints return free ``304 Not Modified`` responses, and
accurate primary/secondary rate-limit header classification.

Optional Personal Access Tokens are stored in the desktop Secret Service
(``org.freedesktop.secrets`` via ``jeepney``) when available, with a private
``0600`` XDG configuration file fallback when no keyring daemon is running.
"""

from __future__ import annotations

import contextlib
import copy
import email.utils
import hashlib
import importlib.util
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
import urllib.error
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

from dendro.core.appimage_elf import (
    resolve_xdg_config_home,
    sanitize_metadata_text,
)

_HAS_JEEPNEY = False


class _SecretServiceError(RuntimeError):
    """Expected protocol, dismissal, or bus-address failure talking to Secret Service."""


class _UnavailableJeepneyError(Exception):
    """Sentinel exception type used only when ``jeepney`` is not installed."""


if TYPE_CHECKING:
    from jeepney import (
        DBusAddress,
        DBusErrorResponse,
        Message,
        MessageType,
        new_method_call,
    )
    from jeepney.auth import AuthenticationError, FDNegotiationError
    from jeepney.bus_messages import MatchRule, message_bus
    from jeepney.io.blocking import open_dbus_connection
    from jeepney.low_level import SizeLimitError
elif importlib.util.find_spec("jeepney") is not None:
    from jeepney import (
        DBusAddress,
        DBusErrorResponse,
        Message,
        MessageType,
        new_method_call,
    )
    from jeepney.auth import AuthenticationError, FDNegotiationError
    from jeepney.bus_messages import MatchRule, message_bus
    from jeepney.io.blocking import open_dbus_connection
    from jeepney.low_level import SizeLimitError

    _HAS_JEEPNEY = True
else:  # pragma: no cover - optional fallback in minimal test envs
    DBusAddress = Any
    DBusErrorResponse = _UnavailableJeepneyError
    AuthenticationError = _UnavailableJeepneyError
    FDNegotiationError = _UnavailableJeepneyError
    SizeLimitError = _UnavailableJeepneyError
    Message = Any
    MessageType = None
    MatchRule = Any
    message_bus = None
    new_method_call = None
    open_dbus_connection = None

_SECRET_SERVICE_ERRORS: Final[tuple[type[BaseException], ...]] = (
    OSError,
    TimeoutError,
    DBusErrorResponse,
    AuthenticationError,
    FDNegotiationError,
    SizeLimitError,
    _SecretServiceError,
)

LOGGER = logging.getLogger(__name__)

GITHUB_API_HOST: Final[str] = "api.github.com"
GITHUB_API_VERSION: Final[str] = "2026-03-10"
GITHUB_ACCEPT_HEADER: Final[str] = "application/vnd.github+json"
GITHUB_USER_AGENT: Final[str] = "Dendro-AppImageManager/1.0"
GITHUB_RATE_LIMIT_URL: Final[str] = "https://api.github.com/rate_limit"
GITHUB_PAT_DOCS_URL: Final[str] = (
    "https://github.com/settings/personal-access-tokens/new"
)

_SECRET_BUS_NAME: Final[str] = "org.freedesktop.secrets"
_SECRET_SERVICE_PATH: Final[str] = "/org/freedesktop/secrets"
_SECRET_DEFAULT_COLLECTION_PATH: Final[str] = "/org/freedesktop/secrets/aliases/default"
_SECRET_SERVICE_IFACE: Final[str] = "org.freedesktop.Secret.Service"
_SECRET_COLLECTION_IFACE: Final[str] = "org.freedesktop.Secret.Collection"
_SECRET_ITEM_IFACE: Final[str] = "org.freedesktop.Secret.Item"
_SECRET_SESSION_IFACE: Final[str] = "org.freedesktop.Secret.Session"
_SECRET_PROMPT_IFACE: Final[str] = "org.freedesktop.Secret.Prompt"
_SECRET_ITEM_LABEL: Final[str] = "Dendro GitHub Personal Access Token"
_SECRET_ATTRIBUTES: Final[dict[str, str]] = {
    "application": "dendro",
    "service": "github-pat",
    "account": "appimage-updater",
}
_SECRET_DBUS_TIMEOUT_S: Final[float] = 2.0
_SECRET_PROMPT_TIMEOUT_S: Final[float] = 30.0
_MAX_ETAG_CACHE_ENTRIES: Final[int] = 256
_MAX_GITHUB_ERROR_BYTES: Final[int] = 64 * 1024
_MAX_TOKEN_FILE_BYTES: Final[int] = 4096
_SECONDARY_DEFAULT_BACKOFF_S: Final[int] = 60
_TOKEN_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"^[\x21-\x7e]{10,255}\Z", re.ASCII)


@dataclass(frozen=True, slots=True)
class GitHubRateLimitInfo:
    """Rate-limit telemetry parsed from GitHub REST API headers or ``/rate_limit``."""

    limit: int
    remaining: int
    used: int
    reset_epoch: int
    retry_after_seconds: int | None = None
    authenticated: bool = False
    rate_limited: bool = False
    secondary_limit: bool = False
    resource: str = "core"
    checked_at_epoch: int = 0

    def seconds_until_reset(self, now: float | None = None) -> int:
        """Return remaining seconds until the current rate-limit window clears."""
        current = time.time() if now is None else now
        if self.secondary_limit:
            if self.retry_after_seconds is not None:
                elapsed = max(0, int(current) - self.checked_at_epoch)
                return max(0, self.retry_after_seconds - elapsed)
            if self.remaining <= 0 and self.reset_epoch > 0:
                return max(0, self.reset_epoch - int(current))
            # Per GitHub REST API docs, wait at least 60 s when a secondary rate
            # limit omits Retry-After and primary quota is still non-zero.
            if self.checked_at_epoch > 0:
                elapsed = max(0, int(current) - self.checked_at_epoch)
                return max(0, _SECONDARY_DEFAULT_BACKOFF_S - elapsed)
            return 0
        if self.reset_epoch > 0:
            return max(0, self.reset_epoch - int(current))
        if self.retry_after_seconds is not None:
            elapsed = max(0, int(current) - self.checked_at_epoch)
            return max(0, self.retry_after_seconds - elapsed)
        return 0

    def format_reset_countdown(self, now: float | None = None) -> str:
        """Format remaining wait duration as a compact human-readable countdown."""
        seconds = self.seconds_until_reset(now=now)
        if seconds <= 0:
            return "now"
        hours, rem = divmod(seconds, 3600)
        minutes, secs = divmod(rem, 60)
        if hours > 0:
            return f"{hours}h {minutes:02d}m"
        if minutes > 0:
            return f"{minutes}m {secs:02d}s"
        return f"{secs}s"

    def format_reset_local_time(self) -> str:
        """Format ``reset_epoch`` in the user's local wall-clock timezone (HH:MM)."""
        if self.reset_epoch <= 0:
            return ""
        try:
            return (
                datetime.fromtimestamp(self.reset_epoch, tz=UTC)
                .astimezone()
                .strftime("%H:%M")
            )
        except (OverflowError, OSError, ValueError):
            return ""


@dataclass(frozen=True, slots=True)
class GitHubTokenLoadResult:
    """Result of loading a stored GitHub PAT."""

    token: str = ""
    backend: str = "none"  # "keyring", "file", "none"


@dataclass(frozen=True, slots=True)
class GitHubTokenSaveResult:
    """Result of persisting a GitHub PAT."""

    backend: str  # "keyring" or "file"


@dataclass(frozen=True, slots=True)
class GitHubRateLimitCheckResult:
    """Result of testing a GitHub PAT or querying ``GET /rate_limit``."""

    status: str  # "valid", "unauthenticated", "invalid_token", "rate_limited", "error"
    detail: str
    rate_limit: GitHubRateLimitInfo | None = None
    authenticated: bool = False


class GitHubRateLimitError(Exception):
    """Raised when GitHub returns HTTP 403/429 due to primary or secondary limits."""

    def __init__(self, detail: str, rate_limit: GitHubRateLimitInfo) -> None:
        super().__init__(detail)
        self.detail = detail
        self.rate_limit = rate_limit


class GitHubAuthError(Exception):
    """Raised when GitHub rejects a configured Personal Access Token (HTTP 401)."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class GitHubHttpError(Exception):
    """Raised on non-rate-limit GitHub REST API HTTP failures."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


_STATE_LOCK = threading.Lock()
_LATEST_RATE_LIMIT: GitHubRateLimitInfo | None = None
_ETAG_CACHE: dict[tuple[str, bool, str], tuple[str, Any]] = {}


def reset_github_api_state() -> None:
    """Clear cached ETag payloads and session rate-limit telemetry."""
    global _LATEST_RATE_LIMIT
    with _STATE_LOCK:
        _LATEST_RATE_LIMIT = None
        _ETAG_CACHE.clear()


def get_cached_rate_limit() -> GitHubRateLimitInfo | None:
    """Return the most recent GitHub rate-limit snapshot observed this session."""
    with _STATE_LOCK:
        return _LATEST_RATE_LIMIT


def record_rate_limit(info: GitHubRateLimitInfo | None) -> None:
    """Store the latest observed GitHub rate-limit snapshot."""
    global _LATEST_RATE_LIMIT
    if info is None:
        return
    with _STATE_LOCK:
        _LATEST_RATE_LIMIT = info


def _has_header_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def token_cache_fingerprint(token: str) -> str:
    """Return a short non-reversible SHA-256 tag scoping cache entries to ``token``."""
    cleaned = token.strip() if isinstance(token, str) else ""
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]


def get_cached_github_etag(
    url: str, *, authenticated: bool, token_key: str = ""
) -> tuple[str, Any] | None:
    """Return ``(etag, payload)`` for ``url`` if previously cached (updating LRU)."""
    key = (url, authenticated, token_key if authenticated else "")
    with _STATE_LOCK:
        entry = _ETAG_CACHE.pop(key, None)
        if entry is None:
            return None
        _ETAG_CACHE[key] = entry
        return (entry[0], copy.deepcopy(entry[1]))


def store_cached_github_etag(
    url: str,
    *,
    authenticated: bool,
    etag: str,
    payload: Any,
    token_key: str = "",
) -> None:
    """Cache an ETag and parsed JSON payload for zero-quota ``304`` revalidation."""
    if not isinstance(etag, str):
        return
    cleaned_etag = etag.strip()
    if not cleaned_etag or _has_header_control_chars(cleaned_etag):
        return
    key = (url, authenticated, token_key if authenticated else "")
    with _STATE_LOCK:
        if key in _ETAG_CACHE:
            _ETAG_CACHE.pop(key, None)
        elif len(_ETAG_CACHE) >= _MAX_ETAG_CACHE_ENTRIES:
            oldest_key = next(iter(_ETAG_CACHE))
            _ETAG_CACHE.pop(oldest_key, None)
        _ETAG_CACHE[key] = (cleaned_etag, copy.deepcopy(payload))


def validate_github_token_format(raw_token: str) -> str:
    """Normalize and validate a user-entered GitHub Personal Access Token."""
    if not isinstance(raw_token, str):
        raise ValueError("GitHub Personal Access Token must be a string.")
    cleaned = raw_token.strip()
    if cleaned[:7].casefold() == "bearer ":
        cleaned = cleaned[7:].strip()
    if not cleaned:
        raise ValueError("Enter a GitHub Personal Access Token.")
    if not _TOKEN_CHAR_RE.fullmatch(cleaned):
        raise ValueError(
            "GitHub Personal Access Token must be 10-255 printable ASCII characters without spaces."
        )
    return cleaned


def is_github_api_url(url: str) -> bool:
    """Return True only for HTTPS URLs targeting ``api.github.com`` on port 443."""
    if not isinstance(url, str):
        return False
    if "\r" in url or "\n" in url or "\x00" in url:
        return False
    candidate = url.strip()
    if (
        not candidate
        or "\\" in candidate
        or _has_header_control_chars(candidate)
        or any(ch.isspace() for ch in candidate)
    ):
        return False
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme.casefold() == "https"
        and (parsed.hostname or "").casefold() == GITHUB_API_HOST
        and port in (None, 443)
        and "@" not in parsed.netloc
        and parsed.username is None
        and parsed.password is None
    )


def build_github_headers(
    token: str = "",
    *,
    accept: str = GITHUB_ACCEPT_HEADER,
    etag: str = "",
) -> dict[str, str]:
    """Build current GitHub REST API headers (version ``2026-03-10``)."""
    if not isinstance(accept, str) or _has_header_control_chars(accept):
        raise ValueError("Invalid Accept header value.")
    headers: dict[str, str] = {
        "User-Agent": GITHUB_USER_AGENT,
        "Accept": accept,
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    if not isinstance(token, str):
        raise ValueError("GitHub token must be a string.")
    cleaned_token = token.strip()
    if cleaned_token:
        if _has_header_control_chars(cleaned_token):
            raise ValueError("GitHub token contains invalid control characters.")
        headers["Authorization"] = f"Bearer {cleaned_token}"
    if isinstance(etag, str):
        cleaned_etag = etag.strip()
        if cleaned_etag and not _has_header_control_chars(cleaned_etag):
            headers["If-None-Match"] = cleaned_etag
    return headers


def get_header_value(headers: Any, name: str) -> str:
    """Return the first matching HTTP header value (case-insensitive), or ``''``."""
    if headers is None:
        return ""
    target = name.casefold()
    items_fn = getattr(headers, "items", None)
    if not callable(items_fn):
        return ""
    for key, val in items_fn():
        if isinstance(key, str) and key.casefold() == target and val is not None:
            return str(val).strip()
    return ""


def _parse_int_header(headers: Mapping[str, str], name: str) -> int | None:
    raw = get_header_value(headers, name)
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    if len(raw) > 20:
        return None
    return int(raw)


def _parse_retry_after_header(
    headers: Mapping[str, str], *, now: float | None = None
) -> int | None:
    """Parse RFC 9110 ``Retry-After`` (non-negative seconds or HTTP-date)."""
    raw = get_header_value(headers, "retry-after")
    if not raw:
        return None
    if raw.isascii() and raw.isdigit() and len(raw) <= 20:
        return int(raw)
    try:
        parsed_dt = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed_dt is None:
        return None
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=UTC)
    current = time.time() if now is None else now
    try:
        delta = int(parsed_dt.timestamp() - current)
    except (OverflowError, OSError, ValueError):
        return None
    return max(0, delta)


def _get_str_header(headers: Mapping[str, str], name: str) -> str:
    return get_header_value(headers, name)


def parse_rate_limit_headers(
    headers: Mapping[str, str],
    *,
    status_code: int = 200,
    body_text: str = "",
    authenticated: bool = False,
    now: float | None = None,
) -> GitHubRateLimitInfo | None:
    """Parse ``x-ratelimit-*`` and ``retry-after`` headers into structured telemetry."""
    limit = _parse_int_header(headers, "x-ratelimit-limit")
    remaining = _parse_int_header(headers, "x-ratelimit-remaining")
    used = _parse_int_header(headers, "x-ratelimit-used")
    reset_epoch = _parse_int_header(headers, "x-ratelimit-reset")
    retry_after = _parse_retry_after_header(headers, now=now)
    resource = (
        sanitize_metadata_text(
            _get_str_header(headers, "x-ratelimit-resource"), max_length=64
        )
        or "core"
    )

    body_lower = body_text.lower()
    mentions_rate_limit = any(
        needle in body_lower
        for needle in (
            "rate limit",
            "secondary rate limit",
            "abuse detection",
        )
    )
    is_rate_limit_status = status_code == 429 or (
        status_code == 403
        and (remaining == 0 or retry_after is not None or mentions_rate_limit)
    )

    if (
        limit is None
        and remaining is None
        and reset_epoch is None
        and retry_after is None
        and not is_rate_limit_status
    ):
        return None

    default_limit = 5000 if authenticated else 60
    resolved_limit = limit if limit is not None else default_limit
    resolved_remaining = (
        remaining
        if remaining is not None
        else (0 if is_rate_limit_status else resolved_limit)
    )
    resolved_used = (
        used if used is not None else max(0, resolved_limit - resolved_remaining)
    )
    checked_now = int(time.time() if now is None else now)
    secondary = is_rate_limit_status and (
        retry_after is not None
        or "secondary rate limit" in body_lower
        or "abuse detection" in body_lower
        or (resolved_remaining > 0 and status_code in (403, 429))
    )

    return GitHubRateLimitInfo(
        limit=resolved_limit,
        remaining=resolved_remaining,
        used=resolved_used,
        reset_epoch=reset_epoch or 0,
        retry_after_seconds=retry_after,
        authenticated=authenticated,
        rate_limited=is_rate_limit_status,
        secondary_limit=secondary,
        resource=resource,
        checked_at_epoch=checked_now,
    )


def format_rate_limit_message(
    info: GitHubRateLimitInfo, *, now: float | None = None
) -> str:
    """Build a clear, user-facing message with ``x-ratelimit-reset`` countdown."""
    countdown = info.format_reset_countdown(now=now)
    local_time = info.format_reset_local_time()
    reset_clause = (
        f"Resets in {countdown} (at {local_time})."
        if countdown != "now" and local_time
        else f"Resets in {countdown}."
        if countdown != "now"
        else "The rate-limit window should reset shortly."
    )
    if info.secondary_limit:
        return (
            f"GitHub secondary rate limit reached. {reset_clause} "
            "Wait a moment before checking again."
        )
    if info.authenticated:
        return (
            f"GitHub API rate limit reached ({info.remaining}/{info.limit} remaining). "
            f"{reset_clause}"
        )
    return (
        f"GitHub unauthenticated API limit reached ({info.remaining}/{info.limit} remaining). "
        f"{reset_clause} Add a GitHub Personal Access Token in Scan Directories and Tools "
        "to raise the limit to 5,000 requests/hour."
    )


def extract_github_error_message(raw_body: bytes) -> str:
    """Extract a sanitized GitHub API ``message`` string from a JSON error body."""
    if not isinstance(raw_body, bytes | bytearray | memoryview):
        return ""
    window = bytes(memoryview(raw_body)[:_MAX_GITHUB_ERROR_BYTES])
    text = window.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return sanitize_metadata_text(text, max_length=220)
    if isinstance(parsed, dict) and parsed.get("message") is not None:
        return sanitize_metadata_text(str(parsed["message"]), max_length=220)
    return sanitize_metadata_text(text, max_length=220)


def _default_token_file_path() -> Path:
    return resolve_xdg_config_home() / "dendro" / "github_pat"


def _write_private_token_file(token: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".github_pat-", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    fd_owned = True
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        handle = os.fdopen(fd, "wb")
        fd_owned = False
        with handle:
            handle.write(token.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except BaseException:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _read_private_token_file(path: Path) -> str:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except (OSError, ValueError):
        return ""
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            return ""
        if st.st_size > _MAX_TOKEN_FILE_BYTES:
            return ""
        handle = os.fdopen(fd, "rb")
        fd_owned = False
        with handle:
            raw = handle.read(_MAX_TOKEN_FILE_BYTES + 1)
        if len(raw) > _MAX_TOKEN_FILE_BYTES:
            return ""
        return raw.replace(b"\x00", b"").decode("utf-8", errors="replace").strip()
    except OSError:
        return ""
    finally:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)


def _delete_private_token_file(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink()


def _should_attempt_keyring() -> bool:
    if not _HAS_JEEPNEY or open_dbus_connection is None:
        return False
    platform = os.environ.get("QT_QPA_PLATFORM", "").strip().lower()
    if platform in {"offscreen", "minimal"}:
        return False
    return bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip())


def _dbus_call(
    conn: Any,
    address: DBusAddress,
    method: str,
    signature: str | None = None,
    body: tuple[Any, ...] = (),
) -> tuple[Any, ...]:
    msg = new_method_call(address, method, signature or None, body)
    reply: Message = conn.send_and_get_reply(msg, timeout=_SECRET_DBUS_TIMEOUT_S)
    if reply.header.message_type == MessageType.error:
        raise DBusErrorResponse(reply)
    return tuple(reply.body)


def _extract_prompt_object_path(result: Any) -> str:
    """Extract an object path from a Secret Service ``Prompt.Completed`` variant."""
    if not isinstance(result, tuple) or len(result) != 2:
        return ""
    value = result[1]
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value:
        return str(value[0])
    return ""


def _expect_reply_len(
    body: tuple[Any, ...], expected: int, method: str
) -> tuple[Any, ...]:
    if len(body) != expected:
        raise _SecretServiceError(
            f"Secret Service {method} returned {len(body)} field(s); expected {expected}."
        )
    return body


def _open_secret_session_bus(dbus_connector: Callable[..., Any]) -> Any:
    if dbus_connector is open_dbus_connection:
        try:
            return dbus_connector(bus="SESSION", enable_fds=False, auth_timeout=1.0)
        except (KeyError, StopIteration, ValueError) as exc:
            raise _SecretServiceError(
                f"Could not resolve session D-Bus address: {exc}"
            ) from exc
    return dbus_connector(bus="SESSION", enable_fds=False, auth_timeout=1.0)


def _complete_secret_prompt(conn: Any, prompt_path: str) -> tuple[bool, Any]:
    if not prompt_path or prompt_path == "/":
        return False, None
    prompt_addr = DBusAddress(
        prompt_path,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_PROMPT_IFACE,
    )
    rule = MatchRule(
        path=prompt_path,
        interface=_SECRET_PROMPT_IFACE,
        member="Completed",
        type=MessageType.signal,
    )
    match_added = False
    try:
        add_reply = conn.send_and_get_reply(
            message_bus.AddMatch(rule), timeout=_SECRET_DBUS_TIMEOUT_S
        )
        reply_type = getattr(getattr(add_reply, "header", None), "message_type", None)
        match_added = reply_type != MessageType.error
    except (OSError, TimeoutError, DBusErrorResponse):
        match_added = False
    try:
        with conn.filter(rule) as signals:
            _dbus_call(conn, prompt_addr, "Prompt", "s", ("",))
            try:
                sig_msg = conn.recv_until_filtered(
                    signals, timeout=_SECRET_PROMPT_TIMEOUT_S
                )
            except (TimeoutError, InterruptedError):
                with contextlib.suppress(*_SECRET_SERVICE_ERRORS):
                    _dbus_call(conn, prompt_addr, "Dismiss")
                raise
    finally:
        if match_added:
            with contextlib.suppress(*_SECRET_SERVICE_ERRORS):
                conn.send_and_get_reply(
                    message_bus.RemoveMatch(rule), timeout=_SECRET_DBUS_TIMEOUT_S
                )
    sig_body = getattr(sig_msg, "body", None)
    if not isinstance(sig_body, tuple | list) or len(sig_body) != 2:
        raise _SecretServiceError(
            "Secret Service Prompt.Completed signal had malformed payload."
        )
    dismissed, result = sig_body
    return bool(dismissed), result


def _open_secret_session(conn: Any) -> str:
    svc = DBusAddress(
        _SECRET_SERVICE_PATH,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SERVICE_IFACE,
    )
    _output, session_path = _expect_reply_len(
        _dbus_call(conn, svc, "OpenSession", "sv", ("plain", ("s", ""))),
        2,
        "OpenSession",
    )
    resolved = str(session_path or "")
    if not resolved or resolved == "/":
        raise _SecretServiceError("Secret Service returned empty session path.")
    return resolved


def _close_secret_session(conn: Any, session_path: str) -> None:
    if not session_path or session_path == "/":
        return
    sess = DBusAddress(
        session_path,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SESSION_IFACE,
    )
    with contextlib.suppress(*_SECRET_SERVICE_ERRORS):
        _dbus_call(conn, sess, "Close")


def _unlock_secret_objects(conn: Any, paths: list[str]) -> list[str]:
    if not paths:
        return []
    svc = DBusAddress(
        _SECRET_SERVICE_PATH,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SERVICE_IFACE,
    )
    unlocked, prompt_path = _expect_reply_len(
        _dbus_call(conn, svc, "Unlock", "ao", (paths,)),
        2,
        "Unlock",
    )
    if not isinstance(unlocked, list | tuple):
        raise _SecretServiceError("Secret Service Unlock returned invalid object list.")
    resolved = [str(p) for p in unlocked]
    if prompt_path and prompt_path != "/":
        dismissed, result = _complete_secret_prompt(conn, str(prompt_path))
        if dismissed:
            raise _SecretServiceError("Keyring unlock prompt dismissed")
        if (
            isinstance(result, tuple)
            and len(result) == 2
            and isinstance(result[1], list | tuple)
        ):
            resolved.extend(str(p) for p in result[1])
    return list(dict.fromkeys(resolved))


def _resolve_default_collection_path(conn: Any) -> str:
    """Resolve the default Secret Service collection via ``ReadAlias('default')``."""
    svc = DBusAddress(
        _SECRET_SERVICE_PATH,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SERVICE_IFACE,
    )
    try:
        (alias_path,) = _expect_reply_len(
            _dbus_call(conn, svc, "ReadAlias", "s", ("default",)),
            1,
            "ReadAlias",
        )
    except DBusErrorResponse:
        return _SECRET_DEFAULT_COLLECTION_PATH
    alias_str = str(alias_path or "")
    if alias_str and alias_str != "/":
        return alias_str

    props: dict[str, tuple[str, Any]] = {
        "org.freedesktop.Secret.Collection.Label": ("s", "Default"),
    }
    coll_path, prompt_path = _expect_reply_len(
        _dbus_call(conn, svc, "CreateCollection", "a{sv}s", (props, "default")),
        2,
        "CreateCollection",
    )
    if prompt_path and prompt_path != "/":
        dismissed, result = _complete_secret_prompt(conn, str(prompt_path))
        if dismissed:
            raise _SecretServiceError("Keyring collection creation dismissed")
        coll_path = _extract_prompt_object_path(result) or coll_path
    resolved = str(coll_path or "")
    if resolved and resolved != "/":
        return resolved
    return _SECRET_DEFAULT_COLLECTION_PATH


def _keyring_load_token(dbus_connector: Callable[..., Any]) -> str | None:
    with _open_secret_session_bus(dbus_connector) as conn:
        svc = DBusAddress(
            _SECRET_SERVICE_PATH,
            bus_name=_SECRET_BUS_NAME,
            interface=_SECRET_SERVICE_IFACE,
        )
        session_path = _open_secret_session(conn)
        try:
            unlocked, locked = _expect_reply_len(
                _dbus_call(conn, svc, "SearchItems", "a{ss}", (_SECRET_ATTRIBUTES,)),
                2,
                "SearchItems",
            )
            if not isinstance(unlocked, list | tuple) or not isinstance(
                locked, list | tuple
            ):
                raise _SecretServiceError(
                    "Secret Service SearchItems returned invalid object list."
                )
            item_paths = [str(p) for p in unlocked]
            if not item_paths and locked:
                item_paths = _unlock_secret_objects(conn, [str(p) for p in locked])
            if not item_paths:
                return ""
            (secrets_map,) = _expect_reply_len(
                _dbus_call(conn, svc, "GetSecrets", "aoo", (item_paths, session_path)),
                1,
                "GetSecrets",
            )
            if not isinstance(secrets_map, dict):
                return ""
            for path in item_paths:
                entry = secrets_map.get(path)
                if not isinstance(entry, tuple | list) or len(entry) != 4:
                    continue
                _sess, _params, secret_bytes, _ctype = entry
                decoded = (
                    bytes(secret_bytes).decode("utf-8", errors="replace").strip()
                    if isinstance(secret_bytes, bytes | bytearray)
                    else str(secret_bytes).strip()
                )
                if decoded:
                    return decoded
            return ""
        finally:
            _close_secret_session(conn, session_path)


def _keyring_save_token(token: str, dbus_connector: Callable[..., Any]) -> None:
    with _open_secret_session_bus(dbus_connector) as conn:
        session_path = _open_secret_session(conn)
        try:
            collection_path = _resolve_default_collection_path(conn)
            unlocked = _unlock_secret_objects(conn, [collection_path])
            if not unlocked:
                raise _SecretServiceError(
                    "Secret Service collection remained locked after unlock."
                )
            coll = DBusAddress(
                collection_path,
                bus_name=_SECRET_BUS_NAME,
                interface=_SECRET_COLLECTION_IFACE,
            )
            props: dict[str, tuple[str, Any]] = {
                "org.freedesktop.Secret.Item.Label": ("s", _SECRET_ITEM_LABEL),
                "org.freedesktop.Secret.Item.Attributes": (
                    "a{ss}",
                    _SECRET_ATTRIBUTES,
                ),
            }
            secret_struct = (
                session_path,
                b"",
                token.encode("utf-8"),
                "text/plain; charset=utf-8",
            )
            item_path, prompt_path = _expect_reply_len(
                _dbus_call(
                    conn,
                    coll,
                    "CreateItem",
                    "a{sv}(oayays)b",
                    (props, secret_struct, True),
                ),
                2,
                "CreateItem",
            )
            if prompt_path and prompt_path != "/":
                dismissed, result = _complete_secret_prompt(conn, str(prompt_path))
                if dismissed:
                    raise _SecretServiceError("Keyring prompt dismissed")
                item_path = _extract_prompt_object_path(result) or item_path
            if not item_path or item_path == "/":
                raise _SecretServiceError("Secret Service returned empty item path")
        finally:
            _close_secret_session(conn, session_path)


def _keyring_delete_token(dbus_connector: Callable[..., Any]) -> None:
    with _open_secret_session_bus(dbus_connector) as conn:
        svc = DBusAddress(
            _SECRET_SERVICE_PATH,
            bus_name=_SECRET_BUS_NAME,
            interface=_SECRET_SERVICE_IFACE,
        )
        unlocked, locked = _expect_reply_len(
            _dbus_call(conn, svc, "SearchItems", "a{ss}", (_SECRET_ATTRIBUTES,)),
            2,
            "SearchItems",
        )
        if not isinstance(unlocked, list | tuple) or not isinstance(
            locked, list | tuple
        ):
            raise _SecretServiceError(
                "Secret Service SearchItems returned invalid object list."
            )
        targets = [str(p) for p in unlocked]
        if locked:
            targets.extend(_unlock_secret_objects(conn, [str(p) for p in locked]))
        first_error: BaseException | None = None
        for path in dict.fromkeys(targets):
            item_addr = DBusAddress(
                path, bus_name=_SECRET_BUS_NAME, interface=_SECRET_ITEM_IFACE
            )
            try:
                (prompt_path,) = _expect_reply_len(
                    _dbus_call(conn, item_addr, "Delete"), 1, "Delete"
                )
                if prompt_path and prompt_path != "/":
                    dismissed, _result = _complete_secret_prompt(conn, str(prompt_path))
                    if dismissed:
                        raise _SecretServiceError("Keyring delete prompt dismissed")
            except _SECRET_SERVICE_ERRORS as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


def load_github_token(
    *,
    dbus_connector: Callable[..., Any] | None = None,
    token_file: Path | None = None,
) -> GitHubTokenLoadResult:
    """Load the configured GitHub PAT from the Secret Service or ``0600`` file."""
    use_keyring = dbus_connector is not None or _should_attempt_keyring()
    connector = dbus_connector or open_dbus_connection
    if use_keyring and connector is not None:
        try:
            kr_token = _keyring_load_token(connector)
            if kr_token:
                return GitHubTokenLoadResult(token=kr_token, backend="keyring")
        except _SECRET_SERVICE_ERRORS as exc:
            LOGGER.debug("Secret Service load failed; using file fallback: %s", exc)

    file_token = _read_private_token_file(token_file or _default_token_file_path())
    if file_token:
        return GitHubTokenLoadResult(token=file_token, backend="file")
    return GitHubTokenLoadResult(token="", backend="none")


def save_github_token(
    raw_token: str,
    *,
    dbus_connector: Callable[..., Any] | None = None,
    token_file: Path | None = None,
) -> GitHubTokenSaveResult:
    """Validate and securely persist the optional GitHub PAT."""
    token = validate_github_token_format(raw_token)
    target_file = token_file or _default_token_file_path()
    reset_github_api_state()

    use_keyring = dbus_connector is not None or _should_attempt_keyring()
    connector = dbus_connector or open_dbus_connection
    if use_keyring and connector is not None:
        try:
            _keyring_save_token(token, connector)
            _delete_private_token_file(target_file)
            return GitHubTokenSaveResult(backend="keyring")
        except _SECRET_SERVICE_ERRORS as exc:
            LOGGER.debug("Secret Service save failed; using file fallback: %s", exc)

    _write_private_token_file(token, target_file)
    return GitHubTokenSaveResult(backend="file")


def clear_github_token(
    *,
    dbus_connector: Callable[..., Any] | None = None,
    token_file: Path | None = None,
) -> None:
    """Delete any stored GitHub PAT from both the Secret Service and file fallback."""
    reset_github_api_state()
    use_keyring = dbus_connector is not None or _should_attempt_keyring()
    connector = dbus_connector or open_dbus_connection
    if use_keyring and connector is not None:
        try:
            _keyring_delete_token(connector)
        except _SECRET_SERVICE_ERRORS as exc:
            LOGGER.debug("Secret Service delete skipped/failed: %s", exc)
    _delete_private_token_file(token_file or _default_token_file_path())


def _coerce_nonneg_int(value: object) -> int | None:
    """Return a non-negative ``int`` from JSON telemetry, rejecting booleans."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped.isdigit() and len(stripped) <= 20:
            return int(stripped)
    return None


def fetch_github_rate_limit(
    token: str | None = None,
    *,
    open_url: Callable[..., Any] | None = None,
    cancel_event: threading.Event | None = None,
) -> GitHubRateLimitCheckResult:
    """Query ``GET https://api.github.com/rate_limit`` (zero primary quota cost)."""
    from dendro.core.appimage_updater import (
        _DEFAULT_OPEN_HTTPS,
        AppImageError,
        _open_https,
        _read_bounded_response,
    )

    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("GitHub rate-limit check cancelled.")

    if token is not None:
        if not isinstance(token, str):
            return GitHubRateLimitCheckResult(
                status="error",
                detail="GitHub Personal Access Token must be a string.",
                authenticated=False,
            )
        effective_token = token.strip()
    else:
        effective_token = load_github_token().token

    if effective_token:
        try:
            effective_token = validate_github_token_format(effective_token)
        except ValueError as err:
            return GitHubRateLimitCheckResult(
                status="error",
                detail=str(err),
                authenticated=False,
            )

    authenticated = bool(effective_token)
    opener = open_url or _open_https
    headers = build_github_headers(effective_token)
    open_kwargs: dict[str, Any] = {
        "accept": GITHUB_ACCEPT_HEADER,
        "timeout": 15.0,
        "extra_headers": headers,
    }
    if open_url is None and _open_https is _DEFAULT_OPEN_HTTPS:
        open_kwargs["cancel_event"] = cancel_event

    try:
        with opener(GITHUB_RATE_LIMIT_URL, **open_kwargs) as resp:
            raw = _read_bounded_response(
                resp, max_bytes=256 * 1024, cancel_event=cancel_event
            )
            resp_headers = dict(getattr(resp, "headers", {}) or {})
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except InterruptedError:
        raise
    except urllib.error.HTTPError as err:
        try:
            body = b""
            with contextlib.suppress(OSError):
                body = err.read(_MAX_GITHUB_ERROR_BYTES)
            body_msg = extract_github_error_message(body)
            err_headers = dict(getattr(err, "headers", {}) or {})
            code = err.code
            reason = sanitize_metadata_text(str(err.reason or ""), max_length=160)
        finally:
            with contextlib.suppress(OSError):
                err.close()
        if code == 401:
            return GitHubRateLimitCheckResult(
                status="invalid_token",
                detail="GitHub rejected this Personal Access Token (HTTP 401 Unauthorized).",
                authenticated=authenticated,
            )
        rl_info = parse_rate_limit_headers(
            err_headers,
            status_code=code,
            body_text=body_msg,
            authenticated=authenticated,
        )
        if rl_info is not None and rl_info.rate_limited:
            record_rate_limit(rl_info)
            return GitHubRateLimitCheckResult(
                status="rate_limited",
                detail=format_rate_limit_message(rl_info),
                rate_limit=rl_info,
                authenticated=authenticated,
            )
        return GitHubRateLimitCheckResult(
            status="error",
            detail=f"GitHub API returned HTTP {code}: {body_msg or reason}",
            authenticated=authenticated,
        )
    except (
        OSError,
        urllib.error.URLError,
        ValueError,
        RecursionError,
        AppImageError,
    ) as err:
        detail = (
            err.detail
            if isinstance(err, AppImageError)
            else sanitize_metadata_text(str(err), max_length=220)
        )
        return GitHubRateLimitCheckResult(
            status="error",
            detail=f"Could not reach GitHub API: {detail or type(err).__name__}",
            authenticated=authenticated,
        )

    if not isinstance(payload, dict):
        return GitHubRateLimitCheckResult(
            status="error",
            detail="Unexpected response from GitHub /rate_limit endpoint.",
            authenticated=authenticated,
        )

    resources = payload.get("resources")
    raw_core = resources.get("core") if isinstance(resources, dict) else None
    if isinstance(raw_core, dict):
        core: dict[str, Any] = raw_core
    else:
        raw_rate = payload.get("rate")
        core = raw_rate if isinstance(raw_rate, dict) else {}

    hdr_info = parse_rate_limit_headers(
        resp_headers, status_code=200, authenticated=authenticated
    )
    now_epoch = int(time.time())
    default_limit = 5000 if authenticated else 60
    fallback_limit = hdr_info.limit if hdr_info else default_limit
    parsed_limit = _coerce_nonneg_int(core.get("limit"))
    limit = parsed_limit if parsed_limit is not None else fallback_limit
    fallback_remaining = hdr_info.remaining if hdr_info else limit
    parsed_remaining = _coerce_nonneg_int(core.get("remaining"))
    remaining = parsed_remaining if parsed_remaining is not None else fallback_remaining
    parsed_used = _coerce_nonneg_int(core.get("used"))
    used = parsed_used if parsed_used is not None else max(0, limit - remaining)
    fallback_reset = hdr_info.reset_epoch if hdr_info else 0
    parsed_reset = _coerce_nonneg_int(core.get("reset"))
    reset_epoch = parsed_reset if parsed_reset is not None else fallback_reset
    info = GitHubRateLimitInfo(
        limit=limit,
        remaining=remaining,
        used=used,
        reset_epoch=reset_epoch,
        authenticated=authenticated,
        rate_limited=remaining <= 0,
        resource="core",
        checked_at_epoch=now_epoch,
    )
    record_rate_limit(info)
    countdown = info.format_reset_countdown(now=now_epoch)
    local_time = info.format_reset_local_time()
    reset_str = (
        f"Resets in {countdown} (at {local_time})"
        if countdown != "now" and local_time
        else f"Resets in {countdown}"
    )
    if authenticated:
        return GitHubRateLimitCheckResult(
            status="valid" if remaining > 0 else "rate_limited",
            detail=(
                f"Token valid — {remaining:,} / {limit:,} requests remaining · {reset_str}."
            ),
            rate_limit=info,
            authenticated=True,
        )
    return GitHubRateLimitCheckResult(
        status="unauthenticated" if remaining > 0 else "rate_limited",
        detail=(
            f"Unauthenticated IP quota — {remaining:,} / {limit:,} requests remaining · {reset_str}."
        ),
        rate_limit=info,
        authenticated=False,
    )


__all__ = (
    "GITHUB_ACCEPT_HEADER",
    "GITHUB_API_HOST",
    "GITHUB_API_VERSION",
    "GITHUB_PAT_DOCS_URL",
    "GITHUB_RATE_LIMIT_URL",
    "GITHUB_USER_AGENT",
    "GitHubAuthError",
    "GitHubHttpError",
    "GitHubRateLimitCheckResult",
    "GitHubRateLimitError",
    "GitHubRateLimitInfo",
    "GitHubTokenLoadResult",
    "GitHubTokenSaveResult",
    "build_github_headers",
    "clear_github_token",
    "extract_github_error_message",
    "fetch_github_rate_limit",
    "format_rate_limit_message",
    "get_cached_github_etag",
    "get_cached_rate_limit",
    "get_header_value",
    "is_github_api_url",
    "load_github_token",
    "parse_rate_limit_headers",
    "record_rate_limit",
    "reset_github_api_state",
    "save_github_token",
    "store_cached_github_etag",
    "token_cache_fingerprint",
    "validate_github_token_format",
)
