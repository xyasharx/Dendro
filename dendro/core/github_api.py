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
import importlib.util
import json
import logging
import os
import re
import threading
import time
import urllib.error
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

_HAS_JEEPNEY = False
if TYPE_CHECKING:
    from jeepney import (
        DBusAddress,
        DBusErrorResponse,
        Message,
        MessageType,
        new_method_call,
    )
    from jeepney.bus_messages import MatchRule, message_bus
    from jeepney.io.blocking import open_dbus_connection
elif importlib.util.find_spec("jeepney") is not None:
    from jeepney import (
        DBusAddress,
        DBusErrorResponse,
        Message,
        MessageType,
        new_method_call,
    )
    from jeepney.bus_messages import MatchRule, message_bus
    from jeepney.io.blocking import open_dbus_connection

    _HAS_JEEPNEY = True
else:  # pragma: no cover - optional fallback in minimal test envs
    DBusAddress = Any
    DBusErrorResponse = RuntimeError
    Message = Any
    MessageType = None
    MatchRule = Any
    message_bus = None
    new_method_call = None
    open_dbus_connection = None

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
_TOKEN_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"^[\x21-\x7e]{10,255}$")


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
        if self.secondary_limit and self.retry_after_seconds is not None:
            elapsed = max(0, int(current) - self.checked_at_epoch)
            return max(0, self.retry_after_seconds - elapsed)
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
        return datetime.fromtimestamp(self.reset_epoch).astimezone().strftime("%H:%M")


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
_ETAG_CACHE: dict[tuple[str, bool], tuple[str, Any]] = {}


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


def get_cached_github_etag(url: str, *, authenticated: bool) -> tuple[str, Any] | None:
    """Return ``(etag, payload)`` for ``url`` if previously cached."""
    with _STATE_LOCK:
        return _ETAG_CACHE.get((url, authenticated))


def store_cached_github_etag(
    url: str, *, authenticated: bool, etag: str, payload: Any
) -> None:
    """Cache an ETag and parsed JSON payload for zero-quota ``304`` revalidation."""
    cleaned_etag = etag.strip()
    if not cleaned_etag:
        return
    with _STATE_LOCK:
        key = (url, authenticated)
        if key in _ETAG_CACHE:
            _ETAG_CACHE.pop(key, None)
        elif len(_ETAG_CACHE) >= _MAX_ETAG_CACHE_ENTRIES:
            oldest_key = next(iter(_ETAG_CACHE))
            _ETAG_CACHE.pop(oldest_key, None)
        _ETAG_CACHE[key] = (cleaned_etag, payload)


def validate_github_token_format(raw_token: str) -> str:
    """Normalize and validate a user-entered GitHub Personal Access Token."""
    cleaned = str(raw_token or "").strip()
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    if not cleaned:
        raise ValueError("Enter a GitHub Personal Access Token.")
    if not _TOKEN_CHAR_RE.fullmatch(cleaned):
        raise ValueError(
            "GitHub Personal Access Token must be 10-255 printable ASCII characters without spaces."
        )
    return cleaned


def is_github_api_url(url: str) -> bool:
    """Return True only for HTTPS URLs targeting ``api.github.com``."""
    parsed = urlsplit(str(url or ""))
    return (
        parsed.scheme.casefold() == "https"
        and (parsed.hostname or "").casefold() == GITHUB_API_HOST
    )


def build_github_headers(
    token: str = "",
    *,
    accept: str = GITHUB_ACCEPT_HEADER,
    etag: str = "",
) -> dict[str, str]:
    """Build current GitHub REST API headers (version ``2026-03-10``)."""
    headers: dict[str, str] = {
        "User-Agent": GITHUB_USER_AGENT,
        "Accept": accept,
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }
    cleaned_token = token.strip()
    if cleaned_token:
        headers["Authorization"] = f"Bearer {cleaned_token}"
    cleaned_etag = etag.strip()
    if cleaned_etag:
        headers["If-None-Match"] = cleaned_etag
    return headers


def _parse_int_header(headers: Mapping[str, str], name: str) -> int | None:
    for key, val in headers.items():
        if key.lower() == name.lower():
            try:
                return int(str(val).strip())
            except (TypeError, ValueError):
                return None
    return None


def _get_str_header(headers: Mapping[str, str], name: str) -> str:
    for key, val in headers.items():
        if key.lower() == name.lower():
            return str(val).strip()
    return ""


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
    retry_after = _parse_int_header(headers, "retry-after")
    resource = _get_str_header(headers, "x-ratelimit-resource") or "core"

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
    text = raw_body[:_MAX_GITHUB_ERROR_BYTES].decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
    except ValueError:
        return text[:220]
    if isinstance(parsed, dict) and parsed.get("message"):
        return str(parsed["message"])[:220]
    return text[:220]


def _default_token_file_path() -> Path:
    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_config) if xdg_config else (Path.home() / ".config")
    return base / "dendro" / "github_pat"


def _write_private_token_file(token: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def _read_private_token_file(path: Path) -> str:
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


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
    with contextlib.suppress(OSError, TimeoutError, DBusErrorResponse):
        conn.send_and_get_reply(
            message_bus.AddMatch(rule), timeout=_SECRET_DBUS_TIMEOUT_S
        )
    try:
        with conn.filter(rule) as signals:
            _dbus_call(conn, prompt_addr, "Prompt", "s", ("",))
            try:
                sig_msg = conn.recv_until_filtered(
                    signals, timeout=_SECRET_PROMPT_TIMEOUT_S
                )
            except TimeoutError:
                with contextlib.suppress(OSError, TimeoutError, DBusErrorResponse):
                    _dbus_call(conn, prompt_addr, "Dismiss")
                raise
    finally:
        with contextlib.suppress(OSError, TimeoutError, DBusErrorResponse):
            conn.send_and_get_reply(
                message_bus.RemoveMatch(rule), timeout=_SECRET_DBUS_TIMEOUT_S
            )
    dismissed, result = sig_msg.body
    return bool(dismissed), result


def _open_secret_session(conn: Any) -> str:
    svc = DBusAddress(
        _SECRET_SERVICE_PATH,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SERVICE_IFACE,
    )
    _output, session_path = _dbus_call(
        conn, svc, "OpenSession", "sv", ("plain", ("s", ""))
    )
    return str(session_path)


def _close_secret_session(conn: Any, session_path: str) -> None:
    if not session_path or session_path == "/":
        return
    sess = DBusAddress(
        session_path,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SESSION_IFACE,
    )
    with contextlib.suppress(Exception):
        _dbus_call(conn, sess, "Close")


def _unlock_secret_objects(conn: Any, paths: list[str]) -> list[str]:
    if not paths:
        return []
    svc = DBusAddress(
        _SECRET_SERVICE_PATH,
        bus_name=_SECRET_BUS_NAME,
        interface=_SECRET_SERVICE_IFACE,
    )
    unlocked, prompt_path = _dbus_call(conn, svc, "Unlock", "ao", (paths,))
    resolved = [str(p) for p in unlocked]
    if prompt_path and prompt_path != "/":
        dismissed, result = _complete_secret_prompt(conn, str(prompt_path))
        if dismissed:
            raise RuntimeError("Keyring unlock prompt dismissed")
        if (
            isinstance(result, tuple)
            and len(result) == 2
            and isinstance(result[1], list)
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
        (alias_path,) = _dbus_call(conn, svc, "ReadAlias", "s", ("default",))
    except DBusErrorResponse:
        return _SECRET_DEFAULT_COLLECTION_PATH
    alias_str = str(alias_path or "")
    if alias_str and alias_str != "/":
        return alias_str

    props: dict[str, tuple[str, Any]] = {
        "org.freedesktop.Secret.Collection.Label": ("s", "Default"),
    }
    coll_path, prompt_path = _dbus_call(
        conn, svc, "CreateCollection", "a{sv}s", (props, "default")
    )
    if prompt_path and prompt_path != "/":
        dismissed, result = _complete_secret_prompt(conn, str(prompt_path))
        if dismissed:
            raise RuntimeError("Keyring collection creation dismissed")
        coll_path = _extract_prompt_object_path(result) or coll_path
    resolved = str(coll_path or "")
    if resolved and resolved != "/":
        return resolved
    return _SECRET_DEFAULT_COLLECTION_PATH


def _keyring_load_token(dbus_connector: Callable[..., Any]) -> str | None:
    with dbus_connector(bus="SESSION", enable_fds=False, auth_timeout=1.0) as conn:
        svc = DBusAddress(
            _SECRET_SERVICE_PATH,
            bus_name=_SECRET_BUS_NAME,
            interface=_SECRET_SERVICE_IFACE,
        )
        session_path = _open_secret_session(conn)
        try:
            unlocked, locked = _dbus_call(
                conn, svc, "SearchItems", "a{ss}", (_SECRET_ATTRIBUTES,)
            )
            item_paths = [str(p) for p in unlocked]
            if not item_paths and locked:
                item_paths = _unlock_secret_objects(conn, [str(p) for p in locked])
            if not item_paths:
                return ""
            (secrets_map,) = _dbus_call(
                conn, svc, "GetSecrets", "aoo", (item_paths, session_path)
            )
            if not isinstance(secrets_map, dict):
                return ""
            for path in item_paths:
                entry = secrets_map.get(path)
                if not entry:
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
    with dbus_connector(bus="SESSION", enable_fds=False, auth_timeout=1.0) as conn:
        session_path = _open_secret_session(conn)
        try:
            collection_path = _resolve_default_collection_path(conn)
            _unlock_secret_objects(conn, [collection_path])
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
            item_path, prompt_path = _dbus_call(
                conn, coll, "CreateItem", "a{sv}(oayays)b", (props, secret_struct, True)
            )
            if prompt_path and prompt_path != "/":
                dismissed, result = _complete_secret_prompt(conn, str(prompt_path))
                if dismissed:
                    raise RuntimeError("Keyring prompt dismissed")
                item_path = _extract_prompt_object_path(result) or item_path
            if not item_path or item_path == "/":
                raise RuntimeError("Secret Service returned empty item path")
        finally:
            _close_secret_session(conn, session_path)


def _keyring_delete_token(dbus_connector: Callable[..., Any]) -> None:
    with dbus_connector(bus="SESSION", enable_fds=False, auth_timeout=1.0) as conn:
        svc = DBusAddress(
            _SECRET_SERVICE_PATH,
            bus_name=_SECRET_BUS_NAME,
            interface=_SECRET_SERVICE_IFACE,
        )
        unlocked, locked = _dbus_call(
            conn, svc, "SearchItems", "a{ss}", (_SECRET_ATTRIBUTES,)
        )
        targets = [str(p) for p in unlocked]
        if locked:
            targets.extend(_unlock_secret_objects(conn, [str(p) for p in locked]))
        for path in dict.fromkeys(targets):
            item_addr = DBusAddress(
                path, bus_name=_SECRET_BUS_NAME, interface=_SECRET_ITEM_IFACE
            )
            (prompt_path,) = _dbus_call(conn, item_addr, "Delete")
            if prompt_path and prompt_path != "/":
                _complete_secret_prompt(conn, str(prompt_path))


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
        except (
            OSError,
            TimeoutError,
            DBusErrorResponse,
            RuntimeError,
            ValueError,
            TypeError,
        ) as exc:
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
        except (
            OSError,
            TimeoutError,
            DBusErrorResponse,
            RuntimeError,
            ValueError,
            TypeError,
        ) as exc:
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
        except (
            OSError,
            TimeoutError,
            DBusErrorResponse,
            RuntimeError,
            ValueError,
            TypeError,
        ) as exc:
            LOGGER.debug("Secret Service delete skipped/failed: %s", exc)
    _delete_private_token_file(token_file or _default_token_file_path())


def fetch_github_rate_limit(
    token: str | None = None,
    *,
    open_url: Callable[..., Any] | None = None,
) -> GitHubRateLimitCheckResult:
    """Query ``GET https://api.github.com/rate_limit`` (zero primary quota cost)."""
    from dendro.core.appimage_updater import _open_https, _read_bounded_response

    effective_token = token.strip() if token is not None else load_github_token().token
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
    try:
        with opener(
            GITHUB_RATE_LIMIT_URL,
            accept=GITHUB_ACCEPT_HEADER,
            timeout=15.0,
            extra_headers=headers,
        ) as resp:
            raw = _read_bounded_response(resp, max_bytes=256 * 1024)
            resp_headers = dict(getattr(resp, "headers", {}) or {})
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as err:
        body = b""
        with contextlib.suppress(OSError):
            body = err.read(_MAX_GITHUB_ERROR_BYTES)
        body_msg = extract_github_error_message(body)
        err_headers = dict(getattr(err, "headers", {}) or {})
        if err.code == 401:
            return GitHubRateLimitCheckResult(
                status="invalid_token",
                detail="GitHub rejected this Personal Access Token (HTTP 401 Unauthorized).",
                authenticated=authenticated,
            )
        rl_info = parse_rate_limit_headers(
            err_headers,
            status_code=err.code,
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
            detail=f"GitHub API returned HTTP {err.code}: {body_msg or err.reason}",
            authenticated=authenticated,
        )
    except (OSError, urllib.error.URLError, ValueError) as err:
        return GitHubRateLimitCheckResult(
            status="error",
            detail=f"Could not reach GitHub API: {err}",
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
    raw_limit = core.get("limit")
    fallback_limit = hdr_info.limit if hdr_info else default_limit
    limit = int(raw_limit or fallback_limit)
    raw_remaining = core.get("remaining")
    fallback_remaining = hdr_info.remaining if hdr_info else limit
    remaining = int(raw_remaining if raw_remaining is not None else fallback_remaining)
    raw_used = core.get("used")
    used = int(raw_used if raw_used is not None else max(0, limit - remaining))
    raw_reset = core.get("reset")
    fallback_reset = hdr_info.reset_epoch if hdr_info else 0
    reset_epoch = int(raw_reset if raw_reset is not None else fallback_reset)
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
    "is_github_api_url",
    "load_github_token",
    "parse_rate_limit_headers",
    "record_rate_limit",
    "reset_github_api_state",
    "save_github_token",
    "store_cached_github_etag",
    "validate_github_token_format",
)
