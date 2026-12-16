# dendro/core/appimage_updater.py
"""Self-contained HTTPS AppImage update checker, atomic updater, and desktop integrator.

All network requests enforce ``https://`` (including across redirects), verify TLS
using the system CA bundle, bound all metadata reads, verify SHA-1/SHA-256 digests
and AppImage ELF headers before replacing binaries atomically, and operate strictly
in user space without touching RPM/DNF5 state.
"""

from __future__ import annotations

import contextlib
import errno
import fnmatch
import hashlib
import hmac
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, urljoin

from dendro.core.appimage_elf import (
    _MAX_DESKTOP_FILE_BYTES,
    _open_regular_readonly,
    _pread_exact_bounded,
    compute_file_digest,
    infer_name_version_arch,
    inspect_appimage_elf,
    resolve_xdg_data_home,
    sanitize_metadata_text,
    validate_https_url,
)
from dendro.core.appimage_inventory import (
    AppImageEntry,
    ExternalAppImageTools,
    save_custom_appimage_override,
)
from dendro.core.flatpak_common import sanitize_stderr_excerpt
from dendro.core.github_api import (
    GITHUB_ACCEPT_HEADER,
    GITHUB_USER_AGENT,
    GitHubAuthError,
    GitHubRateLimitError,
    GitHubRateLimitInfo,
    build_github_headers,
    extract_github_error_message,
    format_rate_limit_message,
    get_cached_github_etag,
    get_cached_rate_limit,
    get_header_value,
    is_github_api_url,
    load_github_token,
    parse_rate_limit_headers,
    record_rate_limit,
    store_cached_github_etag,
    token_cache_fingerprint,
)
from dendro.core.http_utils import (
    HttpsOnlyRedirectHandler,
    build_strict_https_opener,
    read_bounded_stream,
)
from dendro.core.process_utils import get_clean_env

_USER_AGENT: Final[str] = GITHUB_USER_AGENT
_HTTP_TIMEOUT_S: Final[float] = 20.0
_DOWNLOAD_TIMEOUT_S: Final[float] = 120.0
_MAX_GITHUB_JSON_BYTES: Final[int] = 2 * 1024 * 1024
_MAX_ZSYNC_HEADER_BYTES: Final[int] = 256 * 1024
_MAX_CHECKSUM_ASSET_BYTES: Final[int] = 256 * 1024
_MAX_APPIMAGE_DOWNLOAD_BYTES: Final[int] = 4 * 1024 * 1024 * 1024
_MAX_SUBPROCESS_OUTPUT_BYTES: Final[int] = 256 * 1024
_SUBPROCESS_POLL_INTERVAL_S: Final[float] = 0.1
_SUBPROCESS_KILL_AFTER_S: Final[float] = 2.0
_DOWNLOAD_CHUNK_BYTES: Final[int] = 64 * 1024
_SHA1_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}\Z", re.ASCII)
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_BSD_SHA256_RE: Final[re.Pattern[str]] = re.compile(
    r"^SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})\Z"
)
_SAFE_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]+", re.ASCII)
_APPMAN_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,119}\Z", re.ASCII
)
_DEFAULT_SUBPROCESS_RUN = subprocess.run


class AppImageError(Exception):
    """User-presentable failure during AppImage inspection, update, or integration."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True, slots=True)
class ZsyncMetadata:
    """Parsed header fields from a ``.zsync`` control file."""

    filename: str
    blocksize: int
    length: int | None
    sha1: str
    download_url: str
    hash_lengths: tuple[int, int, int] | None = None


@dataclass(frozen=True, slots=True)
class AppImageUpdateCheckResult:
    """Result of checking one AppImage for a newer upstream release."""

    file_path: str
    # "up_to_date", "update_available", "rate_limited", "unsupported", "error"
    status: str
    available_version: str = ""
    detail: str = ""
    download_url: str = ""
    expected_sha1: str = ""
    expected_sha256: str = ""
    expected_length: int | None = None
    via_external_tool: bool = False
    release_tag: str = ""
    rate_limit: GitHubRateLimitInfo | None = None
    auth_error: bool = False


_PRERELEASE_STAGE_ORDER: Final[dict[str, int]] = {
    "dev": 0,
    "snapshot": 1,
    "nightly": 2,
    "canary": 3,
    "alpha": 4,
    "a": 4,
    "beta": 5,
    "b": 5,
    "pre": 6,
    "preview": 6,
    "rc": 7,
}
_PRERELEASE_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[-_.+])(alpha|beta|rc|pre|preview|dev|nightly|canary|snapshot)(?:[-_.]?\d+)?(?:$|[-_.+])",
    re.IGNORECASE,
)
_CORE_VERSION_RE: Final[re.Pattern[str]] = re.compile(
    r"^v?(?P<core>\d+(?:\.\d+)*)(?:[-_.](?P<pre>[A-Za-z0-9._-]+))?\Z", re.ASCII
)
_PRE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"([A-Za-z]+)|(\d+)", re.ASCII)
_MAX_VERSION_STRING_LEN: Final[int] = 128


def is_prerelease_version(version_str: str) -> bool:
    """Return True if ``version_str`` carries an alpha/beta/rc/nightly qualifier."""
    if not isinstance(version_str, str):
        return False
    cleaned = version_str.strip()
    if not cleaned:
        return False
    return bool(_PRERELEASE_LABEL_RE.search(cleaned))


def _parse_version_key(
    version_str: str,
) -> tuple[tuple[int, ...], int, tuple[tuple[int, int, str], ...]] | None:
    if not isinstance(version_str, str):
        return None
    cleaned = version_str.strip()
    if (
        not cleaned
        or len(cleaned) > _MAX_VERSION_STRING_LEN
        or cleaned in {"—", "-", "UNKNOWN", "unknown"}
    ):
        return None
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0].strip()
    if "+" in cleaned:
        cleaned = cleaned.split("+", 1)[0].strip()
    match = _CORE_VERSION_RE.fullmatch(cleaned)
    if match is None:
        return None
    core_nums = tuple(int(part) for part in match.group("core").split("."))
    raw_pre = (match.group("pre") or "").strip()
    if not raw_pre:
        return (core_nums, 1, ())

    tokens: list[tuple[int, int, str]] = []
    for sub in re.split(r"[-_.]", raw_pre):
        if not sub:
            continue
        for tok in _PRE_TOKEN_RE.finditer(sub):
            alpha_part, num_part = tok.groups()
            if num_part is not None:
                tokens.append((0, int(num_part), ""))
            elif alpha_part is not None:
                lower = alpha_part.lower()
                if lower in _PRERELEASE_STAGE_ORDER:
                    tokens.append((1, _PRERELEASE_STAGE_ORDER[lower], lower))
                else:
                    tokens.append((2, 0, lower))
    if not tokens:
        return (core_nums, 1, ())

    # Purely numeric post-release suffix (e.g. "3.1.1-2") ranks >= base "3.1.1",
    # whereas alpha/beta/rc prereleases rank strictly below final release (0 < 1).
    has_pre_stage = any(
        kind == 1 or (kind == 2 and label in _PRERELEASE_STAGE_ORDER)
        for kind, _val, label in tokens
    )
    is_final = 0 if has_pre_stage else 1
    return (core_nums, is_final, tuple(tokens))


def compare_appimage_versions(ver_a: str, ver_b: str) -> int | None:
    """Compare two AppImage version strings (SemVer + pre-release aware).

    Returns ``-1`` if ``ver_a < ver_b``, ``0`` if equal, ``1`` if ``ver_a > ver_b``,
    or ``None`` if either string is non-numeric / unparseable.
    """
    parsed_a = _parse_version_key(ver_a)
    parsed_b = _parse_version_key(ver_b)
    if parsed_a is None or parsed_b is None:
        return None
    core_a, final_a, pre_a = parsed_a
    core_b, final_b, pre_b = parsed_b

    max_len = max(len(core_a), len(core_b))
    padded_a = core_a + (0,) * (max_len - len(core_a))
    padded_b = core_b + (0,) * (max_len - len(core_b))
    if padded_a != padded_b:
        return -1 if padded_a < padded_b else 1
    if final_a != final_b:
        return -1 if final_a < final_b else 1
    if pre_a != pre_b:
        return -1 if pre_a < pre_b else 1
    return 0


def _validate_appimage_redirect_url(url: str) -> str:
    validated = validate_https_url(url)
    if validated is None:
        raise AppImageError("Blocked insecure or malformed redirect URL.")
    return validated


class _HttpsOnlyRedirectHandler(HttpsOnlyRedirectHandler):
    """Disallow any HTTP redirect away from ``https://``."""

    def __init__(
        self,
        *,
        cancellation: threading.Event | None = None,
        deadline: float | None = None,
    ) -> None:
        super().__init__(
            cancellation=cancellation,
            deadline=deadline,
            max_redirects=10,
            strip_sensitive_headers=True,
            url_validator=_validate_appimage_redirect_url,
            resolve_relative_urls=True,
            on_cancelled=lambda: InterruptedError("HTTPS request cancelled."),
            on_timeout=lambda: TimeoutError("HTTPS request timed out."),
            on_too_many_redirects=lambda: AppImageError(
                "Blocked redirect loop while contacting remote host."
            ),
        )


def _build_https_opener(
    *,
    cancellation: threading.Event | None = None,
    deadline: float | None = None,
) -> urllib.request.OpenerDirector:
    return build_strict_https_opener(
        _HttpsOnlyRedirectHandler(cancellation=cancellation, deadline=deadline)
    )


_DEFAULT_BUILD_HTTPS_OPENER = _build_https_opener


def _has_ctl_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _open_https(
    url: str,
    *,
    accept: str = "*/*",
    timeout: float = _HTTP_TIMEOUT_S,
    extra_headers: dict[str, str] | None = None,
    cancel_event: threading.Event | None = None,
) -> Any:
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("HTTPS request cancelled.")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("HTTP timeout must be a finite positive number.")
    valid_url = validate_https_url(url)
    if valid_url is None:
        raise AppImageError("Refused non-HTTPS or malformed remote URL.")
    if not isinstance(accept, str) or _has_ctl_chars(accept):
        raise AppImageError("Refused invalid HTTP Accept header.")
    headers: dict[str, str] = {
        "User-Agent": _USER_AGENT,
        "Accept": accept,
    }
    if extra_headers:
        allow_auth = is_github_api_url(valid_url)
        for key, value in extra_headers.items():
            if (
                not isinstance(key, str)
                or not isinstance(value, str)
                or not key.strip()
                or _has_ctl_chars(key)
                or _has_ctl_chars(value)
            ):
                raise AppImageError("Refused invalid HTTP request header.")
            if key.lower() == "authorization" and not allow_auth:
                continue
            headers[key] = value
    request = urllib.request.Request(
        valid_url,
        headers=headers,
        method="GET",
    )
    deadline = time.monotonic() + float(timeout)
    if _build_https_opener is _DEFAULT_BUILD_HTTPS_OPENER:
        opener = _build_https_opener(cancellation=cancel_event, deadline=deadline)
    else:
        opener = _build_https_opener()
    return opener.open(request, timeout=float(timeout))


_DEFAULT_OPEN_HTTPS = _open_https


def _call_open_https(
    url: str,
    *,
    accept: str = "*/*",
    timeout: float = _HTTP_TIMEOUT_S,
    extra_headers: dict[str, str] | None = None,
    cancel_event: threading.Event | None = None,
) -> Any:
    """Invoke ``_open_https`` while staying compatible with test monkeypatches."""
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("HTTPS request cancelled.")
    if _open_https is _DEFAULT_OPEN_HTTPS:
        return _open_https(
            url,
            accept=accept,
            timeout=timeout,
            extra_headers=extra_headers,
            cancel_event=cancel_event,
        )
    return _open_https(
        url,
        accept=accept,
        timeout=timeout,
        extra_headers=extra_headers,
    )


def _read_bounded_response(
    response: Any,
    *,
    max_bytes: int,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> bytes:
    return read_bounded_stream(
        response,
        max_bytes=max_bytes,
        chunk_size=65536,
        cancellation=cancel_event,
        deadline=deadline,
        on_cancelled=lambda: InterruptedError("HTTPS response read cancelled."),
        on_timeout=lambda: TimeoutError("HTTPS response read timed out."),
        on_overflow=lambda: AppImageError(
            "Remote metadata response exceeded safety size limit."
        ),
    )


def _read_zsync_header_text(
    url: str, *, cancel_event: threading.Event | None = None
) -> str:
    """Download only the text header section of a ``.zsync`` control file."""
    with _call_open_https(
        url, timeout=_HTTP_TIMEOUT_S, cancel_event=cancel_event
    ) as response:
        buf = bytearray()
        found_terminator = False
        while len(buf) < _MAX_ZSYNC_HEADER_BYTES:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("AppImage .zsync header read cancelled.")
            chunk = response.read(8192)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\r\n\r\n" in buf or b"\n\n" in buf:
                found_terminator = True
                break
        if not found_terminator and len(buf) >= _MAX_ZSYNC_HEADER_BYTES:
            raise AppImageError(
                "Remote .zsync header exceeded safety size limit without a blank-line terminator."
            )
        window = bytes(buf[:_MAX_ZSYNC_HEADER_BYTES])
        for sep_b in (b"\r\n\r\n", b"\n\n"):
            if sep_b in window:
                window = window.split(sep_b, 1)[0]
                break
        return window.decode("utf-8", errors="replace")


def _parse_ascii_uint(raw: str, *, max_digits: int = 20) -> int | None:
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > max_digits:
        return None
    if not cleaned.isascii() or not cleaned.isdigit():
        return None
    return int(cleaned)


def parse_zsync_header(header_text: str, *, base_url: str) -> ZsyncMetadata:
    """Parse and validate a ``.zsync`` control file text header."""
    if not isinstance(header_text, str):
        raise AppImageError("Remote control file is not a valid .zsync header.")
    fields: dict[str, str] = {}
    raw_urls: list[str] = []
    for raw_line in header_text.split("\n"):
        line = raw_line.rstrip("\r").strip()
        if not line:
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key_l = key.strip().lower()
        val_s = value.strip()
        if key_l == "url":
            if val_s:
                raw_urls.append(val_s)
            if key_l not in fields:
                fields[key_l] = val_s
        elif key_l not in fields:
            fields[key_l] = val_s

    if "zsync" not in fields:
        raise AppImageError("Remote control file is not a valid .zsync header.")

    blocksize = 2048
    if "blocksize" in fields:
        parsed_bs = _parse_ascii_uint(fields["blocksize"])
        if parsed_bs is None:
            raise AppImageError("Invalid Blocksize in .zsync header.")
        blocksize = parsed_bs
        if (
            blocksize <= 0
            or blocksize > _MAX_APPIMAGE_DOWNLOAD_BYTES
            or (blocksize & (blocksize - 1)) != 0
        ):
            raise AppImageError("Blocksize in .zsync header must be a power of two.")

    length: int | None = None
    if "length" in fields:
        parsed_len = _parse_ascii_uint(fields["length"])
        if parsed_len is None:
            raise AppImageError("Invalid Length in .zsync header.")
        length = parsed_len
        if length <= 0 or length > _MAX_APPIMAGE_DOWNLOAD_BYTES:
            raise AppImageError("Declared AppImage length in .zsync is out of bounds.")

    hash_lengths: tuple[int, int, int] | None = None
    if "hash-lengths" in fields:
        raw_hl = [part.strip() for part in fields["hash-lengths"].split(",")]
        if len(raw_hl) != 3:
            raise AppImageError("Invalid Hash-Lengths in .zsync header.")
        parsed_hl = tuple(_parse_ascii_uint(part, max_digits=6) for part in raw_hl)
        if any(part is None for part in parsed_hl):
            raise AppImageError("Invalid Hash-Lengths in .zsync header.")
        seq_matches, rsum_len, strong_len = (
            parsed_hl[0] or 0,
            parsed_hl[1] or 0,
            parsed_hl[2] or 0,
        )
        if seq_matches < 1 or not (1 <= rsum_len <= 4):
            raise AppImageError("Invalid Hash-Lengths in .zsync header.")
        if strong_len < 4:
            raise AppImageError("Weak .zsync strong hash length (< 4 bytes).")
        if strong_len > 16:
            raise AppImageError("Invalid Hash-Lengths in .zsync header.")
        hash_lengths = (seq_matches, rsum_len, strong_len)

    sha1 = fields.get("sha-1", "").lower()
    if sha1 and not _SHA1_HEX_RE.fullmatch(sha1):
        raise AppImageError("Malformed SHA-1 digest in .zsync header.")

    resolved_url = ""
    if raw_urls:
        for raw_target in raw_urls:
            candidate = urljoin(base_url, raw_target)
            checked = validate_https_url(candidate)
            if checked is not None:
                resolved_url = checked
                break
        if not resolved_url:
            raise AppImageError("Target URL inside .zsync must use HTTPS.")

    filename = sanitize_metadata_text(fields.get("filename", ""), max_length=180)
    return ZsyncMetadata(
        filename=filename,
        blocksize=blocksize,
        length=length,
        sha1=sha1,
        download_url=resolved_url,
        hash_lengths=hash_lengths,
    )


_ARCH_ALIASES: Final[dict[str, tuple[str, ...]]] = {
    "x86_64": ("x86_64", "x86-64", "amd64", "x64"),
    "aarch64": ("aarch64", "arm64"),
    "i386": ("i386", "i686", "x86", "ia32"),
    "armhf": ("armhf", "armv7l", "arm32"),
    "riscv64": ("riscv64",),
}
_ALL_ARCH_TOKENS: Final[tuple[str, ...]] = tuple(
    tok for aliases in _ARCH_ALIASES.values() for tok in aliases
)


def _fetch_github_json(
    api_url: str,
    *,
    token: str | None = None,
    cancel_event: threading.Event | None = None,
) -> Any:
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("GitHub API request cancelled.")
    effective_token = (
        token.strip()
        if isinstance(token, str)
        else (load_github_token().token if token is None else "")
    )
    authenticated = bool(effective_token)
    tok_key = token_cache_fingerprint(effective_token)
    cached = get_cached_github_etag(
        api_url, authenticated=authenticated, token_key=tok_key
    )
    cached_etag = cached[0] if cached is not None else ""
    req_headers = build_github_headers(effective_token, etag=cached_etag)
    deadline = time.monotonic() + _HTTP_TIMEOUT_S

    try:
        with _call_open_https(
            api_url,
            accept=GITHUB_ACCEPT_HEADER,
            timeout=_HTTP_TIMEOUT_S,
            extra_headers=req_headers,
            cancel_event=cancel_event,
        ) as response:
            resp_headers = dict(getattr(response, "headers", {}) or {})
            record_rate_limit(
                parse_rate_limit_headers(
                    resp_headers, status_code=200, authenticated=authenticated
                )
            )
            raw = _read_bounded_response(
                response,
                max_bytes=_MAX_GITHUB_JSON_BYTES,
                cancel_event=cancel_event,
                deadline=deadline,
            )
            try:
                payload = json.loads(raw.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError) as err:
                raise AppImageError("GitHub API returned malformed JSON.") from err
            etag = get_header_value(resp_headers, "ETag")
            if etag:
                store_cached_github_etag(
                    api_url,
                    authenticated=authenticated,
                    etag=etag,
                    payload=payload,
                    token_key=tok_key,
                )
            return payload
    except urllib.error.HTTPError as err:
        try:
            err_headers = dict(getattr(err, "headers", {}) or {})
            code = err.code
            reason = sanitize_metadata_text(str(err.reason or ""), max_length=160)
            raw_body = b""
            if code != 304:
                with contextlib.suppress(OSError):
                    raw_body = err.read(64 * 1024)
        finally:
            with contextlib.suppress(OSError):
                err.close()

        if code == 304 and cached is not None:
            record_rate_limit(
                parse_rate_limit_headers(
                    err_headers, status_code=304, authenticated=authenticated
                )
            )
            refreshed_etag = get_header_value(err_headers, "ETag") or cached[0]
            store_cached_github_etag(
                api_url,
                authenticated=authenticated,
                etag=refreshed_etag,
                payload=cached[1],
                token_key=tok_key,
            )
            return cached[1]

        body_msg = extract_github_error_message(raw_body)

        if code == 401:
            raise GitHubAuthError(
                "GitHub Personal Access Token was rejected (HTTP 401). "
                "Update or clear it in Scan Directories and Tools."
            ) from err

        rl_info = parse_rate_limit_headers(
            err_headers,
            status_code=code,
            body_text=body_msg,
            authenticated=authenticated,
        )
        if rl_info is not None and rl_info.rate_limited:
            record_rate_limit(rl_info)
            raise GitHubRateLimitError(
                format_rate_limit_message(rl_info), rl_info
            ) from err

        if code == 403:
            raise AppImageError(
                f"GitHub denied access (HTTP 403): {body_msg or 'Forbidden.'}"
            ) from err
        if code == 404:
            raise AppImageError(
                "GitHub repository or release not found (HTTP 404)."
            ) from err
        raise AppImageError(
            f"GitHub API returned HTTP {code}: {body_msg or reason}"
        ) from err


def _fetch_github_release_json(
    owner: str,
    repo: str,
    tag: str,
    *,
    include_prerelease: bool = False,
    tag_pattern: str = "",
    token: str | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    if tag in {"", "latest"} and not include_prerelease and not tag_pattern:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        payload = _fetch_github_json(api_url, token=token, cancel_event=cancel_event)
        if not isinstance(payload, dict):
            raise AppImageError("Unexpected GitHub Releases response format.")
        return payload

    if tag in {"", "latest", "latest-pre", "latest-all"} or tag_pattern:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=20"
        releases = _fetch_github_json(api_url, token=token, cancel_event=cancel_event)
        if not isinstance(releases, list):
            raise AppImageError("Unexpected GitHub Releases list format.")
        for item in releases:
            if not isinstance(item, dict) or item.get("draft"):
                continue
            is_pre = bool(item.get("prerelease"))
            if tag == "latest-pre" and not is_pre:
                continue
            if tag in {"", "latest"} and not include_prerelease and is_pre:
                continue
            release_tag = str(item.get("tag_name") or "")
            if tag_pattern and not fnmatch.fnmatchcase(release_tag, tag_pattern):
                continue
            return item
        raise AppImageError(
            f"No matching GitHub release found for '{tag_pattern or tag or 'latest'}'."
        )

    api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{quote(tag, safe='')}"
    payload = _fetch_github_json(api_url, token=token, cancel_event=cancel_event)
    if not isinstance(payload, dict):
        raise AppImageError("Unexpected GitHub release payload.")
    return payload


def _extract_sha256_from_github_asset(asset: dict[str, Any]) -> str:
    digest_field = str(asset.get("digest", "")).strip().lower()
    if digest_field.startswith("sha256:"):
        hex_part = digest_field.removeprefix("sha256:").strip()
        if _SHA256_HEX_RE.fullmatch(hex_part):
            return hex_part
    return ""


def _parse_checksum_asset_for_file(
    text: str, target_filename: str, *, allow_bare_hash: bool = True
) -> str:
    lines = [
        stripped
        for raw_line in text.split("\n")
        if (stripped := raw_line.rstrip("\r").strip()) and not stripped.startswith("#")
    ]
    for line in lines:
        bsd = _BSD_SHA256_RE.fullmatch(line)
        if bsd:
            listed = bsd.group(1).strip().removeprefix("./")
            if listed == target_filename or listed.endswith(f"/{target_filename}"):
                return bsd.group(2).lower()
            continue
        parts = line.split(None, 1)
        if not parts:
            continue
        digest = parts[0].lower()
        if not _SHA256_HEX_RE.fullmatch(digest):
            continue
        if len(parts) == 1:
            if allow_bare_hash and len(lines) == 1:
                return digest
            continue
        listed_name = parts[1].strip().lstrip("*").removeprefix("./")
        if listed_name == target_filename or listed_name.endswith(
            f"/{target_filename}"
        ):
            return digest
    return ""


def _match_release_asset(
    assets: list[dict[str, Any]], pattern: str, *, literal: bool = False
) -> dict[str, Any] | None:
    if not pattern:
        return None
    if literal:
        for asset in assets:
            name = str(asset.get("name", ""))
            if name and name == pattern:
                return asset
        pattern_l = pattern.lower()
        for asset in assets:
            name = str(asset.get("name", ""))
            if name and name.lower() == pattern_l:
                return asset
        return None
    for asset in assets:
        name = str(asset.get("name", ""))
        if name and fnmatch.fnmatchcase(name, pattern):
            return asset
    pattern_l = pattern.lower()
    for asset in assets:
        name = str(asset.get("name", ""))
        if name and fnmatch.fnmatchcase(name.lower(), pattern_l):
            return asset
    return None


def _asset_matches_arch_score(asset_name: str, entry_arch: str) -> int:
    name_l = asset_name.lower()
    arch_l = entry_arch.lower()
    aliases = _ARCH_ALIASES.get(arch_l, (arch_l,) if arch_l and arch_l != "—" else ())
    has_matching = any(
        re.search(rf"(?:^|[-_.]){re.escape(tok)}(?:$|[-_.])", name_l) for tok in aliases
    )
    if has_matching:
        return 100
    other_tokens = tuple(tok for tok in _ALL_ARCH_TOKENS if tok not in aliases)
    has_other = any(
        re.search(rf"(?:^|[-_.]){re.escape(tok)}(?:$|[-_.])", name_l)
        for tok in other_tokens
    )
    if has_other:
        return -100
    return 0


def _select_best_asset(
    assets: list[dict[str, Any]],
    entry: AppImageEntry,
    *,
    suffix: str,
    pattern: str = "",
) -> dict[str, Any] | None:
    if pattern:
        matched = _match_release_asset(assets, pattern)
        if matched is not None:
            return matched

    entry_slug = re.sub(r"[^a-z0-9]+", "", entry.name.lower())
    best_asset: dict[str, Any] | None = None
    best_score = -999
    for asset in assets:
        name = str(asset.get("name", ""))
        name_l = name.lower()
        if not name_l.endswith(suffix):
            continue
        score = _asset_matches_arch_score(name, entry.arch)
        if score < 0:
            continue
        asset_slug = re.sub(r"[^a-z0-9]+", "", name_l)
        if entry_slug and entry_slug in asset_slug:
            score += 20
        if "debug" in name_l or "dbg" in name_l:
            score -= 10
        if score > best_score:
            best_score = score
            best_asset = asset
    return best_asset


def _resolve_release_sha256(
    assets: list[dict[str, Any]],
    app_asset: dict[str, Any],
    *,
    cancel_event: threading.Event | None = None,
) -> str:
    sha256 = _extract_sha256_from_github_asset(app_asset)
    if sha256:
        return sha256
    appimage_name = str(app_asset.get("name", ""))
    if not appimage_name:
        return ""
    candidates: tuple[tuple[dict[str, Any] | None, bool], ...] = (
        (_match_release_asset(assets, f"{appimage_name}.sha256", literal=True), True),
        (
            _match_release_asset(assets, f"{appimage_name}.sha256sum", literal=True),
            True,
        ),
        (_match_release_asset(assets, "SHA256SUMS*"), False),
    )
    for checksum_asset, allow_bare in candidates:
        if checksum_asset is None:
            continue
        cs_url = validate_https_url(str(checksum_asset.get("browser_download_url", "")))
        if cs_url is None:
            continue
        try:
            deadline = time.monotonic() + 10.0
            with _call_open_https(
                cs_url, timeout=10.0, cancel_event=cancel_event
            ) as cs_resp:
                cs_text = _read_bounded_response(
                    cs_resp,
                    max_bytes=_MAX_CHECKSUM_ASSET_BYTES,
                    cancel_event=cancel_event,
                    deadline=deadline,
                ).decode("utf-8", errors="replace")
            parsed = _parse_checksum_asset_for_file(
                cs_text, appimage_name, allow_bare_hash=allow_bare
            )
            if parsed:
                return parsed
        except (OSError, urllib.error.URLError, AppImageError):
            continue
    return ""


def _normalize_release_version(release_tag: str, asset_filename: str = "") -> str:
    inferred_ver = ""
    if asset_filename:
        _, inferred_ver, _ = infer_name_version_arch(asset_filename)
    cleaned_tag = release_tag.strip()
    if "@" in cleaned_tag:
        cleaned_tag = cleaned_tag.split("@", 1)[0].strip()
    normalized_tag = cleaned_tag.lstrip("vV").strip()
    if normalized_tag.lower() in {"", "continuous", "nightly", "latest", "edge"}:
        avail_ver_raw = inferred_ver or normalized_tag or "Newer build"
    else:
        avail_ver_raw = normalized_tag or inferred_ver or "Newer build"
    return sanitize_metadata_text(avail_ver_raw, max_length=48)


def _check_with_zsync_url(
    entry: AppImageEntry,
    zsync_url: str,
    *,
    release_tag: str = "",
    fallback_download_url: str = "",
    fallback_sha256: str = "",
    include_prerelease: bool = False,
    cancel_event: threading.Event | None = None,
) -> AppImageUpdateCheckResult:
    header_text = _read_zsync_header_text(zsync_url, cancel_event=cancel_event)
    meta = parse_zsync_header(header_text, base_url=zsync_url)
    if not meta.sha1:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail="Remote .zsync header did not publish a SHA-1 digest.",
        )

    local_sha1 = compute_file_digest(
        Path(entry.file_path), algorithm="sha1", cancel_event=cancel_event
    )
    if hmac.compare_digest(local_sha1.lower(), meta.sha1.lower()):
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="up_to_date",
            available_version=release_tag or entry.version,
            detail="Matches upstream .zsync SHA-1 digest.",
            expected_sha1=meta.sha1,
            expected_sha256=fallback_sha256,
            expected_length=meta.length,
            release_tag=release_tag,
        )

    download_url = meta.download_url or fallback_download_url
    if not download_url:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail="Remote .zsync header did not include a downloadable HTTPS URL.",
        )

    avail_ver = _normalize_release_version(release_tag, meta.filename)
    ver_cmp = compare_appimage_versions(avail_ver, entry.version)
    if ver_cmp is not None and ver_cmp < 0:
        if is_prerelease_version(entry.version) and not include_prerelease:
            detail = (
                f"Installed pre-release ({entry.version}) is newer than latest stable "
                f"({avail_ver}). Enable pre-releases to check beta/RC builds."
            )
        else:
            detail = (
                f"Installed version ({entry.version}) is newer than upstream "
                f"({avail_ver})."
            )
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="up_to_date",
            available_version=avail_ver,
            detail=detail,
            expected_sha1=meta.sha1,
            expected_sha256=fallback_sha256,
            expected_length=meta.length,
            release_tag=release_tag,
        )

    return AppImageUpdateCheckResult(
        file_path=entry.file_path,
        status="update_available",
        available_version=avail_ver,
        detail=f"Update ready ({avail_ver}) from {meta.filename or 'upstream'}.",
        download_url=download_url,
        expected_sha1=meta.sha1,
        expected_sha256=fallback_sha256,
        expected_length=meta.length,
        release_tag=release_tag,
    )


def _strip_zsync_suffix(filename: str) -> str:
    if filename.lower().endswith(".zsync"):
        return filename[:-6]
    return filename


def _check_github_zsync_asset(
    entry: AppImageEntry,
    assets: list[dict[str, Any]],
    zsync_asset: dict[str, Any],
    *,
    tag_name: str,
    include_prerelease: bool,
    cancel_event: threading.Event | None = None,
) -> AppImageUpdateCheckResult:
    zsync_dl = validate_https_url(str(zsync_asset.get("browser_download_url", "")))
    if zsync_dl is None:
        raise AppImageError("Release .zsync asset URL is not valid HTTPS.")
    appimage_name = _strip_zsync_suffix(str(zsync_asset.get("name", "")))
    app_asset = _match_release_asset(assets, appimage_name, literal=True)
    fallback_app_url = ""
    fallback_sha256 = ""
    if app_asset is not None:
        fallback_app_url = (
            validate_https_url(str(app_asset.get("browser_download_url", ""))) or ""
        )
        fallback_sha256 = _resolve_release_sha256(
            assets, app_asset, cancel_event=cancel_event
        )
    return replace(
        _check_with_zsync_url(
            entry,
            zsync_dl,
            release_tag=tag_name,
            fallback_download_url=fallback_app_url,
            fallback_sha256=fallback_sha256,
            include_prerelease=include_prerelease,
            cancel_event=cancel_event,
        ),
        rate_limit=get_cached_rate_limit(),
    )


def check_appimage_update(
    entry: AppImageEntry,
    *,
    tools: ExternalAppImageTools | None = None,
    include_prereleases: bool = False,
    cancel_event: threading.Event | None = None,
) -> AppImageUpdateCheckResult:
    """Check whether a newer upstream release exists for ``entry``."""
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("AppImage update check cancelled.")
    spec = entry.update_spec
    if spec is None:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="unsupported",
            detail="No embedded .upd_info or custom update locator configured.",
        )

    if not spec.supported_builtin:
        if tools and tools.appimageupdatetool_path:
            return _check_via_appimageupdatetool(
                entry, tools.appimageupdatetool_path, cancel_event=cancel_event
            )
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="unsupported",
            detail=spec.reason or "Update transport is not supported built-in.",
        )

    effective_prerelease = (
        entry.prerelease_enabled
        if entry.prerelease_enabled is not None
        else include_prereleases
    )
    channel_allows_pre = effective_prerelease or spec.release_tag in {
        "latest-pre",
        "latest-all",
    }

    try:
        if spec.transport == "zsync":
            return _check_with_zsync_url(
                entry,
                spec.zsync_url,
                include_prerelease=channel_allows_pre,
                cancel_event=cancel_event,
            )

        if spec.transport == "gh-releases-zsync":
            release = _fetch_github_release_json(
                spec.owner,
                spec.repo,
                spec.release_tag,
                include_prerelease=effective_prerelease,
                tag_pattern=spec.tag_pattern,
                cancel_event=cancel_event,
            )
            tag_name = sanitize_metadata_text(
                str(release.get("tag_name", "")), max_length=64
            )
            raw_assets = release.get("assets", [])
            if not isinstance(raw_assets, list):
                raise AppImageError("GitHub release has no asset list.")
            assets = [a for a in raw_assets if isinstance(a, dict)]

            zsync_asset = _match_release_asset(assets, spec.filename_pattern)
            if zsync_asset is None:
                safe_pat = sanitize_metadata_text(spec.filename_pattern, max_length=120)
                return AppImageUpdateCheckResult(
                    file_path=entry.file_path,
                    status="error",
                    detail=f"No release asset matching '{safe_pat}'.",
                    rate_limit=get_cached_rate_limit(),
                )
            return _check_github_zsync_asset(
                entry,
                assets,
                zsync_asset,
                tag_name=tag_name,
                include_prerelease=channel_allows_pre,
                cancel_event=cancel_event,
            )

        if spec.transport == "github-releases":
            release = _fetch_github_release_json(
                spec.owner,
                spec.repo,
                spec.release_tag,
                include_prerelease=effective_prerelease,
                tag_pattern=spec.tag_pattern,
                cancel_event=cancel_event,
            )
            tag_name = sanitize_metadata_text(
                str(release.get("tag_name", "")), max_length=64
            )
            raw_assets = release.get("assets", [])
            if not isinstance(raw_assets, list):
                raise AppImageError("GitHub release has no asset list.")
            assets = [a for a in raw_assets if isinstance(a, dict)]

            # Prefer .zsync when the release publishes one for exact SHA-1 verification.
            zsync_pattern = (
                spec.filename_pattern
                if spec.filename_pattern.lower().endswith(".zsync")
                else ""
            )
            zsync_asset = _select_best_asset(
                assets, entry, suffix=".appimage.zsync", pattern=zsync_pattern
            )
            if zsync_asset is not None and (
                validate_https_url(str(zsync_asset.get("browser_download_url", "")))
                is not None
            ):
                return _check_github_zsync_asset(
                    entry,
                    assets,
                    zsync_asset,
                    tag_name=tag_name,
                    include_prerelease=channel_allows_pre,
                    cancel_event=cancel_event,
                )

            app_pattern = (
                spec.filename_pattern
                if not spec.filename_pattern.lower().endswith(".zsync")
                else ""
            )
            app_asset = _select_best_asset(
                assets, entry, suffix=".appimage", pattern=app_pattern
            )
            if app_asset is None:
                return AppImageUpdateCheckResult(
                    file_path=entry.file_path,
                    status="error",
                    detail=(
                        f"No compatible {entry.arch} .AppImage asset found in "
                        f"GitHub release {tag_name or spec.release_tag}."
                    ),
                    rate_limit=get_cached_rate_limit(),
                )

            app_name = str(app_asset.get("name", ""))
            app_url = validate_https_url(str(app_asset.get("browser_download_url", "")))
            if app_url is None:
                raise AppImageError("Release AppImage asset URL is not valid HTTPS.")

            sha256 = _resolve_release_sha256(
                assets, app_asset, cancel_event=cancel_event
            )
            avail_ver = _normalize_release_version(tag_name, app_name)

            if (
                entry.last_release_tag
                and tag_name
                and entry.last_release_tag == tag_name
            ):
                return AppImageUpdateCheckResult(
                    file_path=entry.file_path,
                    status="up_to_date",
                    available_version=avail_ver,
                    detail=f"Matches installed release tag ({tag_name}).",
                    expected_sha256=sha256,
                    release_tag=tag_name,
                    rate_limit=get_cached_rate_limit(),
                )

            ver_cmp = compare_appimage_versions(avail_ver, entry.version)
            if ver_cmp is not None:
                if ver_cmp < 0:
                    if (
                        is_prerelease_version(entry.version)
                        and not effective_prerelease
                    ):
                        detail = (
                            f"Installed pre-release ({entry.version}) is newer than "
                            f"latest stable ({avail_ver}). Enable pre-releases to check "
                            "beta/RC builds."
                        )
                    else:
                        detail = (
                            f"Installed version ({entry.version}) is newer than "
                            f"upstream ({avail_ver})."
                        )
                    return AppImageUpdateCheckResult(
                        file_path=entry.file_path,
                        status="up_to_date",
                        available_version=avail_ver,
                        detail=detail,
                        expected_sha256=sha256,
                        release_tag=tag_name,
                        rate_limit=get_cached_rate_limit(),
                    )
                if ver_cmp == 0:
                    return AppImageUpdateCheckResult(
                        file_path=entry.file_path,
                        status="up_to_date",
                        available_version=avail_ver,
                        detail=f"Already on latest GitHub release ({avail_ver}).",
                        expected_sha256=sha256,
                        release_tag=tag_name,
                        rate_limit=get_cached_rate_limit(),
                    )
            elif entry.version not in {"", "—"}:
                return AppImageUpdateCheckResult(
                    file_path=entry.file_path,
                    status="up_to_date",
                    available_version=avail_ver,
                    detail=(
                        f"Upstream release tag ({tag_name or avail_ver}) could not be "
                        f"compared numerically with installed version ({entry.version})."
                    ),
                    expected_sha256=sha256,
                    release_tag=tag_name,
                    rate_limit=get_cached_rate_limit(),
                )

            safe_app_name = sanitize_metadata_text(app_name, max_length=180)
            return AppImageUpdateCheckResult(
                file_path=entry.file_path,
                status="update_available",
                available_version=avail_ver,
                detail=f"Update ready ({avail_ver}) from {safe_app_name or 'upstream'}.",
                download_url=app_url,
                expected_sha256=sha256,
                release_tag=tag_name,
                rate_limit=get_cached_rate_limit(),
            )
    except InterruptedError:
        raise
    except GitHubRateLimitError as error:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="rate_limited",
            detail=error.detail,
            rate_limit=error.rate_limit,
        )
    except GitHubAuthError as error:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail=error.detail,
            auth_error=True,
        )
    except (OSError, urllib.error.URLError, ValueError, AppImageError) as error:
        detail = (
            error.detail
            if isinstance(error, AppImageError)
            else sanitize_metadata_text(str(error), max_length=220)
        )
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail=detail or type(error).__name__,
        )

    return AppImageUpdateCheckResult(
        file_path=entry.file_path,
        status="unsupported",
        detail="Unsupported AppImage update metadata.",
    )


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate ``proc`` and its detached process group with SIGTERM -> SIGKILL."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        with contextlib.suppress(OSError):
            proc.terminate()
    try:
        proc.wait(timeout=_SUBPROCESS_KILL_AFTER_S)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        with contextlib.suppress(OSError):
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=2.0)


def _run_bounded_subprocess(
    cmd: list[str],
    *,
    timeout: float,
    cancel_event: threading.Event | None = None,
    max_output_bytes: int = _MAX_SUBPROCESS_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes]:
    """Run ``cmd`` with bounded output, deadline, and responsive cancellation."""
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("Command cancelled.")
    env = get_clean_env()
    if subprocess.run is not _DEFAULT_SUBPROCESS_RUN:
        proc_res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
            env=env,
        )
        raw_out = proc_res.stdout or b""
        raw_err = proc_res.stderr or b""
        out_bytes = (
            bytes(raw_out[:max_output_bytes])
            if isinstance(raw_out, bytes | bytearray)
            else str(raw_out).encode("utf-8", errors="replace")[:max_output_bytes]
        )
        err_bytes = (
            bytes(raw_err[:max_output_bytes])
            if isinstance(raw_err, bytes | bytearray)
            else str(raw_err).encode("utf-8", errors="replace")[:max_output_bytes]
        )
        return int(proc_res.returncode), out_bytes, err_bytes

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
    )
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    deadline = time.monotonic() + float(timeout)
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, stdout_buf)
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, stderr_buf)

        while sel.get_map():
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process_group(proc)
                raise InterruptedError("Command cancelled.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(cmd, timeout)
            wait_s = min(_SUBPROCESS_POLL_INTERVAL_S, remaining)
            for key, _mask in sel.select(timeout=wait_s):
                stream = key.fileobj
                buf: bytearray = key.data
                try:
                    chunk = os.read(stream.fileno(), 8192)  # type: ignore[union-attr]
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(stream)
                    continue
                room = max_output_bytes - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])

        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process_group(proc)
                raise InterruptedError("Command cancelled.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc)
                raise subprocess.TimeoutExpired(cmd, timeout)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=min(_SUBPROCESS_POLL_INTERVAL_S, remaining))

        return (
            proc.returncode if proc.returncode is not None else -1,
            bytes(stdout_buf),
            bytes(stderr_buf),
        )
    except BaseException:
        _terminate_process_group(proc)
        raise
    finally:
        sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        if proc.poll() is None:
            _terminate_process_group(proc)


def _check_via_appimageupdatetool(
    entry: AppImageEntry,
    tool_path: str,
    *,
    cancel_event: threading.Event | None = None,
) -> AppImageUpdateCheckResult:
    try:
        returncode, stdout, stderr = _run_bounded_subprocess(
            [tool_path, "--check-for-update", "--", entry.file_path],
            timeout=30,
            cancel_event=cancel_event,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail=f"appimageupdatetool check failed: {type(error).__name__}",
        )
    if returncode == 0:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="up_to_date",
            detail="appimageupdatetool reports up to date.",
            via_external_tool=True,
        )
    if returncode == 1:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="update_available",
            available_version="Update ready",
            detail="appimageupdatetool reports an update is available.",
            via_external_tool=True,
        )
    excerpt = sanitize_stderr_excerpt(stderr or stdout)
    return AppImageUpdateCheckResult(
        file_path=entry.file_path,
        status="error",
        detail=excerpt or f"appimageupdatetool exited with status {returncode}.",
    )


def apply_appimage_update(
    entry: AppImageEntry,
    check_result: AppImageUpdateCheckResult,
    *,
    tools: ExternalAppImageTools | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> str:
    """Download, verify, and atomically replace ``entry.file_path`` in user space."""
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("AppImage update cancelled.")
    if check_result.status != "update_available":
        raise AppImageError("No pending update is available for this AppImage.")

    target_path = Path(entry.file_path)
    if not target_path.exists() or not target_path.is_file():
        raise AppImageError(f"Target AppImage no longer exists: {target_path}")

    if check_result.via_external_tool or not check_result.download_url:
        if tools and tools.appimageupdatetool_path:
            return _apply_via_appimageupdatetool(
                entry, tools.appimageupdatetool_path, cancel_event=cancel_event
            )
        raise AppImageError("No verified HTTPS download URL for this AppImage update.")

    download_url = validate_https_url(check_result.download_url)
    if download_url is None:
        raise AppImageError("Update URL failed HTTPS validation.")

    try:
        tmp_fd, tmp_name = tempfile.mkstemp(
            prefix=".dendro-appimage-",
            suffix=".part",
            dir=str(target_path.parent),
        )
    except OSError as error:
        raise AppImageError(
            f"Could not create temporary update file: {type(error).__name__}"
        ) from error
    tmp_path = Path(tmp_name)
    fd_owned = True
    sha1_hasher = hashlib.sha1(usedforsecurity=False)
    sha256_hasher = hashlib.sha256()
    downloaded = 0

    try:
        out_stream = os.fdopen(tmp_fd, "wb")
        fd_owned = False
        with (
            out_stream,
            _call_open_https(
                download_url, timeout=_DOWNLOAD_TIMEOUT_S, cancel_event=cancel_event
            ) as response,
        ):
            content_len_hdr = get_header_value(
                getattr(response, "headers", None), "Content-Length"
            )
            parsed_len = _parse_ascii_uint(content_len_hdr)
            total_bytes = (
                parsed_len
                if parsed_len is not None
                else (check_result.expected_length or 0)
            )
            if total_bytes > _MAX_APPIMAGE_DOWNLOAD_BYTES:
                raise AppImageError("Remote AppImage exceeds maximum size limit.")

            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("AppImage update download cancelled.")
                chunk = response.read(_DOWNLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > _MAX_APPIMAGE_DOWNLOAD_BYTES:
                    raise AppImageError(
                        "Downloaded AppImage exceeded maximum size limit."
                    )
                out_stream.write(chunk)
                sha1_hasher.update(chunk)
                sha256_hasher.update(chunk)
                if progress_cb is not None:
                    progress_cb(downloaded, total_bytes)
            out_stream.flush()
            os.fsync(out_stream.fileno())

        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("AppImage update cancelled before commit.")

        if (
            check_result.expected_length is not None
            and downloaded != check_result.expected_length
        ):
            raise AppImageError(
                f"Downloaded size ({downloaded} bytes) did not match .zsync length "
                f"({check_result.expected_length} bytes)."
            )

        actual_sha1 = sha1_hasher.hexdigest()
        if check_result.expected_sha1 and not hmac.compare_digest(
            actual_sha1.lower(), check_result.expected_sha1.lower()
        ):
            raise AppImageError("Downloaded AppImage failed .zsync SHA-1 verification.")

        actual_sha256 = sha256_hasher.hexdigest()
        if check_result.expected_sha256 and not hmac.compare_digest(
            actual_sha256.lower(), check_result.expected_sha256.lower()
        ):
            raise AppImageError(
                "Downloaded AppImage failed release SHA-256 verification."
            )

        elf_meta = inspect_appimage_elf(tmp_path)
        if not elf_meta.is_appimage:
            raise AppImageError(
                "Downloaded file is not a valid Type 1 or Type 2 AppImage binary."
            )

        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("AppImage update cancelled before commit.")

        os.chmod(tmp_path, 0o700)
        os.replace(tmp_path, target_path)
        if entry.desktop_entry_path and check_result.available_version:
            _update_desktop_entry_version(
                Path(entry.desktop_entry_path), check_result.available_version
            )
        with contextlib.suppress(OSError):
            new_st = target_path.stat()
            save_custom_appimage_override(
                str(target_path),
                recorded_version=check_result.available_version or entry.version,
                recorded_tag=check_result.release_tag,
                recorded_stat=f"{new_st.st_size}:{new_st.st_mtime_ns}",
            )
        if check_result.expected_sha256:
            return f"Updated {entry.name} ({actual_sha256[:12]}… verified)."
        if check_result.expected_sha1:
            return f"Updated {entry.name} (.zsync SHA-1 verified)."
        return f"Updated {entry.name} (HTTPS ELF binary verified)."
    except BaseException:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(tmp_fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _apply_via_appimageupdatetool(
    entry: AppImageEntry,
    tool_path: str,
    *,
    cancel_event: threading.Event | None = None,
) -> str:
    try:
        returncode, stdout, stderr = _run_bounded_subprocess(
            [tool_path, "--overwrite", "--", entry.file_path],
            timeout=300,
            cancel_event=cancel_event,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AppImageError(
            f"appimageupdatetool failed: {type(error).__name__}"
        ) from error
    if returncode != 0:
        excerpt = sanitize_stderr_excerpt(stderr or stdout)
        raise AppImageError(
            excerpt or f"appimageupdatetool exited with status {returncode}."
        )
    return f"Updated {entry.name} via appimageupdatetool."


def run_external_companion_update(
    entry: AppImageEntry,
    tools: ExternalAppImageTools,
    *,
    cancel_event: threading.Event | None = None,
) -> str:
    """Invoke ``app-manager`` or user-space ``appman`` safely with fixed argv."""
    if entry.manager_source == "AppManager" and tools.app_manager_path:
        if "\x00" in entry.file_path:
            raise AppImageError("AppImage path contains invalid NUL bytes.")
        abs_path = os.path.abspath(os.path.expanduser(entry.file_path))
        cmd = [tools.app_manager_path, "update", abs_path]
        tool_label = "AppManager"
    elif entry.manager_source == "AppMan" and tools.appman_path:
        parent = Path(entry.file_path).parent
        pkg_candidate = (
            parent.name
            if ((parent / "AM-updater").exists() or (parent / "remove").exists())
            else entry.name
        )
        safe_name = pkg_candidate.strip()
        if not _APPMAN_NAME_RE.fullmatch(safe_name) or ".." in safe_name:
            safe_name = entry.name.strip()
        if not _APPMAN_NAME_RE.fullmatch(safe_name) or ".." in safe_name:
            raise AppImageError("AppMan entry name contains unsupported characters.")
        cmd = [tools.appman_path, "-u", safe_name]
        tool_label = "AppMan"
    else:
        raise AppImageError(
            "No matching external user-space companion tool is available."
        )

    try:
        returncode, stdout, stderr = _run_bounded_subprocess(
            cmd,
            timeout=300,
            cancel_event=cancel_event,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AppImageError(
            f"{tool_label} did not finish updating {entry.name}: {type(error).__name__}"
        ) from error
    if returncode != 0:
        excerpt = sanitize_stderr_excerpt(stderr or stdout)
        raise AppImageError(
            f"{tool_label} failed to update {entry.name} (status {returncode})."
            + (f" {excerpt}" if excerpt else "")
        )
    return f"Updated {entry.name} via {tool_label}."


def set_appimage_executable(file_path: str, *, executable: bool) -> None:
    """Toggle executable permission bits on a user-space AppImage safely."""
    if not file_path or "\x00" in file_path:
        raise AppImageError("AppImage file path is invalid.")
    path = Path(file_path)
    try:
        st = path.stat()
    except (OSError, ValueError) as error:
        raise AppImageError(f"AppImage file does not exist: {file_path}") from error
    if not stat.S_ISREG(st.st_mode):
        raise AppImageError(f"AppImage path is not a regular file: {file_path}")
    current_mode = stat.S_IMODE(st.st_mode)
    if executable:
        # Preserve existing privacy (e.g. 0o700 stays 0o700); only add group/other
        # execute bits when the corresponding read bit is already granted.
        new_mode = current_mode | 0o500
        if current_mode & 0o040:
            new_mode |= 0o010
        if current_mode & 0o004:
            new_mode |= 0o001
    else:
        new_mode = current_mode & ~0o111
    try:
        os.chmod(path, new_mode)
    except OSError as error:
        raise AppImageError(
            f"Could not update permissions on {path.name}: {type(error).__name__}"
        ) from error


def _safe_desktop_slug(entry: AppImageEntry) -> str:
    digest = hashlib.sha256(entry.file_path.encode("utf-8")).hexdigest()[:8]
    raw_slug = _SAFE_SLUG_RE.sub("-", entry.name.lower()).strip(".-") or "appimage"
    return f"dendro-appimage-{raw_slug[:48]}-{digest}"


def _escape_desktop_string(value: str) -> str:
    """Escape a ``string`` value per the freedesktop Desktop Entry Specification."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    if escaped.startswith(" "):
        escaped = "\\s" + escaped[1:]
    return escaped


def _escape_desktop_exec_arg(arg: str) -> str:
    """Escape a single ``Exec`` argument per Desktop Entry Spec 1.5."""
    field_escaped = arg.replace("%", "%%")
    quoted_inner = (
        field_escaped.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("`", "\\`")
        .replace("$", "\\$")
    )
    return _escape_desktop_string(f'"{quoted_inner}"')


def _default_applications_dir() -> Path:
    return resolve_xdg_data_home() / "applications"


def _write_text_atomic(target: Path, content: str, *, mode: int = 0o644) -> None:
    fd, tmp_name = tempfile.mkstemp(
        prefix=".dendro-desktop-", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    fd_owned = True
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
        fd_owned = False
        with handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except BaseException:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _refresh_desktop_database(apps_dir: Path) -> None:
    tool = shutil.which("update-desktop-database")
    if not tool:
        return
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        subprocess.run(
            [tool, str(apps_dir)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=10,
            env=get_clean_env(),
        )


def integrate_desktop_entry(
    entry: AppImageEntry,
    *,
    applications_dir: Path | None = None,
) -> Path:
    """Create a user-space XDG ``.desktop`` entry for ``entry`` without executing it."""
    if any(ch in entry.file_path for ch in ("\n", "\r", "\x00")):
        raise AppImageError(
            "AppImage path contains control characters unsupported in .desktop files."
        )
    apps_dir = applications_dir or _default_applications_dir()
    set_appimage_executable(entry.file_path, executable=True)

    safe_name = _escape_desktop_string(
        sanitize_metadata_text(entry.name, max_length=120) or "AppImage"
    )
    desktop_path = apps_dir / f"{_safe_desktop_slug(entry)}.desktop"
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        f"Name={safe_name}",
        f"Exec={_escape_desktop_exec_arg(entry.file_path)} %F",
        f"TryExec={_escape_desktop_string(entry.file_path)}",
        "Icon=application-x-executable",
        "Terminal=false",
        "Categories=Utility;",
        f"X-AppImage-Name={safe_name}",
    ]
    if entry.version and entry.version != "—":
        safe_ver = _escape_desktop_string(
            sanitize_metadata_text(entry.version, max_length=48)
        )
        if safe_ver:
            lines.append(f"X-AppImage-Version={safe_ver}")
    content = "\n".join(lines) + "\n"

    try:
        apps_dir.mkdir(parents=True, exist_ok=True)
        _write_text_atomic(desktop_path, content, mode=0o644)
    except OSError as error:
        raise AppImageError(
            f"Could not write desktop entry: {type(error).__name__}"
        ) from error
    _refresh_desktop_database(apps_dir)
    return desktop_path


def _update_desktop_entry_version(desktop_path: Path, new_version: str) -> None:
    opened = _open_regular_readonly(desktop_path)
    if opened is None:
        return
    fd, st = opened
    try:
        if st.st_size > _MAX_DESKTOP_FILE_BYTES:
            return
        raw_text = _pread_exact_bounded(fd, 0, int(st.st_size)).decode(
            "utf-8", errors="replace"
        )
    finally:
        os.close(fd)

    lines = [raw.rstrip("\r") for raw in raw_text.split("\n")]
    if lines and lines[-1] == "":
        lines.pop()
    safe_ver = _escape_desktop_string(
        sanitize_metadata_text(new_version, max_length=48)
    )
    version_line = f"X-AppImage-Version={safe_ver}"
    updated: list[str] = []
    in_entry = False
    saw_entry = False
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_entry and not replaced:
                updated.append(version_line)
                replaced = True
            in_entry = stripped == "[Desktop Entry]"
            if in_entry:
                saw_entry = True
            updated.append(line)
            continue
        if in_entry and line.startswith("X-AppImage-Version="):
            if not replaced:
                updated.append(version_line)
                replaced = True
            continue
        updated.append(line)
    if not replaced and saw_entry:
        updated.append(version_line)
    elif not saw_entry:
        return
    with contextlib.suppress(OSError):
        _write_text_atomic(desktop_path, "\n".join(updated) + "\n", mode=0o644)


def _validated_desktop_entry_target(
    entry: AppImageEntry,
    *,
    applications_dir: Path | None = None,
) -> tuple[Path, Path] | None:
    """Return ``(resolved_target, apps_dir)`` when a desktop entry can be removed.

    Returns ``None`` when the entry has no desktop path or the path cannot be
    resolved. Raises :class:`AppImageError` when the path is unsafe.
    """
    if not entry.desktop_entry_path or "\x00" in entry.desktop_entry_path:
        return None
    apps_dir = (applications_dir or _default_applications_dir()).resolve()
    target = Path(entry.desktop_entry_path)
    try:
        resolved_target = target.resolve()
    except (OSError, ValueError):
        return None
    if resolved_target.parent != apps_dir or resolved_target.suffix != ".desktop":
        raise AppImageError(
            "Refused to remove a .desktop file outside the user applications directory."
        )
    return resolved_target, apps_dir


def _unlink_validated_desktop_entry(resolved_target: Path, apps_dir: Path) -> bool:
    try:
        if not resolved_target.exists() and not resolved_target.is_symlink():
            return False
        resolved_target.unlink()
    except FileNotFoundError:
        return False
    except OSError as error:
        raise AppImageError(
            f"Could not remove desktop entry: {type(error).__name__}"
        ) from error
    _refresh_desktop_database(apps_dir)
    return True


def remove_desktop_entry(
    entry: AppImageEntry,
    *,
    applications_dir: Path | None = None,
) -> bool:
    """Remove a user-space ``.desktop`` file belonging to ``entry``."""
    validated = _validated_desktop_entry_target(
        entry, applications_dir=applications_dir
    )
    if validated is None:
        return False
    resolved_target, apps_dir = validated
    return _unlink_validated_desktop_entry(resolved_target, apps_dir)


def install_local_appimage(
    source_path: str | Path,
    destination_dir: str | Path,
) -> Path:
    """Validate a local AppImage and install it into a user-space directory."""
    src_str = os.fspath(source_path)
    dst_str = os.fspath(destination_dir)
    if "\x00" in src_str or "\x00" in dst_str:
        raise AppImageError("AppImage path contains invalid NUL bytes.")
    src = Path(src_str)
    if src.name in {"", ".", ".."}:
        raise AppImageError("Selected AppImage filename is invalid.")
    try:
        src_st = src.stat()
    except (OSError, ValueError) as error:
        raise AppImageError(f"Selected file does not exist: {src}") from error
    if not stat.S_ISREG(src_st.st_mode):
        raise AppImageError(f"Selected file does not exist: {src}")
    if src_st.st_size > _MAX_APPIMAGE_DOWNLOAD_BYTES:
        raise AppImageError("Selected AppImage exceeds maximum supported size limit.")
    meta = inspect_appimage_elf(src)
    if not meta.is_appimage:
        raise AppImageError(
            "Selected file is not a valid Type 1 or Type 2 AppImage binary."
        )
    dest_dir = Path(dst_str).expanduser()
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise AppImageError(
            f"Could not create destination directory: {type(error).__name__}"
        ) from error
    dest = dest_dir / src.name

    with contextlib.suppress(OSError, ValueError):
        if dest.exists() and os.path.samefile(src, dest):
            raise AppImageError(f"This AppImage is already in {dest_dir}.")
    if dest.exists() or dest.is_symlink():
        raise AppImageError(
            f"An AppImage named {src.name} already exists in {dest_dir}. "
            "Remove or rename the existing file before adding a new one."
        )

    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=".dendro-install-", suffix=".part", dir=str(dest_dir)
        )
    except OSError as error:
        raise AppImageError(
            f"Could not create temporary install file: {type(error).__name__}"
        ) from error
    tmp_path = Path(tmp_name)
    fd_owned = True
    try:
        dst_stream = os.fdopen(fd, "wb")
        fd_owned = False
        copied = 0
        with dst_stream, src.open("rb") as src_stream:
            while True:
                chunk = src_stream.read(1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > _MAX_APPIMAGE_DOWNLOAD_BYTES:
                    raise AppImageError(
                        "Selected AppImage exceeds maximum supported size limit."
                    )
                dst_stream.write(chunk)
            dst_stream.flush()
            os.fsync(dst_stream.fileno())
        os.chmod(tmp_path, 0o700)
        try:
            os.link(tmp_path, dest)
        except FileExistsError as error:
            raise AppImageError(
                f"An AppImage named {src.name} already exists in {dest_dir}. "
                "Remove or rename the existing file before adding a new one."
            ) from error
        except OSError as error:
            if error.errno not in {
                errno.EOPNOTSUPP,
                errno.ENOSYS,
                errno.EXDEV,
                errno.EPERM,
                errno.EMLINK,
            }:
                raise
            if dest.exists() or dest.is_symlink():
                raise AppImageError(
                    f"An AppImage named {src.name} already exists in {dest_dir}. "
                    "Remove or rename the existing file before adding a new one."
                ) from error
            os.replace(tmp_path, dest)
        else:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
    except AppImageError:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    except OSError as error:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise AppImageError(
            f"Could not install AppImage: {type(error).__name__}"
        ) from error
    except BaseException:
        if fd_owned:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return dest


def remove_appimage(
    entry: AppImageEntry,
    *,
    remove_desktop: bool = True,
    applications_dir: Path | None = None,
) -> None:
    """Remove an AppImage binary from user space and optionally its desktop file."""
    if not entry.file_path or "\x00" in entry.file_path:
        raise AppImageError("AppImage file path is invalid.")
    validated_desktop: tuple[Path, Path] | None = None
    if remove_desktop and entry.desktop_entry_path:
        # Validate before deleting the binary so a safety rejection cannot leave
        # the AppImage removed while the desktop entry removal fails.
        validated_desktop = _validated_desktop_entry_target(
            entry, applications_dir=applications_dir
        )

    target = Path(entry.file_path)
    if target.exists() or target.is_symlink():
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise AppImageError(
                f"Could not remove {target.name}: {type(error).__name__}"
            ) from error

    if validated_desktop is not None:
        resolved_target, apps_dir = validated_desktop
        _unlink_validated_desktop_entry(resolved_target, apps_dir)


__all__ = (
    "AppImageError",
    "AppImageUpdateCheckResult",
    "ZsyncMetadata",
    "apply_appimage_update",
    "check_appimage_update",
    "compare_appimage_versions",
    "install_local_appimage",
    "integrate_desktop_entry",
    "is_prerelease_version",
    "parse_zsync_header",
    "remove_appimage",
    "remove_desktop_entry",
    "run_external_companion_update",
    "set_appimage_executable",
)
