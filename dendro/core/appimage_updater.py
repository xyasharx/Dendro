# dendro/core/appimage_updater.py
"""Self-contained HTTPS AppImage update checker, atomic updater, and desktop integrator.

All network requests enforce ``https://`` (including across redirects), verify TLS
using the system CA bundle, bound all metadata reads, verify SHA-1/SHA-256 digests
and AppImage ELF headers before replacing binaries atomically, and operate strictly
in user space without touching RPM/DNF5 state.
"""

from __future__ import annotations

import contextlib
import fnmatch
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote, urljoin

from dendro.core.appimage_elf import (
    compute_file_digest,
    infer_name_version_arch,
    inspect_appimage_elf,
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
    GitHubAuthError,
    GitHubRateLimitError,
    GitHubRateLimitInfo,
    build_github_headers,
    extract_github_error_message,
    format_rate_limit_message,
    get_cached_github_etag,
    get_cached_rate_limit,
    is_github_api_url,
    load_github_token,
    parse_rate_limit_headers,
    record_rate_limit,
    store_cached_github_etag,
)
from dendro.core.http_utils import (
    HttpsOnlyRedirectHandler,
    build_strict_https_opener,
    read_bounded_stream,
)
from dendro.core.process_utils import get_clean_env

_USER_AGENT: Final[str] = "Dendro-AppImageManager/1.0"
_HTTP_TIMEOUT_S: Final[float] = 20.0
_DOWNLOAD_TIMEOUT_S: Final[float] = 120.0
_MAX_GITHUB_JSON_BYTES: Final[int] = 2 * 1024 * 1024
_MAX_ZSYNC_HEADER_BYTES: Final[int] = 256 * 1024
_MAX_CHECKSUM_ASSET_BYTES: Final[int] = 256 * 1024
_MAX_APPIMAGE_DOWNLOAD_BYTES: Final[int] = 4 * 1024 * 1024 * 1024
_DOWNLOAD_CHUNK_BYTES: Final[int] = 64 * 1024
_SHA1_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{40}$")
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_SAFE_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]+")
_APPMAN_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,120}$")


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
    r"^v?(?P<core>\d+(?:\.\d+)*)(?:[-_.](?P<pre>[A-Za-z0-9._-]+))?$"
)
_PRE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"([A-Za-z]+)|(\d+)")


def is_prerelease_version(version_str: str) -> bool:
    """Return True if ``version_str`` carries an alpha/beta/rc/nightly qualifier."""
    cleaned = version_str.strip()
    if not cleaned:
        return False
    return bool(_PRERELEASE_LABEL_RE.search(cleaned))


def _parse_version_key(
    version_str: str,
) -> tuple[tuple[int, ...], int, tuple[tuple[int, int, str], ...]] | None:
    cleaned = version_str.strip()
    if not cleaned or cleaned in {"—", "-", "UNKNOWN", "unknown"}:
        return None
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0].strip()
    if "+" in cleaned:
        cleaned = cleaned.split("+", 1)[0].strip()
    match = _CORE_VERSION_RE.match(cleaned)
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

    def __init__(self) -> None:
        super().__init__(
            max_redirects=10,
            url_validator=_validate_appimage_redirect_url,
            resolve_relative_urls=True,
            on_too_many_redirects=lambda: AppImageError(
                "Blocked redirect loop while contacting remote host."
            ),
        )


@functools.lru_cache(maxsize=1)
def _build_https_opener() -> urllib.request.OpenerDirector:
    return build_strict_https_opener(_HttpsOnlyRedirectHandler())


def _open_https(
    url: str,
    *,
    accept: str = "*/*",
    timeout: float = _HTTP_TIMEOUT_S,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    valid_url = validate_https_url(url)
    if valid_url is None:
        raise AppImageError("Refused non-HTTPS or malformed remote URL.")
    headers: dict[str, str] = {
        "User-Agent": _USER_AGENT,
        "Accept": accept,
    }
    if extra_headers:
        allow_auth = is_github_api_url(valid_url)
        for key, value in extra_headers.items():
            if key.lower() == "authorization" and not allow_auth:
                continue
            headers[key] = value
    request = urllib.request.Request(
        valid_url,
        headers=headers,
        method="GET",
    )
    opener = _build_https_opener()
    return opener.open(request, timeout=timeout)


def _read_bounded_response(response: Any, *, max_bytes: int) -> bytes:
    return read_bounded_stream(
        response,
        max_bytes=max_bytes,
        chunk_size=65536,
        on_overflow=lambda: AppImageError(
            "Remote metadata response exceeded safety size limit."
        ),
    )


def _read_zsync_header_text(url: str) -> str:
    """Download only the text header section of a ``.zsync`` control file."""
    with _open_https(url, timeout=_HTTP_TIMEOUT_S) as response:
        buf = bytearray()
        while len(buf) < _MAX_ZSYNC_HEADER_BYTES:
            chunk = response.read(8192)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\r\n\r\n" in buf or b"\n\n" in buf:
                break
        text = bytes(buf[:_MAX_ZSYNC_HEADER_BYTES]).decode("utf-8", errors="replace")
        for sep in ("\r\n\r\n", "\n\n"):
            if sep in text:
                return text.split(sep, 1)[0]
        return text


def parse_zsync_header(header_text: str, *, base_url: str) -> ZsyncMetadata:
    """Parse and validate a ``.zsync`` control file text header."""
    fields: dict[str, str] = {}
    for raw_line in header_text.splitlines():
        line = raw_line.strip()
        if not line:
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key_l = key.strip().lower()
        if key_l not in fields:
            fields[key_l] = value.strip()

    if "zsync" not in fields:
        raise AppImageError("Remote control file is not a valid .zsync header.")

    blocksize = 2048
    if "blocksize" in fields:
        try:
            blocksize = int(fields["blocksize"])
        except ValueError as error:
            raise AppImageError("Invalid Blocksize in .zsync header.") from error
        if blocksize <= 0 or (blocksize & (blocksize - 1)) != 0:
            raise AppImageError("Blocksize in .zsync header must be a power of two.")

    length: int | None = None
    if "length" in fields:
        try:
            length = int(fields["length"])
        except ValueError as error:
            raise AppImageError("Invalid Length in .zsync header.") from error
        if length <= 0 or length > _MAX_APPIMAGE_DOWNLOAD_BYTES:
            raise AppImageError("Declared AppImage length in .zsync is out of bounds.")

    hash_lengths: tuple[int, int, int] | None = None
    if "hash-lengths" in fields:
        raw_hl = [part.strip() for part in fields["hash-lengths"].split(",")]
        if len(raw_hl) == 3:
            try:
                hl = (int(raw_hl[0]), int(raw_hl[1]), int(raw_hl[2]))
            except ValueError as error:
                raise AppImageError("Invalid Hash-Lengths in .zsync header.") from error
            if hl[2] < 4:
                raise AppImageError("Weak .zsync strong hash length (< 4 bytes).")
            hash_lengths = hl

    sha1 = fields.get("sha-1", "").lower()
    if sha1 and not _SHA1_HEX_RE.fullmatch(sha1):
        raise AppImageError("Malformed SHA-1 digest in .zsync header.")

    raw_target = fields.get("url", "").strip()
    resolved_url = ""
    if raw_target:
        candidate = urljoin(base_url, raw_target)
        checked = validate_https_url(candidate)
        if checked is None:
            raise AppImageError("Target URL inside .zsync must use HTTPS.")
        resolved_url = checked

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


def _fetch_github_json(api_url: str, *, token: str | None = None) -> Any:
    effective_token = token.strip() if token is not None else load_github_token().token
    authenticated = bool(effective_token)
    cached = get_cached_github_etag(api_url, authenticated=authenticated)
    cached_etag = cached[0] if cached is not None else ""
    req_headers = build_github_headers(effective_token, etag=cached_etag)

    try:
        with _open_https(
            api_url,
            accept=GITHUB_ACCEPT_HEADER,
            timeout=_HTTP_TIMEOUT_S,
            extra_headers=req_headers,
        ) as response:
            resp_headers = dict(getattr(response, "headers", {}) or {})
            record_rate_limit(
                parse_rate_limit_headers(
                    resp_headers, status_code=200, authenticated=authenticated
                )
            )
            payload = json.loads(
                _read_bounded_response(
                    response, max_bytes=_MAX_GITHUB_JSON_BYTES
                ).decode("utf-8", errors="replace")
            )
            etag = resp_headers.get("ETag") or resp_headers.get("etag") or ""
            if etag:
                store_cached_github_etag(
                    api_url,
                    authenticated=authenticated,
                    etag=str(etag),
                    payload=payload,
                )
            return payload
    except urllib.error.HTTPError as err:
        err_headers = dict(getattr(err, "headers", {}) or {})
        if err.code == 304 and cached is not None:
            record_rate_limit(
                parse_rate_limit_headers(
                    err_headers, status_code=304, authenticated=authenticated
                )
            )
            return cached[1]

        raw_body = b""
        with contextlib.suppress(OSError):
            raw_body = err.read(64 * 1024)
        body_msg = extract_github_error_message(raw_body)

        if err.code == 401:
            raise GitHubAuthError(
                "GitHub Personal Access Token was rejected (HTTP 401). "
                "Update or clear it in Scan Directories and Tools."
            ) from err

        rl_info = parse_rate_limit_headers(
            err_headers,
            status_code=err.code,
            body_text=body_msg,
            authenticated=authenticated,
        )
        if rl_info is not None and rl_info.rate_limited:
            record_rate_limit(rl_info)
            raise GitHubRateLimitError(
                format_rate_limit_message(rl_info), rl_info
            ) from err

        if err.code == 403:
            raise AppImageError(
                f"GitHub denied access (HTTP 403): {body_msg or 'Forbidden.'}"
            ) from err
        if err.code == 404:
            raise AppImageError(
                "GitHub repository or release not found (HTTP 404)."
            ) from err
        raise AppImageError(
            f"GitHub API returned HTTP {err.code}: {body_msg or err.reason}"
        ) from err


def _fetch_github_release_json(
    owner: str,
    repo: str,
    tag: str,
    *,
    include_prerelease: bool = False,
    tag_pattern: str = "",
    token: str | None = None,
) -> dict[str, Any]:
    if tag in {"", "latest"} and not include_prerelease and not tag_pattern:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        payload = _fetch_github_json(api_url, token=token)
        if not isinstance(payload, dict):
            raise AppImageError("Unexpected GitHub Releases response format.")
        return payload

    if tag in {"", "latest", "latest-pre", "latest-all"} or tag_pattern:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=20"
        releases = _fetch_github_json(api_url, token=token)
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
    payload = _fetch_github_json(api_url, token=token)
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


def _parse_checksum_asset_for_file(text: str, target_filename: str) -> str:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) == 1 and _SHA256_HEX_RE.fullmatch(parts[0].lower()):
            return parts[0].lower()
        if len(parts) >= 2 and _SHA256_HEX_RE.fullmatch(parts[0].lower()):
            listed_name = parts[-1].lstrip("*")
            if listed_name == target_filename or listed_name.endswith(
                f"/{target_filename}"
            ):
                return parts[0].lower()
    return ""


def _match_release_asset(
    assets: list[dict[str, Any]], pattern: str
) -> dict[str, Any] | None:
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
) -> str:
    sha256 = _extract_sha256_from_github_asset(app_asset)
    if sha256:
        return sha256
    appimage_name = str(app_asset.get("name", ""))
    checksum_asset = _match_release_asset(
        assets, f"{appimage_name}.sha256"
    ) or _match_release_asset(assets, "SHA256SUMS*")
    if checksum_asset is not None:
        cs_url = validate_https_url(str(checksum_asset.get("browser_download_url", "")))
        if cs_url is not None:
            try:
                with _open_https(cs_url, timeout=10.0) as cs_resp:
                    cs_text = _read_bounded_response(
                        cs_resp, max_bytes=_MAX_CHECKSUM_ASSET_BYTES
                    ).decode("utf-8", errors="replace")
                return _parse_checksum_asset_for_file(cs_text, appimage_name)
            except (OSError, urllib.error.URLError, AppImageError):
                pass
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
    header_text = _read_zsync_header_text(zsync_url)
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
    if local_sha1 == meta.sha1:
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


def check_appimage_update(
    entry: AppImageEntry,
    *,
    tools: ExternalAppImageTools | None = None,
    include_prereleases: bool = False,
    cancel_event: threading.Event | None = None,
) -> AppImageUpdateCheckResult:
    """Check whether a newer upstream release exists for ``entry``."""
    spec = entry.update_spec
    if spec is None:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="unsupported",
            detail="No embedded .upd_info or custom update locator configured.",
        )

    if not spec.supported_builtin:
        if tools and tools.appimageupdatetool_path:
            return _check_via_appimageupdatetool(entry, tools.appimageupdatetool_path)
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

    try:
        if spec.transport == "zsync":
            return _check_with_zsync_url(
                entry,
                spec.zsync_url,
                include_prerelease=effective_prerelease,
                cancel_event=cancel_event,
            )

        if spec.transport == "gh-releases-zsync":
            release = _fetch_github_release_json(
                spec.owner,
                spec.repo,
                spec.release_tag,
                include_prerelease=effective_prerelease,
                tag_pattern=spec.tag_pattern,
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
                return AppImageUpdateCheckResult(
                    file_path=entry.file_path,
                    status="error",
                    detail=f"No release asset matching '{spec.filename_pattern}'.",
                    rate_limit=get_cached_rate_limit(),
                )

            zsync_dl = validate_https_url(
                str(zsync_asset.get("browser_download_url", ""))
            )
            if zsync_dl is None:
                raise AppImageError("Release .zsync asset URL is not valid HTTPS.")

            appimage_name = str(zsync_asset.get("name", "")).removesuffix(".zsync")
            app_asset = _match_release_asset(assets, appimage_name)
            fallback_app_url = ""
            fallback_sha256 = ""
            if app_asset is not None:
                fallback_app_url = (
                    validate_https_url(str(app_asset.get("browser_download_url", "")))
                    or ""
                )
                fallback_sha256 = _resolve_release_sha256(assets, app_asset)

            return replace(
                _check_with_zsync_url(
                    entry,
                    zsync_dl,
                    release_tag=tag_name,
                    fallback_download_url=fallback_app_url,
                    fallback_sha256=fallback_sha256,
                    include_prerelease=effective_prerelease,
                    cancel_event=cancel_event,
                ),
                rate_limit=get_cached_rate_limit(),
            )

        if spec.transport == "github-releases":
            release = _fetch_github_release_json(
                spec.owner,
                spec.repo,
                spec.release_tag,
                include_prerelease=effective_prerelease,
                tag_pattern=spec.tag_pattern,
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
            if zsync_asset is not None:
                zsync_dl = validate_https_url(
                    str(zsync_asset.get("browser_download_url", ""))
                )
                if zsync_dl is not None:
                    appimage_name = str(zsync_asset.get("name", "")).removesuffix(
                        ".zsync"
                    )
                    app_asset = _match_release_asset(assets, appimage_name)
                    fallback_app_url = (
                        validate_https_url(
                            str(app_asset.get("browser_download_url", ""))
                        )
                        or ""
                        if app_asset is not None
                        else ""
                    )
                    fallback_sha256 = (
                        _resolve_release_sha256(assets, app_asset)
                        if app_asset is not None
                        else ""
                    )
                    return replace(
                        _check_with_zsync_url(
                            entry,
                            zsync_dl,
                            release_tag=tag_name,
                            fallback_download_url=fallback_app_url,
                            fallback_sha256=fallback_sha256,
                            include_prerelease=effective_prerelease,
                            cancel_event=cancel_event,
                        ),
                        rate_limit=get_cached_rate_limit(),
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

            sha256 = _resolve_release_sha256(assets, app_asset)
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

            return AppImageUpdateCheckResult(
                file_path=entry.file_path,
                status="update_available",
                available_version=avail_ver,
                detail=f"Update ready ({avail_ver}) from {app_name}.",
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


def _check_via_appimageupdatetool(
    entry: AppImageEntry,
    tool_path: str,
) -> AppImageUpdateCheckResult:
    try:
        proc = subprocess.run(
            [tool_path, "--check-for-update", "--", entry.file_path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=30,
            env=get_clean_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail=f"appimageupdatetool check failed: {type(error).__name__}",
        )
    if proc.returncode == 0:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="up_to_date",
            detail="appimageupdatetool reports up to date.",
            via_external_tool=True,
        )
    if proc.returncode == 1:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="update_available",
            available_version="Update ready",
            detail="appimageupdatetool reports an update is available.",
            via_external_tool=True,
        )
    excerpt = sanitize_stderr_excerpt(proc.stderr or proc.stdout or b"")
    return AppImageUpdateCheckResult(
        file_path=entry.file_path,
        status="error",
        detail=excerpt or f"appimageupdatetool exited with status {proc.returncode}.",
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
    if check_result.status != "update_available":
        raise AppImageError("No pending update is available for this AppImage.")

    target_path = Path(entry.file_path)
    if not target_path.exists() or not target_path.is_file():
        raise AppImageError(f"Target AppImage no longer exists: {target_path}")

    if check_result.via_external_tool or not check_result.download_url:
        if tools and tools.appimageupdatetool_path:
            return _apply_via_appimageupdatetool(entry, tools.appimageupdatetool_path)
        raise AppImageError("No verified HTTPS download URL for this AppImage update.")

    download_url = validate_https_url(check_result.download_url)
    if download_url is None:
        raise AppImageError("Update URL failed HTTPS validation.")

    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=".dendro-appimage-",
        suffix=".part",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    sha1_hasher = hashlib.sha1(usedforsecurity=False)
    sha256_hasher = hashlib.sha256()
    downloaded = 0

    try:
        with (
            os.fdopen(tmp_fd, "wb") as out_stream,
            _open_https(download_url, timeout=_DOWNLOAD_TIMEOUT_S) as response,
        ):
            content_len_hdr = response.headers.get("Content-Length", "")
            total_bytes = (
                int(content_len_hdr)
                if content_len_hdr.isdigit()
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

        if (
            check_result.expected_length is not None
            and downloaded != check_result.expected_length
        ):
            raise AppImageError(
                f"Downloaded size ({downloaded} bytes) did not match .zsync length "
                f"({check_result.expected_length} bytes)."
            )

        actual_sha1 = sha1_hasher.hexdigest()
        if check_result.expected_sha1 and actual_sha1 != check_result.expected_sha1:
            raise AppImageError("Downloaded AppImage failed .zsync SHA-1 verification.")

        actual_sha256 = sha256_hasher.hexdigest()
        if (
            check_result.expected_sha256
            and actual_sha256 != check_result.expected_sha256
        ):
            raise AppImageError(
                "Downloaded AppImage failed release SHA-256 verification."
            )

        elf_meta = inspect_appimage_elf(tmp_path)
        if not elf_meta.is_appimage:
            raise AppImageError(
                "Downloaded file is not a valid Type 1 or Type 2 AppImage binary."
            )

        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, target_path)
        if entry.desktop_entry_path and check_result.available_version:
            _update_desktop_entry_version(
                Path(entry.desktop_entry_path), check_result.available_version
            )
        with contextlib.suppress(OSError, ImportError):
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
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _apply_via_appimageupdatetool(entry: AppImageEntry, tool_path: str) -> str:
    try:
        proc = subprocess.run(
            [tool_path, "--overwrite", "--", entry.file_path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=300,
            env=get_clean_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AppImageError(
            f"appimageupdatetool failed: {type(error).__name__}"
        ) from error
    if proc.returncode != 0:
        excerpt = sanitize_stderr_excerpt(proc.stderr or proc.stdout or b"")
        raise AppImageError(
            excerpt or f"appimageupdatetool exited with status {proc.returncode}."
        )
    return f"Updated {entry.name} via appimageupdatetool."


def run_external_companion_update(
    entry: AppImageEntry,
    tools: ExternalAppImageTools,
) -> str:
    """Invoke ``app-manager`` or user-space ``appman`` safely with fixed argv."""
    if entry.manager_source == "AppManager" and tools.app_manager_path:
        cmd = [tools.app_manager_path, "update", entry.file_path]
        tool_label = "AppManager"
    elif entry.manager_source == "AppMan" and tools.appman_path:
        parent = Path(entry.file_path).parent
        pkg_candidate = (
            parent.name
            if ((parent / "AM-updater").exists() or (parent / "remove").exists())
            else entry.name
        )
        safe_name = pkg_candidate.strip()
        if not _APPMAN_NAME_RE.fullmatch(safe_name):
            safe_name = entry.name.strip()
        if not _APPMAN_NAME_RE.fullmatch(safe_name):
            raise AppImageError("AppMan entry name contains unsupported characters.")
        cmd = [tools.appman_path, "-u", safe_name]
        tool_label = "AppMan"
    else:
        raise AppImageError(
            "No matching external user-space companion tool is available."
        )

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=300,
            env=get_clean_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AppImageError(
            f"{tool_label} did not finish updating {entry.name}: {type(error).__name__}"
        ) from error
    if proc.returncode != 0:
        excerpt = sanitize_stderr_excerpt(proc.stderr or proc.stdout or b"")
        raise AppImageError(
            f"{tool_label} failed to update {entry.name} (status {proc.returncode})."
            + (f" {excerpt}" if excerpt else "")
        )
    return f"Updated {entry.name} via {tool_label}."


def set_appimage_executable(file_path: str, *, executable: bool) -> None:
    """Toggle executable permission bits on a user-space AppImage safely."""
    path = Path(file_path)
    if not path.is_file():
        raise AppImageError(f"AppImage file does not exist: {file_path}")
    current_mode = path.stat().st_mode & 0o777
    new_mode = (current_mode | 0o755) if executable else (current_mode & ~0o111)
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
    apps_dir = applications_dir or (Path.home() / ".local" / "share" / "applications")
    apps_dir.mkdir(parents=True, exist_ok=True)
    set_appimage_executable(entry.file_path, executable=True)

    desktop_path = apps_dir / f"{_safe_desktop_slug(entry)}.desktop"
    escaped_exec = entry.file_path.replace("\\", "\\\\").replace('"', '\\"')
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        f"Name={sanitize_metadata_text(entry.name, max_length=120)}",
        f'Exec="{escaped_exec}" %F',
        f"TryExec={entry.file_path}",
        "Icon=application-x-executable",
        "Terminal=false",
        "Categories=Utility;",
        f"X-AppImage-Name={sanitize_metadata_text(entry.name, max_length=120)}",
    ]
    if entry.version and entry.version != "—":
        lines.append(
            f"X-AppImage-Version={sanitize_metadata_text(entry.version, max_length=48)}"
        )
    content = "\n".join(lines) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        prefix=".dendro-desktop-", suffix=".tmp", dir=str(apps_dir)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, desktop_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    _refresh_desktop_database(apps_dir)
    return desktop_path


def _update_desktop_entry_version(desktop_path: Path, new_version: str) -> None:
    if not desktop_path.is_file():
        return
    try:
        lines = desktop_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    safe_ver = sanitize_metadata_text(new_version, max_length=48)
    updated: list[str] = []
    replaced = False
    for line in lines:
        if line.startswith("X-AppImage-Version="):
            updated.append(f"X-AppImage-Version={safe_ver}")
            replaced = True
        else:
            updated.append(line)
    if not replaced:
        updated.append(f"X-AppImage-Version={safe_ver}")
    text = "\n".join(updated) + "\n"
    with contextlib.suppress(OSError):
        fd, tmp_name = tempfile.mkstemp(
            prefix=".dendro-desktop-",
            suffix=".tmp",
            dir=str(desktop_path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, desktop_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)


def _validated_desktop_entry_target(
    entry: AppImageEntry,
    *,
    applications_dir: Path | None = None,
) -> tuple[Path, Path] | None:
    """Return ``(resolved_target, apps_dir)`` when a desktop entry can be removed.

    Returns ``None`` when the entry has no desktop path or the path cannot be
    resolved. Raises :class:`AppImageError` when the path is unsafe.
    """
    if not entry.desktop_entry_path:
        return None
    apps_dir = (
        applications_dir or (Path.home() / ".local" / "share" / "applications")
    ).resolve()
    target = Path(entry.desktop_entry_path)
    try:
        resolved_target = target.resolve()
    except OSError:
        return None
    if resolved_target.parent != apps_dir or resolved_target.suffix != ".desktop":
        raise AppImageError(
            "Refused to remove a .desktop file outside the user applications directory."
        )
    return resolved_target, apps_dir


def _unlink_validated_desktop_entry(resolved_target: Path, apps_dir: Path) -> bool:
    if not resolved_target.exists():
        return False
    resolved_target.unlink()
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
    src = Path(source_path)
    if not src.is_file():
        raise AppImageError(f"Selected file does not exist: {src}")
    meta = inspect_appimage_elf(src)
    if not meta.is_appimage:
        raise AppImageError(
            "Selected file is not a valid Type 1 or Type 2 AppImage binary."
        )
    dest_dir = Path(destination_dir).expanduser()
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name

    try:
        if dest.exists() and os.path.samefile(src, dest):
            raise AppImageError(f"This AppImage is already in {dest_dir}.")
    except FileNotFoundError:
        # Source or destination disappeared between checks; fall through to copy.
        pass
    if dest.exists():
        raise AppImageError(
            f"An AppImage named {src.name} already exists in {dest_dir}. "
            "Remove or rename the existing file before adding a new one."
        )

    fd, tmp_name = tempfile.mkstemp(
        prefix=".dendro-install-", suffix=".part", dir=str(dest_dir)
    )
    tmp_path = Path(tmp_name)
    try:
        with src.open("rb") as src_stream, os.fdopen(fd, "wb") as dst_stream:
            shutil.copyfileobj(src_stream, dst_stream, length=1024 * 1024)
            dst_stream.flush()
            os.fsync(dst_stream.fileno())
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, dest)
    except Exception:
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
    validated_desktop: tuple[Path, Path] | None = None
    if remove_desktop and entry.desktop_entry_path:
        # Validate before deleting the binary so a safety rejection cannot leave
        # the AppImage removed while the desktop entry removal fails.
        validated_desktop = _validated_desktop_entry_target(
            entry, applications_dir=applications_dir
        )

    target = Path(entry.file_path)
    if target.exists():
        try:
            target.unlink()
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
