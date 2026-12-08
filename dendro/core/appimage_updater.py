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
import ssl
import subprocess
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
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
from dendro.core.appimage_inventory import AppImageEntry, ExternalAppImageTools
from dendro.core.flatpak_common import sanitize_stderr_excerpt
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
    status: str  # "up_to_date", "update_available", "unsupported", "error"
    available_version: str = ""
    detail: str = ""
    download_url: str = ""
    expected_sha1: str = ""
    expected_sha256: str = ""
    expected_length: int | None = None
    via_external_tool: bool = False


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disallow any HTTP redirect away from ``https://``."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urljoin(req.full_url, newurl)
        if validate_https_url(resolved) is None:
            raise AppImageError("Blocked insecure or malformed redirect URL.")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


@functools.lru_cache(maxsize=1)
def _build_https_opener() -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        _HttpsOnlyRedirectHandler(),
    )


def _open_https(
    url: str,
    *,
    accept: str = "*/*",
    timeout: float = _HTTP_TIMEOUT_S,
) -> Any:
    valid_url = validate_https_url(url)
    if valid_url is None:
        raise AppImageError("Refused non-HTTPS or malformed remote URL.")
    request = urllib.request.Request(
        valid_url,
        headers={
            "User-Agent": _USER_AGENT,
            "Accept": accept,
        },
        method="GET",
    )
    opener = _build_https_opener()
    return opener.open(request, timeout=timeout)


def _read_bounded_response(response: Any, *, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise AppImageError("Remote metadata response exceeded safety size limit.")
        chunks.append(chunk)
    return b"".join(chunks)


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


def _fetch_github_release_json(owner: str, repo: str, tag: str) -> dict[str, Any]:
    if tag in {"", "latest"}:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        with _open_https(
            api_url, accept="application/vnd.github+json", timeout=_HTTP_TIMEOUT_S
        ) as response:
            payload = json.loads(
                _read_bounded_response(
                    response, max_bytes=_MAX_GITHUB_JSON_BYTES
                ).decode("utf-8", errors="replace")
            )
        if not isinstance(payload, dict):
            raise AppImageError("Unexpected GitHub Releases response format.")
        return payload

    if tag in {"latest-pre", "latest-all"}:
        api_url = f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=10"
        with _open_https(
            api_url, accept="application/vnd.github+json", timeout=_HTTP_TIMEOUT_S
        ) as response:
            releases = json.loads(
                _read_bounded_response(
                    response, max_bytes=_MAX_GITHUB_JSON_BYTES
                ).decode("utf-8", errors="replace")
            )
        if not isinstance(releases, list):
            raise AppImageError("Unexpected GitHub Releases list format.")
        for item in releases:
            if not isinstance(item, dict) or item.get("draft"):
                continue
            if tag == "latest-pre" and not item.get("prerelease"):
                continue
            return item
        raise AppImageError(f"No matching GitHub release found for '{tag}'.")

    api_url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{quote(tag, safe='')}"
    with _open_https(
        api_url, accept="application/vnd.github+json", timeout=_HTTP_TIMEOUT_S
    ) as response:
        payload = json.loads(
            _read_bounded_response(response, max_bytes=_MAX_GITHUB_JSON_BYTES).decode(
                "utf-8", errors="replace"
            )
        )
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


def _check_with_zsync_url(
    entry: AppImageEntry,
    zsync_url: str,
    *,
    release_tag: str = "",
    fallback_download_url: str = "",
    fallback_sha256: str = "",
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
        )

    download_url = meta.download_url or fallback_download_url
    if not download_url:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="error",
            detail="Remote .zsync header did not include a downloadable HTTPS URL.",
        )

    inferred_ver = ""
    if meta.filename:
        _, inferred_ver, _ = infer_name_version_arch(meta.filename)
    normalized_tag = release_tag.lstrip("v").strip()
    if normalized_tag.lower() in {"", "continuous", "nightly", "latest", "edge"}:
        avail_ver_raw = inferred_ver or normalized_tag or "Newer build"
    else:
        avail_ver_raw = normalized_tag or inferred_ver or "Newer build"
    avail_ver = sanitize_metadata_text(avail_ver_raw, max_length=48)
    return AppImageUpdateCheckResult(
        file_path=entry.file_path,
        status="update_available",
        available_version=avail_ver,
        detail=f"Update ready ({avail_ver}) from {meta.filename or 'upstream'}.",
        download_url=download_url,
        expected_sha1=meta.sha1,
        expected_sha256=fallback_sha256,
        expected_length=meta.length,
    )


def check_appimage_update(
    entry: AppImageEntry,
    *,
    tools: ExternalAppImageTools | None = None,
    cancel_event: threading.Event | None = None,
) -> AppImageUpdateCheckResult:
    """Check whether a newer upstream release exists for ``entry``."""
    spec = entry.update_spec
    if spec is None:
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="unsupported",
            detail="No embedded Type 2 .upd_info update locator.",
        )

    if not spec.supported_builtin:
        if tools and tools.appimageupdatetool_path:
            return _check_via_appimageupdatetool(entry, tools.appimageupdatetool_path)
        return AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="unsupported",
            detail=spec.reason or "Update transport is not supported built-in.",
        )

    try:
        if spec.transport == "zsync":
            return _check_with_zsync_url(
                entry, spec.zsync_url, cancel_event=cancel_event
            )

        if spec.transport == "gh-releases-zsync":
            release = _fetch_github_release_json(
                spec.owner, spec.repo, spec.release_tag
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
                fallback_sha256 = _extract_sha256_from_github_asset(app_asset)
                if not fallback_sha256:
                    checksum_asset = _match_release_asset(
                        assets, f"{appimage_name}.sha256"
                    ) or _match_release_asset(assets, "SHA256SUMS*")
                    if checksum_asset is not None:
                        cs_url = validate_https_url(
                            str(checksum_asset.get("browser_download_url", ""))
                        )
                        if cs_url is not None:
                            try:
                                with _open_https(cs_url, timeout=10.0) as cs_resp:
                                    cs_text = _read_bounded_response(
                                        cs_resp, max_bytes=_MAX_CHECKSUM_ASSET_BYTES
                                    ).decode("utf-8", errors="replace")
                                fallback_sha256 = _parse_checksum_asset_for_file(
                                    cs_text, appimage_name
                                )
                            except (OSError, urllib.error.URLError, AppImageError):
                                pass

            return _check_with_zsync_url(
                entry,
                zsync_dl,
                release_tag=tag_name,
                fallback_download_url=fallback_app_url,
                fallback_sha256=fallback_sha256,
                cancel_event=cancel_event,
            )
    except InterruptedError:
        raise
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
        return (
            f"Updated {entry.name} ({actual_sha256[:12]}… verified)."
            if check_result.expected_sha256
            else f"Updated {entry.name} (.zsync SHA-1 verified)."
        )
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
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, desktop_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)


def remove_desktop_entry(
    entry: AppImageEntry,
    *,
    applications_dir: Path | None = None,
) -> bool:
    """Remove a user-space ``.desktop`` file belonging to ``entry``."""
    if not entry.desktop_entry_path:
        return False
    apps_dir = (
        applications_dir or (Path.home() / ".local" / "share" / "applications")
    ).resolve()
    target = Path(entry.desktop_entry_path)
    try:
        resolved_target = target.resolve()
    except OSError:
        return False
    if resolved_target.parent != apps_dir or resolved_target.suffix != ".desktop":
        raise AppImageError(
            "Refused to remove a .desktop file outside the user applications directory."
        )
    if resolved_target.exists():
        resolved_target.unlink()
        _refresh_desktop_database(apps_dir)
        return True
    return False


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

    fd, tmp_name = tempfile.mkstemp(
        prefix=".dendro-install-", suffix=".part", dir=str(dest_dir)
    )
    tmp_path = Path(tmp_name)
    try:
        with src.open("rb") as src_stream, os.fdopen(fd, "wb") as dst_stream:
            shutil.copyfileobj(src_stream, dst_stream, length=1024 * 1024)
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
    target = Path(entry.file_path)
    if target.exists():
        try:
            target.unlink()
        except OSError as error:
            raise AppImageError(
                f"Could not remove {target.name}: {type(error).__name__}"
            ) from error
    if remove_desktop and entry.desktop_entry_path:
        remove_desktop_entry(entry, applications_dir=applications_dir)


__all__ = (
    "AppImageError",
    "AppImageUpdateCheckResult",
    "ZsyncMetadata",
    "apply_appimage_update",
    "check_appimage_update",
    "install_local_appimage",
    "integrate_desktop_entry",
    "parse_zsync_header",
    "remove_appimage",
    "remove_desktop_entry",
    "run_external_companion_update",
    "set_appimage_executable",
)
