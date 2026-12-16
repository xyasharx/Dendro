# dendro/core/appimage_elf.py
"""Pure-Python Type-1 and Type-2 AppImage ELF, update-info, and desktop metadata inspector.

This module inspects local AppImage binaries strictly in user space using bounded
binary reads and ``struct`` unpacking—never executing untrusted AppImage binaries
and never touching RPM/DNF5 state.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import posixpath
import re
import stat
import struct
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from dendro.core.desktop_entries import _unescape_desktop_string
from dendro.core.flatpak_common import strip_ansi_escapes
from dendro.core.host_environment import sanitize_display_text

APPIMAGE_TYPE1_MAGIC: Final[bytes] = b"AI\x01"
APPIMAGE_TYPE2_MAGIC: Final[bytes] = b"AI\x02"
_ELF_MAGIC: Final[bytes] = b"\x7fELF"
_SHT_NOBITS: Final[int] = 8
_MAX_SECTION_HEADERS: Final[int] = 4096
_MAX_SHSTRTAB_BYTES: Final[int] = 512 * 1024
_MAX_UPD_INFO_BYTES: Final[int] = 4096
_MAX_SIG_CHECK_BYTES: Final[int] = 4096
_MAX_DESKTOP_FILE_BYTES: Final[int] = 128 * 1024
_MAX_APPMANAGER_JSON_BYTES: Final[int] = 2 * 1024 * 1024
_TYPE1_ISO_MAGIC_OFFSET: Final[int] = 0x8001
_TYPE1_UPD_INFO_OFFSET: Final[int] = 33651
_TYPE1_UPD_INFO_BYTES: Final[int] = 512

_ELF_MACHINES: Final[dict[int, str]] = {
    3: "i386",
    40: "armhf",
    62: "x86_64",
    183: "aarch64",
    243: "riscv64",
}

_GITHUB_SLUG_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._-]{1,100}\Z", re.ASCII
)
_TAG_SAFE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._~+-]{1,128}\Z", re.ASCII
)
_MAX_GLOB_PATTERN_LENGTH: Final[int] = 128
_MAX_GLOB_WILDCARDS: Final[int] = 8
_ARCH_TOKENS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"(?:^|[-_.])(x86_64|amd64|x64)(?:$|[-_.])", re.IGNORECASE), "x86_64"),
    (re.compile(r"(?:^|[-_.])(aarch64|arm64)(?:$|[-_.])", re.IGNORECASE), "aarch64"),
    (re.compile(r"(?:^|[-_.])(i[3456]86|x86)(?:$|[-_.])", re.IGNORECASE), "i386"),
    (re.compile(r"(?:^|[-_.])(armhf|armv7l)(?:$|[-_.])", re.IGNORECASE), "armhf"),
    (re.compile(r"(?:^|[-_.])(riscv64)(?:$|[-_.])", re.IGNORECASE), "riscv64"),
)
_VERSION_IN_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"[-_ ]v?(\d+(?:\.\d+)+(?:[-._+][A-Za-z0-9]+)*)$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class AppImageUpdateSpec:
    """Parsed AppImage update locator specification."""

    transport: str
    raw_info: str
    supported_builtin: bool
    zsync_url: str = ""
    owner: str = ""
    repo: str = ""
    release_tag: str = ""
    filename_pattern: str = ""
    tag_pattern: str = ""
    source_origin: str = "embedded"
    reason: str = ""

    @property
    def summary_label(self) -> str:
        """Concise human-readable description of the update channel."""
        if self.transport == "gh-releases-zsync":
            tag = self.release_tag or "latest"
            return f"GitHub: {self.owner}/{self.repo} ({tag})"
        if self.transport == "github-releases":
            tag = self.release_tag or "latest"
            return f"GitHub: {self.owner}/{self.repo} ({tag})"
        if self.transport == "zsync":
            parsed = urlsplit(self.zsync_url)
            host = parsed.hostname or self.zsync_url
            return f"zsync: {sanitize_metadata_text(host, max_length=120)}"
        if self.transport:
            return self.transport
        return "None"


@dataclass(frozen=True, slots=True)
class AppImageElfMetadata:
    """Low-level binary metadata extracted safely from an AppImage file."""

    is_elf: bool
    is_appimage: bool
    appimage_type: str
    arch: str
    payload_fs: str
    raw_update_info: str
    update_spec: AppImageUpdateSpec | None
    signed_elf: bool
    size_bytes: int
    payload_offset: int = 0


@dataclass(frozen=True, slots=True)
class DesktopIntegrationInfo:
    """Metadata read from a user-space ``.desktop`` entry pointing at an AppImage."""

    desktop_path: str
    name: str
    version: str
    icon: str
    exec_line: str
    update_url: str = ""
    tryexec_line: str = ""


@dataclass(frozen=True, slots=True)
class AppManagerRecord:
    """Metadata extracted from ``kem-a/AppManager``'s ``installations.json`` and ``custom.json``."""

    name: str
    version: str
    file_path: str
    update_url: str
    is_extracted: bool
    desktop_file: str = ""
    zsync_update_info: str = ""
    prerelease_enabled: bool = False
    updates_enabled: bool = True
    update_asset_pattern: str = ""
    update_tag_pattern: str = ""
    last_release_tag: str = ""
    web_page: str = ""
    update_url_cleared: bool = False


def resolve_xdg_data_home() -> Path:
    """Return ``$XDG_DATA_HOME`` when absolute, else ``~/.local/share``.

    Per the XDG Base Directory Specification, relative paths are invalid and
    must be ignored.
    """
    raw = os.environ.get("XDG_DATA_HOME", "").strip()
    if raw and "\x00" not in raw and posixpath.isabs(raw):
        return Path(raw)
    return Path.home() / ".local" / "share"


def resolve_xdg_config_home() -> Path:
    """Return ``$XDG_CONFIG_HOME`` when absolute, else ``~/.config``.

    Per the XDG Base Directory Specification, relative paths are invalid and
    must be ignored.
    """
    raw = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if raw and "\x00" not in raw and posixpath.isabs(raw):
        return Path(raw)
    return Path.home() / ".config"


def _has_unsafe_control_chars(value: str) -> bool:
    """Return True if ``value`` contains ASCII/C1 control, bidi/format, or surrogate chars."""
    return any(
        ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _normalize_glob_pattern(pattern: str) -> str | None:
    """Validate and collapse consecutive ``*`` in an asset/tag glob pattern."""
    if not isinstance(pattern, str):
        return None
    cleaned = pattern.strip()
    if (
        not cleaned
        or len(cleaned) > _MAX_GLOB_PATTERN_LENGTH
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or _has_unsafe_control_chars(cleaned)
    ):
        return None
    collapsed = re.sub(r"\*{2,}", "*", cleaned)
    if collapsed.count("*") > _MAX_GLOB_WILDCARDS:
        return None
    return collapsed


def sanitize_metadata_text(value: str, *, max_length: int = 200) -> str:
    """Strip ANSI escapes, control/bidi/surrogate chars, and bound display length."""
    if not isinstance(value, str) or max_length <= 0:
        return ""
    return sanitize_display_text(strip_ansi_escapes(value), max_length=max_length)


def validate_https_url(url: str) -> str | None:
    """Validate that ``url`` is a clean, credential-free ``https://`` URL."""
    if not isinstance(url, str):
        return None
    if "\r" in url or "\n" in url or "\x00" in url:
        return None
    candidate = url.strip()
    if not candidate or len(candidate) > 2048:
        return None
    if "\\" in candidate or _has_unsafe_control_chars(candidate):
        return None
    if any(ch.isspace() for ch in candidate):
        return None
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.casefold() != "https":
        return None
    if (
        not parsed.hostname
        or "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    return candidate


def parse_update_info(raw_info: str) -> AppImageUpdateSpec | None:
    """Parse an AppImage Type-1/Type-2 update locator string into a structured spec."""
    if not isinstance(raw_info, str):
        return None
    cleaned = raw_info.split("\x00", 1)[0].strip()
    if not cleaned:
        return None
    safe_raw = sanitize_metadata_text(cleaned, max_length=512)
    parts = cleaned.split("|")
    transport = parts[0].strip()
    if not transport:
        return None

    if transport == "zsync":
        if len(parts) < 2:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Missing zsync URL in update metadata.",
            )
        valid_url = validate_https_url(parts[1])
        if valid_url is None:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Direct zsync update URL must use HTTPS without credentials.",
            )
        return AppImageUpdateSpec(
            transport=transport,
            raw_info=safe_raw,
            supported_builtin=True,
            zsync_url=valid_url,
        )

    if transport == "gh-releases-zsync":
        if len(parts) < 5:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Incomplete GitHub Releases update locator.",
            )
        owner = parts[1].strip()
        repo = parts[2].strip()
        tag = parts[3].strip()
        pattern = parts[4].strip()
        if (
            not _GITHUB_SLUG_RE.fullmatch(owner)
            or owner in {".", ".."}
            or not _GITHUB_SLUG_RE.fullmatch(repo)
            or repo in {".", ".."}
        ):
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Invalid GitHub repository owner or name in update metadata.",
            )
        if not _TAG_SAFE_RE.fullmatch(tag) or tag in {".", ".."}:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Invalid release tag selector in update metadata.",
            )
        normalized_pattern = _normalize_glob_pattern(pattern)
        if normalized_pattern is None:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Invalid asset filename pattern in update metadata.",
            )
        return AppImageUpdateSpec(
            transport=transport,
            raw_info=safe_raw,
            supported_builtin=True,
            owner=owner,
            repo=repo,
            release_tag=tag,
            filename_pattern=normalized_pattern,
        )

    if transport == "github-releases":
        if len(parts) < 3:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Incomplete GitHub Releases update locator.",
            )
        owner = parts[1].strip()
        repo = parts[2].strip()
        tag = parts[3].strip() if len(parts) >= 4 and parts[3].strip() else "latest"
        pattern = parts[4].strip() if len(parts) >= 5 else ""
        tag_pattern = parts[5].strip() if len(parts) >= 6 else ""
        if (
            not _GITHUB_SLUG_RE.fullmatch(owner)
            or owner in {".", ".."}
            or not _GITHUB_SLUG_RE.fullmatch(repo)
            or repo in {".", ".."}
        ):
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Invalid GitHub repository owner or name in update metadata.",
            )
        if not _TAG_SAFE_RE.fullmatch(tag) or tag in {".", ".."}:
            return AppImageUpdateSpec(
                transport=transport,
                raw_info=safe_raw,
                supported_builtin=False,
                reason="Invalid release tag selector in update metadata.",
            )
        normalized_pattern = ""
        if pattern:
            checked_pattern = _normalize_glob_pattern(pattern)
            if checked_pattern is None:
                return AppImageUpdateSpec(
                    transport=transport,
                    raw_info=safe_raw,
                    supported_builtin=False,
                    reason="Invalid asset filename pattern in update metadata.",
                )
            normalized_pattern = checked_pattern
        normalized_tag_pattern = ""
        if tag_pattern:
            checked_tag_pattern = _normalize_glob_pattern(tag_pattern)
            if checked_tag_pattern is None:
                return AppImageUpdateSpec(
                    transport=transport,
                    raw_info=safe_raw,
                    supported_builtin=False,
                    reason="Invalid release tag pattern in update metadata.",
                )
            normalized_tag_pattern = checked_tag_pattern
        return AppImageUpdateSpec(
            transport=transport,
            raw_info=safe_raw,
            supported_builtin=True,
            owner=owner,
            repo=repo,
            release_tag=tag,
            filename_pattern=normalized_pattern,
            tag_pattern=normalized_tag_pattern,
        )

    if transport in {
        "gl-releases-zsync",
        "cb-releases-zsync",
        "gitea-releases-zsync",
        "forgejo-releases-zsync",
        "pling-v1-zsync",
        "bintray-zsync",
    }:
        return AppImageUpdateSpec(
            transport=transport,
            raw_info=safe_raw,
            supported_builtin=False,
            reason=f"Transport '{transport}' requires appimageupdatetool.",
        )

    return AppImageUpdateSpec(
        transport=sanitize_metadata_text(transport, max_length=64),
        raw_info=safe_raw,
        supported_builtin=False,
        reason="Unrecognized AppImage update transport.",
    )


def parse_user_update_source(
    raw_input: str,
    *,
    asset_pattern: str = "",
    tag_pattern: str = "",
    source_origin: str = "custom",
) -> AppImageUpdateSpec | None:
    """Parse a user-supplied or AppManager update URL or `.upd_info` locator.

    Accepts ``gh-releases-zsync|...``, ``zsync|https://...``, ``github-releases|...``,
    ``https://github.com/<owner>/<repo>(/releases...)``, ``<owner>/<repo>``, or a
    direct ``https://.../App.AppImage.zsync`` URL.
    """
    if not isinstance(raw_input, str):
        return None
    cleaned = raw_input.split("\x00", 1)[0].strip()
    if not cleaned:
        return None

    clean_asset = ""
    if isinstance(asset_pattern, str) and asset_pattern.strip():
        checked_asset = _normalize_glob_pattern(asset_pattern)
        if checked_asset is None:
            return AppImageUpdateSpec(
                transport="custom-url",
                raw_info=sanitize_metadata_text(cleaned, max_length=512),
                supported_builtin=False,
                source_origin=source_origin,
                reason="Invalid asset filename pattern in update metadata.",
            )
        clean_asset = checked_asset

    clean_tag_pat = ""
    if isinstance(tag_pattern, str) and tag_pattern.strip():
        checked_tag = _normalize_glob_pattern(tag_pattern)
        if checked_tag is None:
            return AppImageUpdateSpec(
                transport="custom-url",
                raw_info=sanitize_metadata_text(cleaned, max_length=512),
                supported_builtin=False,
                source_origin=source_origin,
                reason="Invalid release tag pattern in update metadata.",
            )
        clean_tag_pat = checked_tag

    if "|" in cleaned:
        spec = parse_update_info(cleaned)
        if spec is None:
            return None
        return AppImageUpdateSpec(
            transport=spec.transport,
            raw_info=spec.raw_info,
            supported_builtin=spec.supported_builtin,
            zsync_url=spec.zsync_url,
            owner=spec.owner,
            repo=spec.repo,
            release_tag=spec.release_tag,
            filename_pattern=clean_asset or spec.filename_pattern,
            tag_pattern=clean_tag_pat or spec.tag_pattern,
            source_origin=source_origin,
            reason=spec.reason,
        )

    # Allow convenient owner/repo GitHub shorthand when no scheme is present.
    if "://" not in cleaned and "/" in cleaned and not cleaned.startswith("/"):
        parts = [part.strip() for part in cleaned.strip("/").split("/") if part.strip()]
        if (
            len(parts) == 2
            and _GITHUB_SLUG_RE.fullmatch(parts[0])
            and _GITHUB_SLUG_RE.fullmatch(parts[1])
            and parts[0] not in {".", ".."}
            and parts[1] not in {".", ".."}
        ):
            repo_name = parts[1].removesuffix(".git")
            if repo_name and repo_name not in {".", ".."}:
                cleaned = f"https://github.com/{parts[0]}/{repo_name}"

    valid_url = validate_https_url(cleaned)
    if valid_url is None:
        return AppImageUpdateSpec(
            transport="custom-url",
            raw_info=sanitize_metadata_text(cleaned, max_length=512),
            supported_builtin=False,
            source_origin=source_origin,
            reason="Update link must be a valid credential-free HTTPS URL or GitHub owner/repo.",
        )

    parsed = urlsplit(valid_url)
    host = (parsed.hostname or "").lower()
    if parsed.path.lower().endswith(".zsync"):
        return AppImageUpdateSpec(
            transport="zsync",
            raw_info=f"zsync|{valid_url}",
            supported_builtin=True,
            zsync_url=valid_url,
            filename_pattern=clean_asset,
            tag_pattern=clean_tag_pat,
            source_origin=source_origin,
        )

    if host in {"github.com", "www.github.com"}:
        segments = [seg for seg in parsed.path.split("/") if seg]
        if len(segments) >= 2:
            owner = segments[0]
            repo = segments[1].removesuffix(".git")
            if (
                _GITHUB_SLUG_RE.fullmatch(owner)
                and owner not in {".", ".."}
                and _GITHUB_SLUG_RE.fullmatch(repo)
                and repo not in {".", ".."}
            ):
                release_tag = "latest"
                if (
                    len(segments) >= 5
                    and segments[2] == "releases"
                    and segments[3] in {"tag", "download"}
                ):
                    candidate_tag = segments[4]
                    if _TAG_SAFE_RE.fullmatch(candidate_tag) and candidate_tag not in {
                        ".",
                        "..",
                    }:
                        release_tag = (
                            "latest" if segments[3] == "download" else candidate_tag
                        )
                return AppImageUpdateSpec(
                    transport="github-releases",
                    raw_info=f"https://github.com/{owner}/{repo}",
                    supported_builtin=True,
                    owner=owner,
                    repo=repo,
                    release_tag=release_tag,
                    filename_pattern=clean_asset,
                    tag_pattern=clean_tag_pat,
                    source_origin=source_origin,
                )

    return AppImageUpdateSpec(
        transport="custom-url",
        raw_info=valid_url,
        supported_builtin=False,
        source_origin=source_origin,
        reason="Only GitHub repository URLs and HTTPS .zsync endpoints are supported built-in.",
    )


def _open_regular_readonly(path: Path) -> tuple[int, os.stat_result] | None:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        return fd, st
    except OSError:
        os.close(fd)
        return None


def _pread_exact_bounded(fd: int, offset: int, length: int) -> bytes:
    if offset < 0 or length <= 0:
        return b""
    pread = getattr(os, "pread", None)
    try:
        chunks: list[bytes] = []
        remaining = length
        cursor = offset
        if pread is None:
            os.lseek(fd, offset, os.SEEK_SET)
        while remaining > 0:
            to_read = min(65536, remaining)
            chunk = (
                pread(fd, to_read, cursor)
                if pread is not None
                else os.read(fd, to_read)
            )
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            cursor += len(chunk)
        return b"".join(chunks)
    except OSError:
        return b""


def _extract_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _detect_payload_fs_and_offset(
    fd: int, payload_offset: int, file_size: int
) -> tuple[str, int]:
    if payload_offset <= 0 or payload_offset >= file_size:
        return "Unknown", 0
    # Read up to 4 KiB + 8 bytes so a payload padded to the next 4 KiB page
    # boundary is still visible in a single bounded read.
    window = _pread_exact_bounded(
        fd, payload_offset, min(4096 + 8, file_size - payload_offset)
    )
    if not window:
        return "Unknown", 0
    head = window[:64]
    for magic in (b"hsqs", b"sqsh"):
        pos = head.find(magic)
        if pos != -1:
            return "SquashFS", payload_offset + pos
    dwarfs_pos = head.find(b"DWARFS")
    if dwarfs_pos != -1:
        return "DwarFS", payload_offset + dwarfs_pos
    # Check common runtime alignment boundaries (512B sector, 4 KiB page).
    for align in (512, 4096):
        rel = (align - (payload_offset % align)) % align
        if 0 < rel < len(window):
            aligned = window[rel : rel + 8]
            if aligned.startswith((b"hsqs", b"sqsh")):
                return "SquashFS", payload_offset + rel
            if aligned.startswith(b"DWARFS"):
                return "DwarFS", payload_offset + rel
    return "Unknown", 0


def _detect_payload_fs(fd: int, payload_offset: int, file_size: int) -> str:
    fs_name, _offset = _detect_payload_fs_and_offset(fd, payload_offset, file_size)
    return fs_name


def inspect_appimage_elf(path: Path) -> AppImageElfMetadata:
    """Inspect an AppImage file's ELF headers, Type magic, ``.upd_info``, and payload."""
    metadata, _st = _inspect_appimage_elf_with_stat(path)
    return metadata


def _inspect_appimage_elf_with_stat(
    path: Path,
) -> tuple[AppImageElfMetadata, os.stat_result | None]:
    """Inspect ``path`` once via ``fstat`` and return ``(metadata, stat_result)``."""
    opened = _open_regular_readonly(path)
    if opened is None:
        return (
            AppImageElfMetadata(
                is_elf=False,
                is_appimage=False,
                appimage_type="Unknown",
                arch="",
                payload_fs="Unknown",
                raw_update_info="",
                update_spec=None,
                signed_elf=False,
                size_bytes=0,
            ),
            None,
        )

    fd, st = opened
    file_size = int(st.st_size)
    try:
        ehdr = _pread_exact_bounded(fd, 0, 64)
        if len(ehdr) < 52 or ehdr[:4] != _ELF_MAGIC:
            return (
                AppImageElfMetadata(
                    is_elf=False,
                    is_appimage=False,
                    appimage_type="Unknown",
                    arch="",
                    payload_fs="Unknown",
                    raw_update_info="",
                    update_spec=None,
                    signed_elf=False,
                    size_bytes=file_size,
                ),
                st,
            )

        ei_class = ehdr[4]
        ei_data = ehdr[5]
        endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
        if ei_class not in (1, 2) or not endian or (ei_class == 2 and len(ehdr) < 64):
            return (
                AppImageElfMetadata(
                    is_elf=True,
                    is_appimage=False,
                    appimage_type="Unknown",
                    arch="",
                    payload_fs="Unknown",
                    raw_update_info="",
                    update_spec=None,
                    signed_elf=False,
                    size_bytes=file_size,
                ),
                st,
            )

        magic_bytes = ehdr[8:11]
        if magic_bytes == APPIMAGE_TYPE2_MAGIC:
            appimage_type = "Type 2"
        elif magic_bytes == APPIMAGE_TYPE1_MAGIC:
            appimage_type = "Type 1"
        else:
            appimage_type = "Unknown"

        (e_machine,) = struct.unpack_from(f"{endian}H", ehdr, 18)
        arch = _ELF_MACHINES.get(e_machine, "")

        if ei_class == 2 and len(ehdr) >= 64:
            e_phoff = struct.unpack_from(f"{endian}Q", ehdr, 32)[0]
            e_shoff = struct.unpack_from(f"{endian}Q", ehdr, 40)[0]
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                f"{endian}HHHHH", ehdr, 54
            )
            min_phentsize = 56
            ph_fmt = f"{endian}IIQQQQQQ"
            min_shentsize = 64
            sh_fmt = f"{endian}IIQQQQ"
        else:
            e_phoff = struct.unpack_from(f"{endian}I", ehdr, 28)[0]
            e_shoff = struct.unpack_from(f"{endian}I", ehdr, 32)[0]
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                f"{endian}HHHHH", ehdr, 42
            )
            min_phentsize = 32
            ph_fmt = f"{endian}IIIIIIII"
            min_shentsize = 40
            sh_fmt = f"{endian}IIIIII"

        raw_update_info = ""
        signed_elf = False
        elf_end = 64 if ei_class == 2 else 52

        if (
            e_phoff > 0
            and 0 < e_phnum <= 256
            and min_phentsize <= e_phentsize <= 256
            and e_phoff + e_phnum * e_phentsize <= file_size
        ):
            ph_bytes = _pread_exact_bounded(fd, e_phoff, e_phnum * e_phentsize)
            for idx in range(e_phnum):
                off = idx * e_phentsize
                if off + min_phentsize > len(ph_bytes):
                    break
                if ei_class == 2:
                    _p_type, _p_flags, p_offset, _vaddr, _paddr, p_filesz, _, _ = (
                        struct.unpack_from(ph_fmt, ph_bytes, off)
                    )
                else:
                    _p_type, p_offset, _vaddr, _paddr, p_filesz, _, _, _ = (
                        struct.unpack_from(ph_fmt, ph_bytes, off)
                    )
                if p_offset + p_filesz <= file_size:
                    elf_end = max(elf_end, p_offset + p_filesz)
            elf_end = max(elf_end, e_phoff + e_phnum * e_phentsize)

        if (
            e_shoff > 0
            and 0 < e_shnum <= _MAX_SECTION_HEADERS
            and min_shentsize <= e_shentsize <= 256
            and e_shoff + e_shnum * e_shentsize <= file_size
        ):
            table_bytes = _pread_exact_bounded(fd, e_shoff, e_shnum * e_shentsize)
            sections: list[tuple[int, int, int, int]] = []
            for idx in range(e_shnum):
                off = idx * e_shentsize
                if off + min_shentsize > len(table_bytes):
                    break
                sh_name, sh_type, _flags, _addr, sh_offset, sh_size = (
                    struct.unpack_from(sh_fmt, table_bytes, off)
                )
                sections.append((sh_name, sh_type, sh_offset, sh_size))
                if sh_type != _SHT_NOBITS and sh_offset + sh_size <= file_size:
                    elf_end = max(elf_end, sh_offset + sh_size)
            elf_end = max(elf_end, e_shoff + e_shnum * e_shentsize)

            shstrtab = b""
            if 0 <= e_shstrndx < len(sections):
                _n, str_type, str_off, str_size = sections[e_shstrndx]
                if (
                    str_type != _SHT_NOBITS
                    and str_off <= file_size
                    and 0 < str_size <= _MAX_SHSTRTAB_BYTES
                    and str_size <= file_size - str_off
                ):
                    shstrtab = _pread_exact_bounded(fd, str_off, str_size)

            for sh_name, sh_type, sh_offset, sh_size in sections:
                if sh_type == _SHT_NOBITS or sh_offset > file_size:
                    continue
                sec_name = _extract_cstr(shstrtab, sh_name)
                if sec_name == ".upd_info" and 0 < sh_size <= file_size - sh_offset:
                    upd_bytes = _pread_exact_bounded(
                        fd, sh_offset, min(sh_size, _MAX_UPD_INFO_BYTES)
                    )
                    raw_update_info = sanitize_metadata_text(
                        upd_bytes.split(b"\x00", 1)[0].decode(
                            "utf-8", errors="replace"
                        ),
                        max_length=512,
                    )
                elif sec_name == ".sha256_sig" and 0 < sh_size <= file_size - sh_offset:
                    sig_probe = _pread_exact_bounded(
                        fd, sh_offset, min(sh_size, _MAX_SIG_CHECK_BYTES)
                    )
                    if any(byte != 0 for byte in sig_probe):
                        signed_elf = True

        payload_fs = "Unknown"
        detected_payload_offset = 0
        if appimage_type == "Type 1":
            iso_sig = _pread_exact_bounded(fd, _TYPE1_ISO_MAGIC_OFFSET, 5)
            if iso_sig == b"CD001":
                payload_fs = "ISO 9660"
            if not raw_update_info and file_size >= _TYPE1_UPD_INFO_OFFSET + 8:
                t1_bytes = _pread_exact_bounded(
                    fd, _TYPE1_UPD_INFO_OFFSET, _TYPE1_UPD_INFO_BYTES
                )
                candidate = t1_bytes.split(b"\x00", 1)[0].decode(
                    "utf-8", errors="replace"
                )
                if "|" in candidate:
                    raw_update_info = sanitize_metadata_text(candidate, max_length=512)
        elif elf_end > 0:
            payload_fs, detected_payload_offset = _detect_payload_fs_and_offset(
                fd, elf_end, file_size
            )

        is_appimage = appimage_type in {"Type 1", "Type 2"} or payload_fs in {
            "SquashFS",
            "DwarFS",
        }
        update_spec = parse_update_info(raw_update_info) if raw_update_info else None

        return (
            AppImageElfMetadata(
                is_elf=True,
                is_appimage=is_appimage,
                appimage_type=appimage_type,
                arch=arch,
                payload_fs=payload_fs,
                raw_update_info=raw_update_info,
                update_spec=update_spec,
                signed_elf=signed_elf,
                size_bytes=file_size,
                payload_offset=detected_payload_offset,
            ),
            st,
        )
    finally:
        os.close(fd)


def infer_name_version_arch(filename: str) -> tuple[str, str, str]:
    """Infer ``(name, version, arch)`` from an AppImage filename."""
    stem = filename
    for suffix in (".AppImage", ".appimage"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break

    arch = ""
    stripped = stem
    for pattern, normalized_arch in _ARCH_TOKENS:
        if pattern.search(stripped):
            arch = normalized_arch
            stripped = pattern.sub("", stripped).strip("-_ ")
            break

    version = ""
    version_match = _VERSION_IN_NAME_RE.search(stripped)
    if version_match:
        version = version_match.group(1)
        clean_name = stripped[: version_match.start()].strip("-_ ")
    else:
        clean_name = stripped

    if not clean_name:
        clean_name = stem
    return (
        sanitize_metadata_text(clean_name, max_length=120),
        sanitize_metadata_text(version, max_length=48),
        arch,
    )


def _split_desktop_exec(raw: str) -> list[str]:
    """Split an ``Exec`` string per FreeDesktop Desktop Entry Spec 1.5.

    Unlike :func:`shlex.split`, quoted arguments inside ``Exec`` unescape
    ``\\"``, ``\\``` (backtick), ``\\$``, and ``\\\\``.
    """
    tokens: list[str] = []
    current: list[str] = []
    in_quotes = False
    i = 0
    length = len(raw)
    while i < length:
        ch = raw[i]
        if in_quotes:
            if ch == "\\" and i + 1 < length and raw[i + 1] in {'"', "`", "$", "\\"}:
                current.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quotes = False
                i += 1
                continue
            current.append(ch)
            i += 1
        elif ch == '"':
            in_quotes = True
            i += 1
        elif ch in {" ", "\t"}:
            if current:
                tokens.append("".join(current))
                current.clear()
            i += 1
        else:
            current.append(ch)
            i += 1
    if current:
        tokens.append("".join(current))
    return tokens


def _extract_exec_binary(exec_value: str) -> str:
    raw = exec_value.strip()
    if not raw:
        return ""
    tokens = _split_desktop_exec(raw)
    for token in tokens:
        if "=" in token and not token.startswith(("/", "~", ".")):
            continue
        if token == "env":
            continue
        return token.replace("%%", "%")
    return ""


_APPMANAGER_CLEARED_VALUE: Final[str] = "__CLEARED__"


def _parse_desktop_entry_fields(desktop_file: Path) -> DesktopIntegrationInfo | None:
    opened = _open_regular_readonly(desktop_file)
    if opened is None:
        return None
    fd, st = opened
    try:
        if st.st_size > _MAX_DESKTOP_FILE_BYTES:
            return None
        content = _pread_exact_bounded(fd, 0, int(st.st_size)).decode(
            "utf-8", errors="replace"
        )
    finally:
        os.close(fd)

    in_entry = False
    fields: dict[str, str] = {}
    for raw_line in content.split("\n"):
        stripped = raw_line.rstrip("\r").strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            in_entry = stripped == "[Desktop Entry]"
            continue
        if not in_entry or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        if key not in fields:
            fields[key] = _unescape_desktop_string(val.strip())

    return DesktopIntegrationInfo(
        desktop_path=str(desktop_file),
        name=sanitize_metadata_text(
            fields.get("X-AppImage-Name") or fields.get("Name", ""),
            max_length=120,
        ),
        version=sanitize_metadata_text(
            fields.get("X-AppImage-Version", ""),
            max_length=48,
        ),
        icon=sanitize_metadata_text(fields.get("Icon", ""), max_length=512),
        exec_line=sanitize_metadata_text(fields.get("Exec", ""), max_length=1024),
        update_url=sanitize_metadata_text(
            fields.get("X-AppImage-UpdateURL", ""), max_length=512
        ),
        tryexec_line=sanitize_metadata_text(fields.get("TryExec", ""), max_length=1024),
    )


def read_desktop_entry_file(desktop_path: Path) -> DesktopIntegrationInfo | None:
    """Safely read one user-space ``.desktop`` file into :class:`DesktopIntegrationInfo`."""
    return _parse_desktop_entry_fields(desktop_path)


def scan_user_desktop_entries(
    applications_dir: Path | None = None,
) -> dict[str, DesktopIntegrationInfo]:
    """Index user-space ``.desktop`` files by resolved ``Exec`` / ``TryExec`` path."""
    apps_dir = (
        applications_dir
        if applications_dir is not None
        else (resolve_xdg_data_home() / "applications")
    )
    indexed: dict[str, DesktopIntegrationInfo] = {}
    if not apps_dir.is_dir():
        return indexed

    try:
        candidates = sorted(apps_dir.glob("*.desktop"))
    except OSError:
        return indexed

    for desktop_file in candidates:
        info = _parse_desktop_entry_fields(desktop_file)
        if info is None:
            continue
        exec_target = _extract_exec_binary(info.exec_line)
        targets = [exec_target] if exec_target else []
        tryexec_target = info.tryexec_line.strip()
        if tryexec_target and tryexec_target not in targets:
            targets.append(tryexec_target)

        for raw_target in targets:
            if "\x00" in raw_target:
                continue
            expanded = os.path.expanduser(raw_target)
            indexed[expanded] = info
            with contextlib.suppress(OSError, ValueError):
                indexed[str(Path(expanded).resolve())] = info
    return indexed


def _read_bounded_json(path: Path) -> object | None:
    opened = _open_regular_readonly(path)
    if opened is None:
        return None
    fd, st = opened
    try:
        if st.st_size <= 0 or st.st_size > _MAX_APPMANAGER_JSON_BYTES:
            return None
        raw_text = _pread_exact_bounded(fd, 0, int(st.st_size)).decode(
            "utf-8", errors="replace"
        )
    finally:
        os.close(fd)
    try:
        return json.loads(raw_text)
    except (ValueError, RecursionError):
        return None


def _read_app_manager_custom_values(custom_path: Path) -> dict[str, dict[str, object]]:
    parsed = _read_bounded_json(custom_path)
    if not isinstance(parsed, dict):
        return {}
    entries = parsed.get("entries")
    if not isinstance(entries, list):
        return {}
    by_name: dict[str, dict[str, object]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        if isinstance(raw_name, str) and raw_name.strip():
            by_name[raw_name.strip().casefold()] = entry
    return by_name


def _effective_am_str(
    custom: object,
    original: object,
) -> tuple[str, bool]:
    """Return ``(value, was_explicitly_cleared)`` honoring AppManager's ``__CLEARED__``."""
    if isinstance(custom, str):
        c_str = custom.strip()
        if c_str == _APPMANAGER_CLEARED_VALUE:
            return ("", True)
        if c_str:
            return (c_str, False)
    if isinstance(original, str) and original.strip():
        return (original.strip(), False)
    return ("", False)


def _coerce_json_bool(value: object, *, default: bool) -> bool:
    """Parse a JSON boolean safely without treating ``'false'`` as truthy."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no", ""}:
            return False
        return default
    if isinstance(value, int):
        return value != 0
    return default


def _first_nonempty_str(*values: object) -> str:
    """Return the first non-empty stripped ``str`` among ``values``."""
    for value in values:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped:
                return stripped
    return ""


def read_app_manager_installations(
    registry_path: Path | None = None,
) -> dict[str, AppManagerRecord]:
    """Read ``kem-a/AppManager``'s ``installations.json`` and ``custom.json`` metadata."""
    path = (
        registry_path
        if registry_path is not None
        else (resolve_xdg_data_home() / "app-manager" / "installations.json")
    )

    parsed = _read_bounded_json(path)
    if parsed is None:
        return {}

    custom_map = _read_app_manager_custom_values(path.parent / "custom.json")

    records_raw: list[object] = []
    if isinstance(parsed, list):
        records_raw = parsed
    elif isinstance(parsed, dict):
        for key in ("installations", "apps", "items"):
            candidate = parsed.get(key)
            if isinstance(candidate, list):
                records_raw = candidate
                break
        if not records_raw and all(isinstance(v, dict) for v in parsed.values()):
            records_raw = list(parsed.values())

    records: dict[str, AppManagerRecord] = {}
    for item in records_raw:
        if not isinstance(item, dict):
            continue
        raw_path = _first_nonempty_str(
            item.get("installed_path"),
            item.get("file_path"),
            item.get("filePath"),
            item.get("path"),
        )
        if not raw_path or "\x00" in raw_path:
            continue
        expanded = os.path.expanduser(raw_path)

        base_name = _first_nonempty_str(item.get("name"))
        original_name = _first_nonempty_str(item.get("original_name"), base_name)
        custom_entry = (
            custom_map.get(original_name.casefold())
            or custom_map.get(base_name.casefold())
            or {}
        )

        # Merge AppManager custom.json overrides into record values without mutating input.
        merged_custom_name = (
            item.get("custom_name")
            if isinstance(item.get("custom_name"), str)
            and item.get("custom_name", "").strip()
            else custom_entry.get("custom_name")
        )
        effective_name, _ = _effective_am_str(
            merged_custom_name, original_name or base_name
        )

        merged_custom_link = (
            item.get("custom_update_link")
            if item.get("custom_update_link") is not None
            else custom_entry.get("custom_update_link")
        )
        original_update_link = _first_nonempty_str(
            item.get("original_update_link"),
            item.get("update_link"),
            item.get("update_url"),
            item.get("updateUrl"),
        )
        effective_update_link, link_cleared = _effective_am_str(
            merged_custom_link, original_update_link
        )
        zsync_info = _first_nonempty_str(item.get("zsync_update_info"))
        if not effective_update_link and not link_cleared and zsync_info:
            effective_update_link = zsync_info

        merged_custom_web = (
            item.get("custom_web_page")
            if item.get("custom_web_page") is not None
            else custom_entry.get("custom_web_page")
        )
        effective_web_page, _ = _effective_am_str(
            merged_custom_web,
            _first_nonempty_str(
                item.get("original_web_page"),
                item.get("web_page"),
                item.get("apphub_page_url"),
            ),
        )

        raw_pre = (
            item.get("prerelease_enabled")
            if "prerelease_enabled" in item
            else custom_entry.get("prerelease_enabled")
        )
        prerelease_enabled = _coerce_json_bool(raw_pre, default=False)
        raw_upd = (
            item.get("updates_enabled")
            if "updates_enabled" in item
            else custom_entry.get("updates_enabled")
        )
        updates_enabled = _coerce_json_bool(raw_upd, default=True)
        asset_pattern = _first_nonempty_str(
            item.get("update_asset_pattern"),
            custom_entry.get("update_asset_pattern"),
        )
        tag_pattern = _first_nonempty_str(
            item.get("update_tag_pattern"),
            custom_entry.get("update_tag_pattern"),
        )
        last_release_tag = _first_nonempty_str(
            item.get("last_release_tag"),
            item.get("zsync_release_tag"),
        )
        raw_version = _first_nonempty_str(
            item.get("version"),
            item.get("zsync_release_tag"),
            item.get("last_release_tag"),
        )
        desktop_file = _first_nonempty_str(item.get("desktop_file"))
        if desktop_file and "\x00" not in desktop_file:
            desktop_file = os.path.expanduser(desktop_file)
        else:
            desktop_file = ""

        mode_str = _first_nonempty_str(item.get("mode")).lower()
        is_extracted = (
            _coerce_json_bool(item.get("is_extracted"), default=False)
            or _coerce_json_bool(item.get("extracted"), default=False)
            or mode_str == "extracted"
            or "/.installed/" in expanded
        )

        record = AppManagerRecord(
            name=sanitize_metadata_text(effective_name or base_name, max_length=120),
            version=sanitize_metadata_text(raw_version, max_length=48),
            file_path=expanded,
            update_url=sanitize_metadata_text(effective_update_link, max_length=512),
            is_extracted=is_extracted,
            desktop_file=desktop_file,
            zsync_update_info=sanitize_metadata_text(zsync_info, max_length=512),
            prerelease_enabled=prerelease_enabled,
            updates_enabled=updates_enabled,
            update_asset_pattern=sanitize_metadata_text(asset_pattern, max_length=128),
            update_tag_pattern=sanitize_metadata_text(tag_pattern, max_length=128),
            last_release_tag=sanitize_metadata_text(last_release_tag, max_length=64),
            web_page=sanitize_metadata_text(effective_web_page, max_length=512),
            update_url_cleared=link_cleared,
        )
        records[expanded] = record
        with contextlib.suppress(OSError, ValueError):
            records[str(Path(expanded).resolve())] = record
    return records


def compute_file_digest(
    path: Path,
    *,
    algorithm: str = "sha256",
    cancel_event: threading.Event | None = None,
) -> str:
    """Compute a lowercase hex digest (``sha256`` or ``sha1``) using bounded reads."""
    if algorithm == "sha1":
        hasher = hashlib.sha1(usedforsecurity=False)
    elif algorithm == "sha256":
        hasher = hashlib.sha256()
    else:
        raise ValueError(f"Unsupported digest algorithm: {algorithm}")

    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("Digest calculation cancelled.")

    opened = _open_regular_readonly(path)
    if opened is None:
        raise FileNotFoundError(f"AppImage file is not readable: {path}")
    fd, _st = opened
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("Digest calculation cancelled.")
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
        return hasher.hexdigest()
    finally:
        os.close(fd)


__all__ = (
    "APPIMAGE_TYPE1_MAGIC",
    "APPIMAGE_TYPE2_MAGIC",
    "AppImageElfMetadata",
    "AppImageUpdateSpec",
    "AppManagerRecord",
    "DesktopIntegrationInfo",
    "compute_file_digest",
    "infer_name_version_arch",
    "inspect_appimage_elf",
    "parse_update_info",
    "parse_user_update_source",
    "read_app_manager_installations",
    "read_desktop_entry_file",
    "resolve_xdg_config_home",
    "resolve_xdg_data_home",
    "sanitize_metadata_text",
    "scan_user_desktop_entries",
    "validate_https_url",
)
