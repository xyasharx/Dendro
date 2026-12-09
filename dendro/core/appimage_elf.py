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
import re
import shlex
import stat
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlparse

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

_GITHUB_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_TAG_SAFE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._~+-]{1,128}$")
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
            parsed = urlparse(self.zsync_url)
            host = parsed.hostname or self.zsync_url
            return f"zsync: {host}"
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


@dataclass(frozen=True, slots=True)
class DesktopIntegrationInfo:
    """Metadata read from a user-space ``.desktop`` entry pointing at an AppImage."""

    desktop_path: str
    name: str
    version: str
    icon: str
    exec_line: str
    update_url: str = ""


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


def sanitize_metadata_text(value: str, *, max_length: int = 200) -> str:
    """Strip ASCII/C1 control characters and bound untrusted metadata strings."""
    cleaned_chars = [
        " " if (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F) else ch for ch in value
    ]
    collapsed = " ".join("".join(cleaned_chars).split())
    if len(collapsed) <= max_length:
        return collapsed
    return f"{collapsed[: max_length - 1].rstrip()}…"


def validate_https_url(url: str) -> str | None:
    """Validate that ``url`` is a clean, credential-free ``https://`` URL."""
    candidate = url.strip()
    if not candidate or len(candidate) > 2048:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in candidate):
        return None
    parsed = urlparse(candidate)
    if parsed.scheme.lower() != "https":
        return None
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return candidate


def parse_update_info(raw_info: str) -> AppImageUpdateSpec | None:
    """Parse an AppImage Type-1/Type-2 update locator string into a structured spec."""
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
        if (
            not pattern
            or "/" in pattern
            or "\\" in pattern
            or ".." in pattern
            or any(ord(ch) < 32 for ch in pattern)
        ):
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
            filename_pattern=pattern,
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
        if pattern and (
            "/" in pattern
            or "\\" in pattern
            or ".." in pattern
            or any(ord(ch) < 32 for ch in pattern)
        ):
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
            filename_pattern=pattern,
            tag_pattern=tag_pattern,
        )

    if transport in {
        "gl-releases-zsync",
        "cb-releases-zsync",
        "gitea-releases-zsync",
        "forgejo-releases-zsync",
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
    cleaned = raw_input.split("\x00", 1)[0].strip()
    if not cleaned:
        return None

    clean_asset = sanitize_metadata_text(asset_pattern.strip(), max_length=128)
    clean_tag_pat = sanitize_metadata_text(tag_pattern.strip(), max_length=128)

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

    parsed = urlparse(valid_url)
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
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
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
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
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


def _detect_payload_fs(fd: int, payload_offset: int, file_size: int) -> str:
    if payload_offset <= 0 or payload_offset >= file_size:
        return "Unknown"
    probe = _pread_exact_bounded(fd, payload_offset, 16)
    if probe.startswith((b"hsqs", b"sqsh")):
        return "SquashFS"
    if probe.startswith(b"DWARFS"):
        return "DwarFS"
    # Some Type-2 runtimes align payload on page boundaries; probe 4 KiB window.
    window = _pread_exact_bounded(
        fd, payload_offset, min(4096, file_size - payload_offset)
    )
    if b"hsqs" in window[:64] or b"sqsh" in window[:64]:
        return "SquashFS"
    if b"DWARFS" in window[:64]:
        return "DwarFS"
    return "Unknown"


def inspect_appimage_elf(path: Path) -> AppImageElfMetadata:
    """Inspect an AppImage file's ELF headers, Type magic, ``.upd_info``, and payload."""
    opened = _open_regular_readonly(path)
    if opened is None:
        return AppImageElfMetadata(
            is_elf=False,
            is_appimage=False,
            appimage_type="Unknown",
            arch="",
            payload_fs="Unknown",
            raw_update_info="",
            update_spec=None,
            signed_elf=False,
            size_bytes=0,
        )

    fd, st = opened
    file_size = int(st.st_size)
    try:
        ehdr = _pread_exact_bounded(fd, 0, 64)
        if len(ehdr) < 52 or ehdr[:4] != _ELF_MAGIC:
            return AppImageElfMetadata(
                is_elf=False,
                is_appimage=False,
                appimage_type="Unknown",
                arch="",
                payload_fs="Unknown",
                raw_update_info="",
                update_spec=None,
                signed_elf=False,
                size_bytes=file_size,
            )

        ei_class = ehdr[4]
        ei_data = ehdr[5]
        endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
        if ei_class not in (1, 2) or not endian:
            return AppImageElfMetadata(
                is_elf=True,
                is_appimage=False,
                appimage_type="Unknown",
                arch="",
                payload_fs="Unknown",
                raw_update_info="",
                update_spec=None,
                signed_elf=False,
                size_bytes=file_size,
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
        elf_end = 0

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
                _n, _t, str_off, str_size = sections[e_shstrndx]
                if (
                    0 < str_size <= _MAX_SHSTRTAB_BYTES
                    and str_off + str_size <= file_size
                ):
                    shstrtab = _pread_exact_bounded(fd, str_off, str_size)

            for sh_name, _sh_type, sh_offset, sh_size in sections:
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
            payload_fs = _detect_payload_fs(fd, elf_end, file_size)

        is_appimage = appimage_type in {"Type 1", "Type 2"} or payload_fs in {
            "SquashFS",
            "DwarFS",
        }
        update_spec = parse_update_info(raw_update_info) if raw_update_info else None

        return AppImageElfMetadata(
            is_elf=True,
            is_appimage=is_appimage,
            appimage_type=appimage_type,
            arch=arch,
            payload_fs=payload_fs,
            raw_update_info=raw_update_info,
            update_spec=update_spec,
            signed_elf=signed_elf,
            size_bytes=file_size,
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


def _extract_exec_binary(exec_value: str) -> str:
    raw = exec_value.strip()
    if not raw:
        return ""
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for token in tokens:
        if "=" in token and not token.startswith(("/", "~", ".")):
            continue
        if token == "env":
            continue
        return token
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
    for line in content.splitlines():
        stripped = line.strip()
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
            fields[key] = val.strip()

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
        icon=sanitize_metadata_text(fields.get("Icon", ""), max_length=120),
        exec_line=sanitize_metadata_text(fields.get("Exec", ""), max_length=256),
        update_url=sanitize_metadata_text(
            fields.get("X-AppImage-UpdateURL", ""), max_length=512
        ),
    )


def read_desktop_entry_file(desktop_path: Path) -> DesktopIntegrationInfo | None:
    """Safely read one user-space ``.desktop`` file into :class:`DesktopIntegrationInfo`."""
    return _parse_desktop_entry_fields(desktop_path)


def scan_user_desktop_entries(
    applications_dir: Path | None = None,
) -> dict[str, DesktopIntegrationInfo]:
    """Index user-space ``.desktop`` files by resolved ``Exec`` / ``TryExec`` path."""
    if applications_dir is not None:
        apps_dir = applications_dir
    else:
        data_home = os.environ.get("XDG_DATA_HOME", "").strip()
        base_data = (
            Path(os.path.expanduser(data_home))
            if data_home
            else (Path.home() / ".local" / "share")
        )
        apps_dir = base_data / "applications"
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
        # TryExec isn't stored separately on DesktopIntegrationInfo; re-check if needed
        # by indexing exec_target directly. Also scan TryExec from raw content if different.
        targets = [exec_target] if exec_target else []
        opened = _open_regular_readonly(desktop_file)
        if opened is not None:
            fd, st = opened
            try:
                if st.st_size <= _MAX_DESKTOP_FILE_BYTES:
                    raw = _pread_exact_bounded(fd, 0, int(st.st_size)).decode(
                        "utf-8", errors="replace"
                    )
                    for line in raw.splitlines():
                        s = line.strip()
                        if s.startswith("TryExec="):
                            try_val = s.split("=", 1)[1].strip()
                            if try_val and try_val not in targets:
                                targets.append(try_val)
                            break
            finally:
                os.close(fd)

        for raw_target in targets:
            expanded = os.path.expanduser(raw_target)
            indexed[expanded] = info
            try:
                resolved = str(Path(expanded).resolve())
                indexed[resolved] = info
            except OSError:
                pass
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
    except ValueError:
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
        name = str(entry.get("name") or "").strip()
        if name:
            by_name[name.casefold()] = entry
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


def read_app_manager_installations(
    registry_path: Path | None = None,
) -> dict[str, AppManagerRecord]:
    """Read ``kem-a/AppManager``'s ``installations.json`` and ``custom.json`` metadata."""
    if registry_path is not None:
        path = registry_path
    else:
        data_home = os.environ.get("XDG_DATA_HOME", "").strip()
        base_data = (
            Path(os.path.expanduser(data_home))
            if data_home
            else (Path.home() / ".local" / "share")
        )
        path = base_data / "app-manager" / "installations.json"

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
        raw_path = str(
            item.get("installed_path")
            or item.get("file_path")
            or item.get("filePath")
            or item.get("path")
            or ""
        ).strip()
        if not raw_path:
            continue
        expanded = os.path.expanduser(raw_path)

        base_name = str(item.get("name") or "").strip()
        original_name = str(item.get("original_name") or base_name).strip()
        custom_entry = (
            custom_map.get(original_name.casefold())
            or custom_map.get(base_name.casefold())
            or {}
        )

        # Merge AppManager custom.json overrides into record values without mutating input.
        merged_custom_name = item.get("custom_name") or custom_entry.get("custom_name")
        effective_name, _ = _effective_am_str(
            merged_custom_name, original_name or base_name
        )

        merged_custom_link = (
            item.get("custom_update_link")
            if item.get("custom_update_link") is not None
            else custom_entry.get("custom_update_link")
        )
        original_update_link = (
            item.get("original_update_link")
            or item.get("update_link")
            or item.get("update_url")
            or item.get("updateUrl")
        )
        effective_update_link, link_cleared = _effective_am_str(
            merged_custom_link, original_update_link
        )
        zsync_info = str(item.get("zsync_update_info") or "").strip()
        if not effective_update_link and not link_cleared and zsync_info:
            effective_update_link = zsync_info

        merged_custom_web = (
            item.get("custom_web_page")
            if item.get("custom_web_page") is not None
            else custom_entry.get("custom_web_page")
        )
        effective_web_page, _ = _effective_am_str(
            merged_custom_web,
            item.get("original_web_page")
            or item.get("web_page")
            or item.get("apphub_page_url"),
        )

        prerelease_enabled = bool(
            item.get("prerelease_enabled")
            if "prerelease_enabled" in item
            else custom_entry.get("prerelease_enabled", False)
        )
        updates_enabled = bool(
            item.get("updates_enabled")
            if "updates_enabled" in item
            else custom_entry.get("updates_enabled", True)
        )
        asset_pattern = str(
            item.get("update_asset_pattern")
            or custom_entry.get("update_asset_pattern")
            or ""
        ).strip()
        tag_pattern = str(
            item.get("update_tag_pattern")
            or custom_entry.get("update_tag_pattern")
            or ""
        ).strip()
        last_release_tag = str(
            item.get("last_release_tag") or item.get("zsync_release_tag") or ""
        ).strip()
        raw_version = str(
            item.get("version")
            or item.get("zsync_release_tag")
            or item.get("last_release_tag")
            or ""
        ).strip()
        desktop_file = str(item.get("desktop_file") or "").strip()
        if desktop_file:
            desktop_file = os.path.expanduser(desktop_file)

        mode_str = str(item.get("mode") or "").strip().lower()
        is_extracted = bool(
            item.get("is_extracted")
            or item.get("extracted")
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
        with contextlib.suppress(OSError):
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
    "sanitize_metadata_text",
    "scan_user_desktop_entries",
    "validate_https_url",
)
