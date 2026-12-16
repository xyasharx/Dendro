"""Pure-Python, offline-only package icon resolution for RPM, DNF, Flatpak, and AppImage.

This module contains zero Qt imports so all resolution, validation, caching, and
security invariants can be tested directly in headless environments without GUI
libraries.  It never performs network requests and never executes untrusted
AppImage binaries.
"""

from __future__ import annotations

import contextlib
import functools
import gzip
import hashlib
import io
import logging
import os
import platform
import posixpath
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from dendro.core import taxonomy
from dendro.core.appimage_elf import (
    inspect_appimage_elf,
    read_desktop_entry_file,
    resolve_xdg_data_home,
)
from dendro.core.appstream_catalog import AppStreamCatalog, AppStreamIcon
from dendro.core.desktop_entries import (
    SystemDesktopIndex,
    resolve_xdg_data_dirs,
)
from dendro.core.metadata_codecs import _xdg_cache_home
from dendro.core.process_utils import get_clean_env, is_running_in_flatpak

LOGGER = logging.getLogger(__name__)

MAX_ICON_FILE_BYTES: Final[int] = 4 * 1024 * 1024
MAX_APPIMAGE_ICON_BYTES: Final[int] = 2 * 1024 * 1024
_MAX_UNSQUASHFS_LIST_BYTES: Final[int] = 512 * 1024
_MAX_APPIMAGE_CACHE_FILES: Final[int] = 256
_MAX_SYMLINK_HOPS: Final[int] = 4
_UNSQUASHFS_TIMEOUT_SECONDS: Final[float] = 3.0
_FLATPAK_INDEX_TTL_SECONDS: Final[float] = 60.0
_MAX_THEME_NAME_LEN: Final[int] = 256
_MAX_PATH_LEN: Final[int] = 1024

GENERIC_ICON_NAMES: Final[frozenset[str]] = frozenset(
    {
        "application-vnd.appimage",
        "application-x-executable",
        "exec",
    }
)

_ALLOWED_ICON_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".gif",
        ".ico",
        ".jpeg",
        ".jpg",
        ".jxl",
        ".png",
        ".svg",
        ".svgz",
        ".webp",
        ".xpm",
    }
)
_SAFE_EXTRACTED_EXTENSIONS: Final[dict[str, str]] = {
    "PNG": ".png",
    "SVG": ".svg",
    "WEBP": ".webp",
    "JPEG": ".jpg",
    "GIF": ".gif",
    "ICO": ".ico",
    "XPM": ".xpm",
}
_HICOLOR_SIZE_DIRS: Final[tuple[str, ...]] = (
    "scalable",
    "64x64@2",
    "128x128",
    "64x64",
    "256x256",
    "128x128@2",
    "48x48",
    "32x32",
)
_FLATPAK_APPSTREAM_SIZE_DIRS: Final[tuple[str, ...]] = (
    "64x64@2",
    "128x128",
    "64x64",
    "128x128@2",
    "48x48",
    "scalable",
)
_ICON_LOOKUP_EXTS: Final[tuple[str, ...]] = (".svg", ".png", ".webp", ".xpm")
_RPM_ICON_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"^/usr/share/(?:icons/[^/]+/[^/]+/apps|pixmaps)/([^/]+?)\.(svg|svgz|png|xpm)\Z",
    re.IGNORECASE,
)
_LLS_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^([\-dlcbps][rwxstST\-]{9})\s+\S+\s+(\d+(?:,\s*\d+)?)\s+"
    r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(.+)\Z"
)
_SVG_EXTERNAL_REF_RE: Final[re.Pattern[bytes]] = re.compile(
    rb"""(?:xlink:)?href\s*=\s*["']\s*(?:https?:|file:|ftp:|//|/)""",
    re.IGNORECASE,
)
_SVG_UNSAFE_TOKEN_RE: Final[re.Pattern[bytes]] = re.compile(
    rb"<!(?:DOCTYPE|ENTITY)|<script\b|<foreignObject\b",
    re.IGNORECASE,
)
_COMPONENT_TYPE_PRIORITY: Final[dict[str, int]] = {
    "desktop-application": 0,
    "web-application": 1,
    "console-application": 2,
    "inputmethod": 3,
    "addon": 4,
    "service": 5,
    "generic": 6,
}

CommandRunner = Callable[[Sequence[str], int, float], tuple[int, bytes] | None]


@dataclass(frozen=True, slots=True)
class IconCandidate:
    """One ranked, validated icon source candidate."""

    kind: Literal["theme", "file"]
    value: str
    size: int = 0


@dataclass(frozen=True, slots=True)
class PackageIconRequest:
    """Immutable icon lookup descriptor passed from views to the UI provider."""

    cache_key: str
    ecosystem: Literal["rpm", "flatpak", "appimage"]
    fallback_icon: str
    theme_fallbacks: tuple[str, ...] = ()
    candidates: tuple[IconCandidate, ...] = ()
    needs_deferred_lookup: bool = False
    # RPM/DNF metadata
    package_name: str = ""
    repository: str = ""
    is_installed: bool = False
    desktop_entry_ids: tuple[str, ...] = ()
    metainfo_files: tuple[str, ...] = ()
    extra_icon_names: tuple[str, ...] = ()
    # Flatpak metadata
    application_id: str = ""
    flatpak_kind: str = "app"
    installation: str = ""
    origin: str = ""
    arch: str = ""
    branch: str = ""
    # AppImage metadata
    file_path: str = ""
    payload_fs: str = ""
    payload_offset: int = 0
    icon_ref: str = ""
    app_name: str = ""


def _has_unsafe_chars(value: str) -> bool:
    return any(
        ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _is_safe_segment(value: str) -> bool:
    cleaned = value.strip()
    return bool(
        cleaned
        and cleaned not in {".", ".."}
        and len(cleaned) <= 255
        and "/" not in cleaned
        and "\\" not in cleaned
        and not _has_unsafe_chars(cleaned)
    )


def validate_icon_theme_name(raw: str) -> str:
    """Return a sanitized FreeDesktop icon theme name, or ``""`` if invalid."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if (
        not cleaned
        or len(cleaned) > _MAX_THEME_NAME_LEN
        or cleaned in {".", ".."}
        or "/" in cleaned
        or "\\" in cleaned
        or _has_unsafe_chars(cleaned)
    ):
        return ""
    return cleaned


def validate_local_icon_path(raw: str) -> str:
    """Return a validated absolute local icon path, or ``""`` if invalid."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if (
        not cleaned
        or len(cleaned) > _MAX_PATH_LEN
        or not posixpath.isabs(cleaned)
        or _has_unsafe_chars(cleaned)
    ):
        return ""
    normalized = posixpath.normpath(cleaned)
    ext = posixpath.splitext(normalized)[1].lower()
    if ext not in _ALLOWED_ICON_EXTENSIONS:
        return ""
    return normalized


def is_safe_svg_bytes(data: bytes) -> bool:
    """Reject SVG payloads containing DTDs, entities, scripts, or external refs."""
    if not data or len(data) > MAX_ICON_FILE_BYTES:
        return False
    if b"<svg" not in data[:4096].lower() and b"<svg" not in data.lower():
        return False
    if _SVG_UNSAFE_TOKEN_RE.search(data):
        return False
    return _SVG_EXTERNAL_REF_RE.search(data) is None


def sniff_icon_format(data: bytes) -> str | None:
    """Identify a safe supported icon image format from file magic bytes."""
    if not data or len(data) > MAX_ICON_FILE_BYTES:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "ICO"
    if data.startswith((b"\xff\x0a", b"\x00\x00\x00\x0cJXL \r\n\x87\n")):
        return "JXL"
    head = data[:512].lstrip(b" \t\r\n\xef\xbb\xbf")
    if head.startswith(b"/* XPM */"):
        return "XPM"
    head_lower = head.lower()
    if head_lower.startswith((b"<svg", b"<?xml", b"<!--")) and is_safe_svg_bytes(data):
        return "SVG"
    return None


def read_bounded_icon_file(
    path: str, *, max_bytes: int = MAX_ICON_FILE_BYTES
) -> tuple[bytes, str] | None:
    """Read a regular local icon file safely without blocking on FIFOs.

    Follows symlinks because Flatpak exports, AppStream caches, and XDG icon
    themes routinely link icons across directories, while ``O_NONBLOCK`` plus
    ``fstat`` prevent hanging on FIFOs or reading special device nodes.
    """
    validated = validate_local_icon_path(path)
    if not validated:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(validated, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)

    if not data or len(data) > max_bytes:
        return None
    if validated.lower().endswith(".svgz"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
                decompressed = gz.read(max_bytes + 1)
        except (OSError, EOFError, ValueError):
            return None
        if len(decompressed) > max_bytes or not is_safe_svg_bytes(decompressed):
            return None
        return decompressed, "SVG"

    fmt = sniff_icon_format(data)
    if fmt is None:
        return None
    return data, fmt


def _dedupe_candidates(
    candidates: Iterable[IconCandidate],
) -> tuple[IconCandidate, ...]:
    seen: set[tuple[str, str]] = set()
    ordered: list[IconCandidate] = []
    for candidate in candidates:
        key = (candidate.kind, candidate.value)
        if key not in seen:
            seen.add(key)
            ordered.append(candidate)
    return tuple(ordered)


def _candidates_from_icon_ref(
    raw_ref: str, *, allow_generic: bool = True
) -> tuple[IconCandidate, ...]:
    """Turn a desktop-entry ``Icon=`` value into validated theme/file candidates."""
    cleaned = raw_ref.strip()
    if not cleaned:
        return ()
    if posixpath.isabs(cleaned):
        validated_path = validate_local_icon_path(cleaned)
        return (IconCandidate("file", validated_path),) if validated_path else ()
    name = validate_icon_theme_name(cleaned)
    if not name:
        return ()
    if not allow_generic and name in GENERIC_ICON_NAMES:
        return ()
    stem, ext = posixpath.splitext(name)
    out: list[IconCandidate] = []
    if ext.lower() in {".png", ".svg", ".svgz", ".xpm", ".webp"} and stem:
        if allow_generic or stem not in GENERIC_ICON_NAMES:
            out.append(IconCandidate("theme", stem))
        pixmap_path = validate_local_icon_path(f"/usr/share/pixmaps/{name}")
        if pixmap_path:
            out.append(IconCandidate("file", pixmap_path))
    else:
        out.append(IconCandidate("theme", name))
    return tuple(out)


# =============================================================================
# Fallback category & ecosystem icons
# =============================================================================


@functools.lru_cache(maxsize=1)
def _sidebar_category_tags() -> frozenset[str]:
    return frozenset(
        str(row.tag) for row in taxonomy.sidebar_rows() if not row.is_header
    )


def fallback_icon_for_category(
    sub_category: str = "",
    primary_category: str = "",
    parent_pillar: str = "",
) -> tuple[str, tuple[str, ...]]:
    """Return ``(bundled_svg_name, theme_fallbacks)`` matching Dendro's sidebar."""
    valid_tags = _sidebar_category_tags()
    for raw_tag in (sub_category, primary_category, parent_pillar):
        tag = str(raw_tag or "").strip().lower()
        if not tag:
            continue
        spec = taxonomy.category_spec(tag)
        if tag in valid_tags:
            theme_names = (
                tuple(spec.icon_names) if spec is not None else ("package-x-generic",)
            )
            return f"category-{tag}", (*theme_names, "package-x-generic")
        if spec is not None and spec.icon_names:
            return "category-all", (*spec.icon_names, "package-x-generic")
    return "category-all", ("package-x-generic",)


def fallback_icon_for_flatpak(kind: str) -> tuple[str, tuple[str, ...]]:
    """Return ``(bundled_svg_name, theme_fallbacks)`` for a Flatpak app or runtime."""
    if str(kind or "").strip().lower() == "runtime":
        return "category-pillar_libs", ("application-x-sharedlib", "package-x-generic")
    return "header-flatpak", ("application-x-flatpak", "system-software-install")


def fallback_icon_for_appimage() -> tuple[str, tuple[str, ...]]:
    """Return ``(bundled_svg_name, theme_fallbacks)`` for an AppImage bundle."""
    return "header-appimage", ("application-vnd.appimage", "application-x-executable")


# =============================================================================
# RPM / DNF & AppStream resolution
# =============================================================================


def rank_appstream_icons(
    icons: Sequence[AppStreamIcon], *, preferred_px: int = 64
) -> tuple[IconCandidate, ...]:
    """Order AppStream icons per the AppStream 1.2 specification.

    Prefers ``stock`` theme names (matching the active desktop icon theme),
    then ``cached`` icons (smallest adequate size >= ``preferred_px``, then
    largest smaller size, then unspecified/scalable), then ``local`` paths.
    """
    stock: list[IconCandidate] = []
    cached: list[AppStreamIcon] = []
    local: list[AppStreamIcon] = []
    for icon in icons:
        if icon.kind == "stock":
            stock.extend(_candidates_from_icon_ref(icon.value, allow_generic=False))
        elif icon.kind == "cached":
            if validate_local_icon_path(icon.value):
                cached.append(icon)
        elif icon.kind == "local" and validate_local_icon_path(icon.value):
            local.append(icon)

    def _size_sort_key(icon: AppStreamIcon) -> tuple[int, int]:
        eff = max(icon.width, icon.height) * max(1, icon.scale)
        is_svg = icon.value.lower().endswith((".svg", ".svgz"))
        if is_svg:
            return (0, 0)
        if eff >= preferred_px:
            return (1, eff - preferred_px)
        if eff > 0:
            return (2, preferred_px - eff)
        return (3, 0)

    ordered: list[IconCandidate] = list(stock)
    for bucket in (cached, local):
        for icon in sorted(bucket, key=_size_sort_key):
            eff = max(icon.width, icon.height) * max(1, icon.scale)
            ordered.append(
                IconCandidate("file", validate_local_icon_path(icon.value), eff)
            )
    return _dedupe_candidates(ordered)


def extract_rpm_header_icon_names(
    file_paths: Iterable[str], *, limit: int = 8
) -> tuple[str, ...]:
    """Extract safe icon theme stems declared in an RPM header's file list."""
    regular: list[str] = []
    symbolic: list[str] = []
    seen: set[str] = set()
    for raw_path in file_paths:
        if not isinstance(raw_path, str) or "\x00" in raw_path:
            continue
        match = _RPM_ICON_PATH_RE.match(raw_path.strip())
        if match is None:
            continue
        stem = validate_icon_theme_name(match.group(1))
        if not stem or stem in GENERIC_ICON_NAMES or stem in seen:
            continue
        seen.add(stem)
        if stem.endswith("-symbolic"):
            symbolic.append(stem)
        else:
            regular.append(stem)
        if len(regular) >= limit:
            break
    return tuple((regular + symbolic)[:limit])


def resolve_rpm_icon_candidates(
    package_name: str,
    *,
    repository: str = "",
    is_installed: bool = False,
    desktop_entry_ids: Sequence[str] = (),
    metainfo_files: Sequence[str] = (),
    extra_icon_names: Sequence[str] = (),
    appstream: AppStreamCatalog | None = None,
    desktop_index: SystemDesktopIndex | None = None,
    preferred_px: int = 64,
) -> tuple[IconCandidate, ...]:
    """Resolve ordered icon candidates for an installed or remote RPM package."""
    pkg = package_name.strip()
    if not pkg:
        return ()

    candidates: list[IconCandidate] = []
    deferred_generic: list[IconCandidate] = []

    def _add_ref(ref: str) -> None:
        specific = _candidates_from_icon_ref(ref, allow_generic=False)
        if specific:
            candidates.extend(specific)
        else:
            deferred_generic.extend(_candidates_from_icon_ref(ref, allow_generic=True))

    if is_installed and desktop_index is not None and desktop_entry_ids:
        desktop_icon = desktop_index.icon_for_desktop_ids(desktop_entry_ids)
        if desktop_icon:
            _add_ref(desktop_icon)

    if appstream is not None:
        if is_installed:
            components = appstream.components_for_package(
                pkg,
                metainfo_files=metainfo_files,
                desktop_ids=desktop_entry_ids,
            )
        else:
            scoped = appstream.scoped_for_remote_package(
                pkg,
                repository=repository,
                metainfo_files=metainfo_files,
                desktop_ids=desktop_entry_ids,
            )
            components = scoped.components_for_package(
                pkg,
                metainfo_files=metainfo_files,
                desktop_ids=desktop_entry_ids,
            )
        ordered_components = sorted(
            components,
            key=lambda c: _COMPONENT_TYPE_PRIORITY.get(c.component_type, 99),
        )
        all_icons: list[AppStreamIcon] = []
        launchable_ids: list[str] = []
        for comp in ordered_components:
            all_icons.extend(comp.icons)
            launchable_ids.extend(comp.launchable_desktop_ids)
        candidates.extend(rank_appstream_icons(all_icons, preferred_px=preferred_px))
        if is_installed and desktop_index is not None and launchable_ids:
            launched_icon = desktop_index.icon_for_desktop_ids(launchable_ids)
            if launched_icon:
                _add_ref(launched_icon)

    for extra_name in extra_icon_names:
        _add_ref(extra_name)

    candidates.extend(deferred_generic)
    return _dedupe_candidates(candidates)


def build_rpm_icon_request(
    pkg: Any,
    *,
    appstream: AppStreamCatalog | None = None,
    desktop_index: SystemDesktopIndex | None = None,
    preferred_px: int = 64,
) -> PackageIconRequest:
    """Build a :class:`PackageIconRequest` for a :class:`PackageInfo` record."""
    name = str(getattr(pkg, "name", "") or "").strip()
    state = getattr(pkg, "state", None)
    state_name = getattr(state, "name", "")
    is_installed = state_name not in {"AVAILABLE", "MISSING", "QUEUED_INSTALL"}
    repo = str(getattr(pkg, "repository", "") or "").strip()
    desktop_ids = tuple(getattr(pkg, "desktop_entry_ids", ()) or ())
    metainfo_files = tuple(getattr(pkg, "metainfo_files", ()) or ())
    sub_cat = str(getattr(pkg, "sub_category", "") or "")
    primary_cat = str(getattr(pkg, "primary_category", "") or "")
    pillar = str(getattr(pkg, "parent_pillar", "") or "")
    fallback_svg, theme_fallbacks = fallback_icon_for_category(
        sub_cat, primary_cat, pillar
    )
    scope_tag = "inst" if is_installed else f"avail:{repo.casefold()}"
    cat_tag = sub_cat or primary_cat or pillar or "all"
    cache_key = f"rpm:{name.casefold()}:{scope_tag}:{cat_tag}"

    candidates = resolve_rpm_icon_candidates(
        name,
        repository=repo,
        is_installed=is_installed,
        desktop_entry_ids=desktop_ids,
        metainfo_files=metainfo_files,
        appstream=appstream,
        desktop_index=desktop_index,
        preferred_px=preferred_px,
    )
    has_file_or_theme = bool(candidates)
    return PackageIconRequest(
        cache_key=cache_key,
        ecosystem="rpm",
        fallback_icon=fallback_svg,
        theme_fallbacks=theme_fallbacks,
        candidates=candidates,
        needs_deferred_lookup=has_file_or_theme,
        package_name=name,
        repository=repo,
        is_installed=is_installed,
        desktop_entry_ids=desktop_ids,
        metainfo_files=metainfo_files,
    )


def build_local_rpm_icon_request(
    info: Any,
    *,
    appstream: AppStreamCatalog | None = None,
    desktop_index: SystemDesktopIndex | None = None,
    preferred_px: int = 72,
) -> PackageIconRequest:
    """Build a :class:`PackageIconRequest` for a :class:`LocalRpmInspectionResult`."""
    name = str(getattr(info, "name", "") or "").strip()
    is_installed = bool(getattr(info, "is_already_installed", False))
    desktop_ids = tuple(getattr(info, "desktop_entry_ids", ()) or ())
    metainfo_files = tuple(getattr(info, "metainfo_files", ()) or ())
    icon_names = tuple(getattr(info, "icon_names", ()) or ())
    classification = getattr(info, "classification", None)
    sub_cat = str(getattr(classification, "sub_category", "") or "")
    primary_cat = str(getattr(classification, "primary_category", "") or "")
    pillar = str(getattr(classification, "parent_pillar", "") or "")
    fallback_svg, theme_fallbacks = fallback_icon_for_category(
        sub_cat, primary_cat, pillar
    )
    candidates = resolve_rpm_icon_candidates(
        name,
        is_installed=is_installed,
        desktop_entry_ids=desktop_ids,
        metainfo_files=metainfo_files,
        extra_icon_names=icon_names,
        appstream=appstream,
        desktop_index=desktop_index,
        preferred_px=preferred_px,
    )
    file_path = str(getattr(info, "file_path", "") or "")
    digest = hashlib.sha256(
        file_path.encode("utf-8", errors="surrogateescape")
    ).hexdigest()[:12]
    return PackageIconRequest(
        cache_key=f"local-rpm:{name.casefold()}:{digest}",
        ecosystem="rpm",
        fallback_icon=fallback_svg,
        theme_fallbacks=("application-x-rpm", *theme_fallbacks),
        candidates=candidates,
        needs_deferred_lookup=bool(candidates),
        package_name=name,
        is_installed=is_installed,
        desktop_entry_ids=desktop_ids,
        metainfo_files=metainfo_files,
        extra_icon_names=icon_names,
    )


# =============================================================================
# Direct XDG hicolor/pixmaps lookup (worker-thread fallback when QIcon misses)
# =============================================================================


def find_xdg_icon_file(
    theme_name: str,
    *,
    data_dirs: Sequence[str] | None = None,
) -> str | None:
    """Locate a local icon file in XDG ``hicolor`` or ``pixmaps`` directories."""
    name = validate_icon_theme_name(theme_name)
    if not name:
        return None
    roots: list[str] = []
    if data_dirs is not None:
        roots.extend(data_dirs)
    else:
        roots.append(str(resolve_xdg_data_home()))
        roots.extend(resolve_xdg_data_dirs())
    seen_roots: set[str] = set()
    for raw_root in roots:
        root = posixpath.normpath(raw_root)
        if not root or root in seen_roots:
            continue
        seen_roots.add(root)
        hicolor = os.path.join(root, "icons", "hicolor")
        if os.path.isdir(hicolor):
            for size_dir in _HICOLOR_SIZE_DIRS:
                apps_dir = os.path.join(hicolor, size_dir, "apps")
                for ext in _ICON_LOOKUP_EXTS:
                    candidate = os.path.join(apps_dir, f"{name}{ext}")
                    if os.path.isfile(candidate):
                        return candidate
        pixmaps = os.path.join(root, "pixmaps")
        if os.path.isdir(pixmaps):
            for ext in _ICON_LOOKUP_EXTS:
                candidate = os.path.join(pixmaps, f"{name}{ext}")
                if os.path.isfile(candidate):
                    return candidate
            exact = os.path.join(pixmaps, name)
            if validate_local_icon_path(exact) and os.path.isfile(exact):
                return exact
    return None


# =============================================================================
# Flatpak icon resolution (cached os.scandir index — zero network, zero CLI)
# =============================================================================


class FlatpakIconIndex:
    """Thread-safe TTL cache mapping Flatpak AppStream icon filenames to paths."""

    def __init__(self, *, ttl_seconds: float = _FLATPAK_INDEX_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._appstream_cache: dict[
            tuple[str, str, str], tuple[float, dict[str, str]]
        ] = {}

    def reset(self) -> None:
        with self._lock:
            self._appstream_cache.clear()

    def lookup_appstream_icon(
        self, flatpak_root: str, origin: str, arch: str, application_id: str
    ) -> str | None:
        """Return the highest-priority cached Flatpak AppStream icon path, if any."""
        if not (
            _is_safe_segment(origin)
            and _is_safe_segment(arch)
            and _is_safe_segment(application_id)
        ):
            return None
        key = (flatpak_root, origin, arch)
        now = time.monotonic()
        with self._lock:
            cached = self._appstream_cache.get(key)
            if cached is not None and (now - cached[0]) < self._ttl:
                mapping = cached[1]
            else:
                mapping = None
        if mapping is None:
            mapping = self._scan_appstream_icons(flatpak_root, origin, arch)
            with self._lock:
                self._appstream_cache[key] = (now, mapping)

        for stem in (application_id, f"{application_id}.desktop"):
            hit = mapping.get(stem)
            if hit is not None:
                return hit
        return None

    @staticmethod
    def _scan_appstream_icons(
        flatpak_root: str, origin: str, arch: str
    ) -> dict[str, str]:
        icons_base = os.path.join(
            flatpak_root, "appstream", origin, arch, "active", "icons"
        )
        if not os.path.isdir(icons_base):
            return {}
        search_dirs = [
            *(
                os.path.join(icons_base, size_dir)
                for size_dir in _FLATPAK_APPSTREAM_SIZE_DIRS
            ),
            *(
                os.path.join(icons_base, "flatpak", size_dir)
                for size_dir in _FLATPAK_APPSTREAM_SIZE_DIRS
            ),
            icons_base,
        ]
        ext_rank = {ext: idx for idx, ext in enumerate(_ICON_LOOKUP_EXTS)}
        best: dict[str, tuple[int, int, str]] = {}
        for dir_rank, directory in enumerate(search_dirs):
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        name = entry.name
                        stem, ext = posixpath.splitext(name)
                        rank = ext_rank.get(ext.lower())
                        if rank is None or not stem:
                            continue
                        prev = best.get(stem)
                        score = (dir_rank, rank)
                        if prev is None or score < (prev[0], prev[1]):
                            best[stem] = (dir_rank, rank, entry.path)
            except OSError:
                continue
        return {stem: path for stem, (_dr, _er, path) in best.items()}


_DEFAULT_FLATPAK_ICON_INDEX = FlatpakIconIndex()


def reset_flatpak_icon_index() -> None:
    """Clear the cached Flatpak AppStream icon directory index."""
    _DEFAULT_FLATPAK_ICON_INDEX.reset()


def flatpak_installation_roots(installation: str = "") -> tuple[str, ...]:
    """Return candidate local Flatpak installation directories in priority order."""
    if is_running_in_flatpak():
        return ()
    user_root = str(resolve_xdg_data_home() / "flatpak")
    system_root = "/var/lib/flatpak"
    cleaned = installation.strip().lower()
    if cleaned == "user":
        return (user_root, system_root)
    if cleaned == "system":
        return (system_root, user_root)
    return (user_root, system_root)


def resolve_flatpak_icon_candidates(
    application_id: str,
    *,
    kind: str = "app",
    installation: str = "",
    origin: str = "",
    arch: str = "",
    branch: str = "",
    roots: Sequence[str] | None = None,
    index: FlatpakIconIndex | None = None,
    include_exported_lookup: bool = True,
) -> tuple[IconCandidate, ...]:
    """Resolve ordered local icon candidates for a Flatpak app (off-thread safe)."""
    if str(kind or "").strip().lower() == "runtime":
        return ()
    app_id = validate_icon_theme_name(application_id)
    if not app_id:
        return ()

    candidates: list[IconCandidate] = [IconCandidate("theme", app_id)]
    effective_roots = (
        tuple(roots) if roots is not None else flatpak_installation_roots(installation)
    )
    effective_arch = arch.strip() or platform.machine()
    icon_index = _DEFAULT_FLATPAK_ICON_INDEX if index is None else index

    if include_exported_lookup:
        for root in effective_roots:
            if not root or not os.path.isdir(root):
                continue
            export_share = os.path.join(root, "exports", "share")
            hit = find_xdg_icon_file(app_id, data_dirs=(export_share,))
            if hit:
                candidates.append(IconCandidate("file", hit))
                break
            if _is_safe_segment(effective_arch) and _is_safe_segment(branch):
                active_share = os.path.join(
                    root,
                    "app",
                    app_id,
                    effective_arch,
                    branch,
                    "active",
                    "export",
                    "share",
                )
                hit = find_xdg_icon_file(app_id, data_dirs=(active_share,))
                if hit:
                    candidates.append(IconCandidate("file", hit))
                    break
            desktop_path = Path(export_share) / "applications" / f"{app_id}.desktop"
            if desktop_path.is_file():
                info = read_desktop_entry_file(desktop_path)
                if info is not None and info.icon:
                    candidates.extend(
                        _candidates_from_icon_ref(info.icon, allow_generic=False)
                    )

    if origin and _is_safe_segment(origin) and _is_safe_segment(effective_arch):
        for root in effective_roots:
            hit = icon_index.lookup_appstream_icon(root, origin, effective_arch, app_id)
            if hit:
                candidates.append(IconCandidate("file", hit))
                break

    return _dedupe_candidates(candidates)


def build_flatpak_icon_request(entry: Any) -> PackageIconRequest:
    """Build a :class:`PackageIconRequest` for an installed :class:`FlatpakEntry`."""
    kind = str(getattr(entry, "kind", "app") or "app")
    app_id = str(getattr(entry, "application_id", "") or "").strip()
    installation = str(getattr(entry, "installation", "") or "").strip()
    origin = str(getattr(entry, "origin", "") or "").strip()
    arch = str(getattr(entry, "arch", "") or "").strip()
    branch = str(getattr(entry, "branch", "") or "").strip()
    fallback_svg, theme_fallbacks = fallback_icon_for_flatpak(kind)
    is_app = kind.strip().lower() != "runtime" and bool(
        validate_icon_theme_name(app_id)
    )
    return PackageIconRequest(
        cache_key=f"flatpak:{kind}:{app_id}:{installation}:{origin}:{arch}:{branch}",
        ecosystem="flatpak",
        fallback_icon=fallback_svg,
        theme_fallbacks=theme_fallbacks,
        candidates=(IconCandidate("theme", app_id),) if is_app else (),
        needs_deferred_lookup=is_app,
        application_id=app_id,
        flatpak_kind=kind,
        installation=installation,
        origin=origin,
        arch=arch,
        branch=branch,
    )


def build_flatpak_remote_app_icon_request(
    app: Any, *, scope: str = ""
) -> PackageIconRequest:
    """Build a :class:`PackageIconRequest` for a :class:`FlatpakRemoteApp`."""
    app_id = str(getattr(app, "application_id", "") or "").strip()
    origin = str(getattr(app, "origin", "") or "").strip()
    arch = str(getattr(app, "arch", "") or "").strip()
    branch = str(getattr(app, "branch", "") or "").strip()
    fallback_svg, theme_fallbacks = fallback_icon_for_flatpak("app")
    valid = bool(validate_icon_theme_name(app_id))
    return PackageIconRequest(
        cache_key=f"flatpak-remote:{app_id}:{scope}:{origin}:{arch}:{branch}",
        ecosystem="flatpak",
        fallback_icon=fallback_svg,
        theme_fallbacks=theme_fallbacks,
        candidates=(IconCandidate("theme", app_id),) if valid else (),
        needs_deferred_lookup=valid,
        application_id=app_id,
        flatpak_kind="app",
        installation=scope,
        origin=origin,
        arch=arch,
        branch=branch,
    )


# =============================================================================
# AppImage non-executing icon extraction (SquashFS via unsquashfs + disk cache)
# =============================================================================


@dataclass(frozen=True, slots=True)
class SquashFsListEntry:
    """Parsed metadata line from ``unsquashfs -lls``."""

    entry_type: str  # "-", "l", "d", etc.
    size: int
    path: str
    link_target: str = ""


def parse_unsquashfs_lls_line(line: str) -> SquashFsListEntry | None:
    """Parse one output line of ``unsquashfs -d "" -lls``."""
    stripped = line.rstrip("\r\n")
    match = _LLS_LINE_RE.match(stripped)
    if match is None:
        return None
    mode, raw_size, raw_rest = match.groups()
    entry_type = mode[0]
    size = int(raw_size) if raw_size.isdigit() else 0
    if entry_type == "l" and " -> " in raw_rest:
        raw_path, link_target = raw_rest.rsplit(" -> ", 1)
    else:
        raw_path, link_target = raw_rest, ""
    rel_path = raw_path.strip()
    if rel_path.startswith("squashfs-root/"):
        rel_path = rel_path[len("squashfs-root/") :]
    elif rel_path == "squashfs-root":
        rel_path = ""
    rel_path = rel_path.lstrip("/")
    return SquashFsListEntry(
        entry_type=entry_type,
        size=size,
        path=rel_path,
        link_target=link_target,
    )


def resolve_squashfs_virtual_link(current_path: str, target: str) -> tuple[str, ...]:
    """Resolve a symlink target strictly inside a virtual AppDir root.

    Returns ordered candidate relative paths within the SquashFS archive (never
    host filesystem paths).  Relative paths that traverse above the AppDir root
    via ``..`` are rejected and return ``()``.  Absolute paths emitted by broken
    build-host packers are mapped to archive-relative candidates (and, if that
    looks like an image filename, its root basename).
    """
    if not target or _has_unsafe_chars(target) or "\\" in target:
        return ()
    cleaned = target.strip()
    if not cleaned:
        return ()

    candidates: list[str] = []
    if cleaned.startswith("/"):
        stripped = cleaned.lstrip("/")
        if stripped:
            parts = _resolve_relative_segments(stripped.split("/"))
            if parts:
                rel = "/".join(parts)
                candidates.append(rel)
                base = parts[-1]
                ext = posixpath.splitext(base)[1].lower()
                if len(parts) > 1 and ext in _ALLOWED_ICON_EXTENSIONS and base != rel:
                    candidates.append(base)
        return tuple(candidates)

    parent = posixpath.dirname(current_path.lstrip("/"))
    combined = [seg for seg in (*parent.split("/"), *cleaned.split("/")) if seg]
    parts = _resolve_relative_segments(combined)
    if not parts:
        return ()
    return ("/".join(parts),)


def _resolve_relative_segments(segments: Sequence[str]) -> list[str] | None:
    """Resolve ``.`` and ``..`` segments, returning ``None`` on root escape."""
    stack: list[str] = []
    for seg in segments:
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not stack:
                return None
            stack.pop()
            continue
        stack.append(seg)
    return stack


def _run_bounded_command(
    argv: Sequence[str],
    max_bytes: int,
    timeout: float,
    *,
    cancel_event: threading.Event | None = None,
) -> tuple[int, bytes] | None:
    """Run ``argv`` with a bounded stdout cap, deadline, and cooperative cancel.

    Returns ``(returncode, stdout_bytes)``, or ``None`` on timeout, cancellation,
    output overflow, or spawn failure.  The child process is always terminated
    and reaped before returning.
    """
    if cancel_event is not None and cancel_event.is_set():
        return None
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=get_clean_env(),
            close_fds=True,
        )
    except OSError:
        return None

    stdout = proc.stdout
    if stdout is None:
        with contextlib.suppress(OSError):
            proc.kill()
            proc.wait(timeout=1.0)
        return None

    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + max(0.1, timeout)
    aborted = False
    selector = selectors.DefaultSelector()
    try:
        selector.register(stdout, selectors.EVENT_READ)
        fd = stdout.fileno()
        while True:
            if cancel_event is not None and cancel_event.is_set():
                aborted = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                aborted = True
                break
            events = selector.select(timeout=min(0.05, remaining))
            if not events:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                aborted = True
                break
            chunks.append(chunk)
    except (OSError, ValueError):
        aborted = True
    finally:
        with contextlib.suppress(OSError, ValueError, KeyError):
            selector.unregister(stdout)
        with contextlib.suppress(OSError):
            selector.close()
        with contextlib.suppress(OSError):
            stdout.close()
        if aborted:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                proc.wait(timeout=1.0)
        else:
            wait_left = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=wait_left)
            except subprocess.TimeoutExpired:
                aborted = True
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    proc.wait(timeout=1.0)

    if aborted or proc.returncode is None:
        return None
    return proc.returncode, b"".join(chunks)


def _appimage_cache_dir() -> Path:
    return Path(_xdg_cache_home()) / "dendro" / "package-icons" / "appimage"


def _prune_appimage_cache(
    cache_dir: Path, *, max_files: int = _MAX_APPIMAGE_CACHE_FILES
) -> None:
    try:
        entries = list(os.scandir(cache_dir))
    except OSError:
        return
    if len(entries) <= max_files:
        return
    stamped: list[tuple[int, str]] = []
    for entry in entries:
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            stamped.append((st.st_mtime_ns, entry.path))
    stamped.sort()
    excess = len(stamped) - max_files
    for _mtime, path in stamped[:excess]:
        with contextlib.suppress(OSError):
            os.unlink(path)


def _write_cache_file_atomic(target: Path, data: bytes) -> bool:
    tmp_path: str | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_path = tempfile.mkstemp(prefix=".icon-", dir=str(target.parent))
        try:
            os.chmod(fd, 0o600)
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        tmp_path = None
        return True
    except OSError:
        return False
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def _lookup_appimage_cache(cache_dir: Path, prefix: str) -> tuple[bool, str | None]:
    """Return ``(hit, path_or_none)`` where ``(True, None)`` is a negative hit."""
    if not cache_dir.is_dir():
        return False, None
    for ext in _SAFE_EXTRACTED_EXTENSIONS.values():
        candidate = cache_dir / f"{prefix}{ext}"
        if candidate.is_file():
            return True, str(candidate)
    if (cache_dir / f"{prefix}.none").is_file():
        return True, None
    return False, None


def _resolve_squashfs_icon_member(
    unsquashfs: str,
    abs_path: str,
    offset: int,
    app_name: str,
    run_cmd: CommandRunner,
) -> tuple[str | None, bool]:
    """Locate a regular icon file inside a SquashFS AppImage without extracting.

    Returns ``(member_path, definitive_miss)`` where ``definitive_miss`` is
    True only when ``unsquashfs`` succeeded and no usable icon exists.
    """

    def _stat_member(member: str) -> tuple[int, list[SquashFsListEntry]] | None:
        result = run_cmd(
            (
                unsquashfs,
                "-o",
                str(offset),
                "-d",
                "",
                "-lls",
                "-no-wildcards",
                abs_path,
                member,
            ),
            _MAX_UNSQUASHFS_LIST_BYTES,
            _UNSQUASHFS_TIMEOUT_SECONDS,
        )
        if result is None:
            return None
        rc, out = result
        parsed = [
            entry
            for line in out.decode("utf-8", errors="replace").splitlines()
            if (entry := parse_unsquashfs_lls_line(line)) is not None and entry.path
        ]
        return rc, parsed

    def _follow(
        start: str, hops_left: int, visited: set[str]
    ) -> tuple[str | None, bool]:
        if start in visited or hops_left < 0:
            return None, True
        visited.add(start)
        listed = _stat_member(start)
        if listed is None:
            return None, False
        rc, entries = listed
        if rc != 0:
            return None, False
        match = next((e for e in entries if e.path == start), None)
        if match is None:
            return None, True
        if match.entry_type == "-":
            if 0 < match.size <= MAX_APPIMAGE_ICON_BYTES:
                return match.path, False
            return None, True
        if match.entry_type == "l":
            targets = resolve_squashfs_virtual_link(match.path, match.link_target)
            if not targets:
                return None, True
            for nxt in targets:
                found, _miss = _follow(nxt, hops_left - 1, visited)
                if found is not None:
                    return found, False
            return None, True
        return None, True

    # 1. Prefer standard AppDir .DirIcon.
    found, _miss = _follow(".DirIcon", _MAX_SYMLINK_HOPS, set())
    if found is not None:
        return found, False

    # 2. Fall back to top-level image files in AppDir root.
    top_result = run_cmd(
        (
            unsquashfs,
            "-o",
            str(offset),
            "-d",
            "",
            "-lls",
            "-max-depth",
            "1",
            abs_path,
        ),
        _MAX_UNSQUASHFS_LIST_BYTES,
        _UNSQUASHFS_TIMEOUT_SECONDS,
    )
    if top_result is None or top_result[0] != 0:
        return None, False
    preferred_stem = re.sub(r"[^a-z0-9]+", "", app_name.lower())
    top_images: list[SquashFsListEntry] = []
    for line in top_result[1].decode("utf-8", errors="replace").splitlines():
        entry = parse_unsquashfs_lls_line(line)
        if entry is None or not entry.path or "/" in entry.path:
            continue
        if entry.path == ".DirIcon":
            continue
        ext = posixpath.splitext(entry.path)[1].lower()
        if ext in {".png", ".svg", ".webp", ".xpm"} and entry.entry_type in {"-", "l"}:
            top_images.append(entry)
    top_images.sort(
        key=lambda e: (
            0
            if preferred_stem
            and re.sub(r"[^a-z0-9]+", "", posixpath.splitext(e.path)[0].lower())
            == preferred_stem
            else 1,
            0 if e.path.lower().endswith(".svg") else 1,
            e.path.lower(),
        )
    )
    for entry in top_images[:6]:
        if entry.entry_type == "-" and 0 < entry.size <= MAX_APPIMAGE_ICON_BYTES:
            return entry.path, False
        if entry.entry_type == "l":
            for nxt in resolve_squashfs_virtual_link(entry.path, entry.link_target):
                resolved, _m = _follow(nxt, _MAX_SYMLINK_HOPS - 1, {entry.path})
                if resolved is not None:
                    return resolved, False
    return None, True


def extract_appimage_icon(
    file_path: str,
    *,
    payload_fs: str = "",
    payload_offset: int = 0,
    app_name: str = "",
    cache_dir: Path | None = None,
    unsquashfs_path: str | None = None,
    runner: CommandRunner | None = None,
    cancel_event: threading.Event | None = None,
) -> str | None:
    """Safely extract and cache a Type-2 SquashFS AppImage icon without running it.

    Returns the path to the cached validated icon file, or ``None`` when no icon
    could be extracted (or ``unsquashfs`` is unavailable).
    """
    if not file_path or _has_unsafe_chars(file_path):
        return None
    if cancel_event is not None and cancel_event.is_set():
        return None
    try:
        abs_path = str(Path(file_path).resolve())
        st = os.stat(abs_path)
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
        return None

    target_cache_dir = cache_dir if cache_dir is not None else _appimage_cache_dir()
    digest = hashlib.sha256(
        abs_path.encode("utf-8", errors="surrogateescape")
    ).hexdigest()[:32]
    prefix = f"{digest}.{st.st_mtime_ns}.{st.st_size}"

    hit, cached_path = _lookup_appimage_cache(target_cache_dir, prefix)
    if hit:
        return cached_path

    eff_fs = payload_fs
    eff_offset = payload_offset
    if not eff_fs or (eff_fs == "SquashFS" and eff_offset <= 0):
        meta = inspect_appimage_elf(Path(abs_path))
        eff_fs = meta.payload_fs
        eff_offset = meta.payload_offset
    if eff_fs != "SquashFS" or eff_offset <= 0 or eff_offset >= st.st_size:
        return None

    tool = (
        unsquashfs_path if unsquashfs_path is not None else shutil.which("unsquashfs")
    )
    if not tool:
        return None

    def _default_run(
        argv: Sequence[str], max_bytes: int, timeout: float
    ) -> tuple[int, bytes] | None:
        return _run_bounded_command(argv, max_bytes, timeout, cancel_event=cancel_event)

    run_cmd = runner if runner is not None else _default_run
    member, definitive_miss = _resolve_squashfs_icon_member(
        tool, abs_path, eff_offset, app_name, run_cmd
    )
    if member is None:
        if definitive_miss and not (cancel_event and cancel_event.is_set()):
            _write_cache_file_atomic(target_cache_dir / f"{prefix}.none", b"")
            _prune_appimage_cache(target_cache_dir)
        return None

    cat_result = run_cmd(
        (tool, "-o", str(eff_offset), "-cat", "-no-wildcards", "-q", abs_path, member),
        MAX_APPIMAGE_ICON_BYTES,
        _UNSQUASHFS_TIMEOUT_SECONDS,
    )
    if cat_result is None or cat_result[0] != 0:
        return None
    raw_bytes = cat_result[1]
    fmt = sniff_icon_format(raw_bytes)
    ext = _SAFE_EXTRACTED_EXTENSIONS.get(fmt or "")
    if ext is None:
        _write_cache_file_atomic(target_cache_dir / f"{prefix}.none", b"")
        _prune_appimage_cache(target_cache_dir)
        return None

    # Verify the AppImage did not change while extracting.
    try:
        st_after = os.stat(abs_path)
    except OSError:
        return None
    if (st_after.st_mtime_ns, st_after.st_size) != (st.st_mtime_ns, st.st_size):
        return None

    dest = target_cache_dir / f"{prefix}{ext}"
    if not _write_cache_file_atomic(dest, raw_bytes):
        return None
    _prune_appimage_cache(target_cache_dir)
    return str(dest)


def resolve_appimage_icon_candidates(
    file_path: str,
    *,
    icon_ref: str = "",
    payload_fs: str = "",
    payload_offset: int = 0,
    app_name: str = "",
    cache_dir: Path | None = None,
    unsquashfs_path: str | None = None,
    runner: CommandRunner | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[IconCandidate, ...]:
    """Resolve ordered local icon candidates for an AppImage (off-thread safe)."""
    candidates: list[IconCandidate] = []
    if icon_ref:
        candidates.extend(_candidates_from_icon_ref(icon_ref, allow_generic=False))
    extracted = extract_appimage_icon(
        file_path,
        payload_fs=payload_fs,
        payload_offset=payload_offset,
        app_name=app_name,
        cache_dir=cache_dir,
        unsquashfs_path=unsquashfs_path,
        runner=runner,
        cancel_event=cancel_event,
    )
    if extracted:
        candidates.append(IconCandidate("file", extracted))
    if icon_ref:
        candidates.extend(_candidates_from_icon_ref(icon_ref, allow_generic=True))
    return _dedupe_candidates(candidates)


def build_appimage_icon_request(entry: Any) -> PackageIconRequest:
    """Build a :class:`PackageIconRequest` for an :class:`AppImageEntry`."""
    file_path = str(getattr(entry, "file_path", "") or "").strip()
    icon_ref = str(getattr(entry, "icon_ref", "") or "").strip()
    payload_fs = str(getattr(entry, "payload_fs", "") or "").strip()
    payload_offset = int(getattr(entry, "payload_offset", 0) or 0)
    app_name = str(getattr(entry, "name", "") or "").strip()
    fallback_svg, theme_fallbacks = fallback_icon_for_appimage()
    immediate = (
        _candidates_from_icon_ref(icon_ref, allow_generic=False) if icon_ref else ()
    )
    needs_deferred = bool(file_path) and (
        bool(immediate) or payload_fs == "SquashFS" or bool(icon_ref)
    )
    size_bytes = int(getattr(entry, "size_bytes", 0) or 0)
    return PackageIconRequest(
        cache_key=f"appimage:{file_path}:{size_bytes}:{icon_ref}",
        ecosystem="appimage",
        fallback_icon=fallback_svg,
        theme_fallbacks=theme_fallbacks,
        candidates=immediate,
        needs_deferred_lookup=needs_deferred,
        file_path=file_path,
        payload_fs=payload_fs,
        payload_offset=payload_offset,
        icon_ref=icon_ref,
        app_name=app_name,
    )


def resolve_deferred_icon_candidates(
    request: PackageIconRequest,
    *,
    preferred_px: int = 64,
    cancel_event: threading.Event | None = None,
) -> tuple[IconCandidate, ...]:
    """Run off-thread candidate discovery for ``request`` (never touches Qt)."""
    if cancel_event is not None and cancel_event.is_set():
        return ()
    if request.ecosystem == "flatpak":
        include_exported = not request.cache_key.startswith("flatpak-remote:")
        return resolve_flatpak_icon_candidates(
            request.application_id,
            kind=request.flatpak_kind,
            installation=request.installation,
            origin=request.origin,
            arch=request.arch,
            branch=request.branch,
            include_exported_lookup=include_exported,
        )
    if request.ecosystem == "appimage":
        return resolve_appimage_icon_candidates(
            request.file_path,
            icon_ref=request.icon_ref,
            payload_fs=request.payload_fs,
            payload_offset=request.payload_offset,
            app_name=request.app_name,
            cancel_event=cancel_event,
        )
    # RPM/DNF: candidates were built from peeked catalogs; re-use them directly,
    # and if empty only consult already-loaded instances to avoid surprise scans.
    if request.candidates:
        return request.candidates
    return resolve_rpm_icon_candidates(
        request.package_name,
        repository=request.repository,
        is_installed=request.is_installed,
        desktop_entry_ids=request.desktop_entry_ids,
        metainfo_files=request.metainfo_files,
        extra_icon_names=request.extra_icon_names,
        appstream=AppStreamCatalog.peek_instance(),
        desktop_index=SystemDesktopIndex.peek_instance(),
        preferred_px=preferred_px,
    )


__all__ = (
    "GENERIC_ICON_NAMES",
    "MAX_APPIMAGE_ICON_BYTES",
    "MAX_ICON_FILE_BYTES",
    "FlatpakIconIndex",
    "IconCandidate",
    "PackageIconRequest",
    "SquashFsListEntry",
    "build_appimage_icon_request",
    "build_flatpak_icon_request",
    "build_flatpak_remote_app_icon_request",
    "build_local_rpm_icon_request",
    "build_rpm_icon_request",
    "extract_appimage_icon",
    "extract_rpm_header_icon_names",
    "fallback_icon_for_appimage",
    "fallback_icon_for_category",
    "fallback_icon_for_flatpak",
    "find_xdg_icon_file",
    "flatpak_installation_roots",
    "is_safe_svg_bytes",
    "parse_unsquashfs_lls_line",
    "rank_appstream_icons",
    "read_bounded_icon_file",
    "reset_flatpak_icon_index",
    "resolve_appimage_icon_candidates",
    "resolve_deferred_icon_candidates",
    "resolve_flatpak_icon_candidates",
    "resolve_rpm_icon_candidates",
    "resolve_squashfs_virtual_link",
    "sniff_icon_format",
    "validate_icon_theme_name",
    "validate_local_icon_path",
)
