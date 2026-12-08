# dendro/core/appimage_inventory.py
"""User-space AppImage discovery, directory preferences, and background inventory worker.

Scans only user-owned or configured AppImage directories (defaulting to
``~/Applications`` and ``~/.local/bin``) and never inspects or modifies RPM/DNF5
system state.
"""

from __future__ import annotations

import os
import shutil
import threading
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from dendro.core.appimage_elf import (
    AppImageUpdateSpec,
    AppManagerRecord,
    DesktopIntegrationInfo,
    infer_name_version_arch,
    inspect_appimage_elf,
    parse_update_info,
    read_app_manager_installations,
    sanitize_metadata_text,
    scan_user_desktop_entries,
)

APPIMAGE_SCAN_DIRS_PREFERENCE: Final[str] = "appimage/scan_dirs"
_MAX_SCAN_DEPTH: Final[int] = 2
_MAX_DISCOVERED_ENTRIES: Final[int] = 500
_SKIP_DIR_NAMES: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".Trash",
        ".Trash-1000",
        "__pycache__",
        "node_modules",
        ".cache",
    }
)
_SYSTEM_PREFIXES: Final[tuple[str, ...]] = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var",
)


@dataclass(frozen=True, slots=True)
class ExternalAppImageTools:
    """Paths to optional external user-space AppImage companion utilities."""

    app_manager_path: str = ""
    appman_path: str = ""
    appimageupdatetool_path: str = ""

    @property
    def summary_lines(self) -> tuple[str, ...]:
        """Human-readable status descriptions for each optional tool."""
        return (
            f"AppManager (kem-a): {self.app_manager_path or 'Not installed'}",
            f"AppMan (ivan-hc user mode): {self.appman_path or 'Not installed'}",
            f"appimageupdatetool (zsync delta): {self.appimageupdatetool_path or 'Not installed'}",
        )


@dataclass(frozen=True, slots=True)
class AppImageEntry:
    """One discovered AppImage binary and its enriched user-space metadata."""

    name: str
    file_path: str
    directory: str
    version: str
    arch: str
    appimage_type: str
    payload_fs: str
    size_bytes: int
    executable: bool
    signed_elf: bool
    manager_source: str
    desktop_entry_path: str
    update_spec: AppImageUpdateSpec | None
    raw_update_info: str
    update_status: str = "unchecked"
    available_version: str = ""
    update_detail: str = ""

    def with_update_state(
        self,
        *,
        status: str,
        available_version: str = "",
        detail: str = "",
    ) -> AppImageEntry:
        """Return a copy with updated remote-check status."""
        return replace(
            self,
            update_status=status,
            available_version=available_version,
            update_detail=detail,
        )


@dataclass(frozen=True, slots=True)
class AppImageInventory:
    """Snapshot returned by an AppImage user-space inventory scan."""

    entries: tuple[AppImageEntry, ...]
    scan_dirs: tuple[str, ...]
    tools: ExternalAppImageTools
    warnings: tuple[str, ...] = ()


def default_scan_directories() -> tuple[str, ...]:
    """Return Dendro's default user-space AppImage directories."""
    home = Path.home()
    return (
        str(home / "Applications"),
        str(home / ".local" / "bin"),
    )


def _is_blocked_system_dir(path_str: str) -> bool:
    if path_str == "/":
        return True
    return any(
        path_str == prefix or path_str.startswith(f"{prefix}/")
        for prefix in _SYSTEM_PREFIXES
    )


def normalize_scan_directories(directories: Iterable[str]) -> tuple[str, ...]:
    """Validate, expand, and deduplicate user-space scan directory paths."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in directories:
        cleaned = str(raw).strip()
        if not cleaned or "\x00" in cleaned:
            continue
        expanded = os.path.expanduser(cleaned)
        try:
            resolved = str(Path(expanded).resolve())
        except OSError:
            resolved = os.path.abspath(expanded)
        if _is_blocked_system_dir(resolved):
            continue
        if resolved not in seen:
            seen.add(resolved)
            normalized.append(resolved)
    return tuple(normalized)


def load_scan_directories() -> tuple[str, ...]:
    """Load persisted AppImage scan directories from ``QSettings`` or defaults."""
    from dendro.core.settings import get_app_settings

    settings = get_app_settings()
    raw = settings.value(APPIMAGE_SCAN_DIRS_PREFERENCE, None)
    if isinstance(raw, list | tuple):
        cleaned = normalize_scan_directories(str(item) for item in raw)
        if cleaned:
            return cleaned
    elif isinstance(raw, str) and raw.strip():
        parts = [part for part in raw.splitlines() if part.strip()]
        cleaned = normalize_scan_directories(parts)
        if cleaned:
            return cleaned
    return default_scan_directories()


def save_scan_directories(directories: Iterable[str]) -> tuple[str, ...]:
    """Persist validated user-space AppImage scan directories to ``QSettings``."""
    from dendro.core.settings import get_app_settings

    normalized = normalize_scan_directories(directories)
    if not normalized:
        normalized = default_scan_directories()
    settings = get_app_settings()
    settings.setValue(APPIMAGE_SCAN_DIRS_PREFERENCE, list(normalized))
    settings.sync()
    return normalized


def _resolve_user_tool(names: tuple[str, ...]) -> str:
    local_bin = Path.home() / ".local" / "bin"
    for name in names:
        local_candidate = local_bin / name
        if local_candidate.is_file() and os.access(local_candidate, os.X_OK):
            return str(local_candidate)
        found = shutil.which(name)
        if found:
            return found
    return ""


def discover_external_tools() -> ExternalAppImageTools:
    """Detect optional user-space AppImage companions (never system-root ``am``)."""
    return ExternalAppImageTools(
        app_manager_path=_resolve_user_tool(("app-manager",)),
        appman_path=_resolve_user_tool(("appman",)),
        appimageupdatetool_path=_resolve_user_tool(
            ("appimageupdatetool", "appimageupdate")
        ),
    )


def _is_candidate_filename(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.endswith(".appimage"):
        return True
    # AppImageSpec notes the extension is optional; inside ~/Applications
    # (including AppManager's .installed/<app>/), inspect extensionless ELF files.
    return "." not in path.name and not name_lower.startswith(".")


def _detect_appman_marker(file_path: Path) -> bool:
    parent = file_path.parent
    if (parent / "AM-updater").exists() or (parent / "remove").exists():
        return True
    am_dir = Path.home() / ".local" / "share" / "AM"
    return bool(am_dir.is_dir() and str(file_path).startswith(str(am_dir)))


def _match_desktop_entry(
    file_path: Path,
    desktop_index: dict[str, DesktopIntegrationInfo],
) -> DesktopIntegrationInfo | None:
    direct = desktop_index.get(str(file_path))
    if direct is not None:
        return direct
    try:
        return desktop_index.get(str(file_path.resolve()))
    except OSError:
        return None


def _match_app_manager_record(
    file_path: Path,
    records: dict[str, AppManagerRecord],
) -> AppManagerRecord | None:
    direct = records.get(str(file_path))
    if direct is not None:
        return direct
    try:
        return records.get(str(file_path.resolve()))
    except OSError:
        return None


def _iter_scan_files(
    root: Path,
    *,
    max_depth: int = _MAX_SCAN_DEPTH,
    cancel_event: threading.Event | None = None,
) -> list[Path]:
    discovered: list[Path] = []
    if not root.is_dir():
        return discovered

    queue: list[tuple[Path, int]] = [(root, 0)]
    while queue:
        if cancel_event is not None and cancel_event.is_set():
            break
        current, depth = queue.pop(0)
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda entry: entry.name.casefold())
        except OSError:
            continue

        for dirent in entries:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                if dirent.is_dir(follow_symlinks=False):
                    if depth < max_depth and (dirent.name not in _SKIP_DIR_NAMES):
                        queue.append((Path(dirent.path), depth + 1))
                    continue
                if dirent.is_file(follow_symlinks=True):
                    candidate = Path(dirent.path)
                    if _is_candidate_filename(candidate):
                        discovered.append(candidate)
            except OSError:
                continue
    return discovered


def scan_appimage_inventory(
    scan_dirs: Iterable[str] | None = None,
    *,
    desktop_dir: Path | None = None,
    app_manager_registry: Path | None = None,
    cancel_event: threading.Event | None = None,
) -> AppImageInventory:
    """Scan configured user-space directories and inspect all discovered AppImages."""
    effective_dirs = (
        normalize_scan_directories(scan_dirs)
        if scan_dirs is not None
        else load_scan_directories()
    )
    if not effective_dirs:
        effective_dirs = default_scan_directories()

    desktop_index = scan_user_desktop_entries(desktop_dir)
    app_manager_records = read_app_manager_installations(app_manager_registry)
    tools = discover_external_tools()

    seen_inodes: set[tuple[int, int]] = set()
    entries: list[AppImageEntry] = []
    warnings: list[str] = []

    for dir_str in effective_dirs:
        if cancel_event is not None and cancel_event.is_set():
            break
        dir_path = Path(dir_str)
        if not dir_path.exists():
            continue
        if not dir_path.is_dir():
            warnings.append(f"Configured path is not a directory: {dir_str}")
            continue

        for candidate in _iter_scan_files(dir_path, cancel_event=cancel_event):
            if cancel_event is not None and cancel_event.is_set():
                break
            if len(entries) >= _MAX_DISCOVERED_ENTRIES:
                warnings.append(
                    f"Stopped after {_MAX_DISCOVERED_ENTRIES} AppImage entries."
                )
                break
            try:
                st = candidate.stat()
            except OSError:
                continue
            inode_key = (st.st_dev, st.st_ino)
            if inode_key in seen_inodes:
                continue

            elf_meta = inspect_appimage_elf(candidate)
            is_ext_appimage = candidate.name.lower().endswith(".appimage")
            if not elf_meta.is_appimage and not (is_ext_appimage and elf_meta.is_elf):
                continue

            seen_inodes.add(inode_key)
            inferred_name, inferred_ver, inferred_arch = infer_name_version_arch(
                candidate.name
            )
            desktop_info = _match_desktop_entry(candidate, desktop_index)
            am_record = _match_app_manager_record(candidate, app_manager_records)

            if am_record is not None:
                manager_source = "AppManager"
            elif _detect_appman_marker(candidate):
                manager_source = "AppMan"
            else:
                manager_source = "Standalone"

            display_name = (
                (desktop_info.name if desktop_info and desktop_info.name else "")
                or (am_record.name if am_record and am_record.name else "")
                or inferred_name
            )
            display_version = (
                (desktop_info.version if desktop_info and desktop_info.version else "")
                or (am_record.version if am_record and am_record.version else "")
                or inferred_ver
                or "—"
            )
            display_arch = elf_meta.arch or inferred_arch or "—"

            update_spec = elf_meta.update_spec
            raw_update_info = elf_meta.raw_update_info
            if update_spec is None and am_record is not None and am_record.update_url:
                fallback_raw = (
                    am_record.update_url
                    if "|" in am_record.update_url
                    else f"zsync|{am_record.update_url}"
                )
                parsed_am_spec = parse_update_info(fallback_raw)
                if parsed_am_spec is not None:
                    update_spec = parsed_am_spec
                    raw_update_info = parsed_am_spec.raw_info

            entries.append(
                AppImageEntry(
                    name=sanitize_metadata_text(display_name, max_length=120),
                    file_path=str(candidate),
                    directory=str(candidate.parent),
                    version=sanitize_metadata_text(display_version, max_length=48),
                    arch=display_arch,
                    appimage_type=elf_meta.appimage_type,
                    payload_fs=elf_meta.payload_fs,
                    size_bytes=elf_meta.size_bytes,
                    executable=os.access(candidate, os.X_OK),
                    signed_elf=elf_meta.signed_elf,
                    manager_source=manager_source,
                    desktop_entry_path=(
                        desktop_info.desktop_path if desktop_info is not None else ""
                    ),
                    update_spec=update_spec,
                    raw_update_info=raw_update_info,
                )
            )

    entries.sort(key=lambda item: (item.name.casefold(), item.file_path.casefold()))
    return AppImageInventory(
        entries=tuple(entries),
        scan_dirs=effective_dirs,
        tools=tools,
        warnings=tuple(warnings),
    )


__all__ = (
    "APPIMAGE_SCAN_DIRS_PREFERENCE",
    "AppImageEntry",
    "AppImageInventory",
    "ExternalAppImageTools",
    "default_scan_directories",
    "discover_external_tools",
    "load_scan_directories",
    "normalize_scan_directories",
    "save_scan_directories",
    "scan_appimage_inventory",
)
