# dendro/core/appimage_inventory.py
"""User-space AppImage discovery, directory preferences, and background inventory worker.

Scans only user-owned or configured AppImage directories (defaulting to
``~/Applications`` and ``~/.local/bin``) and never inspects or modifies RPM/DNF5
system state.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from dendro.core.appimage_elf import (
    AppImageUpdateSpec,
    AppManagerRecord,
    DesktopIntegrationInfo,
    _inspect_appimage_elf_with_stat,
    infer_name_version_arch,
    parse_user_update_source,
    read_app_manager_installations,
    read_desktop_entry_file,
    resolve_xdg_data_home,
    sanitize_metadata_text,
    scan_user_desktop_entries,
)

APPIMAGE_SCAN_DIRS_PREFERENCE: Final[str] = "appimage/scan_dirs"
APPIMAGE_INCLUDE_PRERELEASES_PREFERENCE: Final[str] = "appimage/include_prereleases"
APPIMAGE_CUSTOM_OVERRIDES_PREFERENCE: Final[str] = "appimage/custom_overrides"
_OVERRIDES_LOCK = threading.RLock()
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


@dataclass(frozen=True, slots=True)
class CustomAppImageOverride:
    """User-saved per-AppImage update source, prerelease channel, and version state."""

    update_url: str = ""
    prerelease: bool | None = None
    recorded_version: str = ""
    recorded_tag: str = ""
    recorded_stat: str = ""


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
    prerelease_enabled: bool | None = None
    custom_update_url: str = ""
    last_release_tag: str = ""
    updates_enabled: bool = True
    icon_ref: str = ""
    payload_offset: int = 0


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


def normalize_scan_directories(
    directories: Iterable[str | os.PathLike[str]],
) -> tuple[str, ...]:
    """Validate, expand, and deduplicate user-space scan directory paths."""
    if isinstance(directories, str | bytes | os.PathLike):
        raise TypeError(
            "directories must be an iterable of directory paths, not a single path."
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in directories:
        cleaned = (
            os.fspath(raw).strip() if isinstance(raw, os.PathLike) else str(raw).strip()
        )
        if not cleaned or "\x00" in cleaned:
            continue
        expanded = os.path.expanduser(cleaned)
        try:
            resolved = str(Path(expanded).resolve())
        except (OSError, ValueError):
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
        parts = [
            stripped
            for part in raw.split("\n")
            if (stripped := part.rstrip("\r").strip())
        ]
        cleaned = normalize_scan_directories(parts)
        if cleaned:
            return cleaned
    return default_scan_directories()


def save_scan_directories(
    directories: Iterable[str | os.PathLike[str]],
) -> tuple[str, ...]:
    """Persist validated user-space AppImage scan directories to ``QSettings``."""
    from dendro.core.settings import get_app_settings

    normalized = normalize_scan_directories(directories)
    if not normalized:
        normalized = default_scan_directories()
    settings = get_app_settings()
    settings.setValue(APPIMAGE_SCAN_DIRS_PREFERENCE, list(normalized))
    settings.sync()
    return normalized


def _canonical_override_key(file_path: str) -> str:
    raw = str(file_path).strip()
    if "\x00" in raw:
        raise ValueError("AppImage file path cannot contain NUL bytes.")
    expanded = os.path.expanduser(raw)
    try:
        return str(Path(expanded).resolve())
    except (OSError, ValueError):
        return os.path.abspath(expanded)


def load_include_prereleases() -> bool:
    """Return global pre-release opt-in preference from ``QSettings``."""
    from dendro.core.settings import get_app_settings

    settings = get_app_settings()
    raw = settings.value(APPIMAGE_INCLUDE_PRERELEASES_PREFERENCE, False)
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in {"1", "true", "yes"}


def save_include_prereleases(enabled: bool) -> bool:
    """Persist global pre-release opt-in preference to ``QSettings``."""
    from dendro.core.settings import get_app_settings

    value = bool(enabled)
    settings = get_app_settings()
    settings.setValue(APPIMAGE_INCLUDE_PRERELEASES_PREFERENCE, value)
    settings.sync()
    return value


def load_custom_appimage_overrides() -> dict[str, CustomAppImageOverride]:
    """Load per-AppImage custom update sources and channel overrides from ``QSettings``."""
    from dendro.core.settings import get_app_settings

    with _OVERRIDES_LOCK:
        settings = get_app_settings()
        raw = settings.value(APPIMAGE_CUSTOM_OVERRIDES_PREFERENCE, "")
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    overrides: dict[str, CustomAppImageOverride] = {}
    for key, val in parsed.items():
        if not isinstance(key, str) or not isinstance(val, dict):
            continue
        raw_pre = val.get("prerelease")
        pre_val = raw_pre if isinstance(raw_pre, bool) else None
        overrides[key] = CustomAppImageOverride(
            update_url=sanitize_metadata_text(
                str(val.get("update_url") or ""), max_length=512
            ),
            prerelease=pre_val,
            recorded_version=sanitize_metadata_text(
                str(val.get("recorded_version") or ""), max_length=48
            ),
            recorded_tag=sanitize_metadata_text(
                str(val.get("recorded_tag") or ""), max_length=64
            ),
            recorded_stat=str(val.get("recorded_stat") or "").strip()[:64],
        )
    return overrides


def _persist_custom_appimage_overrides(
    overrides: dict[str, CustomAppImageOverride],
) -> None:
    from dendro.core.settings import get_app_settings

    serialized: dict[str, dict[str, object]] = {}
    for key, item in overrides.items():
        entry: dict[str, object] = {}
        if item.update_url:
            entry["update_url"] = item.update_url
        if item.prerelease is not None:
            entry["prerelease"] = item.prerelease
        if item.recorded_version:
            entry["recorded_version"] = item.recorded_version
        if item.recorded_tag:
            entry["recorded_tag"] = item.recorded_tag
        if item.recorded_stat:
            entry["recorded_stat"] = item.recorded_stat
        if entry:
            serialized[key] = entry
    settings = get_app_settings()
    settings.setValue(APPIMAGE_CUSTOM_OVERRIDES_PREFERENCE, json.dumps(serialized))
    settings.sync()


def save_custom_appimage_override(
    file_path: str,
    *,
    update_url: str | None = None,
    prerelease: bool | None = None,
    update_prerelease: bool = False,
    recorded_version: str | None = None,
    recorded_tag: str | None = None,
    recorded_stat: str | None = None,
) -> CustomAppImageOverride:
    """Create or update per-AppImage custom update metadata in ``QSettings``."""
    with _OVERRIDES_LOCK:
        overrides = load_custom_appimage_overrides()
        key = _canonical_override_key(file_path)
        existing = (
            overrides.get(key) or overrides.get(file_path) or CustomAppImageOverride()
        )

        new_url = (
            sanitize_metadata_text(update_url.strip(), max_length=512)
            if update_url is not None
            else existing.update_url
        )
        new_pre = prerelease if update_prerelease else existing.prerelease
        new_ver = (
            sanitize_metadata_text(recorded_version.strip(), max_length=48)
            if recorded_version is not None
            else existing.recorded_version
        )
        new_tag = (
            sanitize_metadata_text(recorded_tag.strip(), max_length=64)
            if recorded_tag is not None
            else existing.recorded_tag
        )
        new_stat = (
            recorded_stat.strip()[:64]
            if recorded_stat is not None
            else existing.recorded_stat
        )

        updated = CustomAppImageOverride(
            update_url=new_url,
            prerelease=new_pre,
            recorded_version=new_ver,
            recorded_tag=new_tag,
            recorded_stat=new_stat,
        )
        if key != file_path:
            overrides.pop(file_path, None)
        if (
            not updated.update_url
            and updated.prerelease is None
            and not updated.recorded_version
            and not updated.recorded_tag
        ):
            overrides.pop(key, None)
        else:
            overrides[key] = updated
        _persist_custom_appimage_overrides(overrides)
        return updated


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


_NON_BINARY_SUFFIXES: Final[frozenset[str]] = frozenset(
    {
        ".asc",
        ".bak",
        ".conf",
        ".config",
        ".css",
        ".desktop",
        ".home",
        ".html",
        ".ico",
        ".jpg",
        ".jpeg",
        ".json",
        ".log",
        ".md",
        ".old",
        ".part",
        ".png",
        ".py",
        ".sh",
        ".sha1",
        ".sha256",
        ".sha512",
        ".sig",
        ".svg",
        ".tmp",
        ".txt",
        ".webp",
        ".xml",
        ".yaml",
        ".yml",
        ".zsync",
    }
)


def _is_candidate_filename(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.startswith("."):
        return False
    if name_lower.endswith(".appimage"):
        return True
    # AppImageSpec notes the extension is optional; inspect extensionless ELF files
    # (and filenames containing version dots like Foo-1.2.3-x86_64) while skipping
    # obvious non-binary assets and sidecar files.
    return path.suffix.lower() not in _NON_BINARY_SUFFIXES


def _detect_appman_marker(file_path: Path) -> bool:
    parent = file_path.parent
    if (parent / "AM-updater").exists() or (parent / "remove").exists():
        return True
    am_dir = resolve_xdg_data_home() / "AM"
    if not am_dir.is_dir():
        return False
    try:
        return file_path.resolve().is_relative_to(am_dir.resolve())
    except (OSError, ValueError):
        return False


def _match_desktop_entry(
    file_path: Path,
    desktop_index: dict[str, DesktopIntegrationInfo],
) -> DesktopIntegrationInfo | None:
    direct = desktop_index.get(str(file_path))
    if direct is not None:
        return direct
    try:
        return desktop_index.get(str(file_path.resolve()))
    except (OSError, ValueError):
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
    except (OSError, ValueError):
        return None


def _iter_scan_files(
    root: Path,
    *,
    max_depth: int = _MAX_SCAN_DEPTH,
    cancel_event: threading.Event | None = None,
) -> Iterator[Path]:
    if not root.is_dir():
        return

    queue: deque[tuple[Path, int]] = deque([(root, 0)])
    while queue:
        if cancel_event is not None and cancel_event.is_set():
            return
        current, depth = queue.popleft()
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda entry: entry.name.casefold())
        except OSError:
            continue

        for dirent in entries:
            if cancel_event is not None and cancel_event.is_set():
                return
            try:
                if dirent.is_dir(follow_symlinks=False):
                    if depth < max_depth and (dirent.name not in _SKIP_DIR_NAMES):
                        queue.append((Path(dirent.path), depth + 1))
                    continue
                if dirent.is_file(follow_symlinks=True):
                    candidate = Path(dirent.path)
                    if _is_candidate_filename(candidate):
                        yield candidate
            except OSError:
                continue


def _match_custom_override(
    file_path: Path,
    overrides: dict[str, CustomAppImageOverride],
) -> CustomAppImageOverride | None:
    if not overrides:
        return None
    raw = str(file_path)
    direct = overrides.get(raw)
    if direct is not None:
        return direct
    try:
        return overrides.get(_canonical_override_key(raw))
    except ValueError:
        return None


def _resolve_entry_update_spec(
    *,
    elf_spec: AppImageUpdateSpec | None,
    elf_raw_info: str,
    am_record: AppManagerRecord | None,
    desktop_info: DesktopIntegrationInfo | None,
    custom_override: CustomAppImageOverride | None,
) -> tuple[AppImageUpdateSpec | None, str]:
    am_asset_pat = am_record.update_asset_pattern if am_record is not None else ""
    am_tag_pat = am_record.update_tag_pattern if am_record is not None else ""

    # 1. Explicit per-app custom link saved inside Dendro.
    if custom_override is not None and custom_override.update_url:
        custom_spec = parse_user_update_source(
            custom_override.update_url,
            asset_pattern=am_asset_pat,
            tag_pattern=am_tag_pat,
            source_origin="custom",
        )
        if custom_spec is not None:
            return (custom_spec, custom_spec.raw_info)

    # 2. Explicit custom update link in kem-a/AppManager metadata (when overriding ELF).
    if am_record is not None and am_record.update_url:
        is_am_override = elf_spec is None or (
            am_record.update_url != elf_raw_info
            and am_record.update_url != am_record.zsync_update_info
        )
        if is_am_override:
            am_spec = parse_user_update_source(
                am_record.update_url,
                asset_pattern=am_asset_pat,
                tag_pattern=am_tag_pat,
                source_origin="appmanager",
            )
            if am_spec is not None:
                return (am_spec, am_spec.raw_info)

    # 3. Embedded Type-1 / Type-2 ELF .upd_info (unless cleared in AppManager).
    if elf_spec is not None and not (
        am_record is not None and am_record.update_url_cleared
    ):
        if am_asset_pat or am_tag_pat:
            enriched_spec = AppImageUpdateSpec(
                transport=elf_spec.transport,
                raw_info=elf_spec.raw_info,
                supported_builtin=elf_spec.supported_builtin,
                zsync_url=elf_spec.zsync_url,
                owner=elf_spec.owner,
                repo=elf_spec.repo,
                release_tag=elf_spec.release_tag,
                filename_pattern=am_asset_pat or elf_spec.filename_pattern,
                tag_pattern=am_tag_pat or elf_spec.tag_pattern,
                source_origin=elf_spec.source_origin,
                reason=elf_spec.reason,
            )
            return (enriched_spec, elf_raw_info)
        return (elf_spec, elf_raw_info)

    # 4. Fallback to AppManager webpage if it points to a supported GitHub repository.
    if (
        am_record is not None
        and not am_record.update_url_cleared
        and am_record.web_page
    ):
        web_spec = parse_user_update_source(
            am_record.web_page,
            asset_pattern=am_asset_pat,
            tag_pattern=am_tag_pat,
            source_origin="appmanager",
        )
        if web_spec is not None and web_spec.supported_builtin:
            return (web_spec, web_spec.raw_info)

    # 5. Legacy .desktop X-AppImage-UpdateURL.
    if desktop_info is not None and desktop_info.update_url:
        desktop_spec = parse_user_update_source(
            desktop_info.update_url,
            source_origin="desktop",
        )
        if desktop_spec is not None:
            return (desktop_spec, desktop_spec.raw_info)

    return (None, "")


def scan_appimage_inventory(
    scan_dirs: Iterable[str | os.PathLike[str]] | None = None,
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

    if cancel_event is not None and cancel_event.is_set():
        return AppImageInventory(
            entries=(),
            scan_dirs=effective_dirs,
            tools=ExternalAppImageTools(),
        )

    desktop_index = scan_user_desktop_entries(desktop_dir)
    app_manager_records = read_app_manager_installations(app_manager_registry)
    custom_overrides = load_custom_appimage_overrides()
    tools = discover_external_tools()

    seen_inodes: set[tuple[int, int]] = set()
    entries: list[AppImageEntry] = []
    warnings: list[str] = []

    limit_reached = False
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
                if not limit_reached:
                    warnings.append(
                        f"Stopped after {_MAX_DISCOVERED_ENTRIES} AppImage entries."
                    )
                    limit_reached = True
                break
            elf_meta, st = _inspect_appimage_elf_with_stat(candidate)
            if st is None:
                continue
            inode_key = (st.st_dev, st.st_ino)
            if inode_key in seen_inodes:
                continue

            is_ext_appimage = candidate.name.lower().endswith(".appimage")
            if not elf_meta.is_appimage and not (is_ext_appimage and elf_meta.is_elf):
                continue

            seen_inodes.add(inode_key)
            inferred_name, inferred_ver, inferred_arch = infer_name_version_arch(
                candidate.name
            )
            desktop_info = _match_desktop_entry(candidate, desktop_index)
            am_record = _match_app_manager_record(candidate, app_manager_records)
            if (
                desktop_info is None
                and am_record is not None
                and am_record.desktop_file
            ):
                desktop_info = read_desktop_entry_file(Path(am_record.desktop_file))

            custom_override = _match_custom_override(candidate, custom_overrides)
            stat_sig = f"{st.st_size}:{st.st_mtime_ns}"

            if am_record is not None:
                manager_source = "AppManager"
            elif _detect_appman_marker(candidate):
                manager_source = "AppMan"
            else:
                manager_source = "Standalone"

            display_name = (
                (am_record.name if am_record and am_record.name else "")
                or (desktop_info.name if desktop_info and desktop_info.name else "")
                or inferred_name
            )
            recorded_ver = (
                custom_override.recorded_version
                if (
                    custom_override is not None
                    and custom_override.recorded_version
                    and custom_override.recorded_stat == stat_sig
                )
                else ""
            )
            display_version = (
                recorded_ver
                or (
                    desktop_info.version
                    if desktop_info and desktop_info.version
                    else ""
                )
                or (am_record.version if am_record and am_record.version else "")
                or inferred_ver
                or "—"
            )
            display_arch = elf_meta.arch or inferred_arch or "—"

            update_spec, raw_update_info = _resolve_entry_update_spec(
                elf_spec=elf_meta.update_spec,
                elf_raw_info=elf_meta.raw_update_info,
                am_record=am_record,
                desktop_info=desktop_info,
                custom_override=custom_override,
            )

            if custom_override is not None and custom_override.prerelease is not None:
                prerelease_enabled: bool | None = custom_override.prerelease
            elif am_record is not None and am_record.prerelease_enabled:
                prerelease_enabled = True
            else:
                prerelease_enabled = None

            recorded_tag = (
                custom_override.recorded_tag
                if (
                    custom_override is not None
                    and custom_override.recorded_tag
                    and custom_override.recorded_stat == stat_sig
                )
                else ""
            )
            last_release_tag = recorded_tag or (
                am_record.last_release_tag if am_record is not None else ""
            )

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
                    prerelease_enabled=prerelease_enabled,
                    custom_update_url=(
                        custom_override.update_url
                        if custom_override is not None
                        else ""
                    ),
                    last_release_tag=last_release_tag,
                    updates_enabled=(
                        am_record.updates_enabled if am_record is not None else True
                    ),
                    icon_ref=(desktop_info.icon if desktop_info is not None else ""),
                    payload_offset=elf_meta.payload_offset,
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
    "APPIMAGE_CUSTOM_OVERRIDES_PREFERENCE",
    "APPIMAGE_INCLUDE_PRERELEASES_PREFERENCE",
    "APPIMAGE_SCAN_DIRS_PREFERENCE",
    "AppImageEntry",
    "AppImageInventory",
    "CustomAppImageOverride",
    "ExternalAppImageTools",
    "default_scan_directories",
    "discover_external_tools",
    "load_custom_appimage_overrides",
    "load_include_prereleases",
    "load_scan_directories",
    "normalize_scan_directories",
    "save_custom_appimage_override",
    "save_include_prereleases",
    "save_scan_directories",
    "scan_appimage_inventory",
)
