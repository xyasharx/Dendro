"""FreeDesktop Desktop Entry Specification 1.5 parsers and XDG index."""

from __future__ import annotations

import logging
import os
import posixpath
import shlex
import shutil
import stat
import threading
from collections.abc import Sequence
from typing import Final

from dendro.core.metadata_codecs import _read_bounded_regular_file

LOGGER = logging.getLogger(__name__)

_MAX_DESKTOP_ENTRY_BYTES: Final[int] = 1 * 1024 * 1024

DEFAULT_XDG_DATA_DIRS: Final[tuple[str, ...]] = (
    "/usr/local/share",
    "/usr/share",
)
_SYSTEM_APPLICATIONS_DIRS: Final[tuple[str, ...]] = tuple(
    f"{data_dir}/applications" for data_dir in DEFAULT_XDG_DATA_DIRS
)


def resolve_xdg_data_dirs() -> tuple[str, ...]:
    """Return ordered absolute XDG data directories per XDG Base Directory Spec."""
    raw = os.environ.get("XDG_DATA_DIRS", "")
    resolved: list[str] = []
    seen: set[str] = set()
    for entry in raw.split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned or not posixpath.isabs(cleaned):
            continue
        normalized = posixpath.normpath(cleaned)
        if normalized not in seen:
            seen.add(normalized)
            resolved.append(normalized)
    return tuple(resolved) if resolved else DEFAULT_XDG_DATA_DIRS


def desktop_file_id_from_path(
    file_path: str, data_dirs: Sequence[str] | None = None
) -> str | None:
    """Return the XDG Desktop File ID for ``file_path`` inside ``applications/``.

    Per FreeDesktop Desktop Entry Specification 1.5, a desktop file's ID is its
    path relative to ``<data_dir>/applications/`` with ``/`` replaced by ``-``.
    Files outside any ``applications/`` directory (such as autostart, kservices,
    akonadi, or documentation samples) have no Desktop File ID and return None.
    """
    raw_clean = file_path.strip().replace("\\", "/")
    if not raw_clean:
        return None
    clean_path = posixpath.normpath(raw_clean)
    if not clean_path.endswith(".desktop"):
        return None

    if data_dirs is None:
        candidate_dirs: list[str] = list(resolve_xdg_data_dirs())
        for default_dir in DEFAULT_XDG_DATA_DIRS:
            if default_dir not in candidate_dirs:
                candidate_dirs.append(default_dir)
    else:
        candidate_dirs = [
            posixpath.normpath(d.strip().replace("\\", "/"))
            for d in data_dirs
            if d and d.strip()
        ]

    for data_dir in candidate_dirs:
        apps_root = "/applications" if data_dir == "/" else f"{data_dir}/applications"
        prefix = f"{apps_root}/"
        if not clean_path.startswith(prefix):
            continue
        relative = clean_path[len(prefix) :]
        if not relative or relative == ".desktop" or relative.endswith("/.desktop"):
            return None
        return relative.replace("/", "-")
    return None


def _unescape_desktop_string(raw: str) -> str:
    """Decode Desktop Entry ``string`` escapes (\\s, \\n, \\t, \\r, \\\\)."""
    if "\\" not in raw:
        return raw
    result: list[str] = []
    escape_map = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
    index = 0
    length = len(raw)
    while index < length:
        char = raw[index]
        if char == "\\" and index + 1 < length:
            nxt = raw[index + 1]
            if nxt in escape_map:
                result.append(escape_map[nxt])
            else:
                result.append("\\" + nxt)
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _parse_desktop_string_list(raw: str) -> tuple[str, ...]:
    """Split a semicolon-delimited Desktop Entry list preserving ``\\;`` escapes."""
    if not raw:
        return ()
    items: list[str] = []
    current: list[str] = []
    escape_map = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\", ";": ";"}
    index = 0
    length = len(raw)
    while index < length:
        char = raw[index]
        if char == "\\" and index + 1 < length:
            nxt = raw[index + 1]
            if nxt in escape_map:
                current.append(escape_map[nxt])
            else:
                current.append("\\" + nxt)
            index += 2
            continue
        if char == ";":
            token = "".join(current).strip()
            if token:
                items.append(token)
            current.clear()
            index += 1
            continue
        current.append(char)
        index += 1
    trailing = "".join(current).strip()
    if trailing:
        items.append(trailing)
    return tuple(items)


def _is_try_exec_available(try_exec: str) -> bool:
    """Return True if ``TryExec`` is empty or resolves to an executable file."""
    candidate = try_exec.strip()
    if not candidate:
        return True
    resolved = shutil.which(candidate)
    if resolved is None:
        return False
    try:
        file_stat = os.stat(resolved)
    except OSError:
        return False
    return stat.S_ISREG(file_stat.st_mode) and bool(file_stat.st_mode & 0o111)


def _is_shown_in_desktop(
    only_show_in: Sequence[str],
    not_show_in: Sequence[str],
    current_desktop: str | Sequence[str] | None = None,
) -> bool:
    """Evaluate ``OnlyShowIn`` / ``NotShowIn`` against ``$XDG_CURRENT_DESKTOP``."""
    if current_desktop is None:
        raw_desktop = os.environ.get("XDG_CURRENT_DESKTOP", "")
        desktops = tuple(
            item.strip() for item in raw_desktop.split(":") if item.strip()
        )
    elif isinstance(current_desktop, str):
        desktops = tuple(
            item.strip() for item in current_desktop.split(":") if item.strip()
        )
    else:
        desktops = tuple(
            item.strip() for item in current_desktop if item and item.strip()
        )

    only_set = set(only_show_in)
    not_set = set(not_show_in)
    for desktop in desktops:
        if desktop in not_set:
            return False
        if desktop in only_set:
            return True
    return not bool(only_set)


class DesktopEntryMetadata:
    """Defensive parser for FreeDesktop Desktop Entry Specification 1.5 files."""

    __slots__ = (
        "categories",
        "dbus_activatable",
        "desktop_id",
        "entry_type",
        "exec_cmd",
        "icon",
        "is_auxiliary",
        "is_hidden",
        "is_im",
        "is_nodisplay",
        "is_settings",
        "is_terminal",
        "is_wm",
        "name",
        "not_show_in",
        "only_show_in",
        "shown_in_current_desktop",
        "try_exec",
        "try_exec_available",
    )

    def __init__(self, file_path: str, *, desktop_id: str | None = None) -> None:
        self.desktop_id = (
            desktop_id
            or desktop_file_id_from_path(file_path)
            or os.path.basename(file_path)
        )
        self.entry_type = ""
        self.name = ""
        self.icon = ""
        self.exec_cmd = ""
        self.try_exec = ""
        self.try_exec_available = True
        self.dbus_activatable = False
        self.is_hidden = False
        self.only_show_in: tuple[str, ...] = ()
        self.not_show_in: tuple[str, ...] = ()
        self.shown_in_current_desktop = True
        self.categories: set[str] = set()
        self.is_nodisplay = False
        self.is_terminal = False
        self.is_wm = False
        self.is_im = False
        self.is_settings = False
        self.is_auxiliary = False
        self._parse(file_path)

    _CONSUMED_KEYS: Final[frozenset[str]] = frozenset(
        {
            "Categories",
            "DBusActivatable",
            "Exec",
            "Hidden",
            "Icon",
            "Name",
            "NoDisplay",
            "NotShowIn",
            "OnlyShowIn",
            "Terminal",
            "TryExec",
            "Type",
            "X-GNOME-Autostart-Phase",
            "X-GNOME-Provides",
        }
    )

    def _parse(self, file_path: str) -> None:
        saw_desktop_entry = False
        consumed_keys = self._CONSUMED_KEYS
        try:
            raw = _read_bounded_regular_file(
                file_path, _MAX_DESKTOP_ENTRY_BYTES, kind="Desktop entry"
            )
            in_entry = False
            for raw_line in raw.decode("utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    if line == "[Desktop Entry]":
                        # FreeDesktop spec: ignore duplicate [Desktop Entry] groups
                        # so later malformed blocks cannot overwrite the primary one.
                        in_entry = not saw_desktop_entry
                        saw_desktop_entry = True
                    else:
                        in_entry = False
                    continue
                if in_entry:
                    key, sep, raw_value = line.partition("=")
                    if sep:
                        clean_key = key.strip()
                        if clean_key in consumed_keys:
                            self._consume_field(clean_key, raw_value.strip())
            self._finalize_entry(saw_desktop_entry)
        except (OSError, UnicodeError, ValueError):
            self.is_nodisplay = True
            LOGGER.warning(
                "Could not parse desktop entry %s; treating it as non-displayable.",
                file_path,
                exc_info=True,
            )

    def _consume_field(self, key: str, value: str) -> None:
        if key == "Type":
            self.entry_type = _unescape_desktop_string(value)
            if self.entry_type != "Application":
                self.is_nodisplay = True
        elif key == "Name" and not self.name:
            self.name = _unescape_desktop_string(value)
        elif key == "Icon" and not self.icon:
            self.icon = _unescape_desktop_string(value)
        elif key == "NoDisplay":
            if _unescape_desktop_string(value).lower() == "true":
                self.is_nodisplay = True
        elif key == "Hidden":
            if _unescape_desktop_string(value).lower() == "true":
                self.is_hidden = True
                self.is_nodisplay = True
        elif key == "Terminal":
            self.is_terminal = _unescape_desktop_string(value).lower() == "true"
        elif key == "DBusActivatable":
            self.dbus_activatable = _unescape_desktop_string(value).lower() == "true"
        elif key == "TryExec":
            self.try_exec = _unescape_desktop_string(value)
        elif key == "Exec" and not self.exec_cmd:
            unescaped = _unescape_desktop_string(value)
            try:
                tokens = shlex.split(unescaped, posix=True)
            except ValueError:
                tokens = unescaped.split()
            command = tokens[0] if tokens else ""
            self.exec_cmd = os.path.basename(command.strip("\"' ")).lower()
        elif key == "Categories":
            self.categories = {
                item.lower() for item in _parse_desktop_string_list(value)
            }
        elif key == "OnlyShowIn":
            self.only_show_in = _parse_desktop_string_list(value)
        elif key == "NotShowIn":
            self.not_show_in = _parse_desktop_string_list(value)
        elif key in {"X-GNOME-Provides", "X-GNOME-Autostart-Phase"}:
            normalized = _unescape_desktop_string(value).lower()
            self.is_wm = self.is_wm or "windowmanager" in normalized
            self.is_im = self.is_im or "inputmethod" in normalized

    def _finalize_entry(self, saw_desktop_entry: bool) -> None:
        if not saw_desktop_entry or self.entry_type != "Application":
            self.is_nodisplay = True
        if not self.exec_cmd and not self.dbus_activatable:
            self.is_nodisplay = True
        self.try_exec_available = _is_try_exec_available(self.try_exec)
        if not self.try_exec_available:
            self.is_nodisplay = True
        self.shown_in_current_desktop = self.is_shown_in_desktop()
        self._finalize_categories()

    def _finalize_categories(self) -> None:
        self.is_wm = self.is_wm or bool(
            self.categories.intersection({"windowmanager", "windowmaker"})
        )
        self.is_im = self.is_im or bool(
            self.categories.intersection({"inputmethod", "x-inputmethod"})
        )
        self.is_settings = bool(
            self.categories.intersection(
                {
                    "settings",
                    "desktopsettings",
                    "hardwaresettings",
                    "packagemanager",
                    "preferences",
                    "x-kde-settings",
                    "x-gnome-settings-panel",
                    "x-unity-settings-panel",
                }
            )
        )
        self.is_auxiliary = self.is_auxiliary or bool(
            self.categories.intersection(
                {"screensaver", "trayicon", "applet", "statusicon", "shell"}
            )
        )

    def is_shown_in_desktop(
        self, current_desktop: str | Sequence[str] | None = None
    ) -> bool:
        """Return whether ``OnlyShowIn``/``NotShowIn`` allow display in this desktop."""
        return _is_shown_in_desktop(
            self.only_show_in, self.not_show_in, current_desktop
        )

    def is_launchable(self, current_desktop: str | Sequence[str] | None = None) -> bool:
        """Return whether the entry represents a visible, launchable application."""
        return (
            not self.is_hidden
            and not self.is_nodisplay
            and self.try_exec_available
            and (bool(self.exec_cmd) or self.dbus_activatable)
            and self.is_shown_in_desktop(current_desktop)
        )


class SystemDesktopIndex:
    """Lazy map of installed XDG desktop entries ordered by ``$XDG_DATA_DIRS``."""

    _instance: SystemDesktopIndex | None = None
    _lock = threading.Lock()

    def __init__(self, data_dirs: Sequence[str] | None = None) -> None:
        if data_dirs is None:
            self.data_dirs = resolve_xdg_data_dirs()
        else:
            self.data_dirs = tuple(
                posixpath.normpath(directory.strip().replace("\\", "/"))
                for directory in data_dirs
                if directory and directory.strip()
            )
        self.desktop_map: dict[str, DesktopEntryMetadata] = {}
        self._load_all_desktop_files()

    @classmethod
    def get_instance(cls) -> SystemDesktopIndex:
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    @classmethod
    def peek_instance(cls) -> SystemDesktopIndex | None:
        """Return the loaded singleton without triggering a filesystem scan."""
        with cls._lock:
            return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Clear the singleton cache (intended for tests or desktop-index reload)."""
        with cls._lock:
            cls._instance = None

    def lookup(
        self,
        desktop_id: str,
        *,
        respect_desktop_environment: bool = False,
        current_desktop: str | Sequence[str] | None = None,
    ) -> DesktopEntryMetadata | None:
        """Look up an indexed desktop entry by spec Desktop File ID."""
        cleaned = desktop_id.strip()
        if not cleaned:
            return None
        entry = self.desktop_map.get(cleaned) or self.desktop_map.get(cleaned.lower())
        if entry is None:
            return None
        if respect_desktop_environment and not entry.is_shown_in_desktop(
            current_desktop
        ):
            return None
        return entry

    def icon_for_desktop_ids(
        self,
        desktop_ids: Sequence[str],
        *,
        respect_desktop_environment: bool = False,
        current_desktop: str | Sequence[str] | None = None,
    ) -> str:
        """Return the best ``Icon=`` value across ``desktop_ids``, or ``""``.

        Prefers visible, launchable entries with a specific (non-generic) icon,
        then any entry with a specific icon, then a generic fallback if present.
        """
        generic_names = {"application-x-executable", "exec"}
        fallback_specific = ""
        fallback_generic = ""
        for raw_id in desktop_ids:
            entry = self.lookup(
                raw_id,
                respect_desktop_environment=respect_desktop_environment,
                current_desktop=current_desktop,
            )
            if entry is None:
                continue
            icon = entry.icon.strip()
            if not icon:
                continue
            is_generic = icon in generic_names
            if entry.is_launchable(current_desktop):
                if not is_generic:
                    return icon
                if not fallback_generic:
                    fallback_generic = icon
            elif not is_generic and not fallback_specific:
                fallback_specific = icon
            elif not fallback_generic:
                fallback_generic = icon
        return fallback_specific or fallback_generic

    def _load_all_desktop_files(self) -> None:
        seen_desktop_ids: set[str] = set()
        for data_dir in self.data_dirs:
            apps_dir = os.path.join(data_dir, "applications")
            if not os.path.isdir(apps_dir):
                continue
            seen_real_dirs: set[str] = set()
            for root, directories, filenames in os.walk(apps_dir, followlinks=True):
                real_root = os.path.realpath(root)
                if real_root in seen_real_dirs:
                    directories.clear()
                    continue
                seen_real_dirs.add(real_root)
                directories.sort()
                for filename in sorted(filenames):
                    if not filename.endswith(".desktop"):
                        continue
                    full_path = os.path.join(root, filename)
                    if not os.path.isfile(full_path):
                        continue
                    rel_path = os.path.relpath(full_path, apps_dir).replace(os.sep, "/")
                    rel_path = rel_path.removeprefix("./")
                    if (
                        not rel_path
                        or rel_path == ".desktop"
                        or rel_path.endswith("/.desktop")
                    ):
                        continue
                    desktop_id = rel_path.replace("/", "-")
                    folded_id = desktop_id.casefold()
                    if folded_id in seen_desktop_ids:
                        continue
                    seen_desktop_ids.add(folded_id)
                    entry = DesktopEntryMetadata(full_path, desktop_id=desktop_id)
                    if entry.is_hidden:
                        continue
                    self.desktop_map[desktop_id] = entry
                    self.desktop_map[desktop_id.lower()] = entry


__all__ = (
    "DEFAULT_XDG_DATA_DIRS",
    "DesktopEntryMetadata",
    "SystemDesktopIndex",
    "desktop_file_id_from_path",
    "resolve_xdg_data_dirs",
)
