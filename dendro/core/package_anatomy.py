"""Normalized physical RPM manifest anatomy and FHS path predicates."""

from __future__ import annotations

import logging
import os
import posixpath
import re
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from dendro.core.desktop_entries import (
    _SYSTEM_APPLICATIONS_DIRS,
    desktop_file_id_from_path,
)
from dendro.core.ecosystems import (
    _bundled_ecosystem_ids_for_clean_capability,
    _ecosystem_ids_for_clean_capability,
    _ecosystem_ids_for_clean_directory,
    is_python_dist_capability,
)

LOGGER = logging.getLogger(__name__)

MEDIA_PLUGIN_DIR_KEYWORDS: Final[tuple[str, ...]] = (
    "/vlc/plugins",
    "/gstreamer-1.0",
    "/xine/plugins",
    "/ladspa",
    "/lv2",
)
GUI_TOOLKIT_DIR_KEYWORDS: Final[tuple[str, ...]] = (
    "/qt5/plugins",
    "/qt6/plugins",
    "/gtk-3.0",
    "/gtk-4.0",
)
DESKTOP_SESSION_DIRS: Final[tuple[str, ...]] = (
    "/usr/share/plasma/shells",
    "/usr/share/gnome-shell",
    "/usr/share/cinnamon",
    "/usr/share/wayland-sessions",
    "/usr/share/xsessions",
)
# These directories describe data roles, not arbitrary /usr/share content. They
# deliberately use narrow, stable FHS locations so an unrelated documentation
# or data package is never promoted simply because it owns a generic directory.
REPOSITORY_CONFIGURATION_DIRS: Final[tuple[str, ...]] = (
    "/etc/yum.repos.d",
    "/etc/distro.repos.d",
    "/etc/dnf",
    "/etc/dnf/repos.d",
    "/etc/dnf/repos.override.d",
    "/etc/pki/rpm-gpg",
    "/usr/share/dnf5/repos.d",
    "/usr/share/dnf5/repos.override.d",
    "/usr/share/pki/rpm-gpg",
    "/usr/share/distribution-gpg-keys",
)
METAINFO_DATA_DIRS: Final[tuple[str, ...]] = (
    "/usr/share/metainfo",
    "/usr/share/appdata",
)
SYSTEM_DATA_DIRS: Final[tuple[str, ...]] = (
    "/usr/share/app-info",
    "/usr/share/swcatalog",
    "/usr/share/zoneinfo",
    "/usr/share/hwdata",
    "/usr/share/kbd",
    "/usr/share/x11/xkb",
    "/usr/share/libwacom",
    "/usr/share/publicsuffix",
    "/usr/share/mime",
    "/usr/share/color",
    "/usr/lib/udev/hwdb.d",
    "/etc/udev/hwdb.d",
)
REFERENCE_DATA_DIRS: Final[tuple[str, ...]] = (
    "/usr/share/xml",
    "/usr/share/sgml",
    "/etc/xml",
    "/etc/sgml",
    "/usr/share/docbook",
    "/usr/share/adobe",
    "/usr/share/poppler",
    "/usr/share/tesseract",
    "/usr/share/pcre2",
)
DEVELOPMENT_DATA_DIRS: Final[tuple[str, ...]] = (
    "/usr/share/cmake",
    "/usr/lib/cmake",
    "/usr/lib64/cmake",
    "/usr/share/aclocal",
    "/usr/lib/rpm/macros.d",
    "/usr/lib/rpm/lua",
)
_NON_ICON_THEME_DIRS: Final[tuple[str, ...]] = (
    "/usr/share/themes",
    "/usr/share/backgrounds",
    "/usr/share/wallpapers",
    "/usr/share/plasma/desktoptheme",
    "/usr/share/plasma/look-and-feel",
)
_SHARED_ICON_THEME_NAMES: Final[frozenset[str]] = frozenset(
    {"hicolor", "breeze", "breeze-dark", "adwaita", "oxygen", "gnome", "locolor"}
)
_PYTHON_RUNTIME_DIR_RE: Final[re.Pattern[str]] = re.compile(
    r"^/(?:usr/)?(?:lib|lib64)/python\d+(?:\.\d+)*/(?:site|dist)-packages(?:/|$)",
    re.IGNORECASE,
)
_ELF_SONAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:lib|ld(?:64)?[.-])[A-Za-z0-9_+.-]*\.so(?:\.\d[0-9A-Za-z_+.-]*)?(?:\([^)]*\))?(?:\((?:64|32)bit\))?$"
)
_SYSTEMD_UNIT_DIRS: Final[frozenset[str]] = frozenset(
    {
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/local/lib/systemd/system",
        "/usr/lib/systemd/user",
        "/lib/systemd/user",
        "/etc/systemd/user",
        "/run/systemd/user",
        "/usr/local/lib/systemd/user",
        "/usr/local/share/systemd/user",
        "/usr/share/systemd/user",
    }
)
_SYSTEMD_UNIT_SUFFIXES: Final[frozenset[str]] = frozenset(
    {
        "service",
        "socket",
        "device",
        "mount",
        "automount",
        "swap",
        "target",
        "path",
        "timer",
        "slice",
        "scope",
    }
)
_SYSTEMD_UNIT_NAME: Final[re.Pattern[str]] = re.compile(
    r"(?:[A-Za-z0-9:_.@-]|\\x[0-9A-Fa-f]{2})+"
)

XORG_DRIVER_DIRS: Final[tuple[str, ...]] = (
    "/usr/lib/xorg/modules/drivers",
    "/usr/lib64/xorg/modules/drivers",
)


def split_rpm_file_paths(value: str, separator: str) -> list[str]:
    """Preserve empty entries so malformed file lists cannot shift mode alignment."""
    if not value:
        return []
    paths = value.split(separator)
    if paths[-1] == "":
        paths.pop()
    return paths


def parse_rpm_file_modes(value: str, separator: str) -> tuple[int, ...]:
    """Decode a framed RPM FILEMODES array; malformed data remains unknown."""
    if not value:
        return ()
    parts = value.split(separator)
    if parts[-1] == "":
        parts.pop()
    try:
        modes = tuple(int(part, 10) for part in parts)
    except ValueError:
        return ()
    return modes if all(0 <= mode <= 0xFFFF for mode in modes) else ()


def _matches_directory_prefix(path: str, prefixes: tuple[str, ...]) -> bool:
    """Return True when ``path`` equals or descends from one of ``prefixes``."""
    return any(path == prefix or path.startswith(f"{prefix}/") for prefix in prefixes)


@dataclass(slots=True)
class PackagePhysicalAnatomy:
    """Normalized package-manifest capabilities used by classification rules."""

    has_binaries: bool = False
    has_user_bin: bool = False
    has_admin_sbin: bool = False
    has_libexec: bool = False
    has_desktop_file: bool = False
    has_systemd_system: bool = False
    has_systemd_user: bool = False
    has_c_headers: bool = False
    has_fonts_dir: bool = False
    has_themes_dir: bool = False
    has_docs_dir: bool = False
    has_firmware_dir: bool = False
    has_kernel_modules_dir: bool = False
    has_dri_dir: bool = False
    has_xorg_driver_dir: bool = False
    has_media_plugins_dir: bool = False
    has_gui_toolkit_dir: bool = False
    has_kio_dir: bool = False
    has_shell_or_session_dir: bool = False
    has_repository_config_dir: bool = False
    has_metainfo_dir: bool = False
    has_system_data_dir: bool = False
    has_reference_data_dir: bool = False
    has_development_data_dir: bool = False
    has_jvm_dir: bool = False
    has_jar_files: bool = False
    has_locales_dir: bool = False
    has_shared_libs_dir: bool = False
    has_man1: bool = False
    has_man8: bool = False
    has_man3: bool = False
    has_python_runtime: bool = False
    has_sysusers_dir: bool = False
    has_command_dir_hint: bool = False

    # Exact package paths and aligned RPM modes. None means the type and
    # permissions were not supplied, not that the file is non-executable.
    file_paths: tuple[str, ...] = ()
    file_modes: tuple[int | None, ...] = ()
    executable_paths: set[str] = field(default_factory=set)
    service_unit_paths: set[str] = field(default_factory=set)
    other_unit_paths: set[str] = field(default_factory=set)
    systemd_dropin_paths: set[str] = field(default_factory=set)
    verified_service_unit_paths: set[str] = field(default_factory=set)

    # Declarative language/platform evidence.  These IDs retain every positive
    # source so the classifier can use one as a primary role and expose the
    # others as searchable facets without reparsing the RPM payload.
    ecosystem_capability_ids: set[str] = field(default_factory=set)
    ecosystem_path_ids: set[str] = field(default_factory=set)
    ecosystem_bundled_ids: set[str] = field(default_factory=set)

    exported_sonames: list[str] = field(default_factory=list)
    provides_pkgconfig: bool = False
    provides_font: bool = False
    provides_kmod: bool = False
    provides_appstream: bool = False
    provides_wm: bool = False
    provides_gstreamer: bool = False
    provides_python_dist: bool = False
    provides_rust_crate: bool = False
    provides_jvm_artifact: bool = False
    provides_nodejs_pkg: bool = False
    provides_mimehandler: bool = False
    provides_sysuser_user: bool = False
    provides_sysuser_group: bool = False
    provides_rpm_macro: bool = False
    provides_bundled: bool = False
    provided_desktop_ids: set[str] = field(default_factory=set)
    provided_metainfo_files: set[str] = field(default_factory=set)
    provided_mimehandlers: set[str] = field(default_factory=set)

    @property
    def has_plugins_dir(self) -> bool:
        return self.has_media_plugins_dir or self.has_gui_toolkit_dir

    @property
    def provides_sysuser(self) -> bool:
        return (
            self.provides_sysuser_user
            or self.provides_sysuser_group
            or self.has_sysusers_dir
        )

    @property
    def ecosystem_ids(self) -> frozenset[str]:
        """Return every ecosystem affirmatively seen in manifest metadata."""
        return frozenset(self.ecosystem_capability_ids | self.ecosystem_path_ids)

    @classmethod
    def from_manifest_data(
        cls,
        dirnames: Sequence[str],
        provides: Sequence[str],
        basenames: Sequence[str] | None = None,
    ) -> PackagePhysicalAnatomy:
        anatomy, _, _ = cls._from_manifest_parts(
            dirnames, provides, basenames, check_icon_themes=True
        )
        return anatomy

    @classmethod
    def _from_manifest_parts(
        cls,
        dirnames: Sequence[str],
        provides: Sequence[str],
        basenames: Sequence[str] | None = None,
        *,
        check_icon_themes: bool = True,
    ) -> tuple[PackagePhysicalAnatomy, set[str], bool]:
        anatomy = cls()
        clean_basenames = tuple(basenames or ())
        for directory in dirnames:
            anatomy._inspect_directory(directory)
        anatomy._inspect_basenames(clean_basenames)
        if check_icon_themes and not anatomy.has_themes_dir:
            anatomy._inspect_icon_theme_dirs(dirnames, clean_basenames)
        exact_metainfo, has_bare_app = anatomy._inspect_provides_collecting(provides)
        return anatomy, exact_metainfo, has_bare_app

    def _inspect_icon_theme_dirs(
        self, dirnames: Sequence[str], basenames: Sequence[str]
    ) -> None:
        clean_basenames = {b.strip().casefold() for b in basenames if b.strip()}
        has_index_theme = "index.theme" in clean_basenames
        for raw_dir in dirnames:
            path = raw_dir.strip().rstrip("/")
            normalized = path.casefold()
            if not normalized.startswith("/usr/share/icons/"):
                continue
            pieces = normalized.split("/")
            if len(pieces) != 5 or not pieces[4]:
                continue
            if has_index_theme:
                self.has_themes_dir = True
                return
            if not clean_basenames and pieces[4] not in _SHARED_ICON_THEME_NAMES:
                self.has_themes_dir = True
                return

    def _inspect_directory(self, directory: str) -> None:
        path = directory.strip().rstrip("/")
        if not path:
            return
        normalized = path.casefold()
        self.ecosystem_path_ids.update(
            _ecosystem_ids_for_clean_directory(path, normalized)
        )
        if self._inspect_executable_directory(path):
            return
        if self._inspect_system_directory(path, normalized):
            return
        if self._inspect_asset_directory(path, normalized):
            return
        if self._inspect_hardware_or_plugin_directory(path, normalized):
            return
        self._inspect_runtime_directory(path, normalized)

    def _inspect_executable_directory(self, path: str) -> bool:
        if path in {"/usr/bin", "/bin", "/usr/sbin", "/sbin"}:
            self.has_command_dir_hint = True
            return True
        if _matches_directory_prefix(path, ("/usr/libexec",)):
            self.has_libexec = True
            return True
        return False

    def _inspect_system_directory(
        self, path: str, normalized: str | None = None
    ) -> bool:
        norm = path.casefold() if normalized is None else normalized
        if _matches_directory_prefix(path, _SYSTEM_APPLICATIONS_DIRS):
            self.has_desktop_file = True
            return True
        if _matches_directory_prefix(
            norm,
            (
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
                "/etc/systemd/system",
                "/run/systemd/system",
                "/usr/local/lib/systemd/system",
            ),
        ):
            self.has_systemd_system = True
            return True
        if _matches_directory_prefix(
            norm,
            (
                "/usr/lib/systemd/user",
                "/lib/systemd/user",
                "/etc/systemd/user",
                "/run/systemd/user",
                "/usr/local/lib/systemd/user",
                "/usr/local/share/systemd/user",
                "/usr/share/systemd/user",
            ),
        ):
            self.has_systemd_user = True
            return True
        if _matches_directory_prefix(norm, ("/usr/lib/sysusers.d",)):
            self.has_sysusers_dir = True
            return True
        if _matches_directory_prefix(path, ("/usr/include",)):
            self.has_c_headers = True
            return True
        return False

    def _inspect_asset_directory(
        self, path: str, normalized: str | None = None
    ) -> bool:
        norm = path.casefold() if normalized is None else normalized
        if _matches_directory_prefix(
            norm, ("/usr/share/fonts", "/usr/share/x11/fonts")
        ):
            self.has_fonts_dir = True
            return True
        if _matches_directory_prefix(norm, _NON_ICON_THEME_DIRS):
            self.has_themes_dir = True
            return True
        if _matches_directory_prefix(norm, REFERENCE_DATA_DIRS):
            self.has_reference_data_dir = True
            return True
        if _matches_directory_prefix(norm, REPOSITORY_CONFIGURATION_DIRS):
            self.has_repository_config_dir = True
            return True
        if _matches_directory_prefix(norm, METAINFO_DATA_DIRS):
            self.has_metainfo_dir = True
            return True
        if _matches_directory_prefix(norm, SYSTEM_DATA_DIRS):
            self.has_system_data_dir = True
            return True
        if _matches_directory_prefix(path, ("/usr/share/doc", "/usr/share/help")):
            self.has_docs_dir = True
            return True
        if _matches_directory_prefix(path, ("/usr/lib/firmware", "/lib/firmware")):
            self.has_firmware_dir = True
            return True
        return False

    def _inspect_hardware_or_plugin_directory(
        self, path: str, normalized: str | None = None
    ) -> bool:
        norm = path.casefold() if normalized is None else normalized
        if _matches_directory_prefix(path, ("/usr/lib/modules", "/lib/modules")):
            self.has_kernel_modules_dir = True
            return True
        if _matches_directory_prefix(norm, XORG_DRIVER_DIRS):
            self.has_xorg_driver_dir = True
            return True
        if _matches_directory_prefix(
            norm,
            (
                "/usr/lib64/dri",
                "/usr/lib/dri",
                "/usr/share/vulkan/icd.d",
                "/etc/vulkan/icd.d",
            ),
        ):
            self.has_dri_dir = True
            return True
        if _matches_directory_prefix(norm, DEVELOPMENT_DATA_DIRS):
            self.has_development_data_dir = True
            return True
        if (
            "/kio" in norm
            and _matches_directory_prefix(
                norm, ("/usr/lib", "/usr/lib64", "/lib", "/lib64")
            )
            and "kio" in norm.split("/")
        ):
            self.has_kio_dir = True
            return True
        norm_slash = f"{norm}/"
        if any(f"{keyword}/" in norm_slash for keyword in MEDIA_PLUGIN_DIR_KEYWORDS):
            self.has_media_plugins_dir = True
            return True
        if any(f"{keyword}/" in norm_slash for keyword in GUI_TOOLKIT_DIR_KEYWORDS):
            self.has_gui_toolkit_dir = True
            return True
        if _matches_directory_prefix(norm, DESKTOP_SESSION_DIRS):
            self.has_shell_or_session_dir = True
            return True
        return False

    def _inspect_runtime_directory(
        self, path: str, normalized: str | None = None
    ) -> bool:
        norm = path.casefold() if normalized is None else normalized
        if _matches_directory_prefix(norm, DEVELOPMENT_DATA_DIRS):
            self.has_development_data_dir = True
            return True
        if _matches_directory_prefix(norm, ("/usr/share/java", "/usr/lib/jvm")):
            self.has_jvm_dir = True
            return True
        if _matches_directory_prefix(norm, ("/usr/share/locale",)):
            self.has_locales_dir = True
            return True
        if path in {"/usr/lib64", "/usr/lib"}:
            self.has_shared_libs_dir = True
            return True
        if "/man/man" in path:
            if path.endswith("/man/man1") or "/man/man1/" in path:
                self.has_man1 = True
                return True
            if path.endswith("/man/man8") or "/man/man8/" in path:
                self.has_man8 = True
                return True
            if path.endswith("/man/man3") or "/man/man3/" in path:
                self.has_man3 = True
                return True
        if "/python" in norm and _PYTHON_RUNTIME_DIR_RE.match(norm):
            self.has_python_runtime = True
            self.ecosystem_path_ids.add("python")
            return True
        return False

    def _inspect_basenames(self, basenames: Iterable[str]) -> None:
        has_jar = False
        check_metainfo = self.has_metainfo_dir
        for name in basenames:
            if name.endswith(".jar"):
                has_jar = True
            elif check_metainfo and name.lower().endswith(
                (".metainfo.xml", ".appdata.xml")
            ):
                self.provided_metainfo_files.add(name.lower())
        self.has_jar_files = has_jar

    def _inspect_provides(self, provides: Iterable[str]) -> None:
        self._inspect_provides_collecting(provides)

    def _inspect_provides_collecting(
        self, provides: Iterable[str]
    ) -> tuple[set[str], bool]:
        exact_appdata_metainfo: set[str] = set()
        has_bare_application_provide = False
        for raw_provide in provides:
            provide = raw_provide.strip()
            if not provide:
                continue
            if "=" in provide or "<" in provide or ">" in provide:
                cap_head = provide
                if "=" in cap_head:
                    cap_head = cap_head.partition("=")[0]
                if "<" in cap_head:
                    cap_head = cap_head.partition("<")[0]
                if ">" in cap_head:
                    cap_head = cap_head.partition(">")[0]
                cap_head = cap_head.strip()
            else:
                cap_head = provide
            cap_lower = cap_head.casefold()
            cap_ecosystems = _ecosystem_ids_for_clean_capability(cap_head, cap_lower)
            if cap_ecosystems:
                self.ecosystem_capability_ids.update(cap_ecosystems)
            if cap_lower.startswith("bundled("):
                self.provides_bundled = True
                bundled_ecosystems = _bundled_ecosystem_ids_for_clean_capability(
                    cap_head, cap_lower
                )
                if bundled_ecosystems:
                    self.ecosystem_bundled_ids.update(bundled_ecosystems)
            if ".so" in cap_lower and _ELF_SONAME_RE.match(cap_head):
                self.exported_sonames.append(provide)
            elif cap_lower.startswith("pkgconfig("):
                self.provides_pkgconfig = True
            elif cap_lower.startswith("font("):
                self.provides_font = True
            elif cap_lower.startswith("kmod("):
                self.provides_kmod = True
            elif cap_lower.startswith(("appdata(", "metainfo(")):
                self.provides_appstream = True
                if cap_head.endswith(")"):
                    inner = cap_head.split("(", 1)[1][:-1].strip()
                    if inner:
                        meta_name = os.path.basename(inner).lower()
                        self.provided_metainfo_files.add(meta_name)
                        exact_appdata_metainfo.add(meta_name)
            elif "windowmanager" in cap_lower:
                self.provides_wm = True
            elif cap_lower.startswith("gstreamer1("):
                self.provides_gstreamer = True
            elif cap_lower.startswith("python") and is_python_dist_capability(cap_head):
                self.provides_python_dist = True
            elif cap_lower.startswith("crate("):
                self.provides_rust_crate = True
            elif cap_lower.startswith(("mvn(", "osgi(")):
                self.provides_jvm_artifact = True
            elif cap_lower.startswith("npm("):
                self.provides_nodejs_pkg = True
            elif cap_lower.startswith(("rpm_macro(", "rpm_lua(")):
                self.provides_rpm_macro = True
            elif cap_lower.startswith("user(") and cap_head.endswith(")"):
                if cap_head[5:-1].strip():
                    self.provides_sysuser_user = True
            elif cap_lower.startswith("group(") and cap_head.endswith(")"):
                if cap_head[6:-1].strip():
                    self.provides_sysuser_group = True
            elif cap_lower.startswith("mimehandler(") and cap_head.endswith(")"):
                mimetype = cap_head[12:-1].strip().casefold()
                if mimetype:
                    self.provides_mimehandler = True
                    self.provided_mimehandlers.add(mimetype)
            elif cap_head == "application()":
                self.has_desktop_file = True
                has_bare_application_provide = True
            elif cap_lower.startswith("application(") and cap_head.endswith(")"):
                desktop_id = cap_head[12:-1].strip()
                if desktop_id:
                    self.provided_desktop_ids.add(desktop_id)
                    self.has_desktop_file = True
        return exact_appdata_metainfo, has_bare_application_provide

    def _inspect_file_role(self, path: str, mode: int | None) -> None:
        """Record exact unit paths and only mode-verified executable/service facts."""
        parent, name = posixpath.dirname(path), posixpath.basename(path)
        regular = mode is not None and stat.S_ISREG(mode)
        if (
            parent in {"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
            and regular
            and mode is not None
            and mode & 0o111
        ):
            self.executable_paths.add(path)
            self.has_binaries = True
            self.has_user_bin |= parent in {"/usr/bin", "/bin"}
            self.has_admin_sbin |= parent in {"/usr/sbin", "/sbin"}

        if mode is not None and not (regular or stat.S_ISLNK(mode)):
            return
        if parent in _SYSTEMD_UNIT_DIRS:
            prefix, separator, suffix = name.rpartition(".")
            if (
                separator
                and prefix
                and suffix in _SYSTEMD_UNIT_SUFFIXES
                and len(name.encode("utf-8")) <= 255
                and _SYSTEMD_UNIT_NAME.fullmatch(name)
            ):
                if suffix == "service":
                    self.service_unit_paths.add(path)
                    if regular:
                        self.verified_service_unit_paths.add(path)
                else:
                    self.other_unit_paths.add(path)
        elif (
            posixpath.dirname(parent) in _SYSTEMD_UNIT_DIRS
            and parent.endswith(".d")
            and name.endswith(".conf")
        ):
            dropin_base = posixpath.basename(parent)[:-2]
            unit_type = dropin_base.rsplit(".", 1)[-1]
            if unit_type in _SYSTEMD_UNIT_SUFFIXES and _SYSTEMD_UNIT_NAME.fullmatch(
                dropin_base
            ):
                self.systemd_dropin_paths.add(path)

    @classmethod
    def from_file_paths(
        cls,
        file_paths: Sequence[str],
        provides: Sequence[str],
        *,
        dirnames: Sequence[str] | None = None,
        file_modes: Sequence[int | None] | None = None,
    ) -> PackagePhysicalAnatomy:
        """Build anatomy from exact paths and, when available, aligned RPM modes.

        Missing or mismatched modes remain unknown; they are never inferred from
        the host filesystem or silently paired with the wrong path.
        """
        derived_dirs: list[str] = []
        seen_dirs: set[str] = set()
        for raw_dir in dirnames or ():
            cleaned = raw_dir.strip()
            if cleaned and cleaned not in seen_dirs:
                seen_dirs.add(cleaned)
                derived_dirs.append(cleaned)

        basenames: list[str] = []
        clean_paths: list[str] = []
        clean_modes: list[int | None] = []
        path_has_trailing_slash: list[bool] = []
        modes_are_aligned = file_modes is not None and len(file_modes) == len(
            file_paths
        )
        input_modes: list[int | None] = []
        for index, raw_path in enumerate(file_paths):
            mode = (
                file_modes[index]
                if modes_are_aligned and file_modes is not None
                else None
            )
            input_modes.append(
                mode
                if isinstance(mode, int)
                and not isinstance(mode, bool)
                and 0 <= mode <= 0xFFFF
                else None
            )
            cleaned_path = raw_path.strip()
            if not cleaned_path:
                continue
            if (
                ".." in cleaned_path
                or "//" in cleaned_path
                or "/./" in cleaned_path
                or cleaned_path.endswith("/.")
                or not cleaned_path.startswith("/")
            ):
                normalized = posixpath.normpath(cleaned_path)
            else:
                normalized = cleaned_path.rstrip("/") or "/"
            clean_paths.append(normalized)
            path_has_trailing_slash.append(cleaned_path.endswith("/"))
            clean_modes.append(input_modes[index])
            parent = posixpath.dirname(normalized)
            if parent and parent not in seen_dirs:
                seen_dirs.add(parent)
                derived_dirs.append(parent)
            if not cleaned_path.endswith("/"):
                base = posixpath.basename(normalized)
                if base:
                    basenames.append(base)

        anatomy, exact_metainfo, has_bare_application_provide = (
            cls._from_manifest_parts(
                derived_dirs, provides, basenames, check_icon_themes=False
            )
        )
        anatomy.file_paths = tuple(file_paths)
        anatomy.file_modes = tuple(input_modes)
        for path, mode, trailing_slash in zip(
            clean_paths, clean_modes, path_has_trailing_slash, strict=True
        ):
            if not trailing_slash:
                anatomy._inspect_file_role(path, mode)
        has_non_icon_theme = anatomy.has_themes_dir
        exact_desktop_ids = set(anatomy.provided_desktop_ids)
        has_icon_index_theme = False
        check_metainfo_files = anatomy.has_metainfo_dir
        for normalized in clean_paths:
            if normalized.lower().endswith(".desktop"):
                desktop_id = desktop_file_id_from_path(normalized)
                if desktop_id is not None:
                    exact_desktop_ids.add(desktop_id)
                    continue
            norm_lower = normalized.casefold()
            if (
                not has_icon_index_theme
                and norm_lower.startswith("/usr/share/icons/")
                and norm_lower.endswith("/index.theme")
            ):
                parts = norm_lower.split("/")
                if len(parts) == 6 and parts[4]:
                    has_icon_index_theme = True
            if check_metainfo_files and norm_lower.endswith(
                (".metainfo.xml", ".appdata.xml")
            ):
                base_lower = posixpath.basename(norm_lower)
                parent_lower = posixpath.dirname(norm_lower)
                if _matches_directory_prefix(parent_lower, METAINFO_DATA_DIRS):
                    exact_metainfo.add(base_lower)

        anatomy.provided_desktop_ids = exact_desktop_ids
        anatomy.provided_metainfo_files = exact_metainfo
        anatomy.has_desktop_file = (
            bool(exact_desktop_ids) or has_bare_application_provide
        )
        anatomy.has_themes_dir = has_non_icon_theme or has_icon_index_theme
        return anatomy

    @classmethod
    def from_rpm_header(
        cls,
        header: Any,
        *,
        rpm_module: Any = None,
        raw_provides: Sequence[str] | None = None,
    ) -> PackagePhysicalAnatomy:
        """Build anatomy from an RPM header without coupling to backend state."""
        if header is None:
            return cls()
        rpm_mod = rpm_module
        if rpm_mod is None:
            try:
                import rpm as imported_rpm
            except ImportError:
                return cls()
            rpm_mod = imported_rpm
        try:

            def decode(value: Any) -> str:
                return (
                    value.decode("utf-8", errors="replace")
                    if isinstance(value, bytes)
                    else str(value or "")
                )

            def read_strings(tag_attr: str) -> list[str]:
                tag = getattr(rpm_mod, tag_attr, None)
                if tag is None:
                    return []
                try:
                    raw = header[tag]
                except (KeyError, IndexError, TypeError):
                    return []
                return [decode(value) for value in (raw or ())]

            def read_ints(tag_attr: str) -> list[int]:
                tag = getattr(rpm_mod, tag_attr, None)
                if tag is None:
                    return []
                try:
                    raw = header[tag]
                except (KeyError, IndexError, TypeError):
                    return []
                return [int(value) for value in (raw or ())]

            provs = (
                list(raw_provides)
                if raw_provides is not None
                else read_strings("RPMTAG_PROVIDENAME")
            )
            raw_dirs = read_strings("RPMTAG_DIRNAMES")
            raw_basenames = read_strings("RPMTAG_BASENAMES")
            directory_indexes = read_ints("RPMTAG_DIRINDEXES")
            try:
                raw_modes = read_ints("RPMTAG_FILEMODES")
            except (TypeError, ValueError, OverflowError):
                raw_modes = []

            if (
                raw_dirs
                and raw_basenames
                and len(directory_indexes) == len(raw_basenames)
            ):
                file_paths = []
                aligned_modes: list[int | None] = []
                modes_valid = len(raw_modes) == len(raw_basenames)
                for index, (basename, directory_index) in enumerate(
                    zip(raw_basenames, directory_indexes, strict=True)
                ):
                    if not basename or not 0 <= directory_index < len(raw_dirs):
                        continue
                    directory = raw_dirs[directory_index].rstrip("/")
                    file_paths.append(f"{directory}/{basename}")
                    aligned_modes.append(raw_modes[index] if modes_valid else None)
                return cls.from_file_paths(
                    file_paths, provs, dirnames=raw_dirs, file_modes=aligned_modes
                )

            old_filenames = read_strings("RPMTAG_OLDFILENAMES")
            if old_filenames:
                return cls.from_file_paths(old_filenames, provs, file_modes=raw_modes)

            anatomy = cls.from_manifest_data(raw_dirs, provs, raw_basenames)
            has_apps_dir = any(
                _matches_directory_prefix(
                    directory.strip().rstrip("/"), _SYSTEM_APPLICATIONS_DIRS
                )
                for directory in raw_dirs
            )
            real_desktop_entry = False
            if has_apps_dir:
                for basename in raw_basenames:
                    if basename.endswith(".desktop"):
                        real_desktop_entry = True
                        anatomy.provided_desktop_ids.add(basename)
            if not real_desktop_entry and not anatomy.provided_desktop_ids:
                anatomy.has_desktop_file = False
            return anatomy
        except Exception:
            LOGGER.warning(
                "Could not inspect an RPM header's file manifest.", exc_info=True
            )
            return cls()
