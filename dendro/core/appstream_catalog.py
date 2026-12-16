"""Thread-safe AppStream 1.0 catalog and MetaInfo index."""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from dendro.core.metadata_codecs import (
    _DEP11_YAML_PARSE_ERRORS,
    _ZSTD_ERROR_TYPES,
    _children,
    _dir_has_entries,
    _first_child,
    _local_name,
    _metadata_fingerprint,
    _parse_dep11_yaml_stream,
    _read_validated_json_cache,
    _select_deduplicated_catalog_files,
    _strip_compression_suffix,
    _unique_clean_strings,
    _unlink_quietly,
    _write_json_cache_atomically,
    _xdg_cache_home,
    _xdg_data_home,
    open_compressed_metadata,
    open_compressed_xml_metadata,
)

LOGGER = logging.getLogger(__name__)

_APPSTREAM_XML_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    EOFError,
    ET.ParseError,
    DefusedXmlException,
    RecursionError,
    StopIteration,
    UnicodeError,
    ValueError,
    *_ZSTD_ERROR_TYPES,
)

_GI_APPSTREAM_MISSING_NAMES: Final[frozenset[str]] = frozenset(
    {"gi", "gi.repository", "gi.repository.AppStream", "AppStream"}
)
_LOCAL_ICON_KINDS: Final[frozenset[str]] = frozenset({"stock", "cached", "local"})
_CATALOG_SUBDIR_NAMES: Final[frozenset[str]] = frozenset({"xml", "xmls", "yaml"})


@dataclass(frozen=True, slots=True)
class AppStreamIcon:
    """Normalized local AppStream 1.0 icon descriptor (remote URLs are omitted).

    For ``kind == "stock"``, ``value`` is a FreeDesktop icon theme name.
    For ``kind in {"cached", "local"}``, ``value`` is an absolute filesystem
    path (existence is verified lazily when resolving/decoding icons).
    """

    kind: str
    value: str
    width: int = 0
    height: int = 0
    scale: int = 1


def _safe_icon_segment(raw: object) -> str:
    """Return a single safe filename/origin segment, or ``""`` if unsafe."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip()
    if (
        not cleaned
        or cleaned in {".", ".."}
        or len(cleaned) > 255
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or any(ord(ch) < 32 or ord(ch) == 0x7F for ch in cleaned)
    ):
        return ""
    return cleaned


def _parse_icon_int(raw: object, *, default: int = 0, maximum: int = 16384) -> int:
    """Parse a bounded non-negative icon width/height/scale field."""
    if isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        return max(default, min(raw, maximum))
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.isascii() and stripped.isdigit():
            return max(default, min(int(stripped), maximum))
    return default


def _catalog_root_for_file(file_path: str) -> str:
    """Return the AppStream catalog root containing sibling ``icons/``, or ``""``."""
    if not file_path:
        return ""
    parent = os.path.dirname(os.path.abspath(file_path))
    if os.path.basename(parent).lower() in _CATALOG_SUBDIR_NAMES:
        return os.path.dirname(parent)
    return parent


def _cached_icon_paths(
    catalog_root: str,
    origin: str,
    filename: str,
    width: int,
    height: int,
    scale: int,
) -> tuple[str, ...]:
    """Expand an AppStream ``cached`` icon filename inside the same catalog root."""
    if not catalog_root:
        return ()
    safe_origin = _safe_icon_segment(origin)
    safe_name = _safe_icon_segment(filename)
    if not safe_origin or not safe_name:
        return ()
    origin_dir = os.path.join(catalog_root, "icons", safe_origin)
    if width > 0 and height > 0:
        size_dir = f"{width}x{height}@{scale}" if scale > 1 else f"{width}x{height}"
        return (os.path.join(origin_dir, size_dir, safe_name),)
    return (
        os.path.join(origin_dir, "64x64", safe_name),
        os.path.join(origin_dir, safe_name),
    )


def _dedupe_icons(icons: Iterable[AppStreamIcon]) -> tuple[AppStreamIcon, ...]:
    seen: set[tuple[str, str]] = set()
    ordered: list[AppStreamIcon] = []
    for icon in icons:
        key = (icon.kind, icon.value)
        if key not in seen:
            seen.add(key)
            ordered.append(icon)
    return tuple(ordered)


@dataclass(frozen=True, slots=True)
class AppStreamComponent:
    """Normalized AppStream 1.0 component record from catalog or MetaInfo."""

    component_id: str
    component_type: str
    pkgnames: tuple[str, ...] = ()
    source_pkgname: str = ""
    categories: tuple[str, ...] = ()
    launchable_desktop_ids: tuple[str, ...] = ()
    launchable_services: tuple[str, ...] = ()
    compulsory_for_desktops: tuple[str, ...] = ()
    provided_dbus_system: tuple[str, ...] = ()
    provided_dbus_user: tuple[str, ...] = ()
    provided_firmware_runtime: tuple[str, ...] = ()
    provided_firmware_flashed: tuple[str, ...] = ()
    provided_modaliases: tuple[str, ...] = ()
    provided_mediatypes: tuple[str, ...] = ()
    provided_fonts: tuple[str, ...] = ()
    provided_binaries: tuple[str, ...] = ()
    provided_libraries: tuple[str, ...] = ()
    provided_python3: tuple[str, ...] = ()
    provided_ids: tuple[str, ...] = ()
    metainfo_filename: str = ""
    catalog_origin: str = ""
    catalog_architecture: str = ""
    from_installed_metainfo: bool = False
    icons: tuple[AppStreamIcon, ...] = ()


def _build_component(
    *,
    component_id: str,
    component_type: str,
    pkgnames: tuple[str, ...],
    source_pkgname: str,
    categories: tuple[str, ...],
    launchable_desktop_ids: tuple[str, ...],
    launchable_services: tuple[str, ...] = (),
    compulsory_for_desktops: tuple[str, ...],
    provided: Mapping[str, tuple[str, ...]],
    metainfo_filename: str = "",
    catalog_origin: str = "",
    catalog_architecture: str = "",
    from_installed_metainfo: bool = False,
    icons: tuple[AppStreamIcon, ...] = (),
) -> AppStreamComponent:
    return AppStreamComponent(
        component_id=component_id,
        component_type=component_type,
        pkgnames=pkgnames,
        source_pkgname=source_pkgname,
        categories=categories,
        launchable_desktop_ids=launchable_desktop_ids,
        launchable_services=launchable_services,
        compulsory_for_desktops=compulsory_for_desktops,
        provided_dbus_system=provided.get("provided_dbus_system", ()),
        provided_dbus_user=provided.get("provided_dbus_user", ()),
        provided_firmware_runtime=provided.get("provided_firmware_runtime", ()),
        provided_firmware_flashed=provided.get("provided_firmware_flashed", ()),
        provided_modaliases=provided.get("provided_modaliases", ()),
        provided_mediatypes=provided.get("provided_mediatypes", ()),
        provided_fonts=provided.get("provided_fonts", ()),
        provided_binaries=provided.get("provided_binaries", ()),
        provided_libraries=provided.get("provided_libraries", ()),
        provided_python3=provided.get("provided_python3", ()),
        provided_ids=provided.get("provided_ids", ()),
        metainfo_filename=metainfo_filename,
        catalog_origin=catalog_origin,
        catalog_architecture=catalog_architecture,
        from_installed_metainfo=from_installed_metainfo or bool(metainfo_filename),
        icons=icons,
    )


class AppStreamCatalog:
    """Thread-safe AppStream 1.0 catalog and MetaInfo index.

    Uses ``gi.repository.AppStream`` (libappstream's ``AppStream.Pool``) on
    default OS metadata paths when available, and falls back to ``defusedxml``
    plus bounded DEP-11 YAML parsing otherwise.  Upstream MetaInfo files
    without ``<pkgname>`` remain queryable via MetaInfo filename and
    ``<launchable type="desktop-id">`` joins.
    """

    _instance: AppStreamCatalog | None = None
    _lock = threading.Lock()

    _CANONICAL_TYPES: Final[Mapping[str, str]] = MappingProxyType(
        {
            "": "generic",
            "generic": "generic",
            "desktop": "desktop-application",
            "desktop-application": "desktop-application",
            "application": "desktop-application",
            "webapp": "web-application",
            "web-application": "web-application",
            "console": "console-application",
            "console-application": "console-application",
            "inputmethod": "inputmethod",
            "input-method": "inputmethod",
            "addon": "addon",
            "shell-extension": "addon",
            "codec": "codec",
            "font": "font",
            "firmware": "firmware",
            "driver": "driver",
            "service": "service",
            "localization": "localization",
            "icon-theme": "icon-theme",
            "theme": "icon-theme",
            "runtime": "runtime",
            "repository": "repository",
            "operating-system": "operating-system",
        }
    )

    _TYPE_TO_ATTRIBUTE: Final[Mapping[str, str]] = MappingProxyType(
        {
            "desktop": "desktop_packages",
            "desktop-application": "desktop_packages",
            "application": "desktop_packages",
            "webapp": "desktop_packages",
            "web-application": "desktop_packages",
            "console": "console_packages",
            "console-application": "console_packages",
            "inputmethod": "inputmethod_packages",
            "input-method": "inputmethod_packages",
            "addon": "addon_packages",
            "shell-extension": "addon_packages",
            "codec": "codec_packages",
            "font": "font_packages",
            "firmware": "firmware_packages",
            "driver": "driver_packages",
            "service": "service_packages",
            "localization": "localization_packages",
            "icon-theme": "icon_theme_packages",
            "theme": "icon_theme_packages",
            "runtime": "runtime_packages",
            "repository": "repository_packages",
            "operating-system": "operating_system_packages",
            "generic": "generic_packages",
        }
    )

    _ALL_PACKAGE_TYPE_ATTRS: Final[tuple[str, ...]] = (
        "desktop_packages",
        "web_app_packages",
        "console_packages",
        "inputmethod_packages",
        "addon_packages",
        "codec_packages",
        "font_packages",
        "firmware_packages",
        "driver_packages",
        "service_packages",
        "localization_packages",
        "icon_theme_packages",
        "runtime_packages",
        "repository_packages",
        "operating_system_packages",
        "generic_packages",
    )

    _PROVIDED_TUPLE_FIELDS: Final[tuple[str, ...]] = (
        "pkgnames",
        "categories",
        "launchable_desktop_ids",
        "launchable_services",
        "compulsory_for_desktops",
        "provided_dbus_system",
        "provided_dbus_user",
        "provided_firmware_runtime",
        "provided_firmware_flashed",
        "provided_modaliases",
        "provided_mediatypes",
        "provided_fonts",
        "provided_binaries",
        "provided_libraries",
        "provided_python3",
        "provided_ids",
    )

    def __init__(
        self,
        *,
        load_catalog: bool = True,
        catalog_dirs: Sequence[str] | None = None,
        metainfo_dirs: Sequence[str] | None = None,
        use_native_pool: bool | None = None,
    ) -> None:
        self.desktop_packages: set[str] = set()
        self.web_app_packages: set[str] = set()
        self.console_packages: set[str] = set()
        self.inputmethod_packages: set[str] = set()
        self.addon_packages: set[str] = set()
        self.codec_packages: set[str] = set()
        self.font_packages: set[str] = set()
        self.firmware_packages: set[str] = set()
        self.driver_packages: set[str] = set()
        self.service_packages: set[str] = set()
        self.localization_packages: set[str] = set()
        self.icon_theme_packages: set[str] = set()
        self.runtime_packages: set[str] = set()
        self.repository_packages: set[str] = set()
        self.operating_system_packages: set[str] = set()
        self.generic_packages: set[str] = set()
        self.pkg_xdg_categories: dict[str, set[str]] = {}
        self.pkg_compulsory_desktops: dict[str, set[str]] = {}
        self.pkg_source_packages: dict[str, str] = {}
        self.pkg_components: dict[str, list[AppStreamComponent]] = {}
        self.metainfo_components: dict[str, AppStreamComponent] = {}
        self.component_id_components: dict[str, list[AppStreamComponent]] = {}
        self.desktop_id_components: dict[str, list[AppStreamComponent]] = {}
        self.source_pkg_components: dict[str, list[AppStreamComponent]] = {}
        self.backend_used = "none"
        self.excluded_remote_origin_count = 0
        self.weak_remote_origin_count = 0
        self._catalog_dirs = tuple(catalog_dirs) if catalog_dirs is not None else None
        self._metainfo_dirs = (
            tuple(metainfo_dirs) if metainfo_dirs is not None else None
        )
        self._use_native_pool = use_native_pool
        self._gi_delegated_dirs: set[str] = set()
        self._loaded = False
        if load_catalog:
            self._load_catalog()

    _CACHE_VERSION: Final[int] = 4
    _IGNORED_COMPONENT_CHILDREN: Final[frozenset[str]] = frozenset(
        {
            "agreement",
            "branding",
            "content_rating",
            "custom",
            "description",
            "developer",
            "developer_name",
            "extends",
            "keywords",
            "kudos",
            "languages",
            "metadata",
            "metadata_license",
            "mimetypes",
            "name",
            "project_group",
            "project_license",
            "recommends",
            "releases",
            "requires",
            "screenshots",
            "suggests",
            "summary",
            "supports",
            "translation",
            "update_contact",
            "url",
        }
    )

    @staticmethod
    def _cache_file_path() -> str:
        return os.path.join(_xdg_cache_home(), "dendro", "appstream-index-v1.json")

    @classmethod
    def get_instance(cls) -> AppStreamCatalog:
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    @classmethod
    def peek_instance(cls) -> AppStreamCatalog | None:
        """Return the loaded singleton without triggering a catalog load."""
        with cls._lock:
            return cls._instance

    @classmethod
    def invalidate_cache(cls) -> None:
        """Drop the cached singleton so subsequent reads reload AppStream state."""
        with cls._lock:
            cls._instance = None
            _unlink_quietly(cls._cache_file_path())

    @classmethod
    def reset_instance(cls) -> None:
        """Alias for ``invalidate_cache()`` matching the other metadata singletons."""
        cls.invalidate_cache()

    @classmethod
    def _canonical_type(cls, raw_type: str) -> str:
        normalized = raw_type.strip().lower()
        return cls._CANONICAL_TYPES.get(normalized, normalized or "generic")

    def _default_catalog_dirs(self) -> tuple[str, ...]:
        xdg_data = _xdg_data_home()
        return (
            "/usr/share/swcatalog/xml",
            "/usr/share/swcatalog/yaml",
            "/var/lib/swcatalog/xml",
            "/var/lib/swcatalog/yaml",
            "/var/cache/swcatalog/xml",
            "/var/cache/swcatalog/yaml",
            os.path.join(xdg_data, "swcatalog", "xml"),
            os.path.join(xdg_data, "swcatalog", "yaml"),
            "/usr/share/app-info/xmls",
            "/usr/share/app-info/yaml",
        )

    def _default_metainfo_dirs(self) -> tuple[str, ...]:
        return (
            "/usr/share/metainfo",
            "/usr/share/appdata",
            os.path.join(_xdg_data_home(), "metainfo"),
        )

    def _load_catalog(self) -> None:
        if self._loaded:
            return

        use_default_paths = self._catalog_dirs is None and self._metainfo_dirs is None
        should_try_native = self._use_native_pool is True or (
            self._use_native_pool is None and use_default_paths
        )
        if should_try_native and self._load_via_gi_appstream():
            self._load_supplemental_os_dirs()
            self.backend_used = "gi-appstream"
            self._loaded = True
            return

        self._load_python_catalogs()
        self.backend_used = "python"
        self._loaded = True

    def _clear_indexes(self) -> None:
        """Reset all in-memory AppStream indexes before a backend fallback."""
        for attr in self._ALL_PACKAGE_TYPE_ATTRS:
            getattr(self, attr).clear()
        self.pkg_xdg_categories.clear()
        self.pkg_compulsory_desktops.clear()
        self.pkg_source_packages.clear()
        self.pkg_components.clear()
        self.metainfo_components.clear()
        self.component_id_components.clear()
        self.desktop_id_components.clear()
        self.source_pkg_components.clear()
        self._gi_delegated_dirs.clear()

    def _load_via_gi_appstream(self) -> bool:
        """Load OS catalogs and MetaInfo via ``gi.repository.AppStream``.

        Returns ``False`` only when PyGObject or the ``AppStream-1.0`` typelib
        is unavailable (or pool loading fails at runtime). Broken transitive
        imports propagate rather than silently falling back.
        """
        try:
            import gi
        except ModuleNotFoundError as exc:
            if exc.name == "gi":
                return False
            raise

        try:
            gi.require_version("AppStream", "1.0")
        except ValueError:
            return False

        try:
            from gi.repository import AppStream
        except ModuleNotFoundError as exc:
            if exc.name in _GI_APPSTREAM_MISSING_NAMES:
                return False
            raise
        except ImportError as exc:
            if (
                getattr(exc, "name", None) in _GI_APPSTREAM_MISSING_NAMES
                and "typelib" in str(exc).lower()
            ):
                return False
            raise

        try:
            pool = AppStream.Pool()
            flags = (
                AppStream.PoolFlags.LOAD_OS_CATALOG
                | AppStream.PoolFlags.LOAD_OS_METAINFO
            )
            pool.set_flags(flags)
            delegated_dirs: set[str] = set()
            user_swcatalog = os.path.join(_xdg_data_home(), "swcatalog")
            if os.path.isdir(user_swcatalog):
                pool.add_extra_data_location(
                    user_swcatalog, AppStream.FormatStyle.CATALOG
                )
                delegated_dirs.add(user_swcatalog)
            meta_style = getattr(AppStream.FormatStyle, "METAINFO", None)
            if meta_style is not None:
                for legacy_cat_dir in (
                    "/usr/share/app-info/xmls",
                    "/usr/share/app-info/yaml",
                ):
                    if _dir_has_entries(legacy_cat_dir):
                        pool.add_extra_data_location(
                            legacy_cat_dir, AppStream.FormatStyle.CATALOG
                        )
                        delegated_dirs.add(legacy_cat_dir)
                for extra_metainfo_dir in (
                    "/usr/share/appdata",
                    os.path.join(_xdg_data_home(), "metainfo"),
                ):
                    if _dir_has_entries(extra_metainfo_dir):
                        pool.add_extra_data_location(extra_metainfo_dir, meta_style)
                        delegated_dirs.add(extra_metainfo_dir)
            self._gi_delegated_dirs = delegated_dirs
        except Exception:
            LOGGER.debug(
                "Could not configure AppStream.Pool; falling back to Python parser.",
                exc_info=True,
            )
            return False

        try:
            pool.load(None)
        except Exception:
            LOGGER.debug("AppStream.Pool.load finished with warnings.", exc_info=True)

        try:
            # Keep component_box alive across the loop: AsComponentBox.as_array()
            # returns (transfer none) internal pointers and can segfault on
            # temporary boxes in PyGObject (Bug#1091493).
            component_box = pool.get_components()
            size = int(component_box.get_size())
            for index in range(size):
                raw_component = component_box.index_safe(index)
                if raw_component is not None:
                    self._index_gi_component(AppStream, raw_component)
        except Exception:
            LOGGER.warning(
                "Failed extracting AppStream.Pool components; falling back to Python.",
                exc_info=True,
            )
            self._clear_indexes()
            return False
        return True

    def _load_supplemental_os_dirs(self) -> None:
        """Load legacy/user locations not delegated to ``AppStream.Pool``."""
        supplemental_catalogs = tuple(
            directory
            for directory in (
                "/usr/share/app-info/xmls",
                "/usr/share/app-info/yaml",
            )
            if directory not in self._gi_delegated_dirs and _dir_has_entries(directory)
        )
        supplemental_metainfo = tuple(
            directory
            for directory in (
                "/usr/share/appdata",
                os.path.join(_xdg_data_home(), "metainfo"),
            )
            if directory not in self._gi_delegated_dirs and _dir_has_entries(directory)
        )
        if supplemental_catalogs:
            self._scan_catalog_dirs(supplemental_catalogs)
        if supplemental_metainfo:
            self._scan_metainfo_dirs(supplemental_metainfo)

    def _collect_catalog_files(self, catalog_dirs: Sequence[str]) -> list[str]:
        supported_base_suffixes = (".xml", ".yml", ".yaml")
        files: list[str] = []
        for catalog_dir in catalog_dirs:
            if not os.path.isdir(catalog_dir):
                continue
            files.extend(
                _select_deduplicated_catalog_files(catalog_dir, supported_base_suffixes)
            )
        return files

    def _collect_metainfo_files(
        self, metainfo_dirs: Sequence[str]
    ) -> list[tuple[str, str]]:
        files: list[tuple[str, str]] = []
        for metainfo_dir in metainfo_dirs:
            if not os.path.isdir(metainfo_dir):
                continue
            try:
                filenames = sorted(os.listdir(metainfo_dir))
            except OSError:
                LOGGER.warning(
                    "Could not enumerate AppStream metadata directory %s; skipping it.",
                    metainfo_dir,
                    exc_info=True,
                )
                continue
            files.extend(
                (os.path.join(metainfo_dir, filename), filename)
                for filename in filenames
                if filename.lower().endswith((".metainfo.xml", ".appdata.xml", ".xml"))
            )
        return files

    def _load_python_catalogs(self) -> None:
        use_default_paths = self._catalog_dirs is None and self._metainfo_dirs is None
        catalog_dirs = (
            self._catalog_dirs
            if self._catalog_dirs is not None
            else self._default_catalog_dirs()
        )
        metainfo_dirs = (
            self._metainfo_dirs
            if self._metainfo_dirs is not None
            else self._default_metainfo_dirs()
        )
        catalog_files = self._collect_catalog_files(catalog_dirs)
        metainfo_files = self._collect_metainfo_files(metainfo_dirs)

        fingerprint: list[list[Any]] | None = None
        if use_default_paths and (catalog_files or metainfo_files):
            all_paths = [*catalog_files, *(path for path, _ in metainfo_files)]
            fingerprint = _metadata_fingerprint(all_paths)
            if fingerprint is not None and self._load_from_json_cache(fingerprint):
                return

        for file_path in catalog_files:
            self._parse_appstream_file(file_path)
        for file_path, filename in metainfo_files:
            self._parse_appstream_file(file_path, metainfo_filename=filename)

        if fingerprint is not None:
            self._save_to_json_cache(fingerprint)

    def _load_from_json_cache(self, fingerprint: list[list[Any]]) -> bool:
        cached = _read_validated_json_cache(
            self._cache_file_path(),
            fingerprint,
            expected_version=self._CACHE_VERSION,
        )
        if cached is None:
            return False
        raw_components = cached.get("components")
        if not isinstance(raw_components, list):
            return False
        parsed: list[AppStreamComponent] = []
        str_fields = (
            "component_id",
            "component_type",
            "source_pkgname",
            "metainfo_filename",
            "catalog_origin",
            "catalog_architecture",
        )
        for item in raw_components:
            if not isinstance(item, dict):
                return False
            str_vals: dict[str, str] = {}
            for key in str_fields:
                val = item.get(key, "")
                if not isinstance(val, str):
                    return False
                str_vals[key] = val
            tuple_vals: dict[str, tuple[str, ...]] = {}
            for key in self._PROVIDED_TUPLE_FIELDS:
                raw_list = item.get(key, ())
                if not isinstance(raw_list, (list, tuple)) or not all(
                    isinstance(v, str) for v in raw_list
                ):
                    return False
                tuple_vals[key] = tuple(raw_list)
            from_metainfo = item.get("from_installed_metainfo", False)
            if not isinstance(from_metainfo, bool):
                return False
            raw_icons = item.get("icons", ())
            if not isinstance(raw_icons, (list, tuple)):
                return False
            parsed_icons: list[AppStreamIcon] = []
            for raw_icon in raw_icons:
                if (
                    not isinstance(raw_icon, (list, tuple))
                    or len(raw_icon) != 5
                    or not isinstance(raw_icon[0], str)
                    or raw_icon[0] not in _LOCAL_ICON_KINDS
                    or not isinstance(raw_icon[1], str)
                    or not raw_icon[1]
                    or "\x00" in raw_icon[1]
                    or isinstance(raw_icon[2], bool)
                    or not isinstance(raw_icon[2], int)
                    or raw_icon[2] < 0
                    or isinstance(raw_icon[3], bool)
                    or not isinstance(raw_icon[3], int)
                    or raw_icon[3] < 0
                    or isinstance(raw_icon[4], bool)
                    or not isinstance(raw_icon[4], int)
                    or raw_icon[4] < 1
                ):
                    return False
                parsed_icons.append(
                    AppStreamIcon(
                        kind=raw_icon[0],
                        value=raw_icon[1],
                        width=raw_icon[2],
                        height=raw_icon[3],
                        scale=raw_icon[4],
                    )
                )
            parsed.append(
                _build_component(
                    component_id=str_vals["component_id"],
                    component_type=str_vals["component_type"],
                    pkgnames=tuple_vals["pkgnames"],
                    source_pkgname=str_vals["source_pkgname"],
                    categories=tuple_vals["categories"],
                    launchable_desktop_ids=tuple_vals["launchable_desktop_ids"],
                    launchable_services=tuple_vals["launchable_services"],
                    compulsory_for_desktops=tuple_vals["compulsory_for_desktops"],
                    provided=tuple_vals,
                    metainfo_filename=str_vals["metainfo_filename"],
                    catalog_origin=str_vals["catalog_origin"],
                    catalog_architecture=str_vals["catalog_architecture"],
                    from_installed_metainfo=from_metainfo,
                    icons=tuple(parsed_icons),
                )
            )
        for component in parsed:
            self._register_component(component)
        return True

    def _save_to_json_cache(self, fingerprint: list[list[Any]]) -> None:
        unique_components: dict[int, AppStreamComponent] = {}
        for bucket in (
            self.pkg_components.values(),
            self.component_id_components.values(),
            self.desktop_id_components.values(),
            self.source_pkg_components.values(),
        ):
            for comp_list in bucket:
                for comp in comp_list:
                    unique_components.setdefault(id(comp), comp)
        for comp in self.metainfo_components.values():
            unique_components.setdefault(id(comp), comp)
        serialized = [
            self._serialize_component(comp) for comp in unique_components.values()
        ]
        payload = {
            "version": self._CACHE_VERSION,
            "fingerprint": fingerprint,
            "components": serialized,
        }
        _write_json_cache_atomically(self._cache_file_path(), payload)

    @classmethod
    def _serialize_component(cls, comp: AppStreamComponent) -> dict[str, Any]:
        record: dict[str, Any] = {
            "component_id": comp.component_id,
            "component_type": comp.component_type,
        }
        for key in (
            "source_pkgname",
            "metainfo_filename",
            "catalog_origin",
            "catalog_architecture",
        ):
            value = getattr(comp, key)
            if value:
                record[key] = value
        if comp.from_installed_metainfo:
            record["from_installed_metainfo"] = True
        for key in cls._PROVIDED_TUPLE_FIELDS:
            value = getattr(comp, key)
            if value:
                record[key] = list(value)
        if comp.icons:
            record["icons"] = [
                [icon.kind, icon.value, icon.width, icon.height, icon.scale]
                for icon in comp.icons
            ]
        return record

    def _scan_catalog_dirs(self, catalog_dirs: Sequence[str]) -> None:
        for file_path in self._collect_catalog_files(catalog_dirs):
            self._parse_appstream_file(file_path)

    def _scan_metainfo_dirs(self, metainfo_dirs: Sequence[str]) -> None:
        for file_path, filename in self._collect_metainfo_files(metainfo_dirs):
            self._parse_appstream_file(file_path, metainfo_filename=filename)

    def _index_gi_component(self, appstream_mod: Any, cpt: Any) -> None:
        try:
            kind_enum = cpt.get_kind()
            raw_kind = appstream_mod.component_kind_to_string(kind_enum) or getattr(
                kind_enum, "value_nick", ""
            )
            component_type = self._canonical_type(str(raw_kind or ""))
            component_id = str(cpt.get_id() or "").strip()
            pkgnames = _unique_clean_strings(cpt.get_pkgnames() or (), lower=True)
            if not pkgnames:
                pkgnames = self._gi_package_bundle_names(appstream_mod, cpt)
            source_pkgname = str(cpt.get_source_pkgname() or "").strip().lower()
            categories = _unique_clean_strings(cpt.get_categories() or (), lower=True)
            compulsory = _unique_clean_strings(cpt.get_compulsory_for_desktops() or ())
            desktop_ids, service_launchables = self._gi_launchable_values(
                appstream_mod, cpt
            )
            provided = self._gi_provided_values(appstream_mod, cpt)
            icons = self._gi_icon_values(appstream_mod, cpt)
            get_origin = getattr(cpt, "get_origin", None)
            try:
                origin = str(get_origin() or "").strip() if callable(get_origin) else ""
            except Exception:
                origin = ""
            is_metainfo = False
            try:
                get_context = getattr(cpt, "get_context", None)
                context = get_context() if callable(get_context) else None
                metainfo_style = getattr(
                    getattr(appstream_mod, "FormatStyle", None), "METAINFO", None
                )
                is_metainfo = (
                    context is not None
                    and metainfo_style is not None
                    and context.get_style() == metainfo_style
                )
            except Exception:
                pass  # A missing GI context does not establish the source style.
            record = _build_component(
                component_id=component_id,
                component_type=component_type,
                pkgnames=pkgnames,
                source_pkgname=source_pkgname,
                categories=categories,
                launchable_desktop_ids=desktop_ids,
                launchable_services=service_launchables,
                compulsory_for_desktops=compulsory,
                provided=provided,
                catalog_origin=origin,
                from_installed_metainfo=is_metainfo,
                icons=icons,
            )
            self._register_component(record)
        except Exception:
            LOGGER.debug("Skipping malformed GI AppStream component.", exc_info=True)

    @staticmethod
    def _gi_package_bundle_names(appstream_mod: Any, cpt: Any) -> tuple[str, ...]:
        package_kind = getattr(
            getattr(appstream_mod, "BundleKind", None), "PACKAGE", None
        )
        names: list[str] = []
        for bundle in cpt.get_bundles() or ():
            if package_kind is not None and bundle.get_kind() != package_kind:
                continue
            bundle_id = str(bundle.get_id() or "").strip().lower()
            if bundle_id:
                names.append(bundle_id)
        return _unique_clean_strings(names, lower=True)

    @staticmethod
    def _gi_launchable_values(
        appstream_mod: Any, cpt: Any
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        launchable_kind = getattr(appstream_mod, "LaunchableKind", None)
        desktop_kind = getattr(launchable_kind, "DESKTOP_ID", None)
        service_kind = getattr(launchable_kind, "SERVICE", None)
        desktop_ids: list[str] = []
        services: list[str] = []
        for launchable in cpt.get_launchables() or ():
            kind = launchable.get_kind()
            if service_kind is not None and kind == service_kind:
                services.extend(launchable.get_entries() or ())
            elif desktop_kind is not None and kind == desktop_kind:
                desktop_ids.extend(launchable.get_entries() or ())
        return _unique_clean_strings(desktop_ids), _unique_clean_strings(services)

    @staticmethod
    def _gi_provided_values(appstream_mod: Any, cpt: Any) -> dict[str, tuple[str, ...]]:
        provided_kind = getattr(appstream_mod, "ProvidedKind", None)
        attr_by_kind = {
            getattr(provided_kind, "DBUS_SYSTEM", None): "provided_dbus_system",
            getattr(provided_kind, "DBUS_USER", None): "provided_dbus_user",
            getattr(
                provided_kind, "FIRMWARE_RUNTIME", None
            ): "provided_firmware_runtime",
            getattr(
                provided_kind, "FIRMWARE_FLASHED", None
            ): "provided_firmware_flashed",
            getattr(provided_kind, "MODALIAS", None): "provided_modaliases",
            getattr(provided_kind, "MEDIATYPE", None): "provided_mediatypes",
            getattr(provided_kind, "FONT", None): "provided_fonts",
            getattr(provided_kind, "BINARY", None): "provided_binaries",
            getattr(provided_kind, "LIBRARY", None): "provided_libraries",
            getattr(provided_kind, "PYTHON", None): "provided_python3",
            getattr(provided_kind, "ID", None): "provided_ids",
        }
        buckets: dict[str, list[str]] = {}
        for prov in cpt.get_provided() or ():
            field_name = attr_by_kind.get(prov.get_kind())
            if field_name is not None:
                buckets.setdefault(field_name, []).extend(prov.get_items() or ())
        return {key: _unique_clean_strings(values) for key, values in buckets.items()}

    @staticmethod
    def _gi_icon_values(appstream_mod: Any, cpt: Any) -> tuple[AppStreamIcon, ...]:
        get_icons = getattr(cpt, "get_icons", None)
        if not callable(get_icons):
            return ()
        icon_kind_enum = getattr(appstream_mod, "IconKind", None)
        stock_kind = getattr(icon_kind_enum, "STOCK", None)
        cached_kind = getattr(icon_kind_enum, "CACHED", None)
        local_kind = getattr(icon_kind_enum, "LOCAL", None)
        kind_to_string = getattr(appstream_mod, "icon_kind_to_string", None)
        collected: list[AppStreamIcon] = []
        for raw_icon in get_icons() or ():
            kind_val = raw_icon.get_kind()
            if stock_kind is not None and kind_val == stock_kind:
                kind = "stock"
            elif cached_kind is not None and kind_val == cached_kind:
                kind = "cached"
            elif local_kind is not None and kind_val == local_kind:
                kind = "local"
            else:
                kind_str = (
                    str(kind_to_string(kind_val) or "")
                    if callable(kind_to_string)
                    else str(getattr(kind_val, "value_nick", "") or "")
                )
                kind = kind_str.strip().lower()
            if kind not in _LOCAL_ICON_KINDS:
                # Remote icon URLs are intentionally omitted (strictly offline-safe).
                continue
            if kind == "stock":
                value = str(raw_icon.get_name() or "").strip()
            else:
                # AsPool refines cached and local icons to absolute filenames.
                value = str(raw_icon.get_filename() or "").strip()
                if not value or not os.path.isabs(value):
                    continue
            if not value or "\x00" in value:
                continue
            get_scale = getattr(raw_icon, "get_scale", None)
            collected.append(
                AppStreamIcon(
                    kind=kind,
                    value=value,
                    width=_parse_icon_int(raw_icon.get_width()),
                    height=_parse_icon_int(raw_icon.get_height()),
                    scale=max(
                        1,
                        _parse_icon_int(
                            get_scale() if callable(get_scale) else 1,
                            default=1,
                            maximum=8,
                        ),
                    ),
                )
            )
        return _dedupe_icons(collected)

    def _parse_appstream_file(
        self, file_path: str, *, metainfo_filename: str = ""
    ) -> None:
        base_name, _comp_suffix = _strip_compression_suffix(file_path.lower())
        if base_name.endswith((".yml", ".yaml")):
            self._parse_dep11_yaml_file(file_path)
            return
        resolved_metainfo = metainfo_filename
        if not resolved_metainfo and base_name.endswith(
            (".metainfo.xml", ".appdata.xml")
        ):
            resolved_metainfo = os.path.basename(file_path)
        self._parse_appstream_xml_file(file_path, metainfo_filename=resolved_metainfo)

    def _parse_appstream_xml_file(
        self, file_path: str, *, metainfo_filename: str = ""
    ) -> None:
        try:
            with open_compressed_xml_metadata(file_path) as stream:
                context = ET.iterparse(stream, events=("start", "end"))
                _event, root = next(context)
                root_tag = _local_name(root.tag)
                is_single_metainfo = root_tag in {"component", "application"}
                origin = (
                    (root.get("origin") or "").strip() if not is_single_metainfo else ""
                )
                architecture = (
                    (root.get("architecture") or "").strip()
                    if not is_single_metainfo
                    else ""
                )
                catalog_root = (
                    _catalog_root_for_file(file_path) if not is_single_metainfo else ""
                )
                element_stack: list[str] = [root_tag]
                for event, element in context:
                    tag = _local_name(element.tag)
                    if event == "start":
                        element_stack.append(tag)
                        continue
                    parent_tag = element_stack[-2] if len(element_stack) >= 2 else ""
                    element_stack.pop()
                    if (
                        parent_tag in {"component", "application"}
                        and tag in self._IGNORED_COMPONENT_CHILDREN
                    ):
                        element.clear()
                        continue
                    if tag not in {"component", "application"}:
                        continue
                    if is_single_metainfo and element is not root:
                        continue
                    self._index_xml_component(
                        element,
                        metainfo_filename=metainfo_filename
                        if is_single_metainfo
                        else "",
                        catalog_origin=origin,
                        catalog_architecture=architecture,
                        catalog_root=catalog_root,
                    )
                    element.clear()
                    if not is_single_metainfo:
                        root.clear()
        except _APPSTREAM_XML_PARSE_ERRORS:
            LOGGER.warning(
                "Could not parse AppStream metadata %s; skipping that file.",
                file_path,
                exc_info=True,
            )

    def _parse_dep11_yaml_file(self, file_path: str) -> None:
        try:
            with open_compressed_metadata(file_path) as stream:
                documents = _parse_dep11_yaml_stream(stream)
        except _DEP11_YAML_PARSE_ERRORS:
            LOGGER.warning(
                "Could not parse AppStream metadata %s; skipping that file.",
                file_path,
                exc_info=True,
            )
            return
        if not documents:
            return
        header = documents[0]
        if str(header.get("File") or "").strip().lower() != "dep-11":
            LOGGER.debug("Skipping non-DEP-11 YAML file %s.", file_path)
            return
        origin = header.get("Origin")
        architecture = header.get("Architecture")
        catalog_root = _catalog_root_for_file(file_path)
        for doc in documents[1:]:
            self._index_yaml_component(
                doc,
                catalog_origin=origin.strip() if isinstance(origin, str) else "",
                catalog_architecture=architecture.strip()
                if isinstance(architecture, str)
                else "",
                catalog_root=catalog_root,
            )

    def _index_xml_component(
        self,
        component: Any,
        *,
        metainfo_filename: str = "",
        catalog_origin: str = "",
        catalog_architecture: str = "",
        catalog_root: str = "",
    ) -> None:
        raw_type = (component.get("type") or "").strip().lower()
        component_type = self._canonical_type(raw_type)
        merge_kind = (component.get("merge") or "").strip().lower()

        id_element = _first_child(component, "id")
        component_id = (
            id_element.text.strip()
            if id_element is not None and id_element.text
            else ""
        )
        package_names = _unique_clean_strings(
            (child.text for child in _children(component, "pkgname")), lower=True
        )
        if not package_names:
            package_names = _unique_clean_strings(
                (
                    child.text
                    for child in _children(component, "bundle")
                    if child.get("type") == "package"
                ),
                lower=True,
            )
        source_element = _first_child(component, "source_pkgname")
        source_pkgname = (
            source_element.text.strip().lower()
            if source_element is not None and source_element.text
            else ""
        )
        categories_element = _first_child(component, "categories")
        categories = (
            _unique_clean_strings(
                (child.text for child in _children(categories_element, "category")),
                lower=True,
            )
            if categories_element is not None
            else ()
        )
        compulsory = _unique_clean_strings(
            child.text for child in _children(component, "compulsory_for_desktop")
        )
        launchable_desktop_ids = _unique_clean_strings(
            child.text
            for child in _children(component, "launchable")
            if (child.get("type") or "").strip().lower() == "desktop-id"
        )
        launchable_services = _unique_clean_strings(
            child.text
            for child in _children(component, "launchable")
            if (child.get("type") or "").strip().lower() == "service"
        )
        provided = self._xml_provided_values(_first_child(component, "provides"))
        icons = self._xml_icon_values(
            component, catalog_root=catalog_root, catalog_origin=catalog_origin
        )
        record = _build_component(
            component_id=component_id,
            component_type=component_type,
            pkgnames=package_names,
            source_pkgname=source_pkgname,
            categories=categories,
            launchable_desktop_ids=launchable_desktop_ids,
            launchable_services=launchable_services,
            compulsory_for_desktops=compulsory,
            provided=provided,
            metainfo_filename=metainfo_filename,
            catalog_origin=catalog_origin,
            catalog_architecture=catalog_architecture,
            icons=icons,
        )
        self._register_component(record, merge=merge_kind)

    @staticmethod
    def _xml_icon_values(
        component: Any, *, catalog_root: str = "", catalog_origin: str = ""
    ) -> tuple[AppStreamIcon, ...]:
        collected: list[AppStreamIcon] = []
        for child in _children(component, "icon"):
            kind = (child.get("type") or "").strip().lower()
            raw_text = (child.text or "").strip()
            if kind not in _LOCAL_ICON_KINDS or not raw_text or "\x00" in raw_text:
                continue
            width = _parse_icon_int(child.get("width"))
            height = _parse_icon_int(child.get("height"))
            scale = max(1, _parse_icon_int(child.get("scale"), default=1, maximum=8))
            if kind == "stock":
                collected.append(AppStreamIcon(kind="stock", value=raw_text))
            elif kind == "local":
                if os.path.isabs(raw_text):
                    collected.append(
                        AppStreamIcon(
                            kind="local",
                            value=raw_text,
                            width=width,
                            height=height,
                            scale=scale,
                        )
                    )
            else:
                collected.extend(
                    AppStreamIcon(
                        kind="cached",
                        value=path,
                        width=width,
                        height=height,
                        scale=scale,
                    )
                    for path in _cached_icon_paths(
                        catalog_root, catalog_origin, raw_text, width, height, scale
                    )
                )
        return _dedupe_icons(collected)

    @staticmethod
    def _xml_provided_values(
        provides_element: Any | None,
    ) -> dict[str, tuple[str, ...]]:
        if provides_element is None:
            return {}
        buckets: dict[str, list[str]] = {}
        direct_map = {
            "modalias": "provided_modaliases",
            "mediatype": "provided_mediatypes",
            "mimetype": "provided_mediatypes",
            "font": "provided_fonts",
            "binary": "provided_binaries",
            "library": "provided_libraries",
            "python3": "provided_python3",
            "id": "provided_ids",
        }
        for child in provides_element:
            text = (child.text or "").strip()
            if not text:
                continue
            tag = _local_name(child.tag)
            if tag == "dbus":
                dbus_type = (child.get("type") or "user").strip().lower()
                key = (
                    "provided_dbus_system"
                    if dbus_type == "system"
                    else "provided_dbus_user"
                )
                buckets.setdefault(key, []).append(text)
            elif tag == "firmware":
                fw_type = (child.get("type") or "runtime").strip().lower()
                key = (
                    "provided_firmware_flashed"
                    if fw_type == "flashed"
                    else "provided_firmware_runtime"
                )
                buckets.setdefault(key, []).append(text)
            else:
                field_name = direct_map.get(tag)
                if field_name is not None:
                    buckets.setdefault(field_name, []).append(text)
        return {key: _unique_clean_strings(values) for key, values in buckets.items()}

    def _index_yaml_component(
        self,
        doc: Mapping[str, Any],
        *,
        catalog_origin: str = "",
        catalog_architecture: str = "",
        catalog_root: str = "",
    ) -> None:
        raw_type = str(doc.get("Type") or "").strip().lower()
        component_type = self._canonical_type(raw_type)
        merge_kind = str(doc.get("Merge") or "").strip().lower()
        component_id = str(doc.get("ID") or "").strip()

        raw_package = doc.get("Package")
        raw_packages = doc.get("Packages")
        package_candidates: list[object] = []
        if isinstance(raw_package, str):
            package_candidates.append(raw_package)
        elif isinstance(raw_package, Sequence) and not isinstance(
            raw_package, (bytes, bytearray)
        ):
            package_candidates.extend(raw_package)
        if isinstance(raw_packages, Sequence) and not isinstance(
            raw_packages, (str, bytes)
        ):
            package_candidates.extend(raw_packages)
        package_names = _unique_clean_strings(package_candidates, lower=True)
        if not package_names:
            raw_bundles = doc.get("Bundles")
            if isinstance(raw_bundles, Sequence) and not isinstance(
                raw_bundles, (str, bytes)
            ):
                package_names = _unique_clean_strings(
                    (
                        bundle.get("id")
                        for bundle in raw_bundles
                        if isinstance(bundle, Mapping)
                        and str(bundle.get("type") or "").strip().lower() == "package"
                    ),
                    lower=True,
                )

        source_pkgname = str(doc.get("SourcePackage") or "").strip().lower()
        raw_categories = doc.get("Categories")
        categories = (
            _unique_clean_strings(raw_categories, lower=True)
            if isinstance(raw_categories, Sequence)
            and not isinstance(raw_categories, (str, bytes))
            else ()
        )
        raw_compulsory = doc.get("CompulsoryForDesktop")
        if isinstance(raw_compulsory, str):
            compulsory = _unique_clean_strings((raw_compulsory,))
        elif isinstance(raw_compulsory, Sequence) and not isinstance(
            raw_compulsory, (str, bytes)
        ):
            compulsory = _unique_clean_strings(raw_compulsory)
        else:
            compulsory = ()

        launchable_desktop_ids: tuple[str, ...] = ()
        launchable_services: tuple[str, ...] = ()
        raw_launchable = doc.get("Launchable")
        if isinstance(raw_launchable, Mapping):
            raw_desktop_ids = raw_launchable.get("desktop-id")
            if isinstance(raw_desktop_ids, Sequence) and not isinstance(
                raw_desktop_ids, (str, bytes)
            ):
                launchable_desktop_ids = _unique_clean_strings(raw_desktop_ids)
            elif isinstance(raw_desktop_ids, str):
                launchable_desktop_ids = _unique_clean_strings((raw_desktop_ids,))
            raw_services = raw_launchable.get("service")
            if isinstance(raw_services, Sequence) and not isinstance(
                raw_services, (str, bytes)
            ):
                launchable_services = _unique_clean_strings(raw_services)
            elif isinstance(raw_services, str):
                launchable_services = _unique_clean_strings((raw_services,))

        provided = self._yaml_provided_values(doc.get("Provides"))
        icons = self._yaml_icon_values(
            doc.get("Icon"), catalog_root=catalog_root, catalog_origin=catalog_origin
        )
        record = _build_component(
            component_id=component_id,
            component_type=component_type,
            pkgnames=package_names,
            source_pkgname=source_pkgname,
            categories=categories,
            launchable_desktop_ids=launchable_desktop_ids,
            launchable_services=launchable_services,
            compulsory_for_desktops=compulsory,
            provided=provided,
            catalog_origin=catalog_origin,
            catalog_architecture=catalog_architecture,
            icons=icons,
        )
        self._register_component(record, merge=merge_kind)

    @staticmethod
    def _yaml_icon_values(
        raw_icon: Any, *, catalog_root: str = "", catalog_origin: str = ""
    ) -> tuple[AppStreamIcon, ...]:
        if not isinstance(raw_icon, Mapping):
            return ()
        collected: list[AppStreamIcon] = []
        raw_stock = raw_icon.get("stock")
        if isinstance(raw_stock, str) and raw_stock.strip() and "\x00" not in raw_stock:
            collected.append(AppStreamIcon(kind="stock", value=raw_stock.strip()))
        elif isinstance(raw_stock, Sequence) and not isinstance(
            raw_stock, (bytes, bytearray)
        ):
            collected.extend(
                AppStreamIcon(kind="stock", value=item.strip())
                for item in raw_stock
                if isinstance(item, str) and item.strip() and "\x00" not in item
            )

        for kind in ("cached", "local"):
            entries = raw_icon.get(kind)
            if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes)):
                continue
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                raw_name = entry.get("name")
                if not isinstance(raw_name, str):
                    continue
                cleaned = raw_name.strip()
                if not cleaned or "\x00" in cleaned:
                    continue
                width = _parse_icon_int(entry.get("width"))
                height = _parse_icon_int(entry.get("height"))
                scale = max(
                    1, _parse_icon_int(entry.get("scale"), default=1, maximum=8)
                )
                if kind == "local":
                    if os.path.isabs(cleaned):
                        collected.append(
                            AppStreamIcon(
                                kind="local",
                                value=cleaned,
                                width=width,
                                height=height,
                                scale=scale,
                            )
                        )
                else:
                    collected.extend(
                        AppStreamIcon(
                            kind="cached",
                            value=path,
                            width=width,
                            height=height,
                            scale=scale,
                        )
                        for path in _cached_icon_paths(
                            catalog_root, catalog_origin, cleaned, width, height, scale
                        )
                    )
        return _dedupe_icons(collected)

    @staticmethod
    def _yaml_provided_values(raw_provides: Any) -> dict[str, tuple[str, ...]]:
        if not isinstance(raw_provides, Mapping):
            return {}
        buckets: dict[str, list[str]] = {}
        simple_lists = {
            "binaries": "provided_binaries",
            "libraries": "provided_libraries",
            "mediatypes": "provided_mediatypes",
            "mimetypes": "provided_mediatypes",
            "modaliases": "provided_modaliases",
            "python3": "provided_python3",
            "ids": "provided_ids",
        }
        for key, field_name in simple_lists.items():
            values = raw_provides.get(key)
            if isinstance(values, Sequence) and not isinstance(values, (str, bytes)):
                buckets.setdefault(field_name, []).extend(
                    str(item) for item in values if item is not None
                )

        raw_fonts = raw_provides.get("fonts")
        if isinstance(raw_fonts, Sequence) and not isinstance(raw_fonts, (str, bytes)):
            for entry in raw_fonts:
                if isinstance(entry, Mapping) and entry.get("name"):
                    buckets.setdefault("provided_fonts", []).append(str(entry["name"]))
                elif isinstance(entry, str):
                    buckets.setdefault("provided_fonts", []).append(entry)

        raw_dbus = raw_provides.get("dbus")
        if isinstance(raw_dbus, Sequence) and not isinstance(raw_dbus, (str, bytes)):
            for entry in raw_dbus:
                if not isinstance(entry, Mapping):
                    continue
                service = str(entry.get("service") or "").strip()
                if not service:
                    continue
                dbus_type = str(entry.get("type") or "user").strip().lower()
                field_name = (
                    "provided_dbus_system"
                    if dbus_type == "system"
                    else "provided_dbus_user"
                )
                buckets.setdefault(field_name, []).append(service)

        raw_firmware = raw_provides.get("firmware")
        if isinstance(raw_firmware, Sequence) and not isinstance(
            raw_firmware, (str, bytes)
        ):
            for entry in raw_firmware:
                if not isinstance(entry, Mapping):
                    continue
                fw_type = str(entry.get("type") or "runtime").strip().lower()
                if fw_type == "flashed":
                    value = str(entry.get("guid") or "").strip()
                    if value:
                        buckets.setdefault("provided_firmware_flashed", []).append(
                            value
                        )
                else:
                    value = str(entry.get("file") or "").strip()
                    if value:
                        buckets.setdefault("provided_firmware_runtime", []).append(
                            value
                        )

        return {key: _unique_clean_strings(values) for key, values in buckets.items()}

    def _apply_component_to_package(
        self, package_name: str, component: AppStreamComponent
    ) -> None:
        type_attribute = self._TYPE_TO_ATTRIBUTE.get(component.component_type)
        if type_attribute is not None:
            getattr(self, type_attribute).add(package_name)
        if component.component_type == "web-application":
            self.web_app_packages.add(package_name)
        if component.categories:
            self.pkg_xdg_categories.setdefault(package_name, set()).update(
                component.categories
            )
        if component.compulsory_for_desktops:
            self.pkg_compulsory_desktops.setdefault(package_name, set()).update(
                component.compulsory_for_desktops
            )
        if component.source_pkgname:
            self.pkg_source_packages[package_name] = component.source_pkgname

    def _register_component(
        self, component: AppStreamComponent, *, merge: str = ""
    ) -> None:
        if merge == "remove-component":
            self._remove_component_by_id(component.component_id)
            return
        if merge == "replace" and component.component_id:
            self._remove_component_by_id(component.component_id)

        cid = component.component_id.lower()
        if cid:
            self.component_id_components.setdefault(cid, []).append(component)
        if component.metainfo_filename:
            self.metainfo_components[component.metainfo_filename.lower()] = component
        if component.source_pkgname:
            self.source_pkg_components.setdefault(
                component.source_pkgname.lower(), []
            ).append(component)

        desktop_keys = list(component.launchable_desktop_ids)
        if (
            not desktop_keys
            and component.component_type in {"desktop-application", "web-application"}
            and cid.endswith(".desktop")
        ):
            desktop_keys.append(component.component_id)
        for desktop_id in desktop_keys:
            normalized_id = desktop_id.strip().lower()
            if normalized_id:
                self.desktop_id_components.setdefault(normalized_id, []).append(
                    component
                )

        for package_name in component.pkgnames:
            self.pkg_components.setdefault(package_name, []).append(component)
            self._apply_component_to_package(package_name, component)

    def _remove_component_by_id(self, component_id: str) -> None:
        target_id = component_id.strip().lower()
        if not target_id:
            return
        removed = self.component_id_components.pop(target_id, [])
        if not removed:
            return
        removed_ids = {id(item) for item in removed}
        affected_packages: set[str] = set()
        for item in removed:
            affected_packages.update(item.pkgnames)
            if item.metainfo_filename:
                existing = self.metainfo_components.get(item.metainfo_filename.lower())
                if existing is not None and id(existing) in removed_ids:
                    self.metainfo_components.pop(item.metainfo_filename.lower(), None)

        for index_map in (self.desktop_id_components, self.source_pkg_components):
            for key in list(index_map):
                kept = [item for item in index_map[key] if id(item) not in removed_ids]
                if kept:
                    index_map[key] = kept
                else:
                    index_map.pop(key, None)

        for pkg in affected_packages:
            kept = [
                item
                for item in self.pkg_components.get(pkg, ())
                if id(item) not in removed_ids
            ]
            if kept:
                self.pkg_components[pkg] = kept
            else:
                self.pkg_components.pop(pkg, None)
            self._recompute_package_indexes(pkg, kept)

    def _recompute_package_indexes(
        self, package_name: str, components: Sequence[AppStreamComponent]
    ) -> None:
        for attr in self._ALL_PACKAGE_TYPE_ATTRS:
            getattr(self, attr).discard(package_name)
        self.pkg_xdg_categories.pop(package_name, None)
        self.pkg_compulsory_desktops.pop(package_name, None)
        self.pkg_source_packages.pop(package_name, None)
        for item in components:
            self._apply_component_to_package(package_name, item)

    def component_for_metainfo(
        self, metainfo_filename: str
    ) -> AppStreamComponent | None:
        """Return a MetaInfo component matched by filename or derived ID."""
        basename = os.path.basename(metainfo_filename.strip()).lower()
        if not basename:
            return None
        direct = self.metainfo_components.get(basename)
        if direct is not None:
            return direct
        candidate_id = basename
        for suffix in (".metainfo.xml", ".appdata.xml"):
            if candidate_id.endswith(suffix):
                candidate_id = candidate_id[: -len(suffix)]
                break
        matches = self.component_id_components.get(candidate_id)
        if matches:
            return matches[0]
        if not candidate_id.endswith(".desktop"):
            desktop_matches = self.component_id_components.get(
                f"{candidate_id}.desktop"
            )
            if desktop_matches:
                return desktop_matches[0]
        return None

    def scoped_for_remote_package(
        self,
        package_name: str,
        *,
        repository: str,
        metainfo_files: Iterable[str] = (),
        desktop_ids: Iterable[str] = (),
        related_names: Iterable[str] = (),
    ) -> AppStreamCatalog:
        """Build a bounded view excluding catalog records from other known origins.

        Unknown or generic origins remain weaker evidence. AppStream origin is
        not an RPM version, and a catalog's architecture is not necessarily the
        architecture of every RPM it describes (for example, noarch packages).
        Installed MetaInfo files cannot verify a remote package's metadata.
        """
        view = AppStreamCatalog(load_catalog=False)
        candidates = list(
            self.components_for_package(
                package_name, metainfo_files=metainfo_files, desktop_ids=desktop_ids
            )
        )
        for raw_name in related_names:
            name = raw_name.strip().lower()
            if name:
                candidates.extend(self.pkg_components.get(name, ()))
                candidates.extend(self.source_pkg_components.get(name, ()))
        clean_repository = repository.strip()
        seen: set[int] = set()
        for component in candidates:
            comp_key = id(component)
            if (
                comp_key in seen
                or component.from_installed_metainfo
                or component.metainfo_filename
            ):
                continue
            seen.add(comp_key)
            origin = component.catalog_origin.strip()
            if (
                clean_repository
                and origin
                and origin != "os"
                and origin != clean_repository
            ):
                view.excluded_remote_origin_count += 1
                continue
            if not clean_repository or not origin or origin == "os":
                view.weak_remote_origin_count += 1
            view._register_component(component)
        return view

    def components_for_package(
        self,
        package_name: str,
        *,
        metainfo_files: Iterable[str] = (),
        desktop_ids: Iterable[str] = (),
    ) -> tuple[AppStreamComponent, ...]:
        """Resolve all AppStream components owned by ``package_name``.

        Explicit catalog ``pkgnames`` joins match directly.  MetaInfo filename
        and ``<launchable type="desktop-id">`` joins additionally enforce
        ``not comp.pkgnames or pkg in comp.pkgnames`` so an AppStream catalog
        record belonging to another package cannot attach by ID overlap alone.
        """
        pkg = package_name.strip().lower()
        if not pkg:
            return ()
        resolved: list[AppStreamComponent] = []
        seen: set[int] = set()

        def _add_if_new(comp: AppStreamComponent) -> None:
            obj_id = id(comp)
            if obj_id not in seen:
                seen.add(obj_id)
                resolved.append(comp)

        for comp in self.pkg_components.get(pkg, ()):
            _add_if_new(comp)

        for raw_metainfo in metainfo_files:
            basename = os.path.basename(raw_metainfo.strip()).lower()
            if not basename:
                continue
            candidates: list[AppStreamComponent] = []
            direct = self.metainfo_components.get(basename)
            if direct is not None:
                candidates.append(direct)
            component_id = basename
            for suffix in (".metainfo.xml", ".appdata.xml"):
                if component_id.endswith(suffix):
                    component_id = component_id[: -len(suffix)]
                    break
            candidates.extend(self.component_id_components.get(component_id, ()))
            if not component_id.endswith(".desktop"):
                candidates.extend(
                    self.component_id_components.get(f"{component_id}.desktop", ())
                )
            for metainfo_comp in candidates:
                if not metainfo_comp.pkgnames or pkg in metainfo_comp.pkgnames:
                    _add_if_new(metainfo_comp)

        for raw_desktop_id in desktop_ids:
            did = raw_desktop_id.strip().lower()
            if not did:
                continue
            candidates = list(self.desktop_id_components.get(did, ()))
            candidates.extend(self.component_id_components.get(did, ()))
            if did.endswith(".desktop"):
                candidates.extend(
                    self.component_id_components.get(did.removesuffix(".desktop"), ())
                )
            for comp in candidates:
                if not comp.pkgnames or pkg in comp.pkgnames:
                    _add_if_new(comp)

        return tuple(resolved)

    def compulsory_desktops_for_package(
        self,
        package_name: str,
        *,
        metainfo_files: Iterable[str] = (),
        desktop_ids: Iterable[str] = (),
    ) -> tuple[str, ...]:
        """Return sorted desktop environments marking this package compulsory."""
        pkg = package_name.strip().lower()
        desktops = set(self.pkg_compulsory_desktops.get(pkg, set()))
        for comp in self.components_for_package(
            pkg, metainfo_files=metainfo_files, desktop_ids=desktop_ids
        ):
            desktops.update(comp.compulsory_for_desktops)
        return tuple(sorted(desktops))


__all__ = (
    "AppStreamCatalog",
    "AppStreamComponent",
    "AppStreamIcon",
)
