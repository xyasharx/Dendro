"""Compatibility facade for Dendro's package metadata readers.

Metadata codecs and caches live in :mod:`dendro.core.metadata_codecs`, Fedora
Comps indexing in :mod:`dendro.core.comps_catalog`, AppStream 1.0 indexing in
:mod:`dendro.core.appstream_catalog`, RPM manifest anatomy in
:mod:`dendro.core.package_anatomy`, and FreeDesktop desktop-entry indexing in
:mod:`dendro.core.desktop_entries`.  This facade preserves every public and
test-visible symbol and hook without holding implementation bloat.
"""

from __future__ import annotations

import glob
import shutil

from dendro.core.appstream_catalog import (
    AppStreamCatalog,
    AppStreamComponent,
    AppStreamIcon,
)
from dendro.core.comps_catalog import FedoraCompsCatalog
from dendro.core.desktop_entries import (
    _SYSTEM_APPLICATIONS_DIRS,
    DEFAULT_XDG_DATA_DIRS,
    DesktopEntryMetadata,
    SystemDesktopIndex,
    _is_shown_in_desktop,
    _is_try_exec_available,
    _parse_desktop_string_list,
    _unescape_desktop_string,
    desktop_file_id_from_path,
    resolve_xdg_data_dirs,
)
from dendro.core.metadata_codecs import (
    _YAML_ERROR_TYPES,
    _ZSTD_ERROR_TYPES,
    UnsupportedMetadataCompression,
    _backports_zstd,
    _children,
    _decompress_zck_bytes,
    _decompress_zstd_bytes,
    _decompress_zstd_cli_file,
    _dir_has_entries,
    _first_child,
    _local_name,
    _metadata_fingerprint,
    _parse_dep11_yaml_stream,
    _python_zstd_available,
    _pyyaml,
    _read_validated_json_cache,
    _select_deduplicated_catalog_files,
    _stdlib_zstd,
    _strip_compression_suffix,
    _third_party_zstd,
    _unique_clean_strings,
    _unlink_quietly,
    _write_json_cache_atomically,
    _xdg_cache_home,
    _xdg_data_home,
    _zstd_available,
    _zstd_cli_binary,
    open_compressed_metadata,
    open_compressed_xml_metadata,
)
from dendro.core.package_anatomy import (
    DESKTOP_SESSION_DIRS,
    DEVELOPMENT_DATA_DIRS,
    GUI_TOOLKIT_DIR_KEYWORDS,
    MEDIA_PLUGIN_DIR_KEYWORDS,
    METAINFO_DATA_DIRS,
    REFERENCE_DATA_DIRS,
    REPOSITORY_CONFIGURATION_DIRS,
    SYSTEM_DATA_DIRS,
    XORG_DRIVER_DIRS,
    PackagePhysicalAnatomy,
    _matches_directory_prefix,
)
from dendro.core.process_utils import is_running_in_flatpak

__all__ = (
    "DEFAULT_XDG_DATA_DIRS",
    "DESKTOP_SESSION_DIRS",
    "DEVELOPMENT_DATA_DIRS",
    "GUI_TOOLKIT_DIR_KEYWORDS",
    "MEDIA_PLUGIN_DIR_KEYWORDS",
    "METAINFO_DATA_DIRS",
    "REFERENCE_DATA_DIRS",
    "REPOSITORY_CONFIGURATION_DIRS",
    "SYSTEM_DATA_DIRS",
    "XORG_DRIVER_DIRS",
    "_SYSTEM_APPLICATIONS_DIRS",
    "_YAML_ERROR_TYPES",
    "_ZSTD_ERROR_TYPES",
    "AppStreamCatalog",
    "AppStreamComponent",
    "AppStreamIcon",
    "DesktopEntryMetadata",
    "FedoraCompsCatalog",
    "PackagePhysicalAnatomy",
    "SystemDesktopIndex",
    "UnsupportedMetadataCompression",
    "_backports_zstd",
    "_children",
    "_decompress_zck_bytes",
    "_decompress_zstd_bytes",
    "_decompress_zstd_cli_file",
    "_dir_has_entries",
    "_first_child",
    "_is_shown_in_desktop",
    "_is_try_exec_available",
    "_local_name",
    "_matches_directory_prefix",
    "_metadata_fingerprint",
    "_parse_dep11_yaml_stream",
    "_parse_desktop_string_list",
    "_python_zstd_available",
    "_pyyaml",
    "_read_validated_json_cache",
    "_select_deduplicated_catalog_files",
    "_stdlib_zstd",
    "_strip_compression_suffix",
    "_third_party_zstd",
    "_unescape_desktop_string",
    "_unique_clean_strings",
    "_unlink_quietly",
    "_write_json_cache_atomically",
    "_xdg_cache_home",
    "_xdg_data_home",
    "_zstd_available",
    "_zstd_cli_binary",
    "desktop_file_id_from_path",
    "glob",
    "is_running_in_flatpak",
    "open_compressed_metadata",
    "open_compressed_xml_metadata",
    "resolve_xdg_data_dirs",
    "shutil",
)
