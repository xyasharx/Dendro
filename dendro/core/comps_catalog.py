"""Thread-safe Fedora Comps XML and DNF5 daemon group catalog."""

from __future__ import annotations

import configparser
import glob
import io
import logging
import os
import re
import threading
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import astuple, dataclass
from types import MappingProxyType
from typing import Any, Final

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from dendro.core.metadata_codecs import (
    _MAX_JSON_CACHE_BYTES,
    _ZSTD_ERROR_TYPES,
    UnsupportedMetadataCompression,
    _compression_rank_map,
    _facade_attr,
    _first_child,
    _local_name,
    _metadata_fingerprint,
    _python_zstd_available,
    _read_bounded_regular_file,
    _read_validated_json_cache,
    _strip_compression_suffix,
    _unlink_quietly,
    _write_json_cache_atomically,
    _xdg_cache_home,
    _zstd_available,
    open_compressed_xml_metadata,
)
from dendro.core.process_utils import is_running_in_flatpak

LOGGER = logging.getLogger(__name__)

_CACHE_DIR_HASH_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(r"-[0-9a-fA-F]{8,}$")

_COMPS_XML_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    EOFError,
    ET.ParseError,
    DefusedXmlException,
    RecursionError,
    UnicodeError,
    ValueError,
    *_ZSTD_ERROR_TYPES,
)


@dataclass(frozen=True, slots=True)
class CompsMembership:
    """One observed group membership, retaining only facts the source supplied.

    Daemon repository IDs describe the merged group, not necessarily the
    individual package entry. Missing daemon architecture data is unknown.
    XML architecture attributes refer to the system base architecture.
    """

    group_id: str
    package_name: str
    package_type: str = ""
    package_type_flags: int = 0
    condition: str = ""
    group_arch: str = ""
    packagelist_arch: str = ""
    comps_arch: str = ""
    package_arch: str = ""
    basearchonly: str = ""
    source_kind: str = ""
    source_name: str = ""
    repositories: tuple[str, ...] = ()

    @property
    def has_unverified_arch_restriction(self) -> bool:
        return bool(
            self.group_arch
            or self.packagelist_arch
            or self.comps_arch
            or self.package_arch
            or self.basearchonly.strip().casefold() not in {"", "false", "0", "no"}
        )

    def matches_architecture(self, architecture: str) -> bool:
        """Return whether a verified package architecture satisfies arch constraints."""
        if not self.has_unverified_arch_restriction:
            return True
        arch = architecture.strip().casefold()
        if not arch:
            return False
        if (
            self.basearchonly.strip().casefold() not in {"", "false", "0", "no"}
            and arch == "noarch"
        ):
            return False
        for raw_allowed in (
            self.group_arch,
            self.packagelist_arch,
            self.comps_arch,
            self.package_arch,
        ):
            if not raw_allowed:
                continue
            allowed = {
                token.strip().casefold()
                for token in raw_allowed.split(",")
                if token.strip()
            }
            if allowed and arch not in allowed:
                return False
        return True


class FedoraCompsCatalog:
    """Thread-safe, auxiliary index of Fedora Comps group membership."""

    _instance: FedoraCompsCatalog | None = None
    _lock = threading.Lock()

    # Verified against Fedora 44/45 comps-f45.xml.in and taxonomy_registry.py.
    # Broad mixed groups such as ``standard`` or desktop-spin metapackages are
    # intentionally omitted so CLI utilities, docs, or themes are not forced
    # into critical system risk.
    COMPS_GROUP_MAP: Final[Mapping[str, str]] = MappingProxyType(
        {
            "core": "fedora_core",
            "base": "fedora_core",
            "critical-path-base": "fedora_core",
            "critical-path-anaconda": "fedora_core",
            "workstation-ostree-support": "fedora_core",
            "server-product": "fedora_core",
            "system-tools": "cli_tools",
            "security-lab": "cli_tools",
            "container-management": "cli_tools",
            "development-tools": "devel",
            "c-development": "devel",
            "d-development": "devel",
            "rpm-development-tools": "devel",
            "buildsys-build": "devel",
            "critical-path-build": "devel",
            "gnome-software-development": "devel",
            "kde-software-development": "devel",
            "kf6-software-development": "devel",
            "x-software-development": "devel",
            "xfce-software-development": "devel",
            "libreoffice-development": "devel",
            "development-libs": "c_libs",
            "haskell": "haskell_pkgs",
            "ocaml": "ocaml_pkgs",
            "perl": "perl_pkgs",
            "perl-web": "perl_pkgs",
            "php": "php_pkgs",
            "ruby": "ruby_pkgs",
            "rubyonrails": "ruby_pkgs",
            "mingw32": "mingw_pkgs",
            "java": "jvm_pkgs",
            "java-development": "jvm_pkgs",
            "javaenterprise": "jvm_pkgs",
            "base-graphical": "graphics_drivers",
            "base-x": "graphics_drivers",
            "fonts": "fonts",
            "legacy-fonts": "fonts",
            "input-methods": "desktop_addons",
            "window-managers": "desktop_addons",
            "swaywm": "desktop_addons",
            "compiz": "desktop_addons",
            "desktop-accessibility": "desktop_addons",
            "guest-agents": "systemd_services",
            "guest-desktop-agents": "systemd_services",
            "networkmanager-submodules": "systemd_services",
            "directory-server": "systemd_services",
            "dns-server": "systemd_services",
            "freeipa-server": "systemd_services",
            "ftp-server": "systemd_services",
            "ha": "systemd_services",
            "haproxy": "systemd_services",
            "load-balancer": "systemd_services",
            "mail-server": "systemd_services",
            "mysql": "systemd_services",
            "network-server": "systemd_services",
            "news-server": "systemd_services",
            "printing": "systemd_services",
            "smb-server": "systemd_services",
            "sql-server": "systemd_services",
            "tomcat": "systemd_services",
            "virtualization-headless": "systemd_services",
            "web-server": "systemd_services",
            "headless-management": "systemd_services",
        }
    )

    _DOMAIN_PRIORITY: Final[Mapping[str, int]] = MappingProxyType(
        {
            "fedora_core": 100,
            "security_pkgs": 90,
            "haskell_pkgs": 85,
            "ocaml_pkgs": 85,
            "perl_pkgs": 85,
            "php_pkgs": 85,
            "ruby_pkgs": 85,
            "mingw_pkgs": 85,
            "jvm_pkgs": 85,
            "graphics_drivers": 80,
            "fonts": 80,
            "desktop_addons": 75,
            "cli_tools": 70,
            "systemd_services": 65,
            "c_libs": 60,
            "devel": 50,
        }
    )

    _REPO_CONFIG_PATTERNS: Final[tuple[str, ...]] = (
        "/usr/share/dnf5/repos.d/*.repo",
        "/etc/dnf/repos.d/*.repo",
        "/etc/distro.repos.d/*.repo",
        "/etc/yum.repos.d/*.repo",
        "/usr/share/dnf5/repos.override.d/*.repo",
        "/etc/dnf/repos.override.d/*.repo",
    )

    def __init__(
        self,
        *,
        load_comps: bool = True,
        use_daemon: bool | None = None,
    ) -> None:
        self.package_to_comps: dict[str, str] = {}
        self._package_groups: dict[str, set[str]] = {}
        self._package_memberships: dict[str, set[CompsMembership]] = {}
        self._instance_lock = threading.RLock()
        self._daemon_fetch_lock = threading.Lock()
        self._loaded = False
        self._daemon_groups_loaded = False
        self._daemon_groups_unsupported = False
        if load_comps:
            self._load_comps(use_daemon=use_daemon)

    @property
    def daemon_groups_loaded(self) -> bool:
        with self._instance_lock:
            return self._daemon_groups_loaded

    # Version 1 discarded membership details and cannot safely be upgraded.
    _CACHE_VERSION: Final[int] = 2
    _COMPS_STREAM_KEEP_TAGS: Final[frozenset[str]] = frozenset(
        {"comps", "group", "id", "packagelist", "packagereq"}
    )

    @staticmethod
    def _cache_file_path() -> str:
        return os.path.join(_xdg_cache_home(), "dendro", "comps-index-v2.json")

    @classmethod
    def get_instance(cls) -> FedoraCompsCatalog:
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Drop the cached singleton so subsequent reads reload Comps groups."""
        with cls._lock:
            cls._instance = None
            _unlink_quietly(cls._cache_file_path())

    @classmethod
    def _configured_repo_states(cls) -> dict[str, bool]:
        """Return explicit repo enabled states from DNF/DNF5 ``.repo`` files."""
        states: dict[str, bool] = {}
        for pattern in cls._REPO_CONFIG_PATTERNS:
            for repo_file in sorted(glob.glob(pattern, recursive=False)):
                # DNF5 accepts duplicate options in .repo files with last-wins
                # semantics; strict=False avoids discarding the entire file.
                parser = configparser.RawConfigParser(strict=False)
                try:
                    with open(repo_file, encoding="utf-8", errors="replace") as handle:
                        parser.read_file(handle)
                except (OSError, configparser.Error):
                    continue
                for section in parser.sections():
                    repoid = section.strip()
                    if not repoid or repoid.lower() == "main":
                        continue
                    if parser.has_option(section, "enabled"):
                        with suppress(ValueError):
                            states[repoid] = parser.getboolean(section, "enabled")
        return states

    @staticmethod
    def _repoid_for_cache_dir(cache_dir: str) -> str:
        repoid_file = os.path.join(cache_dir, "attrs", "repoid")
        with (
            suppress(OSError),
            open(repoid_file, encoding="utf-8", errors="replace") as handle,
        ):
            value = handle.read().strip()
            if value:
                return value
        return _CACHE_DIR_HASH_SUFFIX_RE.sub("", os.path.basename(cache_dir))

    @staticmethod
    def _parse_repomd_group_file(repomd_path: str, cache_dir: str) -> str | None:
        """Select the single active supported group metadata path in ``repomd.xml``."""
        zstd_supported = _zstd_available()
        zck_supported = _python_zstd_available()
        type_rank = {
            "group": 0,
            "group_zst": 1 if zstd_supported else 99,
            "group_xz": 2,
            "group_bz2": 3,
            "group_gz": 4,
            "group_zck": 5 if zck_supported else 99,
        }
        try:
            payload = _read_bounded_regular_file(
                repomd_path, _MAX_JSON_CACHE_BYTES, kind="repomd.xml"
            )
            tree = ET.parse(io.BytesIO(payload))
        except (
            OSError,
            ET.ParseError,
            DefusedXmlException,
            RecursionError,
            ValueError,
        ):
            return None

        root = tree.getroot()
        if root is None:
            return None

        cache_real = os.path.realpath(cache_dir)
        repomd_dir = os.path.dirname(repomd_path)
        candidates: list[tuple[int, str]] = []
        for elem in root:
            if _local_name(elem.tag) != "data":
                continue
            data_type = (elem.attrib.get("type") or "").strip().lower()
            rank = type_rank.get(data_type)
            if rank is None or rank >= 99:
                continue
            loc = _first_child(elem, "location")
            if loc is None:
                continue
            href = (loc.attrib.get("href") or "").strip()
            if not href or os.path.isabs(href):
                continue
            for base_dir in (cache_dir, repomd_dir):
                candidate = os.path.realpath(os.path.join(base_dir, href))
                try:
                    common = os.path.commonpath((cache_real, candidate))
                except ValueError:
                    continue
                if common == cache_real and os.path.isfile(candidate):
                    candidates.append((rank, candidate))
                    break

        if not candidates:
            return None
        candidates.sort(key=lambda item: (item[0], item[1]))
        return candidates[0][1]

    @staticmethod
    def _deduplicate_comps_paths(paths: Sequence[str]) -> list[str]:
        rank = _compression_rank_map()
        chosen: dict[str, tuple[int, str]] = {}
        for path in sorted(paths):
            base_name, comp_suffix = _strip_compression_suffix(os.path.basename(path))
            file_rank = rank.get(comp_suffix, 50)
            previous = chosen.get(base_name)
            if previous is None or file_rank < previous[0]:
                chosen[base_name] = (file_rank, path)
        return [chosen[key][1] for key in sorted(chosen)]

    @classmethod
    def _discover_local_comps_files(cls) -> list[str]:
        """Discover local ``@System`` and active enabled repo Comps XML files."""
        sysimage_patterns = (
            "/usr/lib/sysimage/libdnf5/comps_groups/groups/*.xml",
            "/usr/lib/sysimage/libdnf5/comps_groups/*.xml",
        )
        sysimage_chosen: dict[str, str] = {}
        for pattern in sysimage_patterns:
            for path in sorted(glob.glob(pattern, recursive=False)):
                stem = os.path.basename(path)
                if stem not in sysimage_chosen:
                    sysimage_chosen[stem] = path

        repomd_patterns = (
            "/var/cache/libdnf5/*/repodata/repomd.xml",
            "/var/cache/dnf5daemon-server/*/repodata/repomd.xml",
            "/var/cache/dnf/*/repodata/repomd.xml",
            "/var/cache/rpm-ostree/repomd/*/repomd.xml",
            os.path.expanduser("~/.cache/libdnf5/*/repodata/repomd.xml"),
        )
        comps_patterns = (
            "/var/cache/libdnf5/*/repodata/*comps*.xml*",
            "/var/cache/dnf5daemon-server/*/repodata/*comps*.xml*",
            "/var/cache/dnf/*/repodata/*comps*.xml*",
            "/var/cache/rpm-ostree/repomd/*/*comps*.xml*",
            os.path.expanduser("~/.cache/libdnf5/*/repodata/*comps*.xml*"),
        )

        repo_states = cls._configured_repo_states()
        repomd_by_dir: dict[str, str] = {}
        comps_by_dir: dict[str, list[str]] = {}

        def _cache_dir_for_metadata(path: str) -> str:
            parent = os.path.dirname(path)
            if os.path.basename(parent) == "repodata":
                return os.path.dirname(parent)
            return parent

        for pattern in repomd_patterns:
            for path in glob.glob(pattern, recursive=False):
                cache_dir = _cache_dir_for_metadata(path)
                if os.path.basename(path) == "repomd.xml":
                    repomd_by_dir.setdefault(cache_dir, path)
                else:
                    comps_by_dir.setdefault(cache_dir, []).append(path)

        for pattern in comps_patterns:
            for path in glob.glob(pattern, recursive=False):
                cache_dir = _cache_dir_for_metadata(path)
                comps_by_dir.setdefault(cache_dir, []).append(path)

        best_dir_by_repoid: dict[str, tuple[float, int, str]] = {}
        for cache_dir in sorted(set(repomd_by_dir) | set(comps_by_dir)):
            repoid = cls._repoid_for_cache_dir(cache_dir)
            if repo_states.get(repoid) is False:
                continue
            mtime = 0.0
            repomd_path = repomd_by_dir.get(cache_dir)
            if repomd_path is not None:
                try:
                    mtime = os.path.getmtime(repomd_path)
                except OSError:
                    mtime = 0.0
            else:
                for path in comps_by_dir.get(cache_dir, ()):
                    with suppress(OSError):
                        mtime = max(mtime, os.path.getmtime(path))
            is_libdnf5 = (
                1 if ("libdnf5" in cache_dir or "dnf5daemon-server" in cache_dir) else 0
            )
            score = (mtime, is_libdnf5, cache_dir)
            existing = best_dir_by_repoid.get(repoid)
            if existing is None or score > existing:
                best_dir_by_repoid[repoid] = score

        selected_files = [sysimage_chosen[key] for key in sorted(sysimage_chosen)]
        for repoid in sorted(best_dir_by_repoid):
            cache_dir = best_dir_by_repoid[repoid][2]
            repomd_path = repomd_by_dir.get(cache_dir)
            if repomd_path is not None and os.path.isfile(repomd_path):
                active = cls._parse_repomd_group_file(repomd_path, cache_dir)
                if active is not None:
                    selected_files.append(active)
                continue
            direct_paths = comps_by_dir.get(cache_dir, ())
            selected_files.extend(cls._deduplicate_comps_paths(direct_paths))

        return selected_files

    def _load_comps(self, *, use_daemon: bool | None = None) -> None:
        with self._instance_lock:
            if self._loaded:
                return

        flatpak_check = _facade_attr("is_running_in_flatpak", is_running_in_flatpak)
        if use_daemon is True or (use_daemon is None and flatpak_check()):
            loaded_via_daemon = self.ensure_daemon_groups(
                scope="all",
                load_system_repo=True,
                load_available_repos=True,
            )
            if loaded_via_daemon or use_daemon is True:
                with self._instance_lock:
                    self._loaded = True
                return

        files = self._discover_local_comps_files()
        has_repo_comps = any(
            not path.startswith("/usr/lib/sysimage/libdnf5/comps_groups/")
            for path in files
        )
        fingerprint = (
            _metadata_fingerprint(files) if use_daemon is None and files else None
        )
        loaded_from_cache = fingerprint is not None and self._load_from_json_cache(
            fingerprint
        )
        if not loaded_from_cache:
            reported_unsupported_codecs: set[str] = set()

            for file_path in files:
                try:
                    with open_compressed_xml_metadata(file_path) as stream:
                        self._index_comps_stream(stream, source_name=file_path)
                except UnsupportedMetadataCompression as exc:
                    reason = str(exc)
                    if reason not in reported_unsupported_codecs:
                        LOGGER.info(
                            "Skipping Fedora Comps metadata %s: %s", file_path, reason
                        )
                        reported_unsupported_codecs.add(reason)
                except _COMPS_XML_PARSE_ERRORS:
                    LOGGER.warning(
                        "Could not parse Fedora Comps metadata %s; skipping that file.",
                        file_path,
                        exc_info=True,
                    )

            with self._instance_lock:
                has_loaded_groups = bool(self._package_groups)
            if fingerprint is not None and has_loaded_groups:
                self._save_to_json_cache(fingerprint)

        if use_daemon is None and not has_repo_comps:
            with self._instance_lock:
                has_loaded_groups = bool(self._package_groups)
            if has_loaded_groups:
                self.ensure_daemon_groups(
                    scope="all",
                    load_system_repo=True,
                    load_available_repos=True,
                )
            else:
                self.ensure_daemon_groups(
                    scope="installed",
                    load_system_repo=True,
                    load_available_repos=False,
                )

        with self._instance_lock:
            self._loaded = True

    def _load_from_json_cache(self, fingerprint: list[list[Any]]) -> bool:
        cached = _read_validated_json_cache(
            self._cache_file_path(),
            fingerprint,
            expected_version=self._CACHE_VERSION,
        )
        if cached is None:
            return False
        raw_memberships = cached.get("memberships")
        if not isinstance(raw_memberships, list):
            return False
        memberships: list[CompsMembership] = []
        for entry in raw_memberships:
            if not isinstance(entry, list) or len(entry) != 13:
                return False
            if not all(
                isinstance(entry[i], str) for i in (0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11)
            ):
                return False
            if not isinstance(entry[3], int) or isinstance(entry[3], bool):
                return False
            if not isinstance(entry[12], list) or not all(
                isinstance(repo, str) for repo in entry[12]
            ):
                return False
            membership = CompsMembership(
                group_id=entry[0],
                package_name=entry[1],
                package_type=entry[2],
                package_type_flags=entry[3],
                condition=entry[4],
                group_arch=entry[5],
                packagelist_arch=entry[6],
                comps_arch=entry[7],
                package_arch=entry[8],
                basearchonly=entry[9],
                source_kind=entry[10],
                source_name=entry[11],
                repositories=tuple(entry[12]),
            )
            if not membership.group_id or not membership.package_name:
                return False
            memberships.append(membership)
        with self._instance_lock:
            for membership in memberships:
                self._record_membership_unlocked(membership)
        return True

    def _save_to_json_cache(self, fingerprint: list[list[Any]]) -> None:
        with self._instance_lock:
            memberships = [
                astuple(membership)
                for entries in self._package_memberships.values()
                for membership in entries
            ]
        payload = {
            "version": self._CACHE_VERSION,
            "fingerprint": fingerprint,
            "memberships": sorted(memberships),
        }
        _write_json_cache_atomically(self._cache_file_path(), payload)

    def _record_membership_unlocked(self, membership: CompsMembership) -> None:
        clean_group = membership.group_id
        clean_pkg = membership.package_name
        if not clean_group or not clean_pkg:
            return
        entries = self._package_memberships.setdefault(clean_pkg, set())
        if membership in entries:
            return
        entries.add(membership)
        self._package_groups.setdefault(clean_pkg, set()).add(clean_group)
        domains = {
            domain
            for entry in entries
            if (domain := self.COMPS_GROUP_MAP.get(entry.group_id))
        }
        if domains:
            highest = max(self._DOMAIN_PRIORITY.get(domain, 0) for domain in domains)
            strongest = {
                domain
                for domain in domains
                if self._DOMAIN_PRIORITY.get(domain, 0) == highest
            }
            if len(strongest) == 1:
                domain = next(iter(strongest))
                if any(
                    not entry.has_unverified_arch_restriction
                    and self.COMPS_GROUP_MAP.get(entry.group_id) == domain
                    for entry in entries
                ):
                    self.package_to_comps[clean_pkg] = domain
                    return
        self.package_to_comps.pop(clean_pkg, None)

    def _record_group_package_unlocked(self, group_id: str, package_name: str) -> None:
        self._record_membership_unlocked(
            CompsMembership(group_id.strip().lower(), package_name.strip().lower())
        )

    def _record_group_package(self, group_id: str, package_name: str) -> None:
        with self._instance_lock:
            self._record_group_package_unlocked(group_id, package_name)

    def merge_daemon_groups(self, groups: Iterable[Any]) -> int:
        """Index ``DnfCompsGroup`` items returned by ``org.rpm.dnf.v0.comps.Group``."""
        count = 0
        with self._instance_lock:
            for group in groups:
                groupid = (
                    group.get("groupid", "")
                    if isinstance(group, Mapping)
                    else getattr(group, "groupid", "")
                )
                clean_group = str(groupid or "").strip().lower()
                if not clean_group:
                    continue
                packages = (
                    group.get("packages", ())
                    if isinstance(group, Mapping)
                    else getattr(group, "packages", ())
                )
                count += 1
                repos = (
                    group.get("repos", ())
                    if isinstance(group, Mapping)
                    else getattr(group, "repos", ())
                )
                if isinstance(repos, str):
                    repos = (repos,)
                elif isinstance(repos, (bytes, bytearray)):
                    repos = ()
                repositories = tuple(
                    sorted({str(repo) for repo in (repos or ()) if repo})
                )
                if isinstance(packages, (str, bytes, bytearray)):
                    packages = ()
                for pkg in packages or ():
                    pkg_name = (
                        pkg
                        if isinstance(pkg, str)
                        else (
                            pkg.get("name", "")
                            if isinstance(pkg, Mapping)
                            else getattr(pkg, "name", "")
                        )
                    )
                    if pkg_name:

                        def field(
                            name: str, default: Any = "", *, item: Any = pkg
                        ) -> Any:
                            if isinstance(item, Mapping):
                                return item.get(name, default)
                            return getattr(item, name, default)

                        raw_type = field("package_type", field("type", 0))
                        flags = (
                            raw_type
                            if isinstance(raw_type, int)
                            and not isinstance(raw_type, bool)
                            else 0
                        )
                        type_name = (
                            raw_type.strip().lower()
                            if isinstance(raw_type, str)
                            else ""
                        )
                        self._record_membership_unlocked(
                            CompsMembership(
                                clean_group,
                                str(pkg_name).strip().lower(),
                                package_type=type_name,
                                package_type_flags=flags,
                                condition=str(
                                    field("condition", field("requires")) or ""
                                ),
                                source_kind="daemon",
                                repositories=repositories,
                            )
                        )
            self._daemon_groups_loaded = True
        return count

    def ensure_daemon_groups(
        self,
        client: Any = None,
        *,
        scope: str = "all",
        load_system_repo: bool = True,
        load_available_repos: bool = True,
    ) -> bool:
        """Best-effort load of Comps groups from ``dnf5daemon-server``."""
        with self._instance_lock:
            if self._daemon_groups_loaded or self._daemon_groups_unsupported:
                return False

        with self._daemon_fetch_lock:
            with self._instance_lock:
                if self._daemon_groups_loaded or self._daemon_groups_unsupported:
                    return False

            from dendro.core.dnf5daemon import (
                Dnf5DaemonClient,
                Dnf5DaemonError,
                Dnf5DaemonUnsupportedError,
            )

            owns_client = False
            active_client = client
            if active_client is None:
                try:
                    active_client = Dnf5DaemonClient()
                    owns_client = True
                except (Dnf5DaemonError, OSError, RuntimeError):
                    return False

            try:
                list_groups_fn = getattr(active_client, "list_groups", None)
                if not callable(list_groups_fn):
                    return False
                groups = list_groups_fn(
                    scope=scope,
                    with_hidden=True,
                    attributes=("groupid", "packages", "repos"),
                    load_system_repo=load_system_repo,
                    load_available_repos=load_available_repos,
                )
                self.merge_daemon_groups(groups)
                return True
            except Dnf5DaemonUnsupportedError:
                with self._instance_lock:
                    self._daemon_groups_unsupported = True
                return False
            except (Dnf5DaemonError, OSError, RuntimeError, ValueError):
                LOGGER.debug(
                    "Could not load Fedora Comps groups via DNF5 daemon.",
                    exc_info=True,
                )
                return False
            finally:
                if owns_client:
                    close_fn = getattr(active_client, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            LOGGER.debug(
                                "Failed closing temporary DNF5 daemon client.",
                                exc_info=True,
                            )

    def _index_comps_stream(self, stream: Any, *, source_name: str = "") -> None:
        group_id = ""
        group_arch = ""
        list_arch = ""
        comps_arch = ""
        pending: list[tuple[str, dict[str, str], str]] = []
        element_stack: list[str] = []
        with self._instance_lock:
            for event, element in ET.iterparse(stream, events=("start", "end")):
                tag = _local_name(element.tag)
                if event == "start":
                    element_stack.append(tag)
                    if tag == "comps" and len(element_stack) == 1:
                        comps_arch = (element.attrib.get("arch") or "").strip()
                    elif (
                        tag == "packagelist"
                        and len(element_stack) == 3
                        and element_stack[0] == "comps"
                        and element_stack[1] == "group"
                    ):
                        list_arch = (element.attrib.get("arch") or "").strip()
                    elif (
                        tag == "group"
                        and len(element_stack) == 2
                        and element_stack[0] == "comps"
                    ):
                        group_id = ""
                        group_arch = (element.attrib.get("arch") or "").strip()
                        pending = []
                    continue

                parent_tag = element_stack[-2] if len(element_stack) > 1 else ""
                if tag == "id" and parent_tag == "group" and element.text:
                    group_id = element.text.strip().lower()
                elif (
                    tag == "packagereq" and parent_tag == "packagelist" and element.text
                ):
                    pending.append(
                        (element.text.strip().lower(), dict(element.attrib), list_arch)
                    )
                    element.clear()
                elif tag == "group" and parent_tag == "comps":
                    if group_id:
                        for package, attrs, package_list_arch in pending:
                            self._record_membership_unlocked(
                                CompsMembership(
                                    group_id,
                                    package,
                                    package_type=(attrs.get("type") or "")
                                    .strip()
                                    .lower(),
                                    condition=(attrs.get("requires") or "").strip(),
                                    group_arch=group_arch,
                                    packagelist_arch=package_list_arch,
                                    comps_arch=comps_arch,
                                    package_arch=(attrs.get("arch") or "").strip(),
                                    basearchonly=(
                                        attrs.get("basearchonly") or ""
                                    ).strip(),
                                    source_kind="xml",
                                    source_name=source_name,
                                )
                            )
                    pending = []
                    group_id = ""
                    element.clear()
                elif tag not in self._COMPS_STREAM_KEEP_TAGS:
                    element.clear()
                element_stack.pop()

    def get_memberships_for_package(
        self, package_name: str
    ) -> tuple[CompsMembership, ...]:
        """Return source records without assuming their install conditions apply."""
        with self._instance_lock:
            entries = self._package_memberships.get(package_name.strip().lower(), set())
            return tuple(sorted(entries, key=astuple))

    def get_conflicting_domains_for_package(
        self, package_name: str, *, architecture: str = ""
    ) -> tuple[str, ...]:
        """Return equally strongest possible domains, if they conflict."""
        with self._instance_lock:
            entries = self._package_memberships.get(package_name.strip().lower(), set())
            if architecture:
                entries = {
                    entry
                    for entry in entries
                    if entry.matches_architecture(architecture)
                }
            domains = {
                domain
                for entry in entries
                if (domain := self.COMPS_GROUP_MAP.get(entry.group_id))
            }
            if not domains:
                return ()
            highest = max(self._DOMAIN_PRIORITY.get(domain, 0) for domain in domains)
            strongest = tuple(
                sorted(
                    domain
                    for domain in domains
                    if self._DOMAIN_PRIORITY.get(domain, 0) == highest
                )
            )
            return strongest if len(strongest) > 1 else ()

    def get_groups_for_package(self, package_name: str) -> tuple[str, ...]:
        with self._instance_lock:
            groups = self._package_groups.get(package_name.strip().lower())
            return tuple(sorted(groups)) if groups else ()

    def get_domain_for_package(
        self, package_name: str, *, architecture: str = ""
    ) -> str | None:
        pkg = package_name.strip().lower()
        with self._instance_lock:
            direct = self.package_to_comps.get(pkg)
            if direct is not None or not architecture:
                return direct
            entries = self._package_memberships.get(pkg, set())
            matching = [
                (entry, domain)
                for entry in entries
                if entry.matches_architecture(architecture)
                and (domain := self.COMPS_GROUP_MAP.get(entry.group_id))
            ]
            if not matching:
                return None
            domains = {domain for _entry, domain in matching}
            highest = max(self._DOMAIN_PRIORITY.get(domain, 0) for domain in domains)
            strongest = {
                domain
                for domain in domains
                if self._DOMAIN_PRIORITY.get(domain, 0) == highest
            }
            return next(iter(strongest)) if len(strongest) == 1 else None

    def load_local_comps_groups(self, *, lang: str = "") -> tuple[Any, ...]:
        """Parse full ``DnfCompsGroup`` metadata from local Comps XML caches."""
        from dendro.core.dnf5daemon_types import (
            COMPS_PACKAGE_TYPE_CONDITIONAL,
            COMPS_PACKAGE_TYPE_DEFAULT,
            COMPS_PACKAGE_TYPE_MANDATORY,
            COMPS_PACKAGE_TYPE_OPTIONAL,
            DnfCompsGroup,
            DnfCompsPackage,
        )

        xml_lang_attr = "{http://www.w3.org/XML/1998/namespace}lang"
        tier_map = {
            "mandatory": COMPS_PACKAGE_TYPE_MANDATORY,
            "default": COMPS_PACKAGE_TYPE_DEFAULT,
            "optional": COMPS_PACKAGE_TYPE_OPTIONAL,
            "conditional": COMPS_PACKAGE_TYPE_CONDITIONAL,
        }
        normalized_lang = (
            str(lang or "").strip().split("@", 1)[0].split(".", 1)[0].replace("-", "_")
        )
        lang_candidates: list[str] = []
        if normalized_lang:
            lang_candidates.append(normalized_lang.casefold())
            if "_" in normalized_lang:
                lang_candidates.append(normalized_lang.split("_", 1)[0].casefold())

        def _pick_localized(values: dict[str, str]) -> str:
            for candidate in lang_candidates:
                matched = values.get(candidate, "")
                if matched:
                    return matched
            return ""

        files = self._discover_local_comps_files()
        merged: dict[str, dict[str, Any]] = {}
        reported_unsupported_codecs: set[str] = set()

        for file_path in files:
            try:
                with open_compressed_xml_metadata(file_path) as stream:
                    element_stack: list[str] = []
                    current: dict[str, Any] | None = None
                    for event, element in ET.iterparse(stream, events=("start", "end")):
                        tag = _local_name(element.tag)
                        if event == "start":
                            element_stack.append(tag)
                            if (
                                tag == "group"
                                and len(element_stack) == 2
                                and element_stack[0] == "comps"
                            ):
                                current = {
                                    "groupid": "",
                                    "name": "",
                                    "names_by_lang": {},
                                    "description": "",
                                    "descs_by_lang": {},
                                    "uservisible": True,
                                    "is_default": False,
                                    "order_int": 0,
                                    "langonly": "",
                                    "packages": {},
                                }
                            continue

                        parent_tag = element_stack[-2] if len(element_stack) > 1 else ""
                        if current is not None:
                            text = (element.text or "").strip()
                            if tag == "id" and parent_tag == "group" and text:
                                current["groupid"] = text
                            elif tag == "name" and parent_tag == "group" and text:
                                el_lang = (
                                    (element.attrib.get(xml_lang_attr) or "")
                                    .strip()
                                    .replace("-", "_")
                                    .casefold()
                                )
                                if el_lang:
                                    current["names_by_lang"][el_lang] = text
                                elif not current["name"]:
                                    current["name"] = text
                            elif (
                                tag == "description" and parent_tag == "group" and text
                            ):
                                el_lang = (
                                    (element.attrib.get(xml_lang_attr) or "")
                                    .strip()
                                    .replace("-", "_")
                                    .casefold()
                                )
                                if el_lang:
                                    current["descs_by_lang"][el_lang] = text
                                elif not current["description"]:
                                    current["description"] = text
                            elif (
                                tag == "uservisible" and parent_tag == "group" and text
                            ):
                                current["uservisible"] = text.casefold() in {
                                    "true",
                                    "1",
                                    "yes",
                                }
                            elif tag == "default" and parent_tag == "group" and text:
                                current["is_default"] = text.casefold() in {
                                    "true",
                                    "1",
                                    "yes",
                                }
                            elif (
                                tag == "display_order"
                                and parent_tag == "group"
                                and text
                            ):
                                with suppress(ValueError):
                                    current["order_int"] = int(text)
                            elif tag == "langonly" and parent_tag == "group" and text:
                                current["langonly"] = text
                            elif (
                                tag == "packagereq"
                                and parent_tag == "packagelist"
                                and text
                            ):
                                raw_type = (
                                    (element.attrib.get("type") or "default")
                                    .strip()
                                    .casefold()
                                )
                                pkg_type = tier_map.get(
                                    raw_type, COMPS_PACKAGE_TYPE_DEFAULT
                                )
                                cond = (element.attrib.get("requires") or "").strip()
                                existing_pkg = current["packages"].get(text)
                                if existing_pkg is None:
                                    current["packages"][text] = (pkg_type, cond)
                                else:
                                    current["packages"][text] = (
                                        existing_pkg[0] | pkg_type,
                                        existing_pkg[1] or cond,
                                    )
                            elif tag == "group" and parent_tag == "comps":
                                gid = current["groupid"]
                                if gid:
                                    bucket = merged.setdefault(
                                        gid,
                                        {
                                            "groupid": gid,
                                            "name": "",
                                            "names_by_lang": {},
                                            "description": "",
                                            "descs_by_lang": {},
                                            "uservisible": current["uservisible"],
                                            "is_default": current["is_default"],
                                            "order_int": current["order_int"],
                                            "langonly": current["langonly"],
                                            "packages": {},
                                        },
                                    )
                                    if not bucket["name"] and current["name"]:
                                        bucket["name"] = current["name"]
                                    bucket["names_by_lang"].update(
                                        current["names_by_lang"]
                                    )
                                    if (
                                        not bucket["description"]
                                        and current["description"]
                                    ):
                                        bucket["description"] = current["description"]
                                    bucket["descs_by_lang"].update(
                                        current["descs_by_lang"]
                                    )
                                    if current["order_int"] and not bucket["order_int"]:
                                        bucket["order_int"] = current["order_int"]
                                    if current["langonly"] and not bucket["langonly"]:
                                        bucket["langonly"] = current["langonly"]
                                    bucket["uservisible"] = (
                                        bucket["uservisible"] or current["uservisible"]
                                    )
                                    bucket["is_default"] = (
                                        bucket["is_default"] or current["is_default"]
                                    )
                                    for pname, (ptype, pcond) in current[
                                        "packages"
                                    ].items():
                                        prev = bucket["packages"].get(pname)
                                        if prev is None:
                                            bucket["packages"][pname] = (ptype, pcond)
                                        else:
                                            bucket["packages"][pname] = (
                                                prev[0] | ptype,
                                                prev[1] or pcond,
                                            )
                                current = None
                                element.clear()
                        if tag not in self._COMPS_STREAM_KEEP_TAGS:
                            element.clear()
                        element_stack.pop()
            except UnsupportedMetadataCompression as exc:
                reason = str(exc)
                if reason not in reported_unsupported_codecs:
                    LOGGER.info(
                        "Skipping local Fedora Comps metadata %s: %s",
                        file_path,
                        reason,
                    )
                    reported_unsupported_codecs.add(reason)
            except _COMPS_XML_PARSE_ERRORS:
                LOGGER.warning(
                    "Could not parse local Fedora Comps metadata %s; skipping.",
                    file_path,
                    exc_info=True,
                )

        result: list[DnfCompsGroup] = []
        for gid, item in merged.items():
            packages = tuple(
                DnfCompsPackage(
                    name=pname,
                    package_type=ptype,
                    condition=pcond,
                )
                for pname, (ptype, pcond) in item["packages"].items()
            )
            result.append(
                DnfCompsGroup(
                    groupid=gid,
                    name=item["name"],
                    installed=False,
                    uservisible=bool(item["uservisible"]),
                    repos=(),
                    packages=packages,
                    description=item["description"],
                    translated_name=_pick_localized(item["names_by_lang"]),
                    translated_description=_pick_localized(item["descs_by_lang"]),
                    order_int=int(item["order_int"]),
                    langonly=item["langonly"],
                    is_default=bool(item["is_default"]),
                    reason="",
                )
            )
        result.sort(key=lambda g: (g.order_int, g.display_name.casefold(), g.groupid))
        return tuple(result)


__all__ = (
    "CompsMembership",
    "FedoraCompsCatalog",
)
