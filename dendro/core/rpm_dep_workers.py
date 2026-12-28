# dendro/core/rpm_dep_workers.py
"""Qt workers for RPM forward and reverse dependency graph resolution."""

from __future__ import annotations

import logging
import re
import subprocess
import sys
import threading
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.backend_parsers import (
    RPM_PACKAGE_NAME_PATTERN,
    parse_rpm_verify_line,
)
from dendro.core.capability_cache import SQLiteCapabilityCache
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.package_types import (
    DependencyNode,
    PackageInfo,
    PackageState,
    _decode_rpm_str,
)
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.rpm_inspection import (
    RPM_GLOBAL_LOCK,
    _header_matches_package,
    _rpm_query_target,
    create_rpm_transaction_set,
    rpm,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

LOGGER = logging.getLogger(__name__)

_RPMDB_BATCH_THRESHOLD: Final[int] = 8
_DEP_CONSTRAINT_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"([<>=]+)")
_SONAME_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(r"\.so(\.[0-9]+)*(\([^\)]*\))?$")


@dataclass(slots=True)
class _RpmCapabilityIndex:
    """Single-pass installed RPM database index for batched dependency resolution."""

    installed_versions: dict[str, str]
    provides_to_provider: dict[str, str]


def _read_header_tag(hdr: Any, tag: Any) -> Any:
    """Safely read an RPM tag from either a native header or a dict test double."""
    if isinstance(hdr, Mapping):
        return hdr.get(tag)
    try:
        return hdr[tag]
    except (KeyError, IndexError, TypeError):
        return None


def _build_rpm_capability_index(
    ts: object,
    rpm_mod: Any,
    cancel_event: threading.Event | None = None,
) -> _RpmCapabilityIndex | None:
    """Index installed package names, versions, and provides in one rpmdb scan."""
    with RPM_GLOBAL_LOCK:
        matches = None
        try:
            try:
                matches = ts.dbMatch()  # type: ignore[attr-defined]
            except TypeError:
                return None

            installed_versions: dict[str, str] = {}
            provides_to_provider: dict[str, str] = {}
            name_tag = getattr(rpm_mod, "RPMTAG_NAME", None)
            version_tag = getattr(rpm_mod, "RPMTAG_VERSION", None)
            release_tag = getattr(rpm_mod, "RPMTAG_RELEASE", None)
            provide_tag = getattr(rpm_mod, "RPMTAG_PROVIDENAME", None)

            for hdr in matches:
                if cancel_event is not None and cancel_event.is_set():
                    return None
                name = _decode_rpm_str(_read_header_tag(hdr, name_tag)).strip()
                if not name:
                    continue
                if name not in installed_versions:
                    version = (
                        _decode_rpm_str(_read_header_tag(hdr, version_tag)).strip()
                        if version_tag is not None
                        else ""
                    )
                    release = (
                        _decode_rpm_str(_read_header_tag(hdr, release_tag)).strip()
                        if release_tag is not None
                        else ""
                    )
                    installed_versions[name] = (
                        f"{version}-{release}" if release else version
                    )
                if provide_tag is not None:
                    provides = _read_header_tag(hdr, provide_tag) or ()
                    for raw_prov in provides:
                        prov = _decode_rpm_str(raw_prov)
                        if prov and prov not in provides_to_provider:
                            provides_to_provider[prov] = name
            return _RpmCapabilityIndex(
                installed_versions=installed_versions,
                provides_to_provider=provides_to_provider,
            )
        finally:
            if matches is not None:
                del matches


def _backend_hook(name: str, default: Any) -> Any:
    """Resolve optional monkeypatches applied to ``core.backend`` or ``core.rpm_workers``."""
    for mod_name in ("dendro.core.backend", "dendro.core.rpm_workers"):
        facade = sys.modules.get(mod_name)
        if facade is not None and hasattr(facade, name):
            candidate = getattr(facade, name)
            if candidate is not default:
                return candidate
    return default


def _get_host_environment() -> HostEnvironment:
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    if in_flatpak():
        return HostEnvironment.flatpak()
    environment = detect_host_environment()
    if environment.is_flatpak:
        return HostEnvironment.traditional()
    return environment


class BackendSignals(QObject):
    packages_loaded = pyqtSignal(list)
    orphans_loaded = pyqtSignal(set)
    userinstalled_loaded = pyqtSignal(set)
    install_reasons_loaded = pyqtSignal(dict)
    dependencies_resolved = pyqtSignal(str, list, object)
    reverse_dependencies_resolved = pyqtSignal(str, list)
    package_files_loaded = pyqtSignal(str, list)
    package_details_loaded = pyqtSignal(object)
    history_loaded = pyqtSignal(list)
    history_info_loaded = pyqtSignal(int, object)
    recent_changes_loaded = pyqtSignal(object)
    dry_run_finished = pyqtSignal(object)
    status_update = pyqtSignal(str)
    error_occurred = pyqtSignal(str, str)
    package_changelog_loaded = pyqtSignal(str, list)
    package_verification_finished = pyqtSignal(str, list)
    package_scriptlets_loaded = pyqtSignal(str, object)
    package_capabilities_loaded = pyqtSignal(str, object)
    remote_search_finished = pyqtSignal(str, list)
    system_updates_loaded = pyqtSignal(dict)
    repo_list_loaded = pyqtSignal(list)
    security_advisories_loaded = pyqtSignal(list)


class DependencyTreeWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        root_package: str,
        max_depth: int = 1,
        target_index: Any | None = None,
        package_info: PackageInfo | None = None,
        *,
        ancestor_names: tuple[str, ...] = (),
        base_depth: int = 1,
        max_nodes: int = 250,
    ):
        super().__init__()
        self.signals = BackendSignals()
        self.root_package = root_package
        self.max_depth = max(1, int(max_depth))
        self.target_index = target_index
        self.package_info = package_info
        self.ancestor_names = tuple(ancestor_names)
        self.base_depth = max(1, int(base_depth))
        self.max_nodes = max(1, int(max_nodes))
        self._is_cancelled = threading.Event()
        cache_cls = _backend_hook("SQLiteCapabilityCache", SQLiteCapabilityCache)
        self.cache = cache_cls.get_instance()
        self._db_index: _RpmCapabilityIndex | None = None

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.error_occurred.emit(
                self.root_package,
                flatpak_read_only_unavailable("Dependency inspection"),
            )
            return

        if (
            self.package_info is not None
            and self.package_info.state == PackageState.AVAILABLE
        ):
            self._run_available_package_dependencies()
            return

        create_ts = _backend_hook(
            "create_rpm_transaction_set", create_rpm_transaction_set
        )
        rpm_mod = _backend_hook("rpm", rpm)
        ts = create_ts()
        try:
            ancestor_set = set(self.ancestor_names) | {self.root_package}
            remaining_budget = [self.max_nodes]
            provider_versions: dict[str, str] = {}
            resolved_nodes = self._resolve_installed_hop(
                self.root_package,
                ts=ts,
                rpm_mod=rpm_mod,
                package_info=self.package_info,
                ancestor_set=ancestor_set,
                depth=self.base_depth,
                remaining_depth=self.max_depth,
                remaining_budget=remaining_budget,
                provider_versions=provider_versions,
            )

            if not self._is_cancelled.is_set():
                self.signals.dependencies_resolved.emit(
                    self.root_package, resolved_nodes, self.target_index
                )

        except Exception as ex:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.root_package,
                    tr("Dependency error: {detail}").format(detail=str(ex)),
                )
        finally:
            self._db_index = None
            if ts is not None:
                with RPM_GLOBAL_LOCK:
                    del ts

    def _run_available_package_dependencies(self) -> None:
        """Resolve one dependency hop for a remote/available package."""
        try:
            raw_reqs = list(self.package_info.requires) if self.package_info else []
            if not raw_reqs and self.package_info is not None:
                from dendro.core.dnf5daemon import Dnf5DaemonClient

                client_cls = _backend_hook("Dnf5DaemonClient", Dnf5DaemonClient)
                client = client_cls()
                try:
                    caps = client.query_package_capabilities(
                        self.package_info.name,
                        arch=self.package_info.arch,
                        epoch=self.package_info.epoch,
                        version=self.package_info.version,
                        release=self.package_info.release,
                        repo_id=self.package_info.repository,
                        scope="available",
                        cancel_event=self._is_cancelled,
                    )
                    raw_reqs = list(caps.requires)
                finally:
                    close_fn = getattr(client, "close", None)
                    if callable(close_fn):
                        with suppress(Exception):
                            close_fn()

            parsed_reqs: list[tuple[str, str, str]] = []
            for req in raw_reqs:
                clean_req = str(req).strip()
                if not clean_req or clean_req.startswith(
                    ("rpmlib(", "config(", "/", "rtld(", "(")
                ):
                    continue
                tokens = _DEP_CONSTRAINT_SPLIT_RE.split(clean_req, maxsplit=1)
                cap_name = tokens[0].strip()
                constraint = (tokens[1] + tokens[2]).strip() if len(tokens) == 3 else ""
                if cap_name:
                    parsed_reqs.append((clean_req, cap_name, constraint))

            if self._is_cancelled.is_set():
                return
            if not parsed_reqs:
                self.signals.dependencies_resolved.emit(
                    self.root_package, [], self.target_index
                )
                return

            create_ts = _backend_hook(
                "create_rpm_transaction_set", create_rpm_transaction_set
            )
            ts = create_ts()
            try:
                caps_to_query = [
                    cap for _, cap, _ in parsed_reqs if self.cache.get(cap) is None
                ]
                if caps_to_query and not self._is_cancelled.is_set():
                    self._resolve_capabilities_batch(caps_to_query, ts)
            finally:
                self._db_index = None
                if ts is not None:
                    with RPM_GLOBAL_LOCK:
                        del ts

            resolved: list[DependencyNode] = []
            seen_names: set[str] = {self.root_package}
            for raw_req, cap_name, constraint in parsed_reqs:
                if self._is_cancelled.is_set():
                    return
                if len(resolved) >= self.max_nodes:
                    break
                cached = self.cache.get(cap_name)
                is_sat, provider = cached or (False, cap_name)
                if provider in seen_names:
                    continue
                seen_names.add(provider)
                resolved.append(
                    DependencyNode(
                        raw_requirement=raw_req,
                        resolved_package_name=provider,
                        version_constraint=constraint,
                        is_satisfied=is_sat,
                        is_cycle=provider in self.ancestor_names,
                        depth=self.base_depth,
                    )
                )
            if not self._is_cancelled.is_set():
                self.signals.dependencies_resolved.emit(
                    self.root_package, resolved, self.target_index
                )
        except Exception as ex:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.root_package,
                    tr("Dependency error: {detail}").format(detail=str(ex)),
                )

    def _resolve_installed_hop(
        self,
        pkg_name: str,
        *,
        ts: object | None,
        rpm_mod: Any,
        package_info: PackageInfo | None,
        ancestor_set: set[str],
        depth: int,
        remaining_depth: int,
        remaining_budget: list[int],
        provider_versions: dict[str, str],
        expanded_subtrees: dict[str, list[DependencyNode]] | None = None,
    ) -> list[DependencyNode]:
        if self._is_cancelled.is_set() or remaining_budget[0] <= 0:
            return []
        if expanded_subtrees is None:
            expanded_subtrees = {}

        _raw_reqs, parsed_reqs = self._fetch_package_requires(
            pkg_name, ts, package_info
        )
        if not parsed_reqs or self._is_cancelled.is_set():
            return []

        caps_to_query = [
            cap_name
            for _, cap_name, _ in parsed_reqs
            if self.cache.get(cap_name) is None
        ]

        if caps_to_query and not self._is_cancelled.is_set():
            self._resolve_capabilities_batch(caps_to_query, ts)

        if ts is not None:
            missing_providers: list[str] = []
            seen_missing: set[str] = set()
            for _, cap_name, _ in parsed_reqs:
                cached = self.cache.get(cap_name)
                p_name = cached[1] if cached else cap_name
                if (
                    p_name
                    and p_name not in provider_versions
                    and p_name not in seen_missing
                ):
                    seen_missing.add(p_name)
                    missing_providers.append(p_name)

            if missing_providers:
                if (
                    self._db_index is None
                    and len(missing_providers) >= _RPMDB_BATCH_THRESHOLD
                ):
                    self._db_index = _build_rpm_capability_index(
                        ts, rpm_mod, self._is_cancelled
                    )
                if self._db_index is not None:
                    for p_name in missing_providers:
                        if p_name in self._db_index.installed_versions:
                            provider_versions[p_name] = (
                                self._db_index.installed_versions[p_name]
                            )
                else:
                    with RPM_GLOBAL_LOCK:
                        for p_name in missing_providers:
                            if self._is_cancelled.is_set():
                                return []
                            match = None
                            try:
                                match = ts.dbMatch("name", p_name)  # type: ignore[attr-defined]
                                for hdr in match:
                                    v = _decode_rpm_str(
                                        _read_header_tag(
                                            hdr,
                                            getattr(rpm_mod, "RPMTAG_VERSION", None),
                                        )
                                    )
                                    r = _decode_rpm_str(
                                        _read_header_tag(
                                            hdr,
                                            getattr(rpm_mod, "RPMTAG_RELEASE", None),
                                        )
                                    )
                                    provider_versions[p_name] = f"{v}-{r}" if r else v
                                    break
                            finally:
                                del match

        resolved_nodes: list[DependencyNode] = []
        seen_clean_names: set[str] = {pkg_name}
        ancestor_only = ancestor_set - {pkg_name}

        for raw_req, cap_name, constraint in parsed_reqs:
            if self._is_cancelled.is_set() or remaining_budget[0] <= 0:
                break

            cached = self.cache.get(cap_name)
            is_sat, provider = cached or (False, cap_name)

            if provider in seen_clean_names:
                continue
            seen_clean_names.add(provider)

            is_cycle = provider in ancestor_only
            inst_ver = provider_versions.get(provider, "")
            remaining_budget[0] -= 1

            sub_deps: list[DependencyNode] = []
            if (
                remaining_depth > 1
                and is_sat
                and not is_cycle
                and remaining_budget[0] > 0
                and provider not in expanded_subtrees
            ):
                next_ancestors = ancestor_set | {provider}
                try:
                    sub_deps = self._resolve_installed_hop(
                        provider,
                        ts=ts,
                        rpm_mod=rpm_mod,
                        package_info=None,
                        ancestor_set=next_ancestors,
                        depth=depth + 1,
                        remaining_depth=remaining_depth - 1,
                        remaining_budget=remaining_budget,
                        provider_versions=provider_versions,
                        expanded_subtrees=expanded_subtrees,
                    )
                    expanded_subtrees[provider] = sub_deps
                except LookupError:
                    sub_deps = []

            resolved_nodes.append(
                DependencyNode(
                    raw_requirement=raw_req,
                    resolved_package_name=provider,
                    version_constraint=constraint,
                    is_satisfied=is_sat,
                    is_cycle=is_cycle,
                    installed_version=inst_ver,
                    relation_kind="requires",
                    depth=depth,
                    sub_dependencies=sub_deps,
                )
            )

        return resolved_nodes

    def _fetch_package_requires(
        self,
        pkg_name: str,
        ts: object | None,
        package_info: PackageInfo | None = None,
    ) -> tuple[list[str], list[tuple[str, str, str]]]:
        raw_reqs: list[str] = []
        parsed_reqs: list[tuple[str, str, str]] = []
        rpm_mod = _backend_hook("rpm", rpm)

        if ts is not None:
            package_found = False
            with RPM_GLOBAL_LOCK:
                match = None
                try:
                    match = ts.dbMatch("name", pkg_name)  # type: ignore[attr-defined]
                    for hdr in match:
                        if not _header_matches_package(hdr, package_info):
                            continue
                        package_found = True
                        requires = hdr[rpm_mod.RPMTAG_REQUIRENAME] or []
                        flags = hdr[rpm_mod.RPMTAG_REQUIREFLAGS] or []
                        versions = hdr[rpm_mod.RPMTAG_REQUIREVERSION] or []

                        for i, req in enumerate(requires):
                            req_str = _decode_rpm_str(req)
                            raw_reqs.append(req_str)

                            if req_str.startswith(
                                ("rpmlib(", "config(", "/", "rtld(", "(")
                            ):
                                continue

                            constraint = ""
                            if (
                                i < len(flags)
                                and flags[i] is not None
                                and not isinstance(flags[i], bool)
                                and i < len(versions)
                                and versions[i]
                            ):
                                flag = flags[i]
                                op = ""
                                if (flag & rpm_mod.RPMSENSE_LESS) and (
                                    flag & rpm_mod.RPMSENSE_EQUAL
                                ):
                                    op = "<="
                                elif (flag & rpm_mod.RPMSENSE_GREATER) and (
                                    flag & rpm_mod.RPMSENSE_EQUAL
                                ):
                                    op = ">="
                                elif flag & rpm_mod.RPMSENSE_LESS:
                                    op = "<"
                                elif flag & rpm_mod.RPMSENSE_GREATER:
                                    op = ">"
                                elif flag & rpm_mod.RPMSENSE_EQUAL:
                                    op = "="

                                ver_str = _decode_rpm_str(versions[i])
                                if op and ver_str:
                                    constraint = f"{op} {ver_str}"

                            parsed_reqs.append((req_str, req_str, constraint))
                        break
                finally:
                    del match
            if not package_found:
                raise LookupError(f"Package '{pkg_name}' is not installed.")
        else:
            cmd = ["rpm", "-qR", "--", _rpm_query_target(pkg_name, package_info)]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=get_clean_env(),
                check=False,
                timeout=5,
            )
            if proc.returncode != 0:
                detail = (
                    proc.stderr.strip()
                    or f"rpm requirement query exited with status {proc.returncode}."
                )
                raise RuntimeError(
                    f"Could not read requirements for '{pkg_name}': {detail}"
                )
            raw_reqs = proc.stdout.splitlines()

            for req in raw_reqs:
                req = req.strip()
                if not req or req.startswith(("rpmlib(", "config(", "/", "rtld(", "(")):
                    continue

                tokens = _DEP_CONSTRAINT_SPLIT_RE.split(req, maxsplit=1)
                cap_name = tokens[0].strip()
                constraint = (tokens[1] + tokens[2]).strip() if len(tokens) == 3 else ""
                parsed_reqs.append((req, cap_name, constraint))

        return raw_reqs, parsed_reqs

    def _resolve_capabilities_batch(
        self, capabilities: list[str], ts: object | None
    ) -> None:
        unique_caps = list(dict.fromkeys(capabilities))
        batch_results: list[tuple[str, bool, str]] = []
        rpm_mod = _backend_hook("rpm", rpm)

        if ts is not None:
            if self._db_index is None and len(unique_caps) >= _RPMDB_BATCH_THRESHOLD:
                self._db_index = _build_rpm_capability_index(
                    ts, rpm_mod, self._is_cancelled
                )
            if self._is_cancelled.is_set():
                return

            if self._db_index is not None:
                for cap in unique_caps:
                    if cap in self._db_index.installed_versions:
                        batch_results.append((cap, True, cap))
                    else:
                        provider = self._db_index.provides_to_provider.get(cap)
                        if provider:
                            batch_results.append((cap, True, provider))
                        else:
                            clean_name = _SONAME_SUFFIX_RE.sub("", cap)
                            batch_results.append((cap, False, clean_name))
            else:
                with RPM_GLOBAL_LOCK:
                    for cap in unique_caps:
                        if self._is_cancelled.is_set():
                            return
                        match_name = None
                        try:
                            match_name = ts.dbMatch("name", cap)  # type: ignore[attr-defined]
                            if next(iter(match_name), None) is not None:
                                batch_results.append((cap, True, cap))
                                continue
                        finally:
                            del match_name

                        matches = None
                        provider = None
                        try:
                            matches = ts.dbMatch("providename", cap)  # type: ignore[attr-defined]
                            for hdr in matches:
                                provider = _decode_rpm_str(hdr[rpm_mod.RPMTAG_NAME])
                                break
                        finally:
                            del matches

                        if provider:
                            batch_results.append((cap, True, provider))
                        else:
                            clean_name = _SONAME_SUFFIX_RE.sub("", cap)
                            batch_results.append((cap, False, clean_name))
        else:
            clean_env = get_clean_env()
            clean_env["LC_ALL"] = "C"
            for cap in unique_caps:
                if self._is_cancelled.is_set():
                    return
                cmd = [
                    "rpm",
                    "-q",
                    "--whatprovides",
                    "--queryformat",
                    "%{NAME}\n",
                    "--",
                    cap,
                ]
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=clean_env,
                    check=False,
                    timeout=4,
                )
                first_line = (
                    proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
                )
                if proc.returncode == 0:
                    if not first_line:
                        raise RuntimeError(
                            f"rpm provider query returned no provider for '{cap}'."
                        )
                    batch_results.append((cap, True, first_line.strip()))
                elif proc.returncode == 1:
                    clean_name = _SONAME_SUFFIX_RE.sub("", cap)
                    batch_results.append((cap, False, clean_name))
                else:
                    detail = (
                        proc.stderr.strip()
                        or f"rpm provider query exited with status {proc.returncode}."
                    )
                    raise RuntimeError(
                        f"Could not resolve provider for '{cap}': {detail}"
                    )

        if not self._is_cancelled.is_set() and batch_results:
            self.cache.set_batch(batch_results)


class ReverseDependencyWorker(ShutdownSafeRunnable):
    def __init__(self, target_package: str, package_info: PackageInfo | None = None):
        super().__init__()
        self.signals = BackendSignals()
        self.target_package = target_package
        self.package_info = package_info
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.error_occurred.emit(
                self.target_package,
                flatpak_read_only_unavailable("Reverse-dependency inspection"),
            )
            return

        create_ts = _backend_hook(
            "create_rpm_transaction_set", create_rpm_transaction_set
        )
        rpm_mod = _backend_hook("rpm", rpm)
        try:
            self.signals.status_update.emit(
                tr("Finding packages that depend on '{package}'...").format(
                    package=self.target_package
                )
            )

            ts = create_ts()
            reverse_nodes: list[DependencyNode] = []
            seen: set[str] = set()

            if ts is not None:
                try:
                    with RPM_GLOBAL_LOCK:
                        capabilities: list[str] = [self.target_package]
                        target_found = False
                        target_match = None
                        try:
                            target_match = ts.dbMatch("name", self.target_package)  # type: ignore[attr-defined]
                            for hdr in target_match:
                                if not _header_matches_package(hdr, self.package_info):
                                    continue
                                target_found = True
                                raw_provs = (
                                    _read_header_tag(hdr, rpm_mod.RPMTAG_PROVIDENAME)
                                    or []
                                )
                                for p in raw_provs:
                                    p_str = _decode_rpm_str(p)
                                    if p_str and not p_str.startswith(
                                        ("rpmlib(", "config(")
                                    ):
                                        capabilities.append(p_str)
                                break
                        finally:
                            del target_match
                        if not target_found:
                            raise LookupError(
                                f"Package '{self.target_package}' is not installed."
                            )

                        unique_caps = set(capabilities)
                        batched_scan_used = False
                        if len(unique_caps) >= _RPMDB_BATCH_THRESHOLD:
                            all_matches = None
                            try:
                                all_matches = ts.dbMatch()  # type: ignore[attr-defined]
                                batched_scan_used = True
                                req_tag = getattr(rpm_mod, "RPMTAG_REQUIRENAME", None)
                                for hdr in all_matches:
                                    if self._is_cancelled.is_set():
                                        return
                                    pkg_name = _decode_rpm_str(
                                        _read_header_tag(hdr, rpm_mod.RPMTAG_NAME)
                                    )
                                    if (
                                        not pkg_name
                                        or pkg_name == self.target_package
                                        or pkg_name in seen
                                    ):
                                        continue
                                    raw_reqs = (
                                        _read_header_tag(hdr, req_tag) or ()
                                        if req_tag is not None
                                        else ()
                                    )
                                    for raw_req in raw_reqs:
                                        req_name = _decode_rpm_str(raw_req)
                                        if req_name in unique_caps:
                                            seen.add(pkg_name)
                                            reverse_nodes.append(
                                                DependencyNode(
                                                    raw_requirement=req_name,
                                                    resolved_package_name=pkg_name,
                                                    is_satisfied=True,
                                                    is_reverse=True,
                                                )
                                            )
                                            break
                            except TypeError:
                                batched_scan_used = False
                            finally:
                                if all_matches is not None:
                                    del all_matches

                        if not batched_scan_used:
                            for cap in unique_caps:
                                if self._is_cancelled.is_set():
                                    return

                                matches = None
                                try:
                                    matches = ts.dbMatch("requirename", cap)  # type: ignore[attr-defined]
                                    for hdr in matches:
                                        if self._is_cancelled.is_set():
                                            break

                                        pkg_name = _decode_rpm_str(
                                            hdr[rpm_mod.RPMTAG_NAME]
                                        )
                                        if (
                                            pkg_name
                                            and pkg_name != self.target_package
                                            and pkg_name not in seen
                                        ):
                                            seen.add(pkg_name)
                                            reverse_nodes.append(
                                                DependencyNode(
                                                    raw_requirement=cap,
                                                    resolved_package_name=pkg_name,
                                                    is_satisfied=True,
                                                    is_reverse=True,
                                                )
                                            )
                                finally:
                                    del matches

                                if self._is_cancelled.is_set():
                                    return
                finally:
                    with RPM_GLOBAL_LOCK:
                        del ts
            else:
                clean_env = get_clean_env()
                clean_env["LC_ALL"] = "C"
                caps_cmd = [
                    "rpm",
                    "-q",
                    "--provides",
                    "--",
                    _rpm_query_target(self.target_package, self.package_info),
                ]
                caps_proc = subprocess.run(
                    caps_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=clean_env,
                    check=False,
                    timeout=8,
                )
                if caps_proc.returncode != 0:
                    detail = (
                        caps_proc.stderr.strip()
                        or f"rpm capability query exited with status {caps_proc.returncode}."
                    )
                    raise RuntimeError(
                        f"Could not read provided capabilities for '{self.target_package}': {detail}"
                    )

                caps_to_check = [self.target_package]
                for line in caps_proc.stdout.splitlines():
                    c_clean = _DEP_CONSTRAINT_SPLIT_RE.split(line, maxsplit=1)[
                        0
                    ].strip()
                    if c_clean and not c_clean.startswith(("rpmlib(", "config(")):
                        caps_to_check.append(c_clean)

                for cap in sorted(set(caps_to_check)):
                    if self._is_cancelled.is_set():
                        return
                    cmd = [
                        "rpm",
                        "-q",
                        "--whatrequires",
                        "--queryformat",
                        "%{NAME}\\n",
                        "--",
                        cap,
                    ]
                    res = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        env=clean_env,
                        check=False,
                        timeout=6,
                    )
                    if res.returncode not in {0, 1}:
                        detail = (
                            res.stderr.strip()
                            or f"rpm reverse-dependency query exited with status {res.returncode}."
                        )
                        raise RuntimeError(
                            f"Could not find dependents for '{cap}': {detail}"
                        )
                    if res.returncode == 0 and not self._is_cancelled.is_set():
                        for line in res.stdout.splitlines():
                            package_name = line.strip()
                            if not package_name:
                                continue
                            if RPM_PACKAGE_NAME_PATTERN.fullmatch(package_name) is None:
                                raise RuntimeError(
                                    "rpm reverse-dependency query returned an invalid package-name record: "
                                    + line
                                )
                            if (
                                package_name not in seen
                                and package_name != self.target_package
                            ):
                                seen.add(package_name)
                                reverse_nodes.append(
                                    DependencyNode(
                                        raw_requirement=cap,
                                        resolved_package_name=package_name,
                                        is_satisfied=True,
                                        is_reverse=True,
                                    )
                                )

            if not self._is_cancelled.is_set():
                self.signals.reverse_dependencies_resolved.emit(
                    self.target_package, reverse_nodes
                )
                self.signals.status_update.emit(
                    tr_plural(
                        "Found {count} dependent for '{package}'.",
                        "Found {count} dependents for '{package}'.",
                        len(reverse_nodes),
                    ).format(
                        count=format_number(len(reverse_nodes)),
                        package=self.target_package,
                    )
                )

        except Exception as ex:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    self.target_package,
                    tr("Reverse dependency error: {detail}").format(detail=str(ex)),
                )


__all__ = (
    "BackendSignals",
    "DependencyTreeWorker",
    "ReverseDependencyWorker",
    "_backend_hook",
    "_get_host_environment",
    "parse_rpm_verify_line",
)
