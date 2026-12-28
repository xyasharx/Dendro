# dendro/core/rpm_workers.py
"""Qt background workers for read-only native librpm and ``rpm`` CLI queries.

Forward/reverse dependency graph resolution lives in
:mod:`dendro.core.rpm_dep_workers`, and detail inspection workers (files,
changelogs, scriptlets, verification, capabilities) live in
:mod:`dendro.core.rpm_detail_workers`.  This module owns the top-level
installed-package inventory worker and re-exports all sibling symbols.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Final

from PyQt6.QtCore import pyqtSlot

from dendro.core.backend_parsers import (
    RPM_DATABASE_PSEUDO_PACKAGE_NAMES,
    classification_package_fields,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.package_anatomy import (
    parse_rpm_file_flags,
    parse_rpm_file_modes,
    split_rpm_file_paths,
)
from dendro.core.package_classifier import (
    FEDORA_SYSTEM_ROOT_PILLARS,
    ProductionTaxonomyEngine,
    SrpmSiblingRole,
)
from dendro.core.package_metadata import (
    AppStreamCatalog,
    FedoraCompsCatalog,
    PackagePhysicalAnatomy,
    SystemDesktopIndex,
    desktop_file_id_from_path,
)
from dendro.core.package_types import (
    PackageInfo,
    PackageState,
    _decode_rpm_str,
    _normalise_rpm_epoch,
)
from dendro.core.process_utils import (
    describe_subprocess_failure,
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.rpm_dep_workers import (
    BackendSignals,
    DependencyTreeWorker,
    ReverseDependencyWorker,
    _backend_hook,
    _get_host_environment,
)
from dendro.core.rpm_detail_workers import (
    ConfigDriftScanWorker,
    ConfigDriftSignals,
    PackageCapabilitiesWorker,
    PackageChangelogWorker,
    PackageFilesWorker,
    PackageScriptletsWorker,
    PackageVerifyWorker,
)
from dendro.core.rpm_inspection import (
    HAS_NATIVE_RPM,
    RPM_GLOBAL_LOCK,
    _create_read_only_rpm_transaction_set_unlocked,
    get_system_protected_packages,
    read_rpm_size_bytes,
    rpm,
)
from dendro.core.taxonomy import (
    ClassificationEvidence,
    PackageArchetype,
    TaxonomyInputScope,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

LOGGER = logging.getLogger(__name__)


def _format_rpm_timestamp(raw_value: Any) -> str:
    """Format an integer Unix timestamp consistently without locale dependence."""
    if raw_value is None or isinstance(raw_value, (bool, float)):
        return ""
    if isinstance(raw_value, int):
        timestamp = raw_value
    else:
        cleaned = str(raw_value).strip()
        if not cleaned or cleaned == "(none)":
            return ""
        try:
            timestamp = int(cleaned)
        except ValueError:
            return cleaned
    if timestamp <= 0:
        return ""
    try:
        return (
            datetime.fromtimestamp(timestamp, tz=UTC)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M")
        )
    except (OSError, ValueError, OverflowError):
        return ""


def _clean_optional_rpm_field(value: str) -> str:
    cleaned = value.strip()
    return "" if cleaned == "(none)" else cleaned


def _repository_for_rpm(packager: str, vendor: str) -> str:
    packager_lower = packager.lower()
    vendor_lower = vendor.lower()
    if "copr" in packager_lower or "copr" in vendor_lower:
        return "COPR Repository"
    if (
        "rpmfusion" in packager_lower
        or "rpmfusion" in vendor_lower
        or "rpm fusion" in packager_lower
        or "rpm fusion" in vendor_lower
    ):
        return "RPM Fusion"
    return vendor or "Fedora Project"


def _has_real_dependencies(raw_reqs: list[str]) -> bool:
    return any(
        not req.startswith(("rpmlib(", "config(", "/", "rtld(", "("))
        for req in raw_reqs
    )


def _is_package_protected(
    name: str, version: str, release: str, arch: str, protected_pkgs: set[str]
) -> bool:
    name_lower = name.lower()
    if name_lower in protected_pkgs or name in FEDORA_SYSTEM_ROOT_PILLARS:
        return True
    if version and release:
        vr = f"{version}-{release}".lower()
        if f"{name_lower}-{vr}" in protected_pkgs:
            return True
        if arch and f"{name_lower}-{vr}.{arch.lower()}" in protected_pkgs:
            return True
    return False


@dataclass(slots=True)
class _RawInstalledRpmRecord:
    name: str
    version: str
    release: str
    arch: str
    epoch: str
    group: str
    summary: str
    description: str
    license: str
    url: str
    packager: str
    vendor: str
    build_time: str
    install_time: str
    size_bytes: int
    source_rpm: str
    provides: list[str]
    requires: list[str]
    anatomy: PackagePhysicalAnatomy
    desktop_entry_files: list[str]


def _classify_raw_record(
    record: _RawInstalledRpmRecord,
    *,
    appstream: AppStreamCatalog,
    comps: FedoraCompsCatalog,
    engine_cls: Any,
    srpm_sibling_roles: (
        Mapping[tuple[str, str], tuple[SrpmSiblingRole, ...]] | None
    ) = None,
) -> Any:
    kwargs: dict[str, Any] = {
        "name": record.name,
        "summary": record.summary,
        "description": record.description,
        "anatomy": record.anatomy,
        "desktop_entry_files": record.desktop_entry_files,
        "provides": record.provides,
        "appstream": appstream,
        "comps": comps,
        "vendor": record.vendor,
        "packager": record.packager,
        "source_rpm": record.source_rpm,
        "requires": record.requires,
        "input_scope": TaxonomyInputScope.INSTALLED_MANIFEST,
        "architecture": record.arch,
        "epoch": record.epoch,
        "version": record.version,
        "release": record.release,
    }
    if srpm_sibling_roles is not None:
        kwargs["srpm_sibling_roles"] = srpm_sibling_roles
    return engine_cls.classify(**kwargs)


_ANCHOR_EVIDENCE: Final[frozenset[ClassificationEvidence]] = frozenset(
    {
        ClassificationEvidence.MANUAL_OVERRIDE,
        ClassificationEvidence.APPSTREAM,
        ClassificationEvidence.DESKTOP_ENTRY,
        ClassificationEvidence.RPM_MANIFEST,
    }
)
_NON_ANCHOR_RULES: Final[frozenset[str]] = frozenset(
    {
        "fallback_role_policy",
        "bundled_ecosystem",
        "subpackage_pairing",
        "srpm_sibling",
        "comps",
        "summary_fallback",
        "unclassified",
    }
)
_STRONG_DECISION_RULES: Final[frozenset[str]] = frozenset(
    {"core_system", "manual_override", "fallback_role_policy"}
)
_WEAK_DECISION_RULES: Final[frozenset[str]] = frozenset(
    {"bundled_ecosystem", "summary_fallback"}
)
_WEAK_DECISION_EVIDENCE: Final[frozenset[ClassificationEvidence]] = frozenset(
    {ClassificationEvidence.COMPS, ClassificationEvidence.NAME_HEURISTIC}
)


def _extract_srpm_sibling_anchor(
    record: _RawInstalledRpmRecord, decision: Any
) -> SrpmSiblingRole | None:
    if not record.source_rpm.strip():
        return None
    if getattr(decision, "primary_category", "unclassified") == "unclassified":
        return None
    evidence = getattr(decision, "evidence", None)
    if evidence not in _ANCHOR_EVIDENCE:
        return None
    role_candidates = getattr(decision, "role_candidates", ())
    winning = role_candidates[0] if role_candidates else None
    winning_rule = getattr(winning, "rule", "")
    if winning_rule in _NON_ANCHOR_RULES:
        return None
    arch_name = str(getattr(winning, "archetype", "")).upper()
    try:
        archetype = PackageArchetype[arch_name]
    except KeyError:
        return None
    return SrpmSiblingRole(
        package_name=record.name,
        archetype=archetype,
        parent_pillar=decision.parent_pillar,
        primary_category=decision.primary_category,
        sub_category=decision.sub_category,
    )


def _is_weak_or_unclassified_decision(decision: Any) -> bool:
    if getattr(decision, "primary_category", "unclassified") == "unclassified":
        return True
    role_candidates = getattr(decision, "role_candidates", ())
    winning_rule = getattr(role_candidates[0], "rule", "") if role_candidates else ""
    if winning_rule in _STRONG_DECISION_RULES:
        return False
    if winning_rule in _WEAK_DECISION_RULES:
        return True
    evidence = getattr(decision, "evidence", None)
    if winning_rule == "subpackage_pairing":
        return evidence != ClassificationEvidence.APPSTREAM
    return evidence in _WEAK_DECISION_EVIDENCE


def _build_classified_package_info(
    *,
    name: str,
    version: str,
    release: str,
    arch: str,
    epoch: str,
    summary: str,
    description: str,
    license_str: str,
    url: str,
    packager: str,
    vendor: str,
    build_time: str,
    install_time: str,
    group: str,
    size_bytes: int,
    source_rpm: str,
    provides: list[str],
    requires: list[str],
    anatomy: PackagePhysicalAnatomy,
    desktop_entry_files: list[str],
    appstream: AppStreamCatalog,
    comps: FedoraCompsCatalog,
    protected_pkgs: set[str],
    engine_cls: Any,
    fields_fn: Any,
    decision: Any = None,
) -> PackageInfo:
    has_real_deps = _has_real_dependencies(requires)
    if decision is None:
        decision = engine_cls.classify(
            name=name,
            summary=summary,
            description=description,
            anatomy=anatomy,
            desktop_entry_files=desktop_entry_files,
            provides=provides,
            appstream=appstream,
            comps=comps,
            vendor=vendor,
            packager=packager,
            source_rpm=source_rpm,
            requires=requires,
            input_scope=TaxonomyInputScope.INSTALLED_MANIFEST,
            architecture=arch,
            epoch=epoch,
            version=version,
            release=release,
        )
    return PackageInfo(
        name=name,
        version=version,
        release=release,
        arch=arch,
        epoch=epoch,
        summary=summary,
        description=description,
        license=license_str,
        url=url,
        packager=packager,
        vendor=vendor,
        build_time=build_time,
        install_time=install_time,
        group=group or "General",
        size_bytes=size_bytes,
        state=PackageState.INSTALLED,
        repository=_repository_for_rpm(packager, vendor),
        is_orphan=False,
        is_user_installed=False,
        is_protected=_is_package_protected(
            name, version, release, arch, protected_pkgs
        ),
        desktop_entry_ids=tuple(sorted(anatomy.provided_desktop_ids))
        if anatomy.provided_desktop_ids
        else (),
        metainfo_files=tuple(sorted(anatomy.provided_metainfo_files))
        if anatomy.provided_metainfo_files
        else (),
        has_dependencies=has_real_deps,
        dependencies_loaded=(not has_real_deps),
        provides=list(provides),
        requires=list(requires),
        **fields_fn(decision),
    )


class PackageQueryWorker(ShutdownSafeRunnable):
    def __init__(self, category: str = "all", search_query: str = ""):
        super().__init__()
        self.signals = BackendSignals()
        self.category = category.lower()
        self.search_query = search_query.strip().lower()
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            self.signals.packages_loaded.emit([])
            self.signals.status_update.emit(
                flatpak_read_only_unavailable("Installed-package browsing")
            )
            return

        t_start = time.monotonic()
        try:
            self.signals.status_update.emit(
                tr("Scanning AppStream catalog, comps groups & RPM database...")
            )

            appstream_cls = _backend_hook("AppStreamCatalog", AppStreamCatalog)
            comps_cls = _backend_hook("FedoraCompsCatalog", FedoraCompsCatalog)
            desktop_index_cls = _backend_hook("SystemDesktopIndex", SystemDesktopIndex)
            has_native = _backend_hook("HAS_NATIVE_RPM", HAS_NATIVE_RPM)
            desktop_get_instance = getattr(desktop_index_cls, "get_instance", None)

            def _load_catalog(cls_obj: Any) -> tuple[Any, float]:
                t_load = time.monotonic()
                return cls_obj.get_instance(), time.monotonic() - t_load

            use_native = bool(has_native and not in_flatpak())
            t0 = time.monotonic()
            raw_records: list[_RawInstalledRpmRecord] = []
            native_query_failed = False

            pool = ThreadPoolExecutor(max_workers=3)
            try:
                appstream_future = pool.submit(_load_catalog, appstream_cls)
                comps_future = pool.submit(_load_catalog, comps_cls)
                desktop_future = (
                    pool.submit(desktop_get_instance)
                    if callable(desktop_get_instance)
                    else None
                )
                if use_native:
                    raw_records, native_query_failed = (
                        self._read_native_librpm_records()
                    )
                if self._is_cancelled.is_set():
                    return

                appstream, t_appstream = appstream_future.result()
                comps, t_comps = comps_future.result()
                if desktop_future is not None:
                    desktop_future.result()
            finally:
                pool.shutdown(wait=not self._is_cancelled.is_set(), cancel_futures=True)

            if self._is_cancelled.is_set():
                return

            if use_native and not native_query_failed:
                packages = self._classify_native_records(raw_records, appstream, comps)
            else:
                packages = self._query_cli_subprocess(appstream, comps)
            t_rpm = time.monotonic() - t0

            if self._is_cancelled.is_set():
                return

            packages.sort(key=lambda p: p.name.lower())

            if os.environ.get("DENDRO_DEBUG"):
                ts = datetime.now(UTC).isoformat(sep=" ", timespec="milliseconds")
                print(
                    f"[{ts}] [Dendro:debug] Startup timings -> AppStream: {t_appstream:.2f}s | Comps: {t_comps:.2f}s | RPM DB: {t_rpm:.2f}s | Total: {time.monotonic() - t_start:.2f}s ({len(packages)} pkgs)",
                    file=sys.stderr,
                )

            self.signals.packages_loaded.emit(packages)
            self.signals.status_update.emit(
                tr_plural(
                    "Loaded {count} package successfully.",
                    "Loaded {count} packages successfully.",
                    len(packages),
                ).format(count=format_number(len(packages)))
            )

        except Exception as ex:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    "",
                    tr(
                        "Could not read the installed package database: {detail}"
                    ).format(detail=describe_subprocess_failure(ex, "rpm")),
                )

    def _query_native_librpm(
        self, appstream: AppStreamCatalog, comps: FedoraCompsCatalog
    ) -> list[PackageInfo]:
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        has_native = _backend_hook("HAS_NATIVE_RPM", HAS_NATIVE_RPM)
        if not has_native or in_flatpak():
            return self._query_cli_subprocess(appstream, comps)

        raw_records, native_query_failed = self._read_native_librpm_records()
        if self._is_cancelled.is_set():
            return []
        if native_query_failed:
            return self._query_cli_subprocess(appstream, comps)
        return self._classify_native_records(raw_records, appstream, comps)

    def _read_native_librpm_records(
        self,
    ) -> tuple[list[_RawInstalledRpmRecord], bool]:
        rpm_mod = _backend_hook("rpm", rpm)
        native_query_failed = False
        raw_records: list[_RawInstalledRpmRecord] = []

        # Hold RPM_GLOBAL_LOCK only while reading C header objects from librpm;
        # desktop-index lookup and taxonomy classification happen after releasing
        # the lock so we never invert locks or starve concurrent RPM inspections.
        with RPM_GLOBAL_LOCK:
            ts: Any = None
            match_iterator = None
            try:
                ts = _create_read_only_rpm_transaction_set_unlocked()
                match_iterator = ts.dbMatch()
                for header in match_iterator:
                    if self._is_cancelled.is_set():
                        break

                    name = _decode_rpm_str(header[rpm_mod.RPMTAG_NAME])
                    if not name:
                        raise RuntimeError(
                            "Native RPM scan returned a package record with no name."
                        )
                    if name in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
                        continue
                    ver = _decode_rpm_str(header[rpm_mod.RPMTAG_VERSION])
                    rel = _decode_rpm_str(header[rpm_mod.RPMTAG_RELEASE])
                    arch = _decode_rpm_str(header[rpm_mod.RPMTAG_ARCH])
                    missing_identity_fields = [
                        field_name
                        for field_name, value in (
                            ("version", ver),
                            ("release", rel),
                            ("architecture", arch),
                        )
                        if not value
                    ]
                    if missing_identity_fields:
                        raise RuntimeError(
                            "Native RPM scan returned an incomplete package identity for "
                            f"{name!r}: missing {', '.join(missing_identity_fields)}."
                        )
                    raw_epoch = header[rpm_mod.RPMTAG_EPOCH]
                    epoch_str = _normalise_rpm_epoch(raw_epoch)
                    group = _decode_rpm_str(header[rpm_mod.RPMTAG_GROUP]) or "General"
                    summary = _decode_rpm_str(header[rpm_mod.RPMTAG_SUMMARY])
                    description = _decode_rpm_str(header[rpm_mod.RPMTAG_DESCRIPTION])
                    license_str = _decode_rpm_str(header[rpm_mod.RPMTAG_LICENSE])
                    url = _decode_rpm_str(header[rpm_mod.RPMTAG_URL])
                    packager = _decode_rpm_str(header[rpm_mod.RPMTAG_PACKAGER])
                    vendor = _decode_rpm_str(header[rpm_mod.RPMTAG_VENDOR])
                    build_time = _format_rpm_timestamp(header[rpm_mod.RPMTAG_BUILDTIME])
                    install_time = _format_rpm_timestamp(
                        header[rpm_mod.RPMTAG_INSTALLTIME]
                    )

                    size_bytes = read_rpm_size_bytes(header, rpm_mod)
                    if size_bytes < 0:
                        raise RuntimeError(
                            "Native RPM scan returned a package record with a negative installed size."
                        )
                    prov_tag = getattr(rpm_mod, "RPMTAG_PROVIDENAME", None)
                    try:
                        raw_prov_values = (
                            header[prov_tag] if prov_tag is not None else ()
                        )
                    except (KeyError, IndexError, TypeError):
                        raw_prov_values = ()
                    raw_provs = [_decode_rpm_str(p) for p in (raw_prov_values or ())]
                    anatomy = PackagePhysicalAnatomy.from_rpm_header(
                        header,
                        rpm_module=rpm_mod,
                        raw_provides=raw_provs,
                    )
                    owned_desktop_files = sorted(anatomy.provided_desktop_ids)

                    req_tag = getattr(rpm_mod, "RPMTAG_REQUIRENAME", None)
                    try:
                        raw_req_values = header[req_tag] if req_tag is not None else ()
                    except (KeyError, IndexError, TypeError):
                        raw_req_values = ()
                    raw_reqs = [_decode_rpm_str(r) for r in (raw_req_values or ())]
                    src_tag = getattr(rpm_mod, "RPMTAG_SOURCERPM", None)
                    try:
                        source_rpm = (
                            _decode_rpm_str(header[src_tag])
                            if src_tag is not None
                            else ""
                        )
                    except (KeyError, IndexError, TypeError):
                        source_rpm = ""

                    raw_records.append(
                        _RawInstalledRpmRecord(
                            name=name,
                            version=ver,
                            release=rel,
                            arch=arch,
                            epoch=epoch_str,
                            group=group,
                            summary=summary,
                            description=description,
                            license=license_str,
                            url=url,
                            packager=packager,
                            vendor=vendor,
                            build_time=build_time,
                            install_time=install_time,
                            size_bytes=size_bytes,
                            source_rpm=source_rpm,
                            provides=raw_provs,
                            requires=raw_reqs,
                            anatomy=anatomy,
                            desktop_entry_files=owned_desktop_files,
                        )
                    )
            except Exception:
                native_query_failed = True
                raw_records.clear()
                LOGGER.warning(
                    "Native RPM database scan failed; discarding its partial result and trying `rpm -qa`.",
                    exc_info=True,
                )
            finally:
                if match_iterator is not None:
                    del match_iterator
                if ts is not None:
                    del ts

        return raw_records, native_query_failed

    def _classify_native_records(
        self,
        raw_records: list[_RawInstalledRpmRecord],
        appstream: AppStreamCatalog,
        comps: FedoraCompsCatalog,
    ) -> list[PackageInfo]:
        return self._classify_installed_records(raw_records, appstream, comps)

    def _classify_installed_records(
        self,
        raw_records: list[_RawInstalledRpmRecord],
        appstream: AppStreamCatalog,
        comps: FedoraCompsCatalog,
    ) -> list[PackageInfo]:
        if not raw_records:
            return []
        protected_fn = _backend_hook(
            "get_system_protected_packages", get_system_protected_packages
        )
        engine_cls = _backend_hook("ProductionTaxonomyEngine", ProductionTaxonomyEngine)
        fields_fn = _backend_hook(
            "classification_package_fields", classification_package_fields
        )
        protected_pkgs = protected_fn()

        # Pass 1: classify all records independently and collect verified SRPM anchors.
        decisions: list[Any] = []
        srpm_map: dict[tuple[str, str], list[SrpmSiblingRole]] = {}
        for record in raw_records:
            if self._is_cancelled.is_set():
                return []
            decision = _classify_raw_record(
                record,
                appstream=appstream,
                comps=comps,
                engine_cls=engine_cls,
            )
            decisions.append(decision)
            anchor = _extract_srpm_sibling_anchor(record, decision)
            if anchor is not None:
                key = (
                    record.source_rpm.strip().casefold(),
                    record.vendor.strip().casefold(),
                )
                srpm_map.setdefault(key, []).append(anchor)

        # Pass 2: re-evaluate weak/unclassified companions using the read-only SOURCERPM graph.
        if srpm_map:
            srpm_sibling_roles = MappingProxyType(
                {key: tuple(anchors) for key, anchors in srpm_map.items()}
            )
            for idx, (record, decision) in enumerate(
                zip(raw_records, decisions, strict=True)
            ):
                if self._is_cancelled.is_set():
                    return []
                src = record.source_rpm.strip()
                if not src:
                    continue
                key = (src.casefold(), record.vendor.strip().casefold())
                if key in srpm_sibling_roles and _is_weak_or_unclassified_decision(
                    decision
                ):
                    decisions[idx] = _classify_raw_record(
                        record,
                        appstream=appstream,
                        comps=comps,
                        engine_cls=engine_cls,
                        srpm_sibling_roles=srpm_sibling_roles,
                    )

        packages: list[PackageInfo] = []
        for record, decision in zip(raw_records, decisions, strict=True):
            if self._is_cancelled.is_set():
                return []
            packages.append(
                _build_classified_package_info(
                    name=record.name,
                    version=record.version,
                    release=record.release,
                    arch=record.arch,
                    epoch=record.epoch,
                    summary=record.summary,
                    description=record.description,
                    license_str=record.license,
                    url=record.url,
                    packager=record.packager,
                    vendor=record.vendor,
                    build_time=record.build_time,
                    install_time=record.install_time,
                    group=record.group,
                    size_bytes=record.size_bytes,
                    source_rpm=record.source_rpm,
                    provides=record.provides,
                    requires=record.requires,
                    anatomy=record.anatomy,
                    desktop_entry_files=record.desktop_entry_files,
                    appstream=appstream,
                    comps=comps,
                    protected_pkgs=protected_pkgs,
                    engine_cls=engine_cls,
                    fields_fn=fields_fn,
                    decision=decision,
                )
            )
        return packages

    def _query_cli_subprocess(
        self, appstream: AppStreamCatalog, comps: FedoraCompsCatalog
    ) -> list[PackageInfo]:
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            raise RuntimeError(
                flatpak_read_only_unavailable("Installed-package browsing")
            )
        record_separator = "\x1e"
        field_separator = "\x1f"
        list_separator = "\x07"
        query_format = (
            f"%{{NAME}}{field_separator}%{{EPOCH}}{field_separator}%{{VERSION}}{field_separator}"
            f"%{{RELEASE}}{field_separator}%{{ARCH}}{field_separator}%{{GROUP}}{field_separator}"
            f"%{{LONGSIZE}}{field_separator}%{{LICENSE}}{field_separator}%{{URL}}{field_separator}"
            f"%{{PACKAGER}}{field_separator}%{{VENDOR}}{field_separator}%{{BUILDTIME}}{field_separator}"
            f"%{{INSTALLTIME}}{field_separator}%{{SUMMARY}}{field_separator}%{{DESCRIPTION}}{field_separator}"
            f"%{{SOURCERPM}}{field_separator}[%{{DIRNAMES}}{list_separator}]{field_separator}"
            f"[%{{PROVIDENAME}}{list_separator}]{field_separator}"
            f"[%{{REQUIRENAME}}{list_separator}]{field_separator}"
            f"%|FILENAMES?{{[%{{FILENAMES}}{list_separator}]}}:{{[%{{OLDFILENAMES}}{list_separator}]}}|{field_separator}"
            f"[%{{FILEMODES}}{list_separator}]{field_separator}"
            f"[%{{FILELINKTOS}}{list_separator}]{field_separator}"
            f"[%{{FILEFLAGS}}{list_separator}]{field_separator}"
            f"[%{{SUPPLEMENTS}}{list_separator}]{field_separator}"
            f"[%{{ENHANCES}}{list_separator}]{record_separator}"
        )
        cmd = ["rpm", "-qa", "--queryformat", query_format]
        clean_env = get_clean_env()
        clean_env["LC_ALL"] = "C"

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=clean_env,
            check=False,
            timeout=30,
        )

        if proc.returncode != 0:
            raise RuntimeError(f"RPM query failed: {proc.stderr}")

        raw_records: list[_RawInstalledRpmRecord] = []
        for raw_record in proc.stdout.split(record_separator):
            if self._is_cancelled.is_set():
                return []
            if not raw_record.strip():
                continue

            parts = raw_record.split(field_separator)
            if len(parts) not in (20, 21, 25):
                raise RuntimeError(
                    "RPM query returned a malformed package record; refusing to display a partial inventory."
                )

            (
                name,
                raw_epoch,
                ver,
                rel,
                arch,
                group,
                size_str,
                license_str,
                url,
                packager,
                vendor,
                build_time_raw,
                inst_time_raw,
                summary,
                description,
                raw_sourcerpm,
                raw_dirs_field,
                raw_provs_field,
                raw_reqs_field,
                raw_base_field,
            ) = parts[:20]
            raw_modes_field = parts[20] if len(parts) >= 21 else ""
            raw_linktos_field = parts[21] if len(parts) == 25 else ""
            raw_flags_field = parts[22] if len(parts) == 25 else ""
            raw_supplements_field = parts[23] if len(parts) == 25 else ""
            raw_enhances_field = parts[24] if len(parts) == 25 else ""
            name = name.strip()
            ver = ver.strip()
            rel = rel.strip()
            arch = arch.strip()
            if name in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
                continue
            if not all((name, ver, rel, arch)):
                raise RuntimeError(
                    "RPM query returned a package record with missing identity fields."
                )
            epoch = _normalise_rpm_epoch(raw_epoch)
            group = _clean_optional_rpm_field(group)
            license_str = _clean_optional_rpm_field(license_str)
            url = _clean_optional_rpm_field(url)
            packager = _clean_optional_rpm_field(packager)
            vendor = _clean_optional_rpm_field(vendor)
            summary = _clean_optional_rpm_field(summary)
            try:
                size_bytes = int(size_str)
            except ValueError as exc:
                raise RuntimeError(
                    "RPM query returned a package record with an invalid installed size."
                ) from exc
            if size_bytes < 0:
                raise RuntimeError(
                    "RPM query returned a package record with a negative installed size."
                )

            build_time = _format_rpm_timestamp(build_time_raw)
            inst_time = _format_rpm_timestamp(inst_time_raw)
            source_rpm = _clean_optional_rpm_field(raw_sourcerpm)
            description = _clean_optional_rpm_field(description)

            raw_dirs = [d for d in raw_dirs_field.split(list_separator) if d]
            raw_provs = [p for p in raw_provs_field.split(list_separator) if p]
            raw_reqs = [r for r in raw_reqs_field.split(list_separator) if r]
            raw_files = split_rpm_file_paths(raw_base_field, list_separator)
            raw_linktos = (
                split_rpm_file_paths(raw_linktos_field, list_separator)
                if raw_linktos_field
                else None
            )
            raw_flags = (
                parse_rpm_file_flags(raw_flags_field, list_separator)
                if raw_flags_field
                else None
            )
            raw_supplements = [
                s for s in raw_supplements_field.split(list_separator) if s
            ]
            raw_enhances = [e for e in raw_enhances_field.split(list_separator) if e]

            if any(file_path.startswith("/") for file_path in raw_files):
                anatomy = PackagePhysicalAnatomy.from_file_paths(
                    raw_files,
                    raw_provs,
                    dirnames=raw_dirs,
                    file_modes=parse_rpm_file_modes(raw_modes_field, list_separator),
                    file_linktos=raw_linktos,
                    file_flags=raw_flags,
                    supplements=raw_supplements,
                    enhances=raw_enhances,
                )
                owned_desktop_files = sorted(anatomy.provided_desktop_ids)
            else:
                anatomy = PackagePhysicalAnatomy.from_manifest_data(
                    raw_dirs,
                    raw_provs,
                    raw_files,
                    supplements=raw_supplements,
                    enhances=raw_enhances,
                )
                has_apps_dir = any(
                    desktop_file_id_from_path(
                        f"{directory.strip().rstrip('/')}/probe.desktop"
                    )
                    is not None
                    for directory in raw_dirs
                )
                owned_desktop_files = (
                    [b for b in raw_files if b.endswith(".desktop")]
                    if has_apps_dir
                    else []
                )
                for did in anatomy.provided_desktop_ids:
                    if did not in owned_desktop_files:
                        owned_desktop_files.append(did)

                if not owned_desktop_files and not anatomy.provided_desktop_ids:
                    anatomy.has_desktop_file = False

            raw_records.append(
                _RawInstalledRpmRecord(
                    name=name,
                    version=ver,
                    release=rel,
                    arch=arch,
                    epoch=epoch,
                    group=group,
                    summary=summary,
                    description=description,
                    license=license_str,
                    url=url,
                    packager=packager,
                    vendor=vendor,
                    build_time=build_time,
                    install_time=inst_time,
                    size_bytes=size_bytes,
                    source_rpm=source_rpm,
                    provides=raw_provs,
                    requires=raw_reqs,
                    anatomy=anatomy,
                    desktop_entry_files=owned_desktop_files,
                )
            )

        return self._classify_installed_records(raw_records, appstream, comps)


__all__ = (
    "BackendSignals",
    "ConfigDriftScanWorker",
    "ConfigDriftSignals",
    "DependencyTreeWorker",
    "PackageCapabilitiesWorker",
    "PackageChangelogWorker",
    "PackageFilesWorker",
    "PackageQueryWorker",
    "PackageScriptletsWorker",
    "PackageVerifyWorker",
    "ReverseDependencyWorker",
    "_get_host_environment",
)
