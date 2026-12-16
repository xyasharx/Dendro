"""Deterministic taxonomy-coverage auditing for RPM package facts.

This module deliberately has no Qt, RPM-binding, DNF, network, or filesystem
catalog dependency.  It accepts normalized facts from any RPM source (installed
headers, local RPM files, repository metadata, or a saved JSONL corpus), routes
them through Dendro's production classifier, and reports the evidence gaps that
remain.  It is therefore suitable for reproducible CI and corpus reviews.
"""

from __future__ import annotations

import posixpath
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import (
    AppStreamCatalog,
    FedoraCompsCatalog,
    PackagePhysicalAnatomy,
)
from dendro.core.taxonomy import (
    ClassificationDecision,
    ClassificationEvidence,
    TaxonomyInputScope,
)

AUDIT_SCHEMA_VERSION: Final = 1
_KNOWN_RECORD_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "name",
        "summary",
        "description",
        "directories",
        "basenames",
        "file_paths",
        "file_modes",
        "file_linktos",
        "file_flags",
        "provides",
        "requires",
        "supplements",
        "enhances",
        "architecture",
        "source_rpm",
        "repository",
        "vendor",
        "packager",
        "input_scope",
    }
)


class ClassificationAuditInputError(ValueError):
    """One supplied audit record is malformed or cannot be classified safely."""


@dataclass(frozen=True, slots=True)
class PackageClassificationRecord:
    """Normalized, serializable RPM facts consumed by a taxonomy audit.

    The record intentionally retains raw RPM facts rather than an earlier
    classification result.  This makes a saved corpus useful when rules change:
    rerunning the audit reclassifies exactly the same package evidence.
    """

    name: str
    summary: str = ""
    description: str = ""
    directories: tuple[str, ...] = ()
    basenames: tuple[str, ...] = ()
    file_paths: tuple[str, ...] = ()
    file_modes: tuple[int | None, ...] = ()
    file_linktos: tuple[str, ...] = ()
    file_flags: tuple[int | None, ...] = ()
    provides: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    supplements: tuple[str, ...] = ()
    enhances: tuple[str, ...] = ()
    architecture: str = ""
    source_rpm: str = ""
    repository: str = ""
    vendor: str = ""
    packager: str = ""
    input_scope: TaxonomyInputScope = TaxonomyInputScope.UNKNOWN

    def __post_init__(self) -> None:
        name = _normalise_required_text(self.name, "name")
        object.__setattr__(self, "name", name)
        for field_name in (
            "summary",
            "description",
            "architecture",
            "source_rpm",
            "repository",
            "vendor",
            "packager",
        ):
            object.__setattr__(
                self,
                field_name,
                _normalise_optional_text(getattr(self, field_name), field_name),
            )
        if (self.file_modes or self.file_linktos or self.file_flags) and (
            not isinstance(self.file_paths, (list, tuple))
            or any(
                not isinstance(path, str) or not path.strip()
                for path in self.file_paths
            )
        ):
            raise ClassificationAuditInputError(
                "file_paths must not contain empty entries when aligned file metadata "
                "(file_modes, file_linktos, or file_flags) is supplied"
            )
        for field_name in (
            "directories",
            "basenames",
            "file_paths",
            "provides",
            "requires",
            "supplements",
            "enhances",
        ):
            object.__setattr__(
                self,
                field_name,
                _normalise_text_sequence(getattr(self, field_name), field_name),
            )
        if isinstance(self.file_linktos, (str, bytes, bytearray)) or not isinstance(
            self.file_linktos, Sequence
        ):
            raise ClassificationAuditInputError(
                "file_linktos must be an array of strings"
            )
        object.__setattr__(
            self,
            "file_linktos",
            tuple(
                _normalise_optional_text(item, "file_linktos")
                for item in self.file_linktos
            ),
        )
        if not isinstance(self.file_modes, (list, tuple)) or any(
            mode is not None
            and (
                isinstance(mode, bool)
                or not isinstance(mode, int)
                or not 0 <= mode <= 0xFFFF
            )
            for mode in self.file_modes
        ):
            raise ClassificationAuditInputError(
                "file_modes must be an array of RPM modes or null"
            )
        object.__setattr__(self, "file_modes", tuple(self.file_modes))
        if not isinstance(self.file_flags, (list, tuple)) or any(
            flag is not None
            and (
                isinstance(flag, bool)
                or not isinstance(flag, int)
                or not 0 <= flag <= 0xFFFFFFFF
            )
            for flag in self.file_flags
        ):
            raise ClassificationAuditInputError(
                "file_flags must be an array of RPM file flags or null"
            )
        object.__setattr__(self, "file_flags", tuple(self.file_flags))
        try:
            scope = TaxonomyInputScope(self.input_scope)
        except (TypeError, ValueError) as exc:
            allowed = ", ".join(scope.value for scope in TaxonomyInputScope)
            raise ClassificationAuditInputError(
                f"input_scope must be one of: {allowed}"
            ) from exc
        object.__setattr__(self, "input_scope", scope)

    @classmethod
    def from_json_mapping(cls, raw: Mapping[str, Any]) -> PackageClassificationRecord:
        """Validate and construct one record from the JSONL interchange schema."""
        if not isinstance(raw, Mapping):
            raise ClassificationAuditInputError("each JSONL row must be an object")
        unexpected = sorted(str(key) for key in set(raw) - _KNOWN_RECORD_FIELDS)
        if unexpected:
            raise ClassificationAuditInputError(
                "unknown audit field(s): " + ", ".join(unexpected)
            )
        if "name" not in raw:
            raise ClassificationAuditInputError("missing required audit field: name")
        return cls(
            name=raw["name"],
            summary=raw.get("summary", ""),
            description=raw.get("description", ""),
            directories=raw.get("directories", ()),
            basenames=raw.get("basenames", ()),
            file_paths=raw.get("file_paths", ()),
            file_modes=raw.get("file_modes", ()),
            file_linktos=raw.get("file_linktos", ()),
            file_flags=raw.get("file_flags", ()),
            provides=raw.get("provides", ()),
            requires=raw.get("requires", ()),
            supplements=raw.get("supplements", ()),
            enhances=raw.get("enhances", ()),
            architecture=raw.get("architecture", ""),
            source_rpm=raw.get("source_rpm", ""),
            repository=raw.get("repository", ""),
            vendor=raw.get("vendor", ""),
            packager=raw.get("packager", ""),
            input_scope=raw.get("input_scope", TaxonomyInputScope.UNKNOWN.value),
        )

    def to_json_mapping(self) -> dict[str, object]:
        """Return a stable JSON-serializable representation of this record."""
        mapping: dict[str, object] = {
            "name": self.name,
            "summary": self.summary,
            "description": self.description,
            "directories": list(self.directories),
            "basenames": list(self.basenames),
            "provides": list(self.provides),
            "requires": list(self.requires),
            "architecture": self.architecture,
            "source_rpm": self.source_rpm,
            "repository": self.repository,
            "vendor": self.vendor,
            "packager": self.packager,
            "input_scope": self.input_scope.value,
        }
        if self.file_paths:
            mapping["file_paths"] = list(self.file_paths)
        if self.file_modes:
            mapping["file_modes"] = list(self.file_modes)
        if self.file_linktos:
            mapping["file_linktos"] = list(self.file_linktos)
        if self.file_flags:
            mapping["file_flags"] = list(self.file_flags)
        if self.supplements:
            mapping["supplements"] = list(self.supplements)
        if self.enhances:
            mapping["enhances"] = list(self.enhances)
        return mapping

    def classify(
        self,
        *,
        appstream: AppStreamCatalog,
        comps: FedoraCompsCatalog,
        use_system_desktop_index: bool = False,
    ) -> ClassificationDecision:
        """Classify this record with the same public production-engine boundary."""
        if self.file_paths:
            anatomy = PackagePhysicalAnatomy.from_file_paths(
                self.file_paths,
                self.provides,
                dirnames=self.directories,
                file_modes=self.file_modes,
                file_linktos=self.file_linktos or None,
                file_flags=self.file_flags or None,
                supplements=self.supplements,
                enhances=self.enhances,
            )
        else:
            anatomy = PackagePhysicalAnatomy.from_manifest_data(
                self.directories,
                self.provides,
                self.basenames,
                supplements=self.supplements,
                enhances=self.enhances,
            )
        # Saved corpora keep host desktop lookups disabled by default so results
        # stay portable across machines; ``--with-system-catalogs`` explicitly
        # opts in to matching Dendro's host SystemDesktopIndex verification.
        desktop_entry_files = (
            sorted(anatomy.provided_desktop_ids) if use_system_desktop_index else []
        )
        return ProductionTaxonomyEngine.classify(
            name=self.name,
            summary=self.summary,
            description=self.description,
            anatomy=anatomy,
            desktop_entry_files=desktop_entry_files,
            provides=list(self.provides),
            appstream=appstream,
            comps=comps,
            vendor=self.vendor,
            packager=self.packager,
            source_rpm=self.source_rpm,
            requires=self.requires,
            input_scope=self.input_scope,
            repository=self.repository
            if self.input_scope == TaxonomyInputScope.REMOTE_METADATA
            else None,
            architecture=self.architecture,
        )


@dataclass(frozen=True, slots=True)
class AuditCluster:
    """One recurring unresolved package pattern, with bounded examples."""

    key: str
    count: int
    examples: tuple[str, ...]

    def to_json_mapping(self) -> dict[str, object]:
        return {
            "key": self.key,
            "count": self.count,
            "examples": list(self.examples),
        }


@dataclass(frozen=True, slots=True)
class TaxonomyAuditReport:
    """Aggregate coverage only; classification counts are not accuracy scores."""

    total_records: int
    automatically_classified: int
    unresolved: int
    by_scope: tuple[tuple[str, int], ...]
    by_primary_category: tuple[tuple[str, int], ...]
    by_evidence: tuple[tuple[str, int], ...]
    unresolved_capability_clusters: tuple[AuditCluster, ...]
    unresolved_directory_clusters: tuple[AuditCluster, ...]
    unresolved_name_clusters: tuple[AuditCluster, ...]
    evaluated_role_conflicts: int = 0
    by_xdg_category: tuple[tuple[str, int], ...] = ()

    def to_json_mapping(self) -> dict[str, object]:
        """Return a stable JSON report suitable for comparisons in CI."""
        return {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "measurement": "coverage_only_not_accuracy",
            "total_records": self.total_records,
            "automatically_classified": self.automatically_classified,
            "unresolved": self.unresolved,
            "by_scope": _counter_mapping(self.by_scope),
            "by_primary_category": _counter_mapping(self.by_primary_category),
            "by_evidence": _counter_mapping(self.by_evidence),
            "evaluated_role_conflicts": self.evaluated_role_conflicts,
            "by_xdg_category": _counter_mapping(self.by_xdg_category),
            "unresolved_clusters": {
                "capability": [
                    cluster.to_json_mapping()
                    for cluster in self.unresolved_capability_clusters
                ],
                "directory": [
                    cluster.to_json_mapping()
                    for cluster in self.unresolved_directory_clusters
                ],
                "name": [
                    cluster.to_json_mapping()
                    for cluster in self.unresolved_name_clusters
                ],
            },
        }


def audit_taxonomy_records(
    records: Iterable[PackageClassificationRecord],
    *,
    appstream: AppStreamCatalog | None = None,
    comps: FedoraCompsCatalog | None = None,
    use_system_desktop_index: bool = False,
    cluster_limit: int = 25,
    examples_per_cluster: int = 5,
) -> TaxonomyAuditReport:
    """Classify a corpus and summarize its evidence-backed coverage.

    ``appstream`` and ``comps`` are injectable so tests and saved corpora stay
    deterministic.  A caller that wants host catalogs can explicitly pass their
    loaded instances; the default deliberately performs no host metadata I/O.
    """
    if isinstance(cluster_limit, bool) or cluster_limit < 1:
        raise ValueError("cluster_limit must be at least one")
    if isinstance(examples_per_cluster, bool) or examples_per_cluster < 1:
        raise ValueError("examples_per_cluster must be at least one")

    if appstream is None:
        appstream = AppStreamCatalog(load_catalog=False)
    if comps is None:
        comps = FedoraCompsCatalog(load_comps=False)
    by_scope: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    by_evidence: Counter[str] = Counter()
    by_xdg_category: Counter[str] = Counter()
    evaluated_role_conflicts = 0
    capability_clusters: dict[str, _ClusterAccumulator] = {}
    directory_clusters: dict[str, _ClusterAccumulator] = {}
    name_clusters: dict[str, _ClusterAccumulator] = {}
    total_records = 0
    unresolved = 0

    for record in records:
        if not isinstance(record, PackageClassificationRecord):
            raise TypeError("records must contain PackageClassificationRecord values")
        decision = record.classify(
            appstream=appstream,
            comps=comps,
            use_system_desktop_index=use_system_desktop_index,
        )
        total_records += 1
        by_scope[record.input_scope.value] += 1
        by_category[decision.primary_category] += 1
        by_evidence[decision.evidence.value] += 1
        by_xdg_category.update(
            category for category, _ in decision.functional_categories
        )
        evaluated_role_conflicts += int(len(decision.role_candidates) > 1)
        if decision.evidence != ClassificationEvidence.INSUFFICIENT_METADATA:
            continue

        unresolved += 1
        _add_unresolved_clusters(
            record,
            capability_clusters=capability_clusters,
            directory_clusters=directory_clusters,
            name_clusters=name_clusters,
            examples_per_cluster=examples_per_cluster,
        )

    return TaxonomyAuditReport(
        total_records=total_records,
        automatically_classified=total_records - unresolved,
        unresolved=unresolved,
        by_scope=_sorted_counts(by_scope),
        by_primary_category=_sorted_counts(by_category),
        by_evidence=_sorted_counts(by_evidence),
        evaluated_role_conflicts=evaluated_role_conflicts,
        by_xdg_category=_sorted_counts(by_xdg_category),
        unresolved_capability_clusters=_sorted_clusters(
            capability_clusters, cluster_limit
        ),
        unresolved_directory_clusters=_sorted_clusters(
            directory_clusters, cluster_limit
        ),
        unresolved_name_clusters=_sorted_clusters(name_clusters, cluster_limit),
    )


@dataclass(slots=True)
class _ClusterAccumulator:
    count: int = 0
    examples: list[str] | None = None

    def add(self, package_name: str, examples_per_cluster: int) -> None:
        self.count += 1
        if self.examples is None:
            self.examples = []
        if (
            len(self.examples) < examples_per_cluster
            and package_name not in self.examples
        ):
            self.examples.append(package_name)


def _normalise_required_text(value: object, field_name: str) -> str:
    text = _normalise_optional_text(value, field_name)
    if not text:
        raise ClassificationAuditInputError(f"{field_name} must be a non-empty string")
    return text


def _normalise_optional_text(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise ClassificationAuditInputError(f"{field_name} must be a string")
    if "\x00" in value:
        raise ClassificationAuditInputError(
            f"{field_name} must not contain a NUL character"
        )
    return value.strip()


def _normalise_text_sequence(value: object, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise ClassificationAuditInputError(f"{field_name} must be an array of strings")
    values: list[str] = []
    for item in value:
        normalised = _normalise_optional_text(item, field_name)
        if normalised:
            values.append(normalised)
    return tuple(values)


def _add_unresolved_clusters(
    record: PackageClassificationRecord,
    *,
    capability_clusters: dict[str, _ClusterAccumulator],
    directory_clusters: dict[str, _ClusterAccumulator],
    name_clusters: dict[str, _ClusterAccumulator],
    examples_per_cluster: int,
) -> None:
    capability_namespaces = {
        namespace
        for capability in record.provides
        if (namespace := _capability_namespace(capability)) is not None
    }
    for namespace in capability_namespaces:
        _cluster_add(
            capability_clusters,
            namespace,
            record.name,
            examples_per_cluster,
        )
    directory_roots = {
        root for directory in record.directories if (root := _directory_root(directory))
    }
    for root in directory_roots:
        _cluster_add(directory_clusters, root, record.name, examples_per_cluster)
    _cluster_add(
        name_clusters,
        _package_name_family(record.name),
        record.name,
        examples_per_cluster,
    )


def _capability_namespace(capability: str) -> str | None:
    prefix, delimiter, _remainder = capability.partition("(")
    if not delimiter:
        return None
    normalised = prefix.strip().lower()
    return normalised or None


def _directory_root(directory: str) -> str | None:
    if not directory.startswith("/"):
        return None
    normalized = posixpath.normpath(directory)
    components = [part for part in normalized.split("/") if part][:3]
    if not components:
        return "/"
    return "/" + "/".join(components)


def _package_name_family(package_name: str) -> str:
    return package_name.lower().split("-", 1)[0]


def _cluster_add(
    clusters: dict[str, _ClusterAccumulator],
    key: str,
    package_name: str,
    examples_per_cluster: int,
) -> None:
    accumulator = clusters.setdefault(key, _ClusterAccumulator())
    accumulator.add(package_name, examples_per_cluster)


def _sorted_counts(counter: Counter[str]) -> tuple[tuple[str, int], ...]:
    return tuple(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def _sorted_clusters(
    clusters: Mapping[str, _ClusterAccumulator], limit: int
) -> tuple[AuditCluster, ...]:
    ordered = sorted(clusters.items(), key=lambda item: (-item[1].count, item[0]))
    return tuple(
        AuditCluster(
            key=key,
            count=accumulator.count,
            examples=tuple(accumulator.examples or ()),
        )
        for key, accumulator in ordered[:limit]
    )


def _counter_mapping(counts: tuple[tuple[str, int], ...]) -> dict[str, int]:
    return dict(counts)


__all__ = (
    "AUDIT_SCHEMA_VERSION",
    "AuditCluster",
    "ClassificationAuditInputError",
    "PackageClassificationRecord",
    "TaxonomyAuditReport",
    "audit_taxonomy_records",
)
