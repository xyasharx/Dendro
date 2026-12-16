"""Evaluate taxonomy decisions against a separately supplied, versioned corpus.

The coverage audit is not an accuracy measurement. This module scores only
explicitly labelled examples and never creates or infers expected labels.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from dendro.core.classification_audit import (
    ClassificationAuditInputError,
    PackageClassificationRecord,
)
from dendro.core.package_metadata import AppStreamCatalog, FedoraCompsCatalog
from dendro.core.taxonomy import (
    ClassificationDecision,
    TaxonomyInputScope,
    category_spec,
)
from dendro.core.taxonomy_schema import CategoryKind

EVALUATION_SCHEMA_VERSION: Final = 1
ABSTAIN: Final = "__abstain__"


@dataclass(frozen=True, slots=True)
class EvaluationCase:
    case_id: str
    record: PackageClassificationRecord
    expected_primary: str | None
    expected_leaf: str | None
    distribution: str
    epoch: str
    version: str
    release: str
    comparison_group: str
    reviewer: str
    justification: str
    sources: tuple[str, ...]

    @property
    def identity(self) -> tuple[str, ...]:
        return (
            self.record.name,
            self.epoch,
            self.version,
            self.release,
            self.record.architecture,
            self.record.repository,
            self.distribution,
        )


@dataclass(frozen=True, slots=True)
class EvaluationCorpus:
    version: str
    review_status: str
    cases: tuple[EvaluationCase, ...]

    @classmethod
    def from_json_mapping(cls, raw: Mapping[str, Any]) -> EvaluationCorpus:
        if not isinstance(raw, Mapping):
            raise ClassificationAuditInputError("evaluation corpus must be an object")
        _only_fields(
            raw,
            {"schema_version", "corpus_version", "review_status", "cases"},
            "corpus",
        )
        if (
            type(raw.get("schema_version")) is not int
            or raw["schema_version"] != EVALUATION_SCHEMA_VERSION
        ):
            raise ClassificationAuditInputError(
                "unsupported evaluation corpus schema_version"
            )
        version = _text(raw.get("corpus_version"), "corpus_version", required=True)
        status = _text(raw.get("review_status"), "review_status", required=True)
        if status not in {"draft", "reviewed"}:
            raise ClassificationAuditInputError(
                "review_status must be draft or reviewed"
            )
        entries = raw.get("cases")
        if not isinstance(entries, list) or not entries:
            raise ClassificationAuditInputError("cases must be a non-empty array")
        cases = tuple(_parse_case(entry, status) for entry in entries)
        ids = [case.case_id for case in cases]
        if len(ids) != len(set(ids)):
            raise ClassificationAuditInputError("duplicate evaluation case_id")
        groups: dict[str, list[EvaluationCase]] = defaultdict(list)
        for case in cases:
            if case.comparison_group:
                if not all(case.identity):
                    raise ClassificationAuditInputError(
                        "comparison groups require complete RPM identity, repository and distribution"
                    )
                groups[case.comparison_group].append(case)
        for group, members in groups.items():
            if len({case.identity for case in members}) != 1:
                raise ClassificationAuditInputError(
                    f"comparison group {group!r} contains different RPM identities"
                )
            if len({case.record.input_scope for case in members}) != len(members):
                raise ClassificationAuditInputError(
                    f"comparison group {group!r} repeats an input scope"
                )
        return cls(version, status, cases)


def _only_fields(raw: Mapping[str, Any], allowed: set[str], where: str) -> None:
    extra = set(raw) - allowed
    if extra:
        raise ClassificationAuditInputError(
            f"unknown {where} field(s): {', '.join(sorted(str(k) for k in extra))}"
        )


def _text(value: object, field: str, *, required: bool = False) -> str:
    if not isinstance(value, str) or "\x00" in value:
        raise ClassificationAuditInputError(f"{field} must be text without NUL")
    value = value.strip()
    if required and not value:
        raise ClassificationAuditInputError(f"{field} must not be empty")
    return value


def _expected(value: object, field: str) -> str | None:
    if value is None:
        return None  # unreviewed/unscored; different from an expected abstention
    label = _text(value, field, required=True)
    if label == ABSTAIN:
        return label
    spec = category_spec(label)
    if (
        spec is None
        or spec.identifier != label
        or spec.kind not in {CategoryKind.TAXONOMY, CategoryKind.TOP_LEVEL}
        or label == "unclassified"
    ):
        raise ClassificationAuditInputError(
            f"{field} must be a registered taxonomy label, {ABSTAIN}, or null"
        )
    return label


def _parse_case(raw: object, status: str) -> EvaluationCase:
    if not isinstance(raw, Mapping):
        raise ClassificationAuditInputError("each evaluation case must be an object")
    _only_fields(
        raw,
        {
            "case_id",
            "record",
            "expected_primary",
            "expected_leaf",
            "distribution",
            "epoch",
            "version",
            "release",
            "comparison_group",
            "reviewer",
            "justification",
            "sources",
        },
        "case",
    )
    if "expected_primary" not in raw or "expected_leaf" not in raw:
        raise ClassificationAuditInputError(
            "both expected_primary and expected_leaf are required; use null for unscored"
        )
    record_raw = raw.get("record")
    if not isinstance(record_raw, Mapping):
        raise ClassificationAuditInputError("record must be an object")
    record = PackageClassificationRecord.from_json_mapping(record_raw)
    if record.input_scope == TaxonomyInputScope.UNKNOWN:
        raise ClassificationAuditInputError(
            "evaluation records must declare an input scope"
        )
    sources = raw.get("sources", [])
    if not isinstance(sources, list):
        raise ClassificationAuditInputError("sources must be an array of references")
    refs = tuple(_text(value, "source", required=True) for value in sources)
    reviewed = status == "reviewed"
    case = EvaluationCase(
        case_id=_text(raw.get("case_id"), "case_id", required=True),
        record=record,
        expected_primary=_expected(raw["expected_primary"], "expected_primary"),
        expected_leaf=_expected(raw["expected_leaf"], "expected_leaf"),
        distribution=_text(
            raw.get("distribution", ""), "distribution", required=reviewed
        ),
        epoch=_text(raw.get("epoch", ""), "epoch"),
        version=_text(raw.get("version", ""), "version"),
        release=_text(raw.get("release", ""), "release"),
        comparison_group=_text(raw.get("comparison_group", ""), "comparison_group"),
        reviewer=_text(raw.get("reviewer", ""), "reviewer", required=reviewed),
        justification=_text(
            raw.get("justification", ""), "justification", required=reviewed
        ),
        sources=refs,
    )
    if case.expected_primary is not None and case.expected_primary != ABSTAIN:
        primary_spec = category_spec(case.expected_primary)
        # The sidebar's subcategory flag is a presentation property, not a
        # primary-role constraint: hardware and security roles can use such IDs
        # as both primary and leaf. Do not reject those valid labels.
        if primary_spec is None:
            raise ClassificationAuditInputError(
                "expected_primary must be a registered taxonomy label"
            )
        if case.expected_leaf is not None and case.expected_leaf != ABSTAIN:
            leaf_spec = category_spec(case.expected_leaf)
            if leaf_spec is None or leaf_spec.pillar != primary_spec.pillar:
                raise ClassificationAuditInputError(
                    "expected labels have different taxonomy pillars"
                )
    if case.expected_primary == ABSTAIN and case.expected_leaf not in (None, ABSTAIN):
        raise ClassificationAuditInputError(
            "a primary abstention cannot have a concrete leaf"
        )
    if case.expected_leaf == "user_apps":
        raise ClassificationAuditInputError(
            "use __abstain__ for an unspecified desktop functional leaf"
        )
    if reviewed and (
        not refs or (case.expected_primary is None and case.expected_leaf is None)
    ):
        raise ClassificationAuditInputError(
            "reviewed cases require source references and at least one scored expectation"
        )
    return case


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _score(rows: Sequence[tuple[str | None, str]]) -> dict[str, Any]:
    scored: list[tuple[str, str]] = [
        (truth, pred) for truth, pred in rows if truth is not None
    ]
    matrix: dict[str, Counter[str]] = defaultdict(Counter)
    for truth, pred in scored:
        matrix[truth][pred] += 1
    labels = sorted({x for pair in scored for x in pair if x != ABSTAIN})
    by_label: dict[str, dict[str, int | float | None]] = {}
    for label in labels:
        tp = matrix[label][label]
        support = sum(matrix[label].values())
        predicted = sum(row[label] for row in matrix.values())
        by_label[label] = {
            "support": support,
            "predicted": predicted,
            "true_positive": tp,
            "precision": _ratio(tp, predicted),
            "recall": _ratio(tp, support),
        }
    total = len(scored)
    correct = sum(truth == pred for truth, pred in scored)
    decided = [(truth, pred) for truth, pred in scored if pred != ABSTAIN]
    return {
        "scored": total,
        "unscored": len(rows) - total,
        "correct": correct,
        "accuracy": _ratio(correct, total),
        "abstentions": total - len(decided),
        "abstention_rate": _ratio(total - len(decided), total),
        "decided": len(decided),
        "accuracy_given_decision": _ratio(
            sum(truth == pred for truth, pred in decided), len(decided)
        ),
        "per_label": by_label,
        "confusion_matrix": {
            truth: dict(sorted(row.items()))
            for truth, row in sorted(matrix.items())
            if row
        },
    }


def _predictions(decision: ClassificationDecision) -> tuple[str, str]:
    if decision.primary_category == "unclassified":
        return ABSTAIN, ABSTAIN
    leaf = decision.sub_category
    # The desktop parent is a deliberate no-functional-leaf decision, not a
    # concrete leaf. Other primary==subcategory paths can be valid sole leaves.
    if decision.primary_category == "user_apps" and leaf == "user_apps":
        leaf = ABSTAIN
    return decision.primary_category, leaf


def evaluate_corpus(
    corpus: EvaluationCorpus,
    *,
    appstream: AppStreamCatalog | None = None,
    comps: FedoraCompsCatalog | None = None,
) -> dict[str, Any]:
    """Score supplied labels; callers are responsible for evidence reproducibility."""
    if appstream is None:
        appstream = AppStreamCatalog(load_catalog=False)
    if comps is None:
        comps = FedoraCompsCatalog(load_comps=False)
    primary: list[tuple[str | None, str]] = []
    leaf: list[tuple[str | None, str]] = []
    by_evidence: dict[str, list[tuple[str | None, str]]] = defaultdict(list)
    by_evidence_leaf: dict[str, list[tuple[str | None, str]]] = defaultdict(list)
    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    slices: dict[str, dict[str, list[tuple[str | None, str, str | None, str]]]] = {
        field: defaultdict(list)
        for field in ("distribution", "architecture", "repository", "scope")
    }
    results: list[dict[str, Any]] = []
    for case in corpus.cases:
        decision = case.record.classify(appstream=appstream, comps=comps)
        primary_pred, leaf_pred = _predictions(decision)
        primary.append((case.expected_primary, primary_pred))
        leaf.append((case.expected_leaf, leaf_pred))
        by_evidence[decision.evidence.value].append(
            (case.expected_primary, primary_pred)
        )
        by_evidence_leaf[decision.evidence.value].append(
            (case.expected_leaf, leaf_pred)
        )
        for field, value in (
            ("distribution", case.distribution),
            ("architecture", case.record.architecture),
            ("repository", case.record.repository),
            ("scope", case.record.input_scope.value),
        ):
            slices[field][value or "(not supplied)"].append(
                (case.expected_primary, primary_pred, case.expected_leaf, leaf_pred)
            )
        results.append(
            {
                "case_id": case.case_id,
                "scope": case.record.input_scope.value,
                "expected_primary": case.expected_primary,
                "predicted_primary": primary_pred,
                "expected_leaf": case.expected_leaf,
                "predicted_leaf": leaf_pred,
                "primary_evidence": decision.evidence.value,
                "evaluated_role_conflict": len(decision.role_candidates) > 1,
                "role_candidates": [
                    {
                        "rule": candidate.rule,
                        "primary_category": candidate.primary_category,
                        "archetype": candidate.archetype,
                        "evidence": candidate.evidence,
                        "rationale": candidate.rationale,
                    }
                    for candidate in decision.role_candidates
                ],
                "leaf_rationale": decision.leaf_rationale,
            }
        )
        if case.comparison_group:
            groups[case.comparison_group].append(
                {
                    "case_id": case.case_id,
                    "scope": case.record.input_scope.value,
                    "primary": primary_pred,
                    "leaf": leaf_pred,
                    "evidence": decision.evidence.value,
                }
            )
    return {
        "schema_version": EVALUATION_SCHEMA_VERSION,
        "corpus_version": corpus.version,
        "review_status": corpus.review_status,
        "total_cases": len(corpus.cases),
        "primary": _score(primary),
        "leaf": _score(leaf),
        "by_primary_evidence": {
            key: {"primary": _score(rows), "leaf": _score(by_evidence_leaf[key])}
            for key, rows in sorted(by_evidence.items())
        },
        "slices": {
            field: {
                key: {
                    "primary": _score([(p, pp) for p, pp, _, _ in rows]),
                    "leaf": _score([(truth, pred) for _, _, truth, pred in rows]),
                }
                for key, rows in sorted(values.items())
            }
            for field, values in slices.items()
        },
        "case_results": sorted(results, key=lambda row: row["case_id"]),
        "cross_scope": {
            key: {
                "results": sorted(rows, key=lambda row: row["scope"]),
                "primary_disagrees": len({row["primary"] for row in rows}) > 1,
                "leaf_disagrees": len({row["leaf"] for row in rows}) > 1,
            }
            for key, rows in sorted(groups.items())
            if len(rows) > 1
        },
    }


__all__ = (
    "ABSTAIN",
    "EVALUATION_SCHEMA_VERSION",
    "EvaluationCase",
    "EvaluationCorpus",
    "evaluate_corpus",
)
