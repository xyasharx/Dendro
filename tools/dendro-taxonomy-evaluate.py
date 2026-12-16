#!/usr/bin/env python3
"""Evaluate a versioned, independently labelled taxonomy corpus (JSON)."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any, Final

# Run directly from a source checkout without installing Dendro.
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from dendro.core.classification_audit import ClassificationAuditInputError  # noqa: E402
from dendro.core.classification_evaluation import EvaluationCorpus, evaluate_corpus  # noqa: E402
from dendro.core.metadata_codecs import _read_bounded_regular_file  # noqa: E402

_MAX_CORPUS_BYTES: Final[int] = 64 * 1024 * 1024


def _fraction(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 1") from exc
    if not math.isfinite(number) or not 0 <= number <= 1:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 1")
    return number


def _positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "minimum cases must be a positive integer"
        ) from exc
    if number < 1:
        raise argparse.ArgumentTypeError("minimum cases must be a positive integer")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="Versioned evaluation corpus JSON")
    parser.add_argument("--min-primary-accuracy", type=_fraction)
    parser.add_argument("--min-leaf-accuracy", type=_fraction)
    parser.add_argument("--max-primary-abstention-rate", type=_fraction)
    parser.add_argument("--max-leaf-abstention-rate", type=_fraction)
    parser.add_argument(
        "--min-scored",
        type=_positive,
        default=1,
        help="Minimum scored cases for each gated metric",
    )
    args = parser.parse_args(argv)
    try:
        corpus_bytes = _read_bounded_regular_file(
            str(args.corpus.expanduser()),
            _MAX_CORPUS_BYTES,
            kind="Evaluation corpus",
        )
        raw: Any = json.loads(corpus_bytes.decode("utf-8"))
        corpus = EvaluationCorpus.from_json_mapping(raw)
        report = evaluate_corpus(corpus)
        report["corpus_sha256"] = hashlib.sha256(corpus_bytes).hexdigest()
    except (OSError, RecursionError, ValueError, ClassificationAuditInputError) as exc:
        print(f"dendro-taxonomy-evaluate: {exc}", file=sys.stderr)
        return 2

    # This CLI deliberately does not load host AppStream, Comps, or desktop
    # files. A report must identify this evidence boundary, not imply parity.
    report["evidence_context"] = "rpm_facts_only_no_host_catalogs"
    checks = (
        ("primary", "accuracy", args.min_primary_accuracy, "minimum"),
        ("leaf", "accuracy", args.min_leaf_accuracy, "minimum"),
        ("primary", "abstention_rate", args.max_primary_abstention_rate, "maximum"),
        ("leaf", "abstention_rate", args.max_leaf_abstention_rate, "maximum"),
    )
    failures = []
    for dimension, metric, threshold, direction in checks:
        if threshold is None:
            continue
        group = report[dimension]
        actual = group[metric]
        if corpus.review_status != "reviewed":
            failures.append("threshold gates require a reviewed corpus")
        elif group["scored"] < args.min_scored or actual is None:
            failures.append(f"{dimension} has insufficient scored cases")
        elif (direction == "minimum" and actual < threshold) or (
            direction == "maximum" and actual > threshold
        ):
            failures.append(f"{dimension} {metric} failed {direction} {threshold}")
    report["gate_failures"] = sorted(set(failures))
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
