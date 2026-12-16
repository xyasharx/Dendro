"""Synthetic evaluator contract tests, not a reviewed accuracy benchmark."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from dendro.core.classification_audit import ClassificationAuditInputError
from dendro.core.classification_evaluation import (
    ABSTAIN,
    EvaluationCorpus,
    _score,
    evaluate_corpus,
)


def _case(case_id: str, scope: str, **overrides):
    case = {
        "case_id": case_id,
        "record": {
            "name": "opaque-eval-example",
            "architecture": "x86_64",
            "repository": "repo-example",
            "input_scope": scope,
        },
        "expected_primary": ABSTAIN,
        "expected_leaf": None,
        "distribution": "synthetic-fedora",
        "epoch": "0",
        "version": "1",
        "release": "1",
        "comparison_group": "same-rpm",
        "reviewer": "synthetic reviewer",
        "justification": "synthetic test only",
        "sources": ["synthetic fixture"],
    }
    case.update(overrides)
    return case


def _corpus(cases, status="draft"):
    return {
        "schema_version": 1,
        "corpus_version": "synthetic-1",
        "review_status": status,
        "cases": cases,
    }


def test_precision_recall_confusion_abstention_and_undefined_metrics():
    result = _score(
        [
            ("a", "a"),
            ("a", "b"),
            ("a", ABSTAIN),
            ("b", "a"),
            (ABSTAIN, ABSTAIN),
            (ABSTAIN, "c"),
            (None, "a"),
        ]
    )
    assert result["scored"] == 6
    assert result["unscored"] == 1
    assert result["correct"] == 2
    assert result["accuracy"] == pytest.approx(2 / 6)
    assert result["abstentions"] == 2
    assert result["abstention_rate"] == pytest.approx(2 / 6)
    assert result["accuracy_given_decision"] == pytest.approx(1 / 4)
    assert result["per_label"]["a"]["precision"] == pytest.approx(1 / 2)
    assert result["per_label"]["a"]["recall"] == pytest.approx(1 / 3)
    assert result["per_label"]["c"]["precision"] == 0
    assert result["per_label"]["c"]["recall"] is None
    assert result["confusion_matrix"]["a"] == {ABSTAIN: 1, "a": 1, "b": 1}
    assert _score([(None, "a")])["accuracy"] is None
    assert _score([("a", ABSTAIN)])["accuracy_given_decision"] is None
    assert _score([("a", ABSTAIN)])["per_label"]["a"]["precision"] is None


def test_actual_classification_cross_scope_comparison_and_slices():
    installed = _case("installed", "installed_manifest")
    installed["record"]["file_paths"] = ["/usr/bin/opaque-eval-example"]
    installed["record"]["file_modes"] = [stat.S_IFREG | 0o755]
    installed["expected_primary"] = "cli_tools"
    installed["expected_leaf"] = "cli_general"
    remote = _case("remote", "remote_metadata")
    corpus = EvaluationCorpus.from_json_mapping(_corpus([installed, remote]))
    result = evaluate_corpus(corpus)
    assert result["primary"]["accuracy"] == 1
    assert result["leaf"]["scored"] == 1
    assert result["cross_scope"]["same-rpm"]["primary_disagrees"] is True
    assert (
        result["slices"]["scope"]["remote_metadata"]["primary"]["abstention_rate"] == 1
    )
    assert result["by_primary_evidence"]["rpm_manifest"]["primary"]["scored"] == 1
    assert json.loads(json.dumps(result))["total_cases"] == 2


def test_reviewed_corpus_requires_provenance_but_cannot_verify_independence():
    case = _case("review", "local_rpm_manifest", comparison_group="")
    EvaluationCorpus.from_json_mapping(_corpus([case], "reviewed"))
    case["sources"] = []
    with pytest.raises(ClassificationAuditInputError, match="source references"):
        EvaluationCorpus.from_json_mapping(_corpus([case], "reviewed"))


@pytest.mark.parametrize(
    "mutation",
    [
        "version",
        "repo",
        "duplicate_scope",
        "missing_identity",
        "duplicate_id",
        "unknown_field",
        "bad_label",
        "unknown_scope",
    ],
)
def test_malformed_corpora_and_unverified_comparisons_are_rejected(mutation):
    first = _case("one", "installed_manifest")
    second = _case("two", "remote_metadata")
    if mutation == "version":
        second["version"] = "2"
    elif mutation == "repo":
        second["record"]["repository"] = "other-repo"
    elif mutation == "duplicate_scope":
        second["record"]["input_scope"] = "installed_manifest"
    elif mutation == "missing_identity":
        second["version"] = ""
    elif mutation == "duplicate_id":
        second["case_id"] = "one"
    elif mutation == "unknown_field":
        second["surprise"] = "bad"
    elif mutation == "bad_label":
        second["expected_primary"] = "not-a-taxonomy-label"
    elif mutation == "unknown_scope":
        second["record"]["input_scope"] = "unknown"
    with pytest.raises(ClassificationAuditInputError):
        EvaluationCorpus.from_json_mapping(_corpus([first, second]))


def test_cli_gates_are_fail_closed_and_never_accept_draft(tmp_path):
    path = tmp_path / "corpus.json"
    case = _case("one", "remote_metadata", comparison_group="")
    tool = Path(__file__).parents[1] / "tools" / "dendro-taxonomy-evaluate.py"

    def run(*args):
        return subprocess.run(
            [sys.executable, str(tool), str(path), *args],
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )

    path.write_text(json.dumps(_corpus([case])), encoding="utf-8")
    assert run().returncode == 0
    assert run("--min-primary-accuracy", "0").returncode == 1
    path.write_text(json.dumps(_corpus([case], "reviewed")), encoding="utf-8")
    assert run("--min-primary-accuracy", "1").returncode == 0
    assert run("--max-primary-abstention-rate", "0").returncode == 1
    assert run("--min-leaf-accuracy", "0").returncode == 1
    assert run("--min-primary-accuracy", "0", "--min-scored", "2").returncode == 1
    assert run("--min-primary-accuracy", "nan").returncode == 2


def test_impossible_expectations_are_rejected():
    bad = _case("bad", "remote_metadata", comparison_group="")
    for primary, leaf in (
        ("cli_tools", "desktop_graphics"),
        (ABSTAIN, "cli_general"),
        ("user_apps", "user_apps"),
    ):
        bad["expected_primary"] = primary
        bad["expected_leaf"] = leaf
        with pytest.raises(ClassificationAuditInputError):
            EvaluationCorpus.from_json_mapping(_corpus([bad]))


def test_mime_conflict_is_leaf_abstention_not_a_correct_graphics_leaf():
    case = _case("mixed", "remote_metadata", comparison_group="")
    case["record"]["provides"] = [
        "application(mixed.desktop)",
        "mimehandler(audio/mpeg)",
        "mimehandler(image/png)",
    ]
    case["expected_primary"] = "user_apps"
    case["expected_leaf"] = ABSTAIN
    # The application capability indicates a launcher but does not establish
    # visibility; the incompatible MIME hints cannot choose a specific leaf.
    result = evaluate_corpus(EvaluationCorpus.from_json_mapping(_corpus([case])))
    assert result["primary"]["confusion_matrix"]["user_apps"] == {"user_apps": 1}
    assert result["leaf"]["confusion_matrix"][ABSTAIN] == {ABSTAIN: 1}
    assert result["leaf"]["accuracy"] == 1


def test_candidate_conflicts_are_visible_in_individual_results():
    from dendro.core.appstream_catalog import AppStreamCatalog, AppStreamComponent

    appstream = AppStreamCatalog(load_catalog=False)
    appstream._register_component(
        AppStreamComponent(
            "synthetic.app", "desktop-application", pkgnames=("opaque-eval-example",)
        )
    )
    case = _case("conflict", "installed_manifest", comparison_group="")
    case["record"]["file_paths"] = ["/usr/lib/systemd/system/synthetic.service"]
    case["record"]["file_modes"] = [stat.S_IFREG | 0o644]
    case["expected_primary"] = "user_apps"
    case["expected_leaf"] = ABSTAIN
    report = evaluate_corpus(
        EvaluationCorpus.from_json_mapping(_corpus([case])), appstream=appstream
    )
    detail = report["case_results"][0]
    assert detail["evaluated_role_conflict"] is True
    assert {
        candidate["primary_category"] for candidate in detail["role_candidates"]
    } == {"user_apps", "systemd_services"}
    assert report["by_primary_evidence"]["appstream"]["primary"]["accuracy"] == 1


def test_hardware_leaf_can_be_a_primary_label():
    case = _case("driver", "installed_manifest", comparison_group="")
    case["expected_primary"] = "graphics_drivers"
    case["expected_leaf"] = "graphics_drivers"
    corpus = EvaluationCorpus.from_json_mapping(_corpus([case]))
    assert corpus.cases[0].expected_primary == "graphics_drivers"
