"""QtGui-free regression tests for Component 7 classification and audit hardening."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from dendro.core import (
    classification_audit,
    classification_evaluation,
    package_anatomy,
    package_classifier,
    package_subcategories,
)
from dendro.core.appstream_catalog import AppStreamCatalog, AppStreamComponent
from dendro.core.classification_audit import (
    ClassificationAuditInputError,
    PackageClassificationRecord,
    audit_taxonomy_records,
)
from dendro.core.classification_evaluation import EvaluationCorpus, evaluate_corpus
from dendro.core.comps_catalog import FedoraCompsCatalog
from dendro.core.package_anatomy import (
    PackagePhysicalAnatomy,
    parse_rpm_file_flags,
)
from dendro.core.package_classifier import (
    ProductionTaxonomyEngine,
    _extract_requirement_names,
)
from dendro.core.package_subcategories import (
    assess_package_removal_safety,
    cli_subcategory,
    desktop_subcategory,
)
from dendro.core.package_types import PackageInfo
from dendro.core.taxonomy import RemovalRiskLevel, TaxonomyInputScope

_RPMFILE_GHOST = 1 << 6


def _load_tool(module_name: str, filename: str) -> ModuleType:
    path = Path(__file__).parents[1] / "tools" / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_c7_modules_export_all_and_immutable_maps() -> None:
    for mod in (
        package_anatomy,
        package_classifier,
        package_subcategories,
        classification_audit,
        classification_evaluation,
    ):
        exported = getattr(mod, "__all__", None)
        assert isinstance(exported, tuple) and exported
        for name in exported:
            assert hasattr(mod, name), f"{mod.__name__}.__all__ missing {name}"

    assert "classification_rationale_text" in package_subcategories.__all__
    assert "MIME_DOMAIN_CONFLICT_RATIONALE" in package_subcategories.__all__

    with pytest.raises(TypeError):
        package_classifier._COMPS_DOMAIN_RESOLUTIONS["x"] = ()  # type: ignore[index, assignment]

    for attr in dir(package_subcategories):
        if attr.startswith("_CLI_") and attr.endswith("_TOKENS"):
            tokens = getattr(package_subcategories, attr)
            assert all("-" not in tok and "_" not in tok for tok in tokens), attr


def test_anatomy_flags_bound_ghost_guard_trailing_slashes_and_header_resilience() -> (
    None
):
    # FILEFLAGS is uint32: reject values > 0xFFFFFFFF cleanly.
    assert parse_rpm_file_flags(f"{0x1_0000_0000}\x07", "\x07") == ()
    assert parse_rpm_file_flags(f"{0xFFFFFFFF}\x07", "\x07") == (0xFFFFFFFF,)

    out_of_range = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/a"], [], file_modes=[0o100755], file_flags=[0x1_0000_0000]
    )
    assert out_of_range.file_flags == (None,)

    # RPMFILE_GHOST prevents regular binaries, internal symlinks, and service units
    # from counting as verified shipped files.
    ghost_anatomy = PackagePhysicalAnatomy.from_file_paths(
        [
            "/usr/bin/ghost-bin",
            "/usr/bin/ghost-link",
            "/usr/libexec/real-bin",
            "/usr/lib/systemd/system/ghost.service",
        ],
        [],
        file_modes=[0o100755, 0o120777, 0o100755, 0o100644],
        file_linktos=["", "../libexec/real-bin", "", ""],
        file_flags=[_RPMFILE_GHOST, _RPMFILE_GHOST, 0, _RPMFILE_GHOST],
    )
    assert ghost_anatomy.executable_paths == set()
    assert not ghost_anatomy.has_binaries
    assert ghost_anatomy.verified_service_unit_paths == set()
    assert "/usr/lib/systemd/system/ghost.service" in ghost_anatomy.service_unit_paths

    # Trailing-slash directory entries named like desktop/metainfo/theme files are ignored.
    dirs_only = PackagePhysicalAnatomy.from_file_paths(
        [
            "/usr/share/applications/fake.desktop/",
            "/usr/share/metainfo/fake.metainfo.xml/",
            "/usr/share/icons/Custom/index.theme/",
        ],
        [],
    )
    assert not dirs_only.has_desktop_file
    assert dirs_only.provided_desktop_ids == set()
    assert dirs_only.provided_metainfo_files == set()
    assert not dirs_only.has_themes_dir

    # Mixed-case bare application() capability is recognized consistently.
    bare_app = PackagePhysicalAnatomy.from_manifest_data([], ["Application()"])
    assert bare_app.has_desktop_file is True

    # Malformed DIRINDEXES (bool / non-int) degrades to manifest data without dropping provides.
    fake_rpm = SimpleNamespace(
        RPMTAG_DIRNAMES=1,
        RPMTAG_BASENAMES=2,
        RPMTAG_DIRINDEXES=3,
        RPMTAG_PROVIDENAME=4,
    )
    header = {
        1: ["/usr/share/fonts/"],
        2: ["demo.ttf"],
        3: [True],
        4: ["font(demo)"],
    }
    degraded = PackagePhysicalAnatomy.from_rpm_header(header, rpm_module=fake_rpm)
    assert degraded.provides_font is True
    assert degraded.has_fonts_dir is True

    # Non-string entry in file_linktos does not crash.
    none_link = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/a"],
        [],
        file_modes=[0o120777],
        file_linktos=[None],  # type: ignore[list-item]
    )
    assert none_link.file_linktos == ("",)


def test_classifier_handles_empty_operator_requires_and_padded_names() -> None:
    # Leading comparison operator previously triggered IndexError on "".split(None, 1)[0].
    assert _extract_requirement_names(
        ["= 1.0", ">= 2", "< 3", "python(abi) = 3.13"]
    ) == frozenset({"python(abi)"})

    appstream = AppStreamCatalog(load_catalog=False)
    appstream._register_component(
        AppStreamComponent(
            "org.example.App",
            "desktop-application",
            pkgnames=("demo-app",),
            compulsory_for_desktops=("GNOME",),
        )
    )
    decision = ProductionTaxonomyEngine.classify(
        "  DEMO-APP  ",
        requires=["= 1.0"],
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert decision.primary_category == "user_apps"
    assert any("GNOME" in line for line in decision.rationale)

    override = ProductionTaxonomyEngine.classify(
        "  systemd  ",
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert override.primary_category == "fedora_core"


def test_subcategories_reachable_underscore_names_conflicts_and_critical_precedence() -> (
    None
):
    assert cli_subcategory("wpa_supplicant", ()) == "cli_networking"
    assert cli_subcategory("wpa_supplicant-utils", ()) == "cli_networking"
    assert cli_subcategory("the_silver_searcher", ()) == "cli_search_files"

    # Conflicting CLI summary hints abstain to cli_general (matching desktop_subcategory).
    assert (
        cli_subcategory("multi-tool", (), summary="network scanner and file manager")
        == "cli_general"
    )
    assert (
        cli_subcategory("net-scan", (), summary="network scanner utility")
        == "cli_networking"
    )

    # Mixed-case direct categories work cleanly.
    assert desktop_subcategory({"Graphics"}, False) == "desktop_graphics"

    # CRITICAL category risk takes precedence over HIGH role flags.
    core_service = PackageInfo(
        name="core-daemon",
        primary_category="fedora_core",
        is_fedora_core=False,
        is_systemd_service=True,
    )
    assert (
        assess_package_removal_safety(core_service).level == RemovalRiskLevel.CRITICAL
    )


def test_audit_and_evaluation_validation_hardening() -> None:
    # Empty file_paths entry rejected when file_flags or file_linktos are supplied.
    with pytest.raises(ClassificationAuditInputError, match="aligned file metadata"):
        PackageClassificationRecord(
            name="demo", file_paths=("", "/usr/bin/a"), file_flags=(0, 64)
        )
    with pytest.raises(ClassificationAuditInputError, match="aligned file metadata"):
        PackageClassificationRecord(
            name="demo", file_paths=("", "/usr/bin/a"), file_linktos=("", "/x")
        )

    # bytearray rejected for text sequences and file_linktos.
    with pytest.raises(ClassificationAuditInputError, match="array of strings"):
        PackageClassificationRecord(name="demo", provides=bytearray(b"abc"))  # type: ignore[arg-type]
    with pytest.raises(ClassificationAuditInputError, match="array of strings"):
        PackageClassificationRecord(name="demo", file_linktos=bytearray(b"abc"))  # type: ignore[arg-type]

    # Non-string mapping keys raise ClassificationAuditInputError, not TypeError.
    with pytest.raises(ClassificationAuditInputError, match="unknown audit field"):
        PackageClassificationRecord.from_json_mapping({1: "x", "name": "demo"})  # type: ignore[dict-item]
    with pytest.raises(ClassificationAuditInputError, match="unknown corpus field"):
        EvaluationCorpus.from_json_mapping({1: "x"})  # type: ignore[dict-item]

    # bool limits rejected by audit_taxonomy_records.
    with pytest.raises(ValueError, match="cluster_limit"):
        audit_taxonomy_records((), cluster_limit=True)
    with pytest.raises(ValueError, match="examples_per_cluster"):
        audit_taxonomy_records((), examples_per_cluster=True)

    # _directory_root normalizes '..' segments.
    report = audit_taxonomy_records(
        (
            PackageClassificationRecord(
                name="opaque-rel",
                directories=("/usr/share/foo/../../etc/opaque",),
                input_scope=TaxonomyInputScope.INSTALLED_MANIFEST,
            ),
        )
    )
    assert [c.key for c in report.unresolved_directory_clusters] == ["/usr/etc/opaque"]

    # Falsy custom appstream double is preserved (not replaced via `or`).
    class _FalsyCatalog(AppStreamCatalog):
        def __init__(self) -> None:
            super().__init__(load_catalog=False)

        def __bool__(self) -> bool:
            return False

    falsy = _FalsyCatalog()
    falsy.font_packages.add("custom-font")
    corpus = EvaluationCorpus.from_json_mapping(
        {
            "schema_version": 1,
            "corpus_version": "1",
            "review_status": "draft",
            "cases": [
                {
                    "case_id": "c1",
                    "record": {"name": "custom-font", "input_scope": "remote_metadata"},
                    "expected_primary": "fonts",
                    "expected_leaf": "fonts",
                }
            ],
        }
    )
    evaluated = evaluate_corpus(
        corpus, appstream=falsy, comps=FedoraCompsCatalog(load_comps=False)
    )
    assert evaluated["primary"]["accuracy"] == 1


def test_audit_and_evaluate_cli_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    audit_tool = _load_tool(
        "dendro_taxonomy_audit_hardening", "dendro-taxonomy-audit.py"
    )
    eval_tool = _load_tool(
        "dendro_taxonomy_eval_hardening", "dendro-taxonomy-evaluate.py"
    )

    # _clean_rpm_environment strips glibc ld.so(8) vars beyond LD_PRELOAD.
    monkeypatch.setenv("LD_AUDIT", "/evil.so")
    monkeypatch.setenv("PYTHONINSPECT", "1")
    clean_env = audit_tool._clean_rpm_environment()
    assert "LD_AUDIT" not in clean_env
    assert "PYTHONINSPECT" not in clean_env

    # Write failure in dendro-taxonomy-audit returns exit 2 instead of traceback.
    jsonl = tmp_path / "in.jsonl"
    jsonl.write_text(json.dumps({"name": "demo"}) + "\n", encoding="utf-8")
    blocker = tmp_path / "blocker"
    blocker.write_text("file", encoding="utf-8")
    assert (
        audit_tool.main(["--input", str(jsonl), "--output", str(blocker / "out.json")])
        == 2
    )
    assert "could not write audit report" in capsys.readouterr().err

    # RecursionError in JSONL input returns exit 2 cleanly.
    monkeypatch.setattr(
        audit_tool.json,
        "loads",
        lambda _line: (_ for _ in ()).throw(RecursionError("deep")),
    )
    assert audit_tool.main(["--input", str(jsonl)]) == 2
    assert "maximum nesting depth" in capsys.readouterr().err

    # dendro-taxonomy-evaluate rejects FIFO without blocking and catches RecursionError.
    fifo = tmp_path / "corpus.json"
    os.mkfifo(fifo)
    assert eval_tool.main([str(fifo)]) == 2
    assert "regular file" in capsys.readouterr().err

    corpus_file = tmp_path / "deep.json"
    corpus_file.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        eval_tool.json,
        "loads",
        lambda _text: (_ for _ in ()).throw(RecursionError("deep")),
    )
    assert eval_tool.main([str(corpus_file)]) == 2
    assert "dendro-taxonomy-evaluate:" in capsys.readouterr().err
