"""Desktop MIME fallback must not infer a priority from an unordered collection."""

from __future__ import annotations

import itertools
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from dendro.core.appstream_catalog import AppStreamComponent
from dendro.core.i18n import active_locale, set_active_locale
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import (
    AppStreamCatalog,
    FedoraCompsCatalog,
    PackagePhysicalAnatomy,
)
from dendro.core.package_subcategories import (
    MIME_DOMAIN_CONFLICT_RATIONALE,
    classification_rationale_text,
    desktop_subcategory,
)
from dendro.core.taxonomy import (
    ClassificationEvidence,
    TaxonomyInputScope,
    category_matches,
)


@pytest.mark.parametrize(
    ("mimehandlers", "expected"),
    (
        (("audio/mpeg", "video/mp4", " AUDIO/OGG "), "desktop_multimedia"),
        (("image/png", "image/jpeg"), "desktop_graphics"),
        (("x-scheme-handler/https", "message/rfc822"), "desktop_internet"),
        (("application/pdf", "text/csv"), "desktop_office"),
        (("text/x-python", "application/x-shellscript"), "desktop_development"),
        (("application/pdf", "application/octet-stream"), "desktop_office"),
    ),
)
def test_mime_fallback_accepts_one_distinct_domain(
    mimehandlers: tuple[str, ...], expected: str
) -> None:
    for order in itertools.permutations(mimehandlers):
        assert desktop_subcategory(set(), False, mimehandlers=order) == expected
        assert desktop_subcategory(set(), False, mimehandlers=set(order)) == expected


@pytest.mark.parametrize(
    "mimehandlers",
    (
        ("audio/mpeg", "image/png"),
        ("application/pdf", "text/x-python", "x-scheme-handler/http"),
        ("audio/mpeg", "video/mp4", "image/png", "application/octet-stream"),
    ),
)
def test_mime_fallback_abstains_for_conflicting_domains_in_every_order(
    mimehandlers: tuple[str, ...],
) -> None:
    for order in itertools.permutations(mimehandlers):
        # A weaker summary must not silently break a MIME-domain conflict.
        assert (
            desktop_subcategory(
                set(), False, mimehandlers=order, summary="An image viewer"
            )
            == "user_apps"
        )
        assert desktop_subcategory(set(), False, mimehandlers=set(order)) == "user_apps"


def test_desktop_categories_and_settings_keep_precedence_over_mime_hints() -> None:
    mimehandlers = {"audio/mpeg", "image/png"}
    assert (
        desktop_subcategory({"graphics"}, False, mimehandlers=mimehandlers)
        == "desktop_graphics"
    )
    assert (
        desktop_subcategory({"graphics"}, True, mimehandlers=mimehandlers)
        == "system_settings"
    )


def test_unknown_or_missing_mime_types_remain_unresolved() -> None:
    assert (
        desktop_subcategory(
            set(),
            False,
            mimehandlers=("application/octet-stream",),
            summary="PDF viewer",
        )
        == "desktop_office"
    )
    assert desktop_subcategory(set(), False, mimehandlers=("unknown/type",)) == (
        "user_apps"
    )
    assert desktop_subcategory(set(), False) == "user_apps"
    assert desktop_subcategory({"utility"}, False) == "desktop_utilities"


@pytest.mark.parametrize(
    "scope",
    (
        TaxonomyInputScope.INSTALLED_MANIFEST,
        TaxonomyInputScope.LOCAL_RPM_MANIFEST,
        TaxonomyInputScope.REMOTE_METADATA,
    ),
)
def test_production_decision_exposes_ambiguous_mime_subcategory(
    scope: TaxonomyInputScope,
) -> None:
    appstream = AppStreamCatalog(load_catalog=False)
    appstream._register_component(
        AppStreamComponent(
            "org.example.MimeTest", "desktop-application", pkgnames=("mime-test-app",)
        )
    )
    comps = FedoraCompsCatalog(load_comps=False)
    provides = ["mimehandler(audio/mpeg)", "mimehandler(image/png)"]
    anatomy = PackagePhysicalAnatomy.from_manifest_data([], provides)

    decision = ProductionTaxonomyEngine.classify(
        "mime-test-app",
        anatomy=anatomy,
        provides=provides,
        appstream=appstream,
        comps=comps,
        input_scope=scope,
    )

    assert decision.input_scope == scope
    assert decision.primary_category == "user_apps"
    assert decision.sub_category == "user_apps"
    assert decision.evidence == ClassificationEvidence.APPSTREAM
    assert decision.rationale[1] == MIME_DOMAIN_CONFLICT_RATIONALE
    package = SimpleNamespace(
        primary_category=decision.primary_category,
        sub_category=decision.sub_category,
        **decision.flags,
    )
    assert category_matches(package, "user_apps")
    assert not category_matches(package, "desktop_graphics")
    assert not category_matches(package, "desktop_multimedia")
    assert not category_matches(package, "desktop_utilities")


def test_unambiguous_mime_decision_does_not_report_a_conflict() -> None:
    appstream = AppStreamCatalog(load_catalog=False)
    appstream.desktop_packages.add("mime-test-app")
    provides = ["mimehandler(image/png)", "mimehandler(image/jpeg)"]
    decision = ProductionTaxonomyEngine.classify(
        "mime-test-app",
        anatomy=PackagePhysicalAnatomy.from_manifest_data([], provides),
        provides=provides,
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert decision.sub_category == "desktop_graphics"
    assert MIME_DOMAIN_CONFLICT_RATIONALE not in decision.rationale


def test_web_application_does_not_override_mime_ambiguity() -> None:
    appstream = AppStreamCatalog(load_catalog=False)
    appstream.desktop_packages.add("mime-web-app")
    appstream.web_app_packages.add("mime-web-app")
    provides = ["mimehandler(audio/mpeg)", "mimehandler(image/png)"]
    decision = ProductionTaxonomyEngine.classify(
        "mime-web-app",
        anatomy=PackagePhysicalAnatomy.from_manifest_data([], provides),
        provides=provides,
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert decision.sub_category == "user_apps"
    assert decision.rationale[1] == MIME_DOMAIN_CONFLICT_RATIONALE


def test_conflict_rationale_is_translated_at_display_time() -> None:
    original_locale = active_locale()
    try:
        set_active_locale("en")
        assert classification_rationale_text(MIME_DOMAIN_CONFLICT_RATIONALE) == (
            MIME_DOMAIN_CONFLICT_RATIONALE
        )
        set_active_locale("es")
        assert classification_rationale_text(MIME_DOMAIN_CONFLICT_RATIONALE) == (
            "Los manejadores MIME indican varios ámbitos de escritorio; "
            "no se seleccionó ninguna subcategoría de escritorio específica"
        )
        assert classification_rationale_text("Unknown rationale") == "Unknown rationale"
    finally:
        set_active_locale(original_locale)


@pytest.mark.parametrize("seed", ("0", "1", "2", "3", "123", "4294967295"))
def test_production_decision_is_stable_across_python_hash_seeds(seed: str) -> None:
    script = """
import json
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import AppStreamCatalog, FedoraCompsCatalog, PackagePhysicalAnatomy
appstream = AppStreamCatalog(load_catalog=False)
appstream.desktop_packages.add('mime-test-app')
provides = ['mimehandler(audio/mpeg)', 'mimehandler(image/png)']
anatomy = PackagePhysicalAnatomy.from_manifest_data([], provides)
decision = ProductionTaxonomyEngine.classify(
    'mime-test-app', anatomy=anatomy, provides=provides, appstream=appstream,
    comps=FedoraCompsCatalog(load_comps=False),
)
print(json.dumps([decision.primary_category, decision.sub_category, decision.evidence.value, decision.rationale]))
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "PYTHONHASHSEED": seed},
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    primary, subcategory, evidence, rationale = json.loads(result.stdout)
    assert (primary, subcategory, evidence) == ("user_apps", "user_apps", "appstream")
    assert rationale[1] == MIME_DOMAIN_CONFLICT_RATIONALE


@pytest.mark.parametrize("scope", tuple(TaxonomyInputScope))
def test_mime_capability_alone_is_not_desktop_evidence(scope):
    provides = ["mimehandler(image/png)"]
    decision = ProductionTaxonomyEngine.classify(
        "opaque-mime-handler",
        anatomy=PackagePhysicalAnatomy.from_file_paths([], provides),
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
        input_scope=scope,
    )
    assert decision.primary_category == "unclassified"
    assert decision.evidence == ClassificationEvidence.INSUFFICIENT_METADATA
    assert not any("verified desktop metadata" in part for part in decision.rationale)


@pytest.mark.parametrize(
    "scope",
    (
        TaxonomyInputScope.INSTALLED_MANIFEST,
        TaxonomyInputScope.LOCAL_RPM_MANIFEST,
        TaxonomyInputScope.REMOTE_METADATA,
    ),
)
def test_mime_remains_hint_for_a_desktop_capability(scope, monkeypatch):
    from dendro.core.package_metadata import SystemDesktopIndex

    monkeypatch.setattr(
        SystemDesktopIndex, "get_instance", lambda: SimpleNamespace(desktop_map={})
    )
    provides = ["application(org.example.Demo.desktop)", "mimehandler(image/png)"]
    result = ProductionTaxonomyEngine.classify(
        "opaque-desktop",
        anatomy=PackagePhysicalAnatomy.from_file_paths([], provides),
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
        input_scope=scope,
    )
    assert (result.primary_category, result.sub_category) == (
        "user_apps",
        "desktop_graphics",
    )
    assert result.evidence == ClassificationEvidence.RPM_MANIFEST


@pytest.mark.parametrize("visibility", ("Hidden=true", "NoDisplay=true"))
def test_hidden_desktop_entry_plus_mime_is_not_a_visible_launcher(
    tmp_path, monkeypatch, visibility
):
    from dendro.core.package_metadata import DesktopEntryMetadata, SystemDesktopIndex

    desktop = tmp_path / "demo.desktop"
    desktop.write_text(
        f"[Desktop Entry]\nType=Application\nName=Demo\nExec=demo\n{visibility}\n",
        encoding="utf-8",
    )
    metadata = DesktopEntryMetadata(str(desktop))
    monkeypatch.setattr(
        SystemDesktopIndex,
        "get_instance",
        lambda: SimpleNamespace(desktop_map={"demo.desktop": metadata}),
    )
    provides = ["application(demo.desktop)", "mimehandler(image/png)"]
    result = ProductionTaxonomyEngine.classify(
        "opaque-mime-handler",
        anatomy=PackagePhysicalAnatomy.from_file_paths([], provides),
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert result.primary_category != "user_apps"


def test_mime_does_not_override_independent_command_line_evidence():
    provides = ["mimehandler(image/png)"]
    result = ProductionTaxonomyEngine.classify(
        "opaque-mime-handler",
        anatomy=PackagePhysicalAnatomy.from_file_paths(
            ["/usr/bin/opaque-tool"], provides, file_modes=[0o100755]
        ),
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert result.primary_category == "cli_tools"


def test_visible_desktop_entry_with_mime_is_still_an_application(tmp_path, monkeypatch):
    from dendro.core.package_metadata import DesktopEntryMetadata, SystemDesktopIndex

    desktop = tmp_path / "demo.desktop"
    desktop.write_text(
        "[Desktop Entry]\nType=Application\nName=Demo\nExec=demo\n", encoding="utf-8"
    )
    metadata = DesktopEntryMetadata(str(desktop))
    monkeypatch.setattr(
        SystemDesktopIndex,
        "get_instance",
        lambda: SimpleNamespace(desktop_map={"demo.desktop": metadata}),
    )
    provides = ["application(demo.desktop)", "mimehandler(image/png)"]
    result = ProductionTaxonomyEngine.classify(
        "opaque-desktop",
        anatomy=PackagePhysicalAnatomy.from_file_paths([], provides),
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert (result.primary_category, result.sub_category) == (
        "user_apps",
        "desktop_graphics",
    )
    assert result.evidence == ClassificationEvidence.DESKTOP_ENTRY


@pytest.mark.parametrize(
    "scope",
    (TaxonomyInputScope.REMOTE_METADATA, TaxonomyInputScope.LOCAL_RPM_MANIFEST),
)
def test_noninstalled_candidate_does_not_read_matching_host_desktop_file(
    scope, monkeypatch
):
    from dendro.core.package_metadata import SystemDesktopIndex

    def unexpected_host_lookup():
        pytest.fail("noninstalled candidate must not read the host desktop index")

    monkeypatch.setattr(SystemDesktopIndex, "get_instance", unexpected_host_lookup)
    provides = ["application(org.example.Demo.desktop)", "mimehandler(image/png)"]
    result = ProductionTaxonomyEngine.classify(
        "opaque-candidate",
        anatomy=PackagePhysicalAnatomy.from_file_paths([], provides),
        provides=provides,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
        input_scope=scope,
    )
    assert result.evidence == ClassificationEvidence.RPM_MANIFEST
    assert result.sub_category == "desktop_graphics"
    assert "visibility was not verified" in result.rationale[0]


def test_appstream_identity_limit_is_visible_in_decision():
    appstream = AppStreamCatalog(load_catalog=False)
    appstream._register_component(
        AppStreamComponent(
            "org.example.Candidate",
            "desktop-application",
            pkgnames=("opaque-candidate",),
        )
    )
    result = ProductionTaxonomyEngine.classify(
        "opaque-candidate",
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
        input_scope=TaxonomyInputScope.REMOTE_METADATA,
    )
    assert result.evidence == ClassificationEvidence.APPSTREAM
    assert any(
        "not verified against a specific repository or package version" in item
        for item in result.rationale
    )
