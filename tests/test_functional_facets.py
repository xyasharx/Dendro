"""Functional memberships and bounded role conflicts retain their evidence."""

from __future__ import annotations

import json
import stat
from types import SimpleNamespace

from dendro.core.appstream_catalog import AppStreamComponent
from dendro.core.backend_parsers import classification_package_fields
from dendro.core.classification_audit import (
    PackageClassificationRecord,
    audit_taxonomy_records,
)
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import (
    AppStreamCatalog,
    DesktopEntryMetadata,
    FedoraCompsCatalog,
    PackagePhysicalAnatomy,
    SystemDesktopIndex,
)
from dendro.core.package_subcategories import desktop_subcategory
from dendro.core.taxonomy import TaxonomyInputScope


def catalog(
    categories: tuple[str, ...] = ("development", "database"),
) -> AppStreamCatalog:
    result = AppStreamCatalog(load_catalog=False)
    result._register_component(
        AppStreamComponent(
            "org.example.Function",
            "desktop-application",
            pkgnames=("example-function",),
            categories=categories,
            catalog_origin="repo-a",
            catalog_architecture="x86_64",
            launchable_desktop_ids=("example.desktop",),
        )
    )
    return result


def classify(appstream: AppStreamCatalog, **kwargs):
    return ProductionTaxonomyEngine.classify(
        "example-function",
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
        **kwargs,
    )


def test_multifunctional_categories_and_additional_categories_are_not_ranked():
    assert (
        desktop_subcategory({"development", "database"}, False) == "desktop_development"
    )
    assert desktop_subcategory({"database"}, False) == "user_apps"
    assert desktop_subcategory({"system", "emulator"}, False) == "user_apps"
    assert desktop_subcategory({"game", "system", "emulator"}, False) == "user_apps"
    assert desktop_subcategory({"game", "emulator"}, False) == "desktop_games"
    assert (
        desktop_subcategory({"development", "office", "database"}, False) == "user_apps"
    )
    assert desktop_subcategory({"utility"}, False) == "desktop_utilities"
    assert desktop_subcategory(set(), False) == "user_apps"


def test_categories_are_searchable_tags_with_sources_and_leaf_explanation():
    result = classify(catalog())
    assert result.sub_category == "desktop_development"
    assert dict(result.functional_categories) == {
        "database": ("appstream",),
        "development": ("appstream",),
    }
    assert {"XDG:database", "XDG:development"} <= set(result.secondary_tags)
    assert "categories" in result.leaf_rationale
    fields = classification_package_fields(result)
    assert fields["functional_categories"]["database"] == ["appstream"]
    assert fields["classification_leaf_rationale"] == result.leaf_rationale
    assert (
        json.loads(json.dumps(fields))["classification_role_candidates"][0]["rule"]
        == "desktop"
    )


def test_candidate_conflicts_are_retained_without_claiming_a_complete_rule_audit():
    path = "/usr/lib/systemd/system/example.service"
    anatomy = PackagePhysicalAnatomy.from_file_paths(
        [path], [], file_modes=[stat.S_IFREG | 0o644]
    )
    result = classify(catalog(), anatomy=anatomy)
    assert result.primary_category == "user_apps"  # current precedence preserved
    selected, competing = result.role_candidates
    assert (selected.rule, selected.evidence) == ("desktop", "appstream")
    assert (competing.rule, competing.primary_category, competing.evidence) == (
        "service_and_security_manifest",
        "systemd_services",
        "rpm_manifest",
    )
    assert "service unit" in competing.rationale


def test_facet_provenance_does_not_use_host_entries_for_remote_or_local_rpm(
    tmp_path, monkeypatch
):
    desktop = tmp_path / "example.desktop"
    desktop.write_text(
        "[Desktop Entry]\nType=Application\nName=Example\nExec=example\nCategories=Graphics;Database;\n",
        encoding="utf-8",
    )
    metadata = DesktopEntryMetadata(str(desktop))
    monkeypatch.setattr(
        SystemDesktopIndex,
        "get_instance",
        lambda: SimpleNamespace(desktop_map={"example.desktop": metadata}),
    )
    appstream = catalog()
    installed = classify(
        appstream,
        anatomy=PackagePhysicalAnatomy.from_file_paths(
            ["/usr/share/applications/example.desktop"], []
        ),
        desktop_entry_files=["example.desktop"],
        input_scope=TaxonomyInputScope.INSTALLED_MANIFEST,
    )
    assert dict(installed.functional_categories)["database"] == (
        "appstream",
        "desktop_entry",
    )
    assert dict(installed.functional_categories)["graphics"] == ("desktop_entry",)
    for scope in (
        TaxonomyInputScope.REMOTE_METADATA,
        TaxonomyInputScope.LOCAL_RPM_MANIFEST,
    ):
        result = classify(
            appstream,
            desktop_entry_files=["example.desktop"],
            input_scope=scope,
            repository="repo-a",
        )
        assert "graphics" not in dict(result.functional_categories)
        assert dict(result.functional_categories)["database"] == ("appstream",)


def test_remote_other_origin_is_excluded_from_facets():
    result = classify(
        catalog(),
        input_scope=TaxonomyInputScope.REMOTE_METADATA,
        repository="repo-b",
        architecture="x86_64",
    )
    assert result.functional_categories == ()
    assert not any(tag.startswith("XDG:") for tag in result.secondary_tags)


def test_audit_serializes_facet_and_bounded_conflict_counts():
    path = "/usr/lib/systemd/system/example.service"
    record = PackageClassificationRecord(
        name="example-function",
        file_paths=(path,),
        file_modes=(stat.S_IFREG | 0o644,),
        input_scope=TaxonomyInputScope.INSTALLED_MANIFEST,
    )
    report = audit_taxonomy_records(
        [record], appstream=catalog(), comps=FedoraCompsCatalog(load_comps=False)
    )
    payload = json.loads(json.dumps(report.to_json_mapping()))
    assert payload["by_xdg_category"] == {"database": 1, "development": 1}
    assert payload["evaluated_role_conflicts"] == 1


def test_companion_inheritance_does_not_copy_parent_functional_categories():
    appstream = catalog()
    result = ProductionTaxonomyEngine.classify(
        "example-function-data",
        source_rpm="example-function-1-1.src.rpm",
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert result.primary_category == "desktop_addons"
    assert result.functional_categories == ()
    assert not any(tag.startswith("XDG:") for tag in result.secondary_tags)


def test_manual_override_is_visible_with_independent_desktop_candidate():
    appstream = AppStreamCatalog(load_catalog=False)
    appstream._register_component(
        AppStreamComponent("example", "desktop-application", pkgnames=("systemd",))
    )
    result = ProductionTaxonomyEngine.classify(
        "systemd", appstream=appstream, comps=FedoraCompsCatalog(load_comps=False)
    )
    assert result.role_candidates[0].rule == "manual_override"
    assert result.role_candidates[0].evidence == "manual_override"
    assert result.role_candidates[1].rule == "desktop"
    assert result.role_candidates[1].evidence == "appstream"


def test_facet_search_matches_the_proxy_model():
    from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel
    from dendro.core.package_types import PackageInfo

    result = classify(catalog())
    pkg = PackageInfo(name="opaque-facet-app", **classification_package_fields(result))
    model = DependencyTreeModel()
    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)
    model.set_packages([pkg, PackageInfo(name="other")])
    proxy.set_category_filter("all")
    for query in ("tag:database", "tag:xdg:development", "database"):
        proxy.set_search_query(query)
        assert proxy.rowCount() == 1
        assert proxy.index(0, 0).data() == "opaque-facet-app"
    proxy.set_search_query("tag:graphics")
    assert proxy.rowCount() == 0


def test_conflicting_summary_hints_are_not_overridden_by_web_app_type():
    appstream = AppStreamCatalog(load_catalog=False)
    appstream._register_component(
        AppStreamComponent("web", "web-application", pkgnames=("example-function",))
    )
    result = classify(appstream, summary="PDF viewer and image editor")
    assert result.sub_category == "user_apps"
    assert "does not establish" in result.leaf_rationale


def test_multi_signal_scorer_surfaces_all_competing_candidates_and_abstains_on_summary_conflict():
    from dendro.core.taxonomy import ClassificationEvidence

    appstream = AppStreamCatalog(load_catalog=False)
    comps = FedoraCompsCatalog(load_comps=False)
    comps._record_group_package("development-tools", "python3-mytool")

    anatomy = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/mytool", "/usr/lib/systemd/system/mytool.service"],
        ["python3dist(mytool)", "libmytool.so.1()(64bit)"],
        file_modes=[stat.S_IFREG | 0o755, stat.S_IFREG | 0o644],
    )
    decision = ProductionTaxonomyEngine.classify(
        "python3-mytool",
        anatomy=anatomy,
        provides=["python3dist(mytool)", "libmytool.so.1()(64bit)"],
        appstream=appstream,
        comps=comps,
    )
    assert decision.primary_category == "systemd_services"
    assert decision.evidence == ClassificationEvidence.RPM_MANIFEST
    candidate_rules = [candidate.rule for candidate in decision.role_candidates]
    assert candidate_rules == [
        "service_and_security_manifest",
        "ecosystem",
        "cli",
        "shared_library",
        "comps",
    ]

    conflicting_summary = ProductionTaxonomyEngine.classify(
        "opaque-summary-pkg",
        summary="TrueType font and development files",
        appstream=appstream,
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert conflicting_summary.primary_category == "unclassified"
    assert conflicting_summary.evidence == ClassificationEvidence.INSUFFICIENT_METADATA


def test_srpm_sibling_rule_pairs_verified_vendor_siblings_and_abstains_on_conflict():
    from types import MappingProxyType

    from dendro.core.package_classifier import SrpmSiblingRole
    from dendro.core.taxonomy import ClassificationEvidence, PackageArchetype

    appstream = AppStreamCatalog(load_catalog=False)
    comps = FedoraCompsCatalog(load_comps=False)
    srpm_map = MappingProxyType(
        {
            ("suite-1.0-1.fc44.src.rpm", "fedora project"): (
                SrpmSiblingRole(
                    package_name="suite-gui",
                    archetype=PackageArchetype.DESKTOP_APP,
                    parent_pillar="pillar_apps",
                    primary_category="user_apps",
                ),
                SrpmSiblingRole(
                    package_name="suite-libs",
                    archetype=PackageArchetype.SHARED_LIBRARY,
                    parent_pillar="pillar_libs",
                    primary_category="c_libs",
                ),
            ),
            ("split-1.0-1.fc44.src.rpm", "fedora project"): (
                SrpmSiblingRole(
                    package_name="split-app",
                    archetype=PackageArchetype.DESKTOP_APP,
                    parent_pillar="pillar_apps",
                    primary_category="user_apps",
                ),
                SrpmSiblingRole(
                    package_name="split-daemon",
                    archetype=PackageArchetype.SYSTEM_DAEMON,
                    parent_pillar="pillar_system",
                    primary_category="systemd_services",
                ),
            ),
        }
    )

    paired = ProductionTaxonomyEngine.classify(
        "suite-data",
        source_rpm="suite-1.0-1.fc44.src.rpm",
        vendor="Fedora Project",
        appstream=appstream,
        comps=comps,
        srpm_sibling_roles=srpm_map,
    )
    assert paired.primary_category == "desktop_addons"
    assert paired.evidence == ClassificationEvidence.RPM_MANIFEST
    assert paired.role_candidates[0].rule == "srpm_sibling"

    mismatched_vendor = ProductionTaxonomyEngine.classify(
        "suite-data",
        source_rpm="suite-1.0-1.fc44.src.rpm",
        vendor="ThirdParty",
        appstream=appstream,
        comps=comps,
        srpm_sibling_roles=srpm_map,
    )
    assert mismatched_vendor.primary_category == "unclassified"

    stem_matched = ProductionTaxonomyEngine.classify(
        "split-daemon-config",
        source_rpm="split-1.0-1.fc44.src.rpm",
        vendor="Fedora Project",
        appstream=appstream,
        comps=comps,
        srpm_sibling_roles=srpm_map,
    )
    assert stem_matched.primary_category == "systemd_services"

    ambiguous = ProductionTaxonomyEngine.classify(
        "split-common",
        source_rpm="split-1.0-1.fc44.src.rpm",
        vendor="Fedora Project",
        appstream=appstream,
        comps=comps,
        srpm_sibling_roles=srpm_map,
    )
    assert ambiguous.primary_category == "unclassified"
