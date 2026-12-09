"""Catalog provenance and remote package identity must not be silently conflated."""

from __future__ import annotations

from pathlib import Path

from dendro.core.appstream_catalog import AppStreamCatalog, AppStreamComponent
from dendro.core.package_anatomy import PackagePhysicalAnatomy
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import FedoraCompsCatalog
from dendro.core.taxonomy import ClassificationEvidence, TaxonomyInputScope


def _classify(catalog: AppStreamCatalog, repo: str, name: str = "example"):
    return ProductionTaxonomyEngine.classify(
        name,
        anatomy=PackagePhysicalAnatomy(),
        appstream=catalog,
        comps=FedoraCompsCatalog(load_comps=False),
        input_scope=TaxonomyInputScope.REMOTE_METADATA,
        repository=repo,
        architecture="x86_64",
        epoch="0",
        version="1",
        release="1",
    )


def test_xml_origins_keep_same_named_packages_separate(tmp_path: Path) -> None:
    for origin, kind, category in (
        ("repo-a", "desktop-application", "Graphics"),
        ("repo-b", "service", "Network"),
    ):
        (tmp_path / f"{origin}.xml").write_text(
            f'<components origin="{origin}" architecture="x86_64"><component type="{kind}"><id>org.example.App</id><pkgname>example</pkgname><categories><category>{category}</category></categories></component></components>',
            encoding="utf-8",
        )
    catalog = AppStreamCatalog(
        catalog_dirs=[str(tmp_path)], metainfo_dirs=[], use_native_pool=False
    )
    records = catalog.components_for_package("example")
    assert {c.catalog_origin for c in records} == {"repo-a", "repo-b"}
    assert {c.catalog_architecture for c in records} == {"x86_64"}
    desktop = _classify(catalog, "repo-a")
    service = _classify(catalog, "repo-b")
    other = _classify(catalog, "repo-c")
    assert desktop.primary_category == "user_apps"
    assert desktop.sub_category == "desktop_graphics"
    assert service.primary_category == "systemd_services"
    assert other.primary_category == "unclassified"
    assert any("different catalog origin" in text for text in other.rationale)
    assert any("not verified" in text for text in desktop.rationale)


def test_unknown_origin_remains_weak_and_host_metainfo_excluded() -> None:
    catalog = AppStreamCatalog(load_catalog=False)
    catalog._register_component(
        AppStreamComponent(
            "host",
            "service",
            pkgnames=("example",),
            metainfo_filename="host.metainfo.xml",
        )
    )
    assert _classify(catalog, "repo-a").primary_category == "unclassified"
    catalog._register_component(
        AppStreamComponent("catalog", "font", pkgnames=("example",))
    )
    decision = _classify(catalog, "repo-a")
    assert decision.primary_category == "fonts"
    assert any("not verified" in text for text in decision.rationale)


def test_multiple_package_names_and_catalog_architecture_are_not_exact_rpm_identity() -> (
    None
):
    catalog = AppStreamCatalog(load_catalog=False)
    catalog._register_component(
        AppStreamComponent(
            "org.example.App",
            "font",
            pkgnames=("first", "second"),
            catalog_origin="repo-a",
            catalog_architecture="x86_64",
        )
    )
    decision = ProductionTaxonomyEngine.classify(
        "second",
        anatomy=PackagePhysicalAnatomy(),
        appstream=catalog,
        comps=FedoraCompsCatalog(load_comps=False),
        input_scope=TaxonomyInputScope.REMOTE_METADATA,
        repository="repo-a",
        architecture="noarch",
        version="99",
        release="1",
    )
    assert decision.primary_category == "fonts"
    assert any("package version" in reason for reason in decision.rationale)


def test_related_source_components_are_scoped_by_origin() -> None:
    catalog = AppStreamCatalog(load_catalog=False)
    catalog._register_component(
        AppStreamComponent(
            "org.example.App",
            "desktop-application",
            pkgnames=("example",),
            source_pkgname="example",
            catalog_origin="repo-b",
        )
    )
    decision = ProductionTaxonomyEngine.classify(
        "example-data",
        anatomy=PackagePhysicalAnatomy(),
        appstream=catalog,
        comps=FedoraCompsCatalog(load_comps=False),
        source_rpm="example-1-1.src.rpm",
        input_scope=TaxonomyInputScope.REMOTE_METADATA,
        repository="repo-a",
    )
    assert decision.primary_category != "desktop_addons"
    assert any("different catalog origin" in text for text in decision.rationale)


def test_dep11_header_and_cache_roundtrip(tmp_path: Path, monkeypatch) -> None:
    cat_dir = tmp_path / "catalog"
    cat_dir.mkdir()
    (cat_dir / "example.yml").write_text(
        "File: DEP-11\nVersion: '1.0'\nOrigin: repo-a\nArchitecture: x86_64\n---\nType: font\nID: org.example.Font\nPackage: example\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(
        AppStreamCatalog, "_default_catalog_dirs", lambda self: (str(cat_dir),)
    )
    monkeypatch.setattr(AppStreamCatalog, "_default_metainfo_dirs", lambda self: ())
    cold = AppStreamCatalog(use_native_pool=False)
    component = cold.components_for_package("example")[0]
    assert (component.catalog_origin, component.catalog_architecture) == (
        "repo-a",
        "x86_64",
    )
    monkeypatch.setattr(
        AppStreamCatalog,
        "_parse_appstream_file",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("cache miss")),
    )
    warm = AppStreamCatalog(use_native_pool=False)
    assert warm.components_for_package("example")[0] == component


def test_native_pool_component_marks_host_metainfo():
    from types import SimpleNamespace

    component = SimpleNamespace(
        get_kind=lambda: "service",
        get_id=lambda: "org.example.Service",
        get_pkgnames=lambda: ["example"],
        get_source_pkgname=lambda: "",
        get_categories=list,
        get_compulsory_for_desktops=list,
        get_launchables=list,
        get_provided=list,
        get_origin=lambda: "os",
        get_context=lambda: SimpleNamespace(get_style=lambda: "metainfo"),
    )
    module = SimpleNamespace(
        component_kind_to_string=lambda kind: kind,
        FormatStyle=SimpleNamespace(METAINFO="metainfo"),
    )
    catalog = AppStreamCatalog(load_catalog=False)
    catalog._index_gi_component(module, component)
    record = catalog.components_for_package("example")[0]
    assert record.from_installed_metainfo
    assert _classify(catalog, "repo-a").primary_category == "unclassified"


def test_appstream_launchable_service_resolves_systemd_services(
    tmp_path: Path,
) -> None:
    xml_path = tmp_path / "svc.xml"
    xml_path.write_text(
        '<components origin="repo-a" architecture="x86_64">'
        '<component type="generic">'
        "  <id>org.example.Service</id>"
        "  <pkgname>opaque-svc</pkgname>"
        '  <launchable type="service">opaque.service</launchable>'
        "</component>"
        "</components>",
        encoding="utf-8",
    )
    catalog = AppStreamCatalog(
        catalog_dirs=[str(tmp_path)], metainfo_dirs=[], use_native_pool=False
    )
    comp = catalog.components_for_package("opaque-svc")[0]
    assert comp.launchable_services == ("opaque.service",)
    decision = ProductionTaxonomyEngine.classify(
        "opaque-svc",
        anatomy=PackagePhysicalAnatomy(),
        appstream=catalog,
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert decision.primary_category == "systemd_services"
    assert decision.evidence == ClassificationEvidence.APPSTREAM
