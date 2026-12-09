"""Comps memberships are installation evidence, not an exclusive ontology."""

from __future__ import annotations

import itertools
import json
from io import BytesIO

import pytest

from dendro.core.comps_catalog import FedoraCompsCatalog
from dendro.core.dnf5daemon_types import (
    COMPS_PACKAGE_TYPE_CONDITIONAL,
    DnfCompsGroup,
    DnfCompsPackage,
)
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import AppStreamCatalog, PackagePhysicalAnatomy
from dendro.core.taxonomy import ClassificationEvidence


def decision(catalog: FedoraCompsCatalog, *, provides: tuple[str, ...] = ()):
    return ProductionTaxonomyEngine.classify(
        "opaque-example",
        anatomy=PackagePhysicalAnatomy.from_file_paths([], provides),
        provides=list(provides),
        appstream=AppStreamCatalog(load_catalog=False),
        comps=catalog,
    )


def test_equal_priority_domains_abstain_in_every_order_and_independent_evidence_wins():
    for groups in itertools.permutations(("java", "haskell", "java-development")):
        catalog = FedoraCompsCatalog(load_comps=False)
        for group in groups:
            catalog._record_group_package(group, "opaque-example")
        assert catalog.get_domain_for_package("opaque-example") is None
        assert catalog.get_conflicting_domains_for_package("opaque-example") == (
            "haskell_pkgs",
            "jvm_pkgs",
        )
        result = decision(catalog)
        assert result.primary_category == "unclassified"
        assert "conflicting domains" in result.rationale[0]
        resolved = decision(catalog, provides=("mvn(org.example:demo)",))
        assert resolved.primary_category == "jvm_pkgs"
        assert resolved.evidence != ClassificationEvidence.COMPS


def test_priority_and_same_domain_are_stable_after_a_conflict():
    for groups in itertools.permutations(("java", "haskell", "core")):
        catalog = FedoraCompsCatalog(load_comps=False)
        for group in groups:
            catalog._record_group_package(group, "opaque-example")
        assert catalog.get_domain_for_package("opaque-example") == "fedora_core"
        assert not catalog.get_conflicting_domains_for_package("opaque-example")
    catalog = FedoraCompsCatalog(load_comps=False)
    for group in ("java", "java-development"):
        catalog._record_group_package(group, "opaque-example")
    assert catalog.get_domain_for_package("opaque-example") == "jvm_pkgs"


def test_xml_memberships_and_conflicts_survive_real_cache_reload(tmp_path, monkeypatch):
    metadata = tmp_path / "comps.xml"
    metadata.write_text(
        '<comps><group arch="x86_64"><id>haskell</id><packagelist>'
        '<packagereq type="conditional" requires="other" arch="x86_64" '
        'basearchonly="true">opaque-example</packagereq>'
        "</packagelist></group><group><packagelist>"
        '<packagereq type="optional">opaque-example</packagereq>'
        "</packagelist><id>java</id></group></comps>",
        encoding="utf-8",
    )
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(
        FedoraCompsCatalog, "_discover_local_comps_files", lambda self: [str(metadata)]
    )
    monkeypatch.setattr(
        "dendro.core.comps_catalog.is_running_in_flatpak", lambda: False
    )
    cold = FedoraCompsCatalog()
    assert cold.get_domain_for_package("opaque-example") is None
    assert len(cold.get_conflicting_domains_for_package("opaque-example")) == 2
    entries = cold.get_memberships_for_package("opaque-example")
    assert len(entries) == 2
    haskell = next(entry for entry in entries if entry.group_id == "haskell")
    assert (haskell.package_type, haskell.condition) == ("conditional", "other")
    assert (haskell.group_arch, haskell.package_arch, haskell.basearchonly) == (
        "x86_64",
        "x86_64",
        "true",
    )
    assert (haskell.source_kind, haskell.source_name) == ("xml", str(metadata))
    assert (
        next(entry for entry in entries if entry.group_id == "java").package_type
        == "optional"
    )
    monkeypatch.setattr(
        FedoraCompsCatalog,
        "_index_comps_stream",
        lambda *a, **k: pytest.fail("cache was not used"),
    )
    warm = FedoraCompsCatalog()
    assert warm.get_memberships_for_package("opaque-example") == entries
    assert warm.get_conflicting_domains_for_package(
        "opaque-example"
    ) == cold.get_conflicting_domains_for_package("opaque-example")
    assert decision(warm).primary_category == "unclassified"


def test_arch_restriction_is_not_assumed_to_apply():
    catalog = FedoraCompsCatalog(load_comps=False)
    catalog._index_comps_stream(
        BytesIO(
            b'<comps><group><id>java</id><packagelist><packagereq arch="aarch64">opaque-example</packagereq></packagelist></group></comps>'
        )
    )
    assert catalog.get_domain_for_package("opaque-example") is None
    assert catalog.get_groups_for_package("opaque-example") == ("java",)


def test_daemon_preserves_flags_conditions_and_group_level_repos(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    catalog = FedoraCompsCatalog(load_comps=False)
    catalog.merge_daemon_groups(
        [
            DnfCompsGroup(
                groupid="java",
                repos=("fedora", "updates"),
                packages=(
                    DnfCompsPackage(
                        "opaque-example", COMPS_PACKAGE_TYPE_CONDITIONAL, "dependency"
                    ),
                ),
            ),
            {
                "groupid": "haskell",
                "repos": ["other"],
                "packages": [{"name": "opaque-example", "type": "optional"}],
            },
        ]
    )
    entries = catalog.get_memberships_for_package("opaque-example")
    java = next(entry for entry in entries if entry.group_id == "java")
    assert (
        java.source_kind,
        java.repositories,
        java.package_type_flags,
        java.condition,
    ) == ("daemon", ("fedora", "updates"), COMPS_PACKAGE_TYPE_CONDITIONAL, "dependency")
    assert (
        next(entry for entry in entries if entry.group_id == "haskell").package_type
        == "optional"
    )
    assert catalog.get_domain_for_package("opaque-example") is None
    catalog._save_to_json_cache([])
    reloaded = FedoraCompsCatalog(load_comps=False)
    assert reloaded._load_from_json_cache([])
    assert reloaded.get_memberships_for_package("opaque-example") == entries
    assert reloaded.get_conflicting_domains_for_package("opaque-example") == (
        "haskell_pkgs",
        "jvm_pkgs",
    )


def test_invalid_and_legacy_cache_rejected_atomically(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    catalog = FedoraCompsCatalog(load_comps=False)
    path = tmp_path / "dendro" / "comps-index-v2.json"
    path.parent.mkdir()
    for payload in (
        {"version": 1, "fingerprint": [], "groups": [["java", ["opaque-example"]]]},
        {"version": 2, "fingerprint": [], "memberships": [["java", "opaque-example"]]},
    ):
        path.write_text(json.dumps(payload), encoding="utf-8")
        assert not catalog._load_from_json_cache([])
        assert not catalog.get_groups_for_package("opaque-example")


def test_inherited_arch_restrictions_are_preserved():
    catalog = FedoraCompsCatalog(load_comps=False)
    catalog._index_comps_stream(
        BytesIO(
            b'<comps arch="aarch64"><group><id>java</id><packagelist arch="x86_64">'
            b"<packagereq>opaque-example</packagereq></packagelist></group></comps>"
        )
    )
    (membership,) = catalog.get_memberships_for_package("opaque-example")
    assert (membership.comps_arch, membership.packagelist_arch) == ("aarch64", "x86_64")
    assert catalog.get_domain_for_package("opaque-example") is None


def test_multiple_xml_sources_preserve_provenance_in_both_orders(tmp_path, monkeypatch):
    for group in ("haskell", "java"):
        (tmp_path / f"{group}.xml").write_text(
            f'<comps><group><id>{group}</id><packagelist><packagereq type="default">opaque-example</packagereq></packagelist></group></comps>',
            encoding="utf-8",
        )
    paths = [str(tmp_path / f"{group}.xml") for group in ("haskell", "java")]
    for order in itertools.permutations(paths):
        catalog = FedoraCompsCatalog(load_comps=False)
        for path in order:
            with open(path, "rb") as stream:
                catalog._index_comps_stream(stream, source_name=path)
        assert catalog.get_domain_for_package("opaque-example") is None
        assert {
            m.source_name for m in catalog.get_memberships_for_package("opaque-example")
        } == set(paths)


def test_verified_architecture_unblocks_matching_comps_membership():
    catalog = FedoraCompsCatalog(load_comps=False)
    catalog._index_comps_stream(
        BytesIO(
            b"<comps><group><id>window-managers</id><packagelist>"
            b'<packagereq arch="x86_64">opaque-example</packagereq>'
            b"</packagelist></group></comps>"
        )
    )
    assert catalog.get_domain_for_package("opaque-example") is None
    assert (
        catalog.get_domain_for_package("opaque-example", architecture="aarch64") is None
    )
    assert (
        catalog.get_domain_for_package("opaque-example", architecture="x86_64")
        == "desktop_addons"
    )
    resolved = ProductionTaxonomyEngine.classify(
        "opaque-example",
        anatomy=PackagePhysicalAnatomy(),
        appstream=AppStreamCatalog(load_catalog=False),
        comps=catalog,
        architecture="x86_64",
    )
    assert resolved.primary_category == "desktop_addons"
    assert resolved.evidence == ClassificationEvidence.COMPS


def test_verified_fedora_44_45_groups_mapped_and_mixed_groups_unmapped():
    for group_id, expected_domain in (
        ("container-management", "cli_tools"),
        ("window-managers", "desktop_addons"),
        ("swaywm", "desktop_addons"),
        ("virtualization-headless", "systemd_services"),
        ("d-development", "devel"),
        ("critical-path-anaconda", "fedora_core"),
    ):
        catalog = FedoraCompsCatalog(load_comps=False)
        catalog._record_group_package(group_id, "opaque-example")
        assert catalog.get_domain_for_package("opaque-example") == expected_domain

    for mixed_group in (
        "hardware-support",
        "multimedia",
        "workstation-product",
        "standard",
    ):
        catalog = FedoraCompsCatalog(load_comps=False)
        catalog._record_group_package(mixed_group, "opaque-example")
        assert catalog.get_domain_for_package("opaque-example") is None


def test_dnf5daemon_server_cache_discovery_and_sysimage_daemon_fallback(
    tmp_path, monkeypatch
):
    daemon_comps = (
        tmp_path / "var/cache/dnf5daemon-server/fedora-1234abcd/repodata/comps.xml"
    )
    daemon_comps.parent.mkdir(parents=True)
    daemon_comps.write_text("<comps/>", encoding="utf-8")

    monkeypatch.setattr(
        "dendro.core.comps_catalog.glob.glob",
        lambda pattern, **_kwargs: (
            [str(daemon_comps)]
            if pattern == "/var/cache/dnf5daemon-server/*/repodata/*comps*.xml*"
            else []
        ),
    )
    monkeypatch.setattr(
        "dendro.core.comps_catalog.is_running_in_flatpak", lambda: False
    )
    catalog = FedoraCompsCatalog(load_comps=False)
    assert catalog._discover_local_comps_files() == [str(daemon_comps)]

    sysimage_path = "/usr/lib/sysimage/libdnf5/comps_groups/groups/core.xml"
    calls = []
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(
        FedoraCompsCatalog,
        "_discover_local_comps_files",
        lambda self: [sysimage_path],
    )
    monkeypatch.setattr(
        "dendro.core.comps_catalog._metadata_fingerprint",
        lambda paths: [[p, 1, 1] for p in paths],
    )
    monkeypatch.setattr(
        "dendro.core.comps_catalog.open_compressed_xml_metadata",
        lambda path: BytesIO(
            b"<comps><group><id>core</id><packagelist>"
            b"<packagereq>bash</packagereq></packagelist></group></comps>"
        ),
    )
    monkeypatch.setattr(
        FedoraCompsCatalog,
        "ensure_daemon_groups",
        lambda self, **kwargs: calls.append(kwargs) or 0,
    )
    FedoraCompsCatalog()
    assert calls == [
        {
            "scope": "all",
            "load_system_repo": True,
            "load_available_repos": True,
        }
    ]
