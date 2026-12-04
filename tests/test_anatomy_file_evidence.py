"""File-level taxonomy evidence must not be inferred from directory ownership."""

from types import SimpleNamespace

import pytest

from dendro.core.classification_audit import PackageClassificationRecord
from dendro.core.package_anatomy import PackagePhysicalAnatomy, parse_rpm_file_modes
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import AppStreamCatalog, FedoraCompsCatalog
from dendro.core.taxonomy import TaxonomyInputScope


def classify(anatomy, scope=TaxonomyInputScope.INSTALLED_MANIFEST):
    return ProductionTaxonomyEngine.classify(
        "opaque-example",
        anatomy=anatomy,
        input_scope=scope,
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
    )


@pytest.mark.parametrize("scope", list(TaxonomyInputScope))
def test_command_modes_and_missing_metadata(scope):
    for mode in (0o100644, 0o120777, 0o040755, None):
        anatomy = PackagePhysicalAnatomy.from_file_paths(
            ["/usr/bin/README"], [], file_modes=[mode]
        )
        assert not anatomy.executable_paths
        assert classify(anatomy, scope).primary_category == "unclassified"
    anatomy = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/tool"], [], file_modes=[0o100755]
    )
    assert anatomy.executable_paths == {"/usr/bin/tool"}
    assert classify(anatomy, scope).primary_category == "cli_tools"
    assert "mode" in " ".join(classify(anatomy, scope).rationale).lower()


@pytest.mark.parametrize(
    "path",
    [
        "/usr/lib/systemd/system/example.target",
        "/usr/lib/systemd/system/example.socket",
        "/usr/lib/systemd/system/example.service.d/override.conf",
        "/usr/lib/systemd/system/example.target.wants/example.service",
        "/usr/lib/systemd/system/subdir/example.service",
    ],
)
def test_non_service_paths_do_not_establish_service(path):
    anatomy = PackagePhysicalAnatomy.from_file_paths([path], [], file_modes=[0o100644])
    assert not anatomy.verified_service_unit_paths
    assert classify(anatomy).primary_category == "unclassified"


def test_distinct_service_roles_and_type():
    paths = [
        "/usr/lib/systemd/system/a.service",
        "/usr/lib/systemd/system/a.target",
        "/usr/lib/systemd/system/a.service.d/override.conf",
        "/usr/lib/systemd/system/b.service",
    ]
    anatomy = PackagePhysicalAnatomy.from_file_paths(
        paths, [], file_modes=[0o100644, 0o100644, 0o100644, 0o040755]
    )
    assert anatomy.service_unit_paths == {paths[0]}
    assert anatomy.other_unit_paths == {paths[1]}
    assert anatomy.systemd_dropin_paths == {paths[2]}
    assert classify(anatomy).primary_category == "systemd_services"
    for mode in (None, 0o120777, 0o040755):
        candidate = PackagePhysicalAnatomy.from_file_paths(
            [paths[0]], [], file_modes=[mode]
        )
        assert not candidate.verified_service_unit_paths
        assert classify(candidate).primary_category == "unclassified"


def test_unknown_remote_paths_are_hints_and_escaped_unit_names_are_preserved():
    unit = r"/usr/lib/systemd/system/my\x2dservice.service"
    remote = PackagePhysicalAnatomy.from_file_paths([unit], [])
    assert remote.service_unit_paths == {unit}
    assert not remote.verified_service_unit_paths
    decision = classify(remote, TaxonomyInputScope.REMOTE_METADATA)
    assert decision.primary_category == "unclassified"
    assert "hint" in " ".join(decision.rationale)
    local = PackagePhysicalAnatomy.from_file_paths([unit], [], file_modes=[0o100644])
    assert local.verified_service_unit_paths == {unit}
    directory = PackagePhysicalAnatomy.from_file_paths([unit + "/"], [])
    assert not directory.service_unit_paths


def test_alignment_and_bad_modes_are_conservative():
    paths = ["/usr/bin/first", "/usr/bin/second"]
    assert not PackagePhysicalAnatomy.from_file_paths(
        paths, [], file_modes=[0o100755]
    ).executable_paths
    anatomy = PackagePhysicalAnatomy.from_file_paths(
        ["", paths[1]], [], file_modes=[0o100644, 0o100755]
    )
    assert anatomy.executable_paths == {paths[1]}
    assert parse_rpm_file_modes("33188\x07bad\x07", "\x07") == ()
    assert not PackagePhysicalAnatomy.from_manifest_data(
        ["/usr/bin", "/usr/lib/systemd/system"], []
    ).has_binaries


def test_native_header_aligns_paths_and_modes():
    rpm = SimpleNamespace(
        RPMTAG_DIRNAMES=1, RPMTAG_BASENAMES=2, RPMTAG_DIRINDEXES=3, RPMTAG_FILEMODES=4
    )
    header = {
        1: ["/usr/bin/", "/usr/lib/systemd/system/"],
        2: ["tool", "a.service"],
        3: [0, 1],
        4: [0o100755, 0o100644],
    }
    anatomy = PackagePhysicalAnatomy.from_rpm_header(
        header, rpm_module=rpm, raw_provides=[]
    )
    assert anatomy.executable_paths == {"/usr/bin/tool"}
    assert anatomy.verified_service_unit_paths == {"/usr/lib/systemd/system/a.service"}
    header[4] = [0o100755]
    anatomy = PackagePhysicalAnatomy.from_rpm_header(
        header, rpm_module=rpm, raw_provides=[]
    )
    assert not anatomy.executable_paths and not anatomy.verified_service_unit_paths


def test_audit_roundtrip_preserves_modes():
    record = PackageClassificationRecord.from_json_mapping(
        {
            "name": "opaque-example",
            "file_paths": ["/usr/bin/tool"],
            "file_modes": [0o100755],
        }
    )
    assert record.to_json_mapping()["file_modes"] == [0o100755]
    decision = record.classify(
        appstream=AppStreamCatalog(load_catalog=False),
        comps=FedoraCompsCatalog(load_comps=False),
    )
    assert decision.primary_category == "cli_tools"
