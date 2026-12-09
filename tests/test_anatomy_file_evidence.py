"""File-level taxonomy evidence must not be inferred from directory ownership."""

from types import SimpleNamespace

import pytest

from dendro.core.classification_audit import PackageClassificationRecord
from dendro.core.package_anatomy import (
    PackagePhysicalAnatomy,
    parse_rpm_file_flags,
    parse_rpm_file_modes,
)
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


def test_symlink_command_resolution_and_ghost_guard():
    resolved = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/tool", "/usr/libexec/tool-real"],
        [],
        file_modes=[0o120777, 0o100755],
        file_linktos=["../libexec/tool-real", ""],
        file_flags=[0, 0],
    )
    assert resolved.executable_paths == {"/usr/libexec/tool-real"}
    assert resolved.has_user_bin
    assert classify(resolved).primary_category == "cli_tools"

    external = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/tool"],
        [],
        file_modes=[0o120777],
        file_linktos=["/usr/libexec/other-pkg-real"],
    )
    assert not external.has_user_bin
    assert classify(external).primary_category == "unclassified"

    ghost_alt = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/editor"],
        [],
        file_modes=[0o120777],
        file_linktos=["/etc/alternatives/editor"],
        file_flags=[1 << 6],
    )
    assert not ghost_alt.has_user_bin
    assert classify(ghost_alt).primary_category == "unclassified"

    cyclic = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/bin/a", "/usr/bin/b"],
        [],
        file_modes=[0o120777, 0o120777],
        file_linktos=["b", "a"],
    )
    assert not cyclic.has_user_bin
    assert parse_rpm_file_flags("0\x0764\x07", "\x07") == (0, 64)


def test_new_fhs_directories_weak_deps_and_sonames():
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                ["/usr/share/pipewire/pipewire.conf"], []
            )
        ).primary_category
        == "audio_sound"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                ["/usr/share/vulkan/icd.d/mesa.json"], []
            )
        ).primary_category
        == "graphics_drivers"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                ["/usr/share/dbus-1/system-services/org.example.Daemon.service"], []
            )
        ).primary_category
        == "systemd_services"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                [
                    "/usr/share/polkit-1/actions/org.example.policy",
                    "/usr/share/locale/fr/LC_MESSAGES/ex.mo",
                ],
                [],
                file_modes=[0o100644, 0o100644],
            )
        ).primary_category
        == "security_pkgs"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                [
                    "/usr/share/glib-2.0/schemas/org.example.gschema.xml",
                    "/usr/share/locale/fr/LC_MESSAGES/ex.mo",
                ],
                [],
                file_modes=[0o100644, 0o100644],
            )
        ).primary_category
        == "system_data"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                ["/usr/share/sounds/freedesktop/stereo/bell.oga"], []
            )
        ).primary_category
        == "themes"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_file_paths(
                ["/usr/share/icons/Adwaita/cursors/left_ptr"], []
            )
        ).primary_category
        == "themes"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_manifest_data(
                [], [], supplements=["modalias(pci:v00008086d*)"]
            )
        ).primary_category
        == "kernel_modules"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_manifest_data(
                [], [], enhances=["modalias(usb:v1234p5678d*)"]
            )
        ).primary_category
        == "kernel_modules"
    )
    assert (
        classify(
            PackagePhysicalAnatomy.from_manifest_data(
                [], [], supplements=["(app and langpacks-nl)"]
            )
        ).primary_category
        == "locales"
    )
    non_lib_soname = PackagePhysicalAnatomy.from_file_paths(
        ["/usr/lib64/libc.so.6"], ["libc.so.6()(64bit)"]
    )
    assert non_lib_soname.exported_sonames == ["libc.so.6()(64bit)"]
    assert classify(non_lib_soname).primary_category == "c_libs"


def test_native_header_extracts_linktos_flags_and_weak_deps():
    rpm = SimpleNamespace(
        RPMTAG_DIRNAMES=1,
        RPMTAG_BASENAMES=2,
        RPMTAG_DIRINDEXES=3,
        RPMTAG_FILEMODES=4,
        RPMTAG_FILELINKTOS=5,
        RPMTAG_FILEFLAGS=6,
        RPMTAG_SUPPLEMENTS=7,
        RPMTAG_ENHANCES=8,
    )
    header = {
        1: ["/usr/bin/", "/usr/libexec/"],
        2: ["tool", "tool-real"],
        3: [0, 1],
        4: [0o120777, 0o100755],
        5: ["/usr/libexec/tool-real", ""],
        6: [0, 0],
        7: ["(foo and langpacks-fr)"],
        8: ["modalias(pci:v000010DEd*)"],
    }
    anatomy = PackagePhysicalAnatomy.from_rpm_header(
        header, rpm_module=rpm, raw_provides=[]
    )
    assert anatomy.executable_paths == {"/usr/libexec/tool-real"}
    assert anatomy.has_user_bin
    assert anatomy.has_langpack_supplements
    assert anatomy.has_modalias_supplements
