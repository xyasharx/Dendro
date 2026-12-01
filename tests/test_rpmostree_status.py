"""Tests for unprivileged read-only ``org.projectatomic.rpmostree1`` status."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from dendro.core import rpmostree_status as rpmostree_module
from dendro.core.backend import PackageInfo, PackageState
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel
from dendro.core.rpmostree_status import (
    DEPLOYMENTS_PROPERTY,
    RPMOSTREE_SYSROOT_INTERFACE,
    RPMOSTREE_SYSROOT_PATH,
    JeepneyRpmOstreePropertyTransport,
    RpmOstreeOriginKind,
    RpmOstreeStatusError,
    RpmOstreeStatusWorker,
    _unwrap_dbus_value,
    parse_deployments_variant,
    query_rpmostree_status,
)
from dendro.ui.inspector_panel import PackageInspectorPanel
from dendro.ui.main_window import HostModeBanner, MainWindow
from dendro.ui.sidebar import CategorySidebar


class _FakePropertyTransport:
    def __init__(self, payload: Any) -> None:
        self.payload = payload
        self.calls: list[tuple[str, str, str]] = []

    def get_property(self, path: str, interface: str, property_name: str) -> Any:
        self.calls.append((path, interface, property_name))
        return self.payload


def _atomic_environment() -> HostEnvironment:
    return HostEnvironment(
        kind=HostEnvironmentKind.ATOMIC_OSTREE,
        os_pretty_name="Fedora Linux 45 (Silverblue)",
        os_variant_id="silverblue",
        usr_read_only=True,
        ostree_booted=True,
    )


def _sample_silverblue_deployments() -> list[dict[str, Any]]:
    return [
        {
            "id": "fedora-staged-1",
            "osname": "fedora",
            "checksum": "b" * 64,
            "version": "45.20261117.1",
            "origin": "fedora:fedora/45/x86_64/silverblue",
            "booted": False,
            "staged": True,
            "pinned": False,
            "unlocked": "none",
            "packages": ["htop", "ripgrep"],
            "requested-packages": ["htop", "ripgrep"],
        },
        {
            "id": "fedora-booted-0",
            "osname": "fedora",
            "checksum": "a" * 64,
            "version": "45.20261116.0",
            "origin": "fedora:fedora/45/x86_64/silverblue",
            "booted": True,
            "staged": False,
            "pinned": False,
            "unlocked": "none",
            "packages": ["htop", "libgit2.i686"],
            "requested-packages": ["htop"],
            "requested-local-packages": ["local-tool-1.2.0-1.fc45.x86_64"],
            "requested-local-fileoverride-packages": ["quirk-pkg-0.9-2.fc45.noarch"],
            "requested-base-remote-replacements": [
                ("https://copr.fedorainfracloud.org", ["mesa-dri-drivers"])
            ],
            "base-local-replacements": [
                (
                    ("kernel", "0", "7.2.1", "300.fc45", "x86_64"),
                    ("kernel", "0", "7.2.0", "300.fc45", "x86_64"),
                )
            ],
            "requested-base-removals": ["firefox"],
        },
        {
            "id": "fedora-rollback-0",
            "osname": "fedora",
            "checksum": "9" * 64,
            "version": "45.20261115.0",
            "origin": "fedora:fedora/45/x86_64/silverblue",
            "booted": False,
            "staged": False,
            "pinned": True,
            "unlocked": "none",
            "packages": [],
            "requested-packages": [],
        },
    ]


def test_query_reads_sysroot_deployments_property_and_classifies_packages() -> None:
    transport = _FakePropertyTransport(_sample_silverblue_deployments())

    status = query_rpmostree_status(transport, environment_detector=_atomic_environment)

    assert transport.calls == [
        (RPMOSTREE_SYSROOT_PATH, RPMOSTREE_SYSROOT_INTERFACE, DEPLOYMENTS_PROPERTY)
    ]
    assert status.deployment_count == 3
    assert status.booted.version == "45.20261116.0"
    assert status.has_pending_deployment is True
    assert status.pending is not None
    assert status.pending.version == "45.20261117.1"
    assert status.pending.staged is True
    assert status.rollback is not None
    assert status.rollback.version == "45.20261115.0"
    assert status.rollback.pinned is True
    assert status.booted.removed_base_packages == frozenset({"firefox"})
    assert "45.20261117.1" in status.pending_reboot_notice()
    assert status.unlocked_overlay_warning() == ""

    assert (
        status.classify_installed_package(
            name="bash",
            arch="x86_64",
            nevra="bash-5.3-1.fc45.x86_64",
            full_nevra="bash-0:5.3-1.fc45.x86_64",
        )
        == RpmOstreeOriginKind.BASE
    )
    assert (
        status.classify_installed_package(
            name="htop",
            arch="x86_64",
            nevra="htop-3.4.0-1.fc45.x86_64",
            full_nevra="htop-0:3.4.0-1.fc45.x86_64",
        )
        == RpmOstreeOriginKind.LAYERED
    )
    # Multilib selector only matches the layered architecture.
    assert (
        status.classify_installed_package(
            name="libgit2",
            arch="i686",
            nevra="libgit2-1.9-1.fc45.i686",
            full_nevra="libgit2-0:1.9-1.fc45.i686",
        )
        == RpmOstreeOriginKind.LAYERED
    )
    assert (
        status.classify_installed_package(
            name="libgit2",
            arch="x86_64",
            nevra="libgit2-1.9-1.fc45.x86_64",
            full_nevra="libgit2-0:1.9-1.fc45.x86_64",
        )
        == RpmOstreeOriginKind.BASE
    )
    assert (
        status.classify_installed_package(
            name="local-tool",
            arch="x86_64",
            nevra="local-tool-1.2.0-1.fc45.x86_64",
            full_nevra="local-tool-0:1.2.0-1.fc45.x86_64",
        )
        == RpmOstreeOriginKind.LOCAL
    )
    assert (
        status.classify_installed_package(
            name="mesa-dri-drivers",
            arch="x86_64",
            nevra="mesa-dri-drivers-26.2-1.fc45.x86_64",
            full_nevra="mesa-dri-drivers-0:26.2-1.fc45.x86_64",
        )
        == RpmOstreeOriginKind.OVERRIDE
    )
    assert (
        status.classify_installed_package(
            name="kernel",
            arch="x86_64",
            nevra="kernel-7.2.1-300.fc45.x86_64",
            full_nevra="kernel-0:7.2.1-300.fc45.x86_64",
        )
        == RpmOstreeOriginKind.OVERRIDE
    )


def test_parses_upstream_six_field_gv_nevra_and_ignores_a_bool_epoch() -> None:
    """``rpm-ostreed`` ships ``gv_nevra`` as the 6-tuple ``(sstsss)``."""
    status = parse_deployments_variant(
        [
            {
                "id": "booted-6",
                "osname": "fedora",
                "version": "45.20261116.0",
                "booted": True,
                # ``base-removals`` is the resolved selector list (av of
                # gv_nevra); ``requested-base-removals`` is plain strings.
                "base-removals": [
                    # Upstream (nevra, name, epoch_u64, version, release, arch).
                    ("bash-5.3-1.fc45.x86_64", "bash", 0, "5.3", "1.fc45", "x86_64"),
                    # ``bool`` is an ``int`` subclass, so ``True`` must not be
                    # accepted as epoch 1.
                    ("zsh-5.9-2.fc45.x86_64", "zsh", True, "5.9", "2.fc45", "x86_64"),
                    # Short or non-string tuples are ignored, never guessed.
                    ("short", "short"),
                    ("missing-1-1.fc45.x86_64", "missing", 0, "1", None, "x86_64"),
                ],
            }
        ]
    )

    assert status.booted.removed_base_packages == frozenset(
        {"bash", "bash.x86_64", "bash-5.3-1.fc45.x86_64", "bash-0:5.3-1.fc45.x86_64"}
    )
    assert not any(
        "zsh" in selector for selector in status.booted.removed_base_packages
    )
    assert not any(
        "missing" in selector for selector in status.booted.removed_base_packages
    )


def test_renders_base_replacement_diffs_as_old_to_new() -> None:
    """Upstream ``a(vv)`` wire order is ``(new, old)``."""
    status = parse_deployments_variant(
        [
            {
                "id": "booted-diff",
                "osname": "fedora",
                "version": "45.20261116.0",
                "booted": True,
                "base-local-replacements": [
                    (
                        ("kernel", 0, "7.2.1", "300.fc45", "x86_64"),
                        ("kernel", 0, "7.2.0", "300.fc45", "x86_64"),
                    )
                ],
                "base-remote-replacements": {
                    "https://copr.fedorainfracloud.org": [
                        (
                            ("mesa-dri-drivers", 0, "26.2", "1.fc45", "x86_64"),
                            ("mesa-dri-drivers", 0, "26.1", "1.fc45", "x86_64"),
                        )
                    ]
                },
            }
        ]
    )

    diffs = status.booted.base_replacement_diffs
    assert "kernel-7.2.0-300.fc45.x86_64 -> kernel-7.2.1-300.fc45.x86_64" in diffs
    assert (
        "mesa-dri-drivers-26.1-1.fc45.x86_64 -> "
        "mesa-dri-drivers-26.2-1.fc45.x86_64" in diffs
    )
    assert "mesa-dri-drivers" in status.booted.overridden_packages


def test_live_replaced_and_in_progress_deployments_are_flagged() -> None:
    for key in ("live-replaced", "live-inprogress"):
        status = parse_deployments_variant(
            [
                {
                    "id": f"{key}-booted",
                    "osname": "fedora",
                    "version": "45.20261116.0",
                    "booted": True,
                    key: "f" * 64,
                }
            ]
        )
        assert status.booted.live_replaced is True, key


def test_pending_and_rollback_are_scoped_to_the_booted_osname() -> None:
    """A dual-boot host can expose deployments from another OSTree OS."""
    status = parse_deployments_variant(
        [
            {
                "id": "fedora-staged",
                "osname": "fedora",
                "version": "45.20261117.1",
                "staged": True,
            },
            {
                "id": "fedora-booted",
                "osname": "fedora",
                "version": "45.20261116.0",
                "booted": True,
            },
            {
                "id": "kinoite-booted",
                "osname": "kinoite",
                "version": "45.20261116.0",
                "booted": True,
            },
            {
                "id": "kinoite-rollback",
                "osname": "kinoite",
                "version": "45.20261115.0",
                "pinned": True,
            },
        ]
    )

    assert status.booted.osname == "fedora"
    assert status.pending is not None
    assert status.pending.osname == "fedora"
    assert status.rollback is None


def test_parses_oci_bootc_container_deployment_and_unlocked_overlay_warning() -> None:
    status = parse_deployments_variant(
        [
            {
                "id": "fedora-next",
                "checksum": "1" * 64,
                "version": "45.20261117.0",
                "container-image-reference": (
                    "ostree-image-signed:docker://quay.io/fedora/fedora-kinoite:45"
                ),
                "booted": False,
                "staged": False,
            },
            {
                "id": "fedora-current",
                "checksum": "0" * 64,
                "version": "45.20261110.0\x1b[2J",
                "container-image-reference": (
                    "ostree-image-signed:docker://quay.io/fedora/fedora-kinoite:45"
                ),
                "booted": True,
                "staged": False,
                "unlocked": "development",
            },
        ]
    )

    assert status.booted.is_container_image is True
    assert "\x1b" not in status.booted.version
    assert status.pending is not None
    assert status.pending.deployment_id == "fedora-next"
    assert "pending deployment" in status.pending_reboot_notice()
    assert "development" in status.unlocked_overlay_warning()
    assert "Booted deployment:" in status.summary_line()


@pytest.mark.parametrize(
    "env",
    [
        HostEnvironment.flatpak(),
        HostEnvironment.traditional(),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, usr_read_only=True),
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER, in_container=True),
    ],
)
def test_query_refuses_non_atomic_and_flatpak_environments_before_dbus(
    env: HostEnvironment,
) -> None:
    transport = _FakePropertyTransport(_sample_silverblue_deployments())

    with pytest.raises(RpmOstreeStatusError):
        query_rpmostree_status(transport, environment_detector=lambda: env)

    assert transport.calls == []


@pytest.mark.parametrize(
    "invalid_payload",
    [
        "not-a-list",
        [],
        ["not-a-dict"],
        [{"id": "missing-booted", "booted": False}],
        [{"booted": True}],  # missing both id and checksum
        [{"id": "int-bool", "booted": 1}],  # int must not pass exact bool check
        [{"id": "int-staged", "booted": True, "staged": 0}],
        [{"id": "bad-pkgs", "booted": True, "packages": "htop"}],
        [{"id": "bad-pkg-item", "booted": True, "packages": [123]}],
        [{"id": "bad-version", "booted": True, "version": 45}],
        [{123: "non-string-key", "id": "x", "booted": True}],
    ],
)
def test_parser_rejects_malformed_dbus_deployment_payloads(
    invalid_payload: Any,
) -> None:
    with pytest.raises(RpmOstreeStatusError):
        parse_deployments_variant(invalid_payload)


def test_dbus_unwrapper_handles_jeepney_variants_and_bounds_deep_commit_metadata() -> (
    None
):
    from dendro.core.dbus_transport import unwrap_jeepney_value

    nested: Any = ("s", "leaf")
    for _ in range(25):
        nested = ("a{sv}", {"meta": nested})

    unwrapped = _unwrap_dbus_value(
        unwrap_jeepney_value(
            "v",
            (
                "aa{sv}",
                [
                    {
                        "id": ("s", "fedora-0"),
                        "booted": ("b", True),
                        "path": ("o", "/org/projectatomic/rpmostree1/fedora"),
                        "base-commit-meta": nested,
                    }
                ],
            ),
            max_depth=12,
            cap_exceeded_to_none=True,
        )
    )
    meta = unwrapped[0]["base-commit-meta"]
    depth = 0
    cur = meta
    while isinstance(cur, dict):
        depth += 1
        cur = next(iter(cur.values()))
    assert cur is None
    assert depth <= 12
    status = parse_deployments_variant(unwrapped)
    assert status.booted.deployment_id == "fedora-0"


def test_worker_lifecycle_handles_success_error_and_cancellation() -> None:
    expected = parse_deployments_variant(_sample_silverblue_deployments())
    loaded: list[object] = []
    failed: list[str] = []

    ok_worker = RpmOstreeStatusWorker(loader=lambda: expected)
    ok_worker.signals.loaded.connect(loaded.append)
    ok_worker.run()
    assert loaded == [expected]

    err_worker = RpmOstreeStatusWorker(
        loader=lambda: (_ for _ in ()).throw(
            RpmOstreeStatusError("Unavailable", "Service not active")
        )
    )
    err_worker.signals.failed.connect(failed.append)
    err_worker.run()
    assert failed == ["Unavailable: Service not active"]

    cancelled_worker = RpmOstreeStatusWorker(loader=lambda: expected)
    cancelled_worker.signals.loaded.connect(loaded.append)
    cancelled_worker.cancel()
    cancelled_worker.run()
    assert len(loaded) == 1


def test_main_window_applies_rpmostree_status_to_tree_inspector_and_banner(
    qtbot,
) -> None:
    base_pkg = PackageInfo(
        name="bash",
        version="5.3",
        release="1.fc45",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    layered_pkg = PackageInfo(
        name="htop",
        version="3.4.0",
        release="1.fc45",
        arch="x86_64",
        state=PackageState.INSTALLED,
    )
    model = DependencyTreeModel()
    model.set_packages([base_pkg, layered_pkg])
    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)
    sidebar = CategorySidebar()
    qtbot.addWidget(sidebar)
    inspector = PackageInspectorPanel()
    qtbot.addWidget(inspector)
    inspector.set_host_environment(_atomic_environment())
    inspector.set_package_info(layered_pkg)
    banner = HostModeBanner()
    qtbot.addWidget(banner)
    banner.configure(_atomic_environment())

    status = parse_deployments_variant(_sample_silverblue_deployments())
    worker = RpmOstreeStatusWorker(loader=lambda: status)
    status_messages: list[str] = []

    window = SimpleNamespace(
        host_environment=_atomic_environment(),
        current_rpmostree_worker=worker,
        _rpmostree_status=None,
        _orphan_cache={"stale"},
        _pending_updates_map={"bash.x86_64": object()},
        _all_packages_cache=[base_pkg, layered_pkg],
        _user_installed_cache=set(),
        tree_model=model,
        proxy_model=proxy,
        sidebar=sidebar,
        inspector_panel=inspector,
        host_mode_banner=banner,
        status_bar=SimpleNamespace(
            showMessage=lambda msg, *_args: status_messages.append(msg)
        ),
        _apply_rpmostree_status_to_packages=lambda pkgs, st: (
            MainWindow._apply_rpmostree_status_to_packages(window, pkgs, st)
        ),
        _update_sidebar_counts=lambda pkgs: MainWindow._update_sidebar_counts(
            window, pkgs
        ),
        _set_inspector_package_info=inspector.set_package_info,
    )

    MainWindow._on_rpmostree_status_loaded(window, worker, status)

    assert base_pkg.ostree_origin == RpmOstreeOriginKind.BASE
    assert base_pkg.is_user_installed is False
    assert layered_pkg.ostree_origin == RpmOstreeOriginKind.LAYERED
    assert layered_pkg.is_user_installed is True
    assert window._user_installed_cache == {layered_pkg.full_nevra}
    assert window._orphan_cache == set()
    assert inspector.lbl_install_type.text() == "Type: Layered (OSTree)"
    assert "45.20261117.1" in banner.deployment_label.text()
    assert status_messages and "1 layered/overridden RPM detected" in status_messages[0]


def test_flatpak_manifest_preserves_single_dnf5_bus_permission_invariant() -> None:
    manifest_path = Path(__file__).parents[1] / "io.github.xyasharx.Dendro.yml"
    finish_args: list[str] = []
    in_finish_args = False
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "finish-args:":
            in_finish_args = True
            continue
        if in_finish_args:
            if raw_line.startswith("  - "):
                finish_args.append(raw_line.removeprefix("  - ").strip())
            elif not raw_line.startswith(" "):
                break

    assert finish_args
    bus_args = [arg for arg in finish_args if "talk-name" in arg]
    fs_args = [arg for arg in finish_args if arg.startswith("--filesystem")]

    assert bus_args == ["--system-talk-name=org.rpm.dnf.v0"]
    assert fs_args == []


def test_dbus_unwrapper_decodes_signatures_byte_arrays_and_rejects_bad_variants() -> (
    None
):
    from dendro.core.dbus_transport import unwrap_jeepney_value

    unwrapped = _unwrap_dbus_value(
        unwrap_jeepney_value(
            "a{sv}",
            {
                "sig": ("g", "aa{sv}"),
                "raw": ("ay", b"\x00gpg\xff"),
                "empty": ("ay", bytearray(b"")),
            },
        )
    )
    assert unwrapped == {
        "sig": "aa{sv}",
        "raw": b"\x00gpg\xff",
        "empty": b"",
    }

    with pytest.raises(TypeError, match="Invalid jeepney variant payload"):
        unwrap_jeepney_value("a{sv}", {"raw": b"\x00gpg\xff"})

    # Unbound deep nesting caps safely to None for rpm-ostree commit metadata.
    deep: Any = "leaf"
    for _ in range(20):
        deep = {"meta": deep}
    capped = _unwrap_dbus_value(deep)
    cur = capped
    depth = 0
    while isinstance(cur, dict):
        depth += 1
        cur = next(iter(cur.values()))
    assert cur is None
    assert depth <= 13


def test_jeepney_rpmostree_transport_maps_errors_and_invalid_replies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core.dbus_transport import DbusTransportError

    def _raise_bad_reply(*_args: Any, **_kwargs: Any) -> Any:
        raise DbusTransportError(
            "call",
            "D-Bus reply could not be decoded",
            "malformed signature",
        )

    monkeypatch.setattr(rpmostree_module, "call_system_bus_once", _raise_bad_reply)
    transport = JeepneyRpmOstreePropertyTransport()
    with pytest.raises(RpmOstreeStatusError) as exc_info:
        transport.get_property(
            RPMOSTREE_SYSROOT_PATH, RPMOSTREE_SYSROOT_INTERFACE, DEPLOYMENTS_PROPERTY
        )
    assert exc_info.value.title == "Invalid rpm-ostree reply"
    assert "malformed signature" in exc_info.value.detail

    monkeypatch.setattr(
        rpmostree_module, "call_system_bus_once", lambda *_args, **_kwargs: ()
    )
    with pytest.raises(RpmOstreeStatusError) as empty_exc:
        transport.get_property(
            RPMOSTREE_SYSROOT_PATH, RPMOSTREE_SYSROOT_INTERFACE, DEPLOYMENTS_PROPERTY
        )
    assert empty_exc.value.title == "Invalid rpm-ostree reply"

    monkeypatch.setattr(
        rpmostree_module,
        "call_system_bus_once",
        lambda *_args, **_kwargs: (
            [
                {
                    "id": "booted-0",
                    "booted": True,
                    "signatures": [b"\x00\x01"],
                }
            ],
        ),
    )
    decoded = transport.get_property(
        RPMOSTREE_SYSROOT_PATH, RPMOSTREE_SYSROOT_INTERFACE, DEPLOYMENTS_PROPERTY
    )
    assert decoded[0]["signatures"] == [b"\x00\x01"]
    assert parse_deployments_variant(decoded).booted.deployment_id == "booted-0"


def test_jeepney_rpmostree_transport_wire_roundtrip_and_dbus_error_mapping(
    tmp_path: Path,
) -> None:
    from tests._dbus_wire_harness import FakeDBusDaemon

    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        deep_meta: Any = ("s", "leaf")
        for _ in range(25):
            deep_meta = ("a{sv}", {"nested": deep_meta})

        deployments = [
            {
                "id": ("s", "fedora-wire-0"),
                "osname": ("s", "fedora"),
                "checksum": ("s", "c" * 64),
                "version": ("s", "45.20261117.0"),
                "booted": ("b", True),
                "staged": ("b", False),
                "pinned": ("b", False),
                "unlocked": ("s", "none"),
                "packages": ("as", ["htop"]),
                "requested-packages": ("as", ["htop"]),
                "base-removals": (
                    "av",
                    [
                        (
                            "(sstsss)",
                            (
                                "bash-5.3-1.fc45.x86_64",
                                "bash",
                                0,
                                "5.3",
                                "1.fc45",
                                "x86_64",
                            ),
                        )
                    ],
                ),
                "base-local-replacements": (
                    "a(vv)",
                    [
                        (
                            (
                                "(sstsss)",
                                (
                                    "kernel-7.2.1-300.fc45.x86_64",
                                    "kernel",
                                    0,
                                    "7.2.1",
                                    "300.fc45",
                                    "x86_64",
                                ),
                            ),
                            (
                                "(sstsss)",
                                (
                                    "kernel-7.2.0-300.fc45.x86_64",
                                    "kernel",
                                    0,
                                    "7.2.0",
                                    "300.fc45",
                                    "x86_64",
                                ),
                            ),
                        )
                    ],
                ),
                "signatures": ("av", [("ay", b"\x00\xab\xcd")]),
                "base-commit-meta": deep_meta,
            }
        ]

        daemon.register(
            "org.freedesktop.DBus.Properties",
            "Get",
            lambda _msg, _bus: ("v", (("aa{sv}", deployments),)),
        )

        transport = JeepneyRpmOstreePropertyTransport(address=daemon.address)
        decoded = transport.get_property(
            RPMOSTREE_SYSROOT_PATH, RPMOSTREE_SYSROOT_INTERFACE, DEPLOYMENTS_PROPERTY
        )
        assert decoded[0]["signatures"] == [b"\x00\xab\xcd"]
        meta = decoded[0]["base-commit-meta"]
        depth = 0
        cur = meta
        while isinstance(cur, dict):
            depth += 1
            cur = next(iter(cur.values()))
        assert cur is None
        assert depth <= 12

        status = parse_deployments_variant(decoded)
        assert status.booted.deployment_id == "fedora-wire-0"
        assert "bash" in status.booted.removed_base_packages
        assert "kernel" in status.booted.overridden_packages
        assert (
            "kernel-7.2.0-300.fc45.x86_64 -> kernel-7.2.1-300.fc45.x86_64"
            in status.booted.base_replacement_diffs
        )

        daemon.register_error(
            "org.freedesktop.DBus.Properties",
            "Get",
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "The name is not activatable",
        )
        with pytest.raises(RpmOstreeStatusError) as err_info:
            transport.get_property(
                RPMOSTREE_SYSROOT_PATH,
                RPMOSTREE_SYSROOT_INTERFACE,
                DEPLOYMENTS_PROPERTY,
            )
        assert err_info.value.dbus_name == "org.freedesktop.DBus.Error.ServiceUnknown"
        assert "not activatable" in err_info.value.detail


def test_query_uses_jeepney_transport_directly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    class _FakeTransport:
        def get_property(self, path: str, interface: str, prop: str) -> Any:
            calls.append(f"jeepney:{path}:{interface}:{prop}")
            return _sample_silverblue_deployments()

    monkeypatch.setattr(
        rpmostree_module, "JeepneyRpmOstreePropertyTransport", _FakeTransport
    )
    status = query_rpmostree_status(environment_detector=_atomic_environment)
    assert status.booted.version == "45.20261116.0"
    assert calls == [
        f"jeepney:{RPMOSTREE_SYSROOT_PATH}:{RPMOSTREE_SYSROOT_INTERFACE}:{DEPLOYMENTS_PROPERTY}"
    ]
