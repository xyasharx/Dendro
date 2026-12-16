"""QtGui-free protocol-level hardening tests for Component 13 core modules.

Covers:
- ``dendro.core.rpmostree_status`` (including real ``jeepney`` D-Bus wire harness)
- ``dendro.core.system_reboot`` (including real ``jeepney`` logind wire harness)
- ``dendro.core.restart_awareness``
- ``dendro.core.offline_diagnostics``
- ``dendro.core.network_updates`` (using real ``PyQt6.QtNetwork.QNetworkInformation``)
- ``dendro.core.fedora_releases``
- ``dendro.core.release_upgrade_readiness``
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import threading
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal
from urllib.error import URLError

import pytest
from PyQt6.QtCore import QObject, pyqtSignal
from PyQt6.QtNetwork import QNetworkInformation

from dendro.core import (
    fedora_releases,
    network_updates,
    offline_diagnostics,
    release_upgrade_readiness,
    restart_awareness,
    rpmostree_status,
    system_reboot,
)
from dendro.core.dbus_transport import DbusTransportError
from dendro.core.dnf5daemon_types import (
    Dnf5DaemonCallError,
    DnfRepository,
    TransactionItem,
    TransactionPlan,
    TransactionRequest,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from tests._dbus_wire_harness import FakeDBusDaemon

_C13_MODULES = (
    rpmostree_status,
    system_reboot,
    restart_awareness,
    offline_diagnostics,
    network_updates,
    fedora_releases,
    release_upgrade_readiness,
)


def test_all_c13_modules_export_valid_all() -> None:
    for module in _C13_MODULES:
        exported = getattr(module, "__all__", None)
        assert isinstance(exported, (list, tuple)) and exported, module.__name__
        for symbol in exported:
            assert hasattr(module, symbol), f"{module.__name__} missing {symbol}"


# ---------------------------------------------------------------------------
# rpmostree_status
# ---------------------------------------------------------------------------


def test_rpmostree_transport_wire_roundtrip_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="timeout_ms"):
        rpmostree_status.JeepneyRpmOstreePropertyTransport(timeout_ms=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timeout_ms"):
        rpmostree_status.JeepneyRpmOstreePropertyTransport(timeout_ms=1.5)  # type: ignore[arg-type]

    sock_path = tmp_path / "rpmostree.sock"
    gv_new = (
        "kernel-7.2.1-300.fc45.x86_64",
        "kernel",
        0,
        "7.2.1",
        "300.fc45",
        "x86_64",
    )
    gv_old = (
        "kernel-7.2.0-300.fc45.x86_64",
        "kernel",
        0,
        "7.2.0",
        "300.fc45",
        "x86_64",
    )
    wire_deployments = [
        {
            "id": ("s", "fedora-staged-1"),
            "osname": ("s", "fedora"),
            "booted": ("b", False),
            "staged": ("b", True),
            "version": ("s", "45.2"),
        },
        {
            "id": ("s", "fedora-booted-0"),
            "osname": ("s", "fedora"),
            "booted": ("b", True),
            "version": ("s", "45.1"),
            "base-local-replacements": (
                "a(vv)",
                [(("(sstsss)", gv_new), ("(sstsss)", gv_old))],
            ),
            "base-remote-replacements": (
                "a{sv}",
                {
                    "copr": (
                        "a(vv)",
                        [
                            (
                                (
                                    "(sstsss)",
                                    (
                                        "mesa-25.0-1.fc45.x86_64",
                                        "mesa",
                                        0,
                                        "25.0",
                                        "1.fc45",
                                        "x86_64",
                                    ),
                                ),
                                (
                                    "(sstsss)",
                                    (
                                        "mesa-24.9-1.fc45.x86_64",
                                        "mesa",
                                        0,
                                        "24.9",
                                        "1.fc45",
                                        "x86_64",
                                    ),
                                ),
                            )
                        ],
                    )
                },
            ),
        },
    ]

    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register(
            rpmostree_status.DBUS_PROPERTIES_INTERFACE,
            "Get",
            lambda _msg, _bus: ("v", (("aa{sv}", wire_deployments),)),
        )
        transport = rpmostree_status.JeepneyRpmOstreePropertyTransport(
            address=daemon.address, timeout_ms=5_000
        )
        raw = transport.get_property(
            rpmostree_status.RPMOSTREE_SYSROOT_PATH,
            rpmostree_status.RPMOSTREE_SYSROOT_INTERFACE,
            rpmostree_status.DEPLOYMENTS_PROPERTY,
        )

    status = rpmostree_status.parse_deployments_variant(raw)
    assert status.booted.deployment_id == "fedora-booted-0"
    assert status.pending is not None
    assert status.pending.deployment_id == "fedora-staged-1"
    assert "kernel" in status.booted.overridden_packages
    assert "mesa" in status.booted.overridden_packages
    assert (
        "kernel-7.2.0-300.fc45.x86_64 -> kernel-7.2.1-300.fc45.x86_64"
        in status.booted.base_replacement_diffs
    )

    monkeypatch.setattr(
        rpmostree_status,
        "call_system_bus_once",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            DbusTransportError("validation", "Bad reply", "malformed signature")
        ),
    )
    with pytest.raises(rpmostree_status.RpmOstreeStatusError) as exc_info:
        transport.get_property(
            rpmostree_status.RPMOSTREE_SYSROOT_PATH,
            rpmostree_status.RPMOSTREE_SYSROOT_INTERFACE,
            rpmostree_status.DEPLOYMENTS_PROPERTY,
        )
    assert exc_info.value.title == "Invalid rpm-ostree reply"


def test_rpmostree_parser_rejects_bytearray_memoryview_and_unicode_epoch() -> None:
    for bad in (
        bytearray(b"abc"),
        memoryview(b"abc"),
        [{"id": "a", "booted": True, "packages": bytearray(b"htop")}],
    ):
        with pytest.raises(rpmostree_status.RpmOstreeStatusError):
            rpmostree_status.parse_deployments_variant(bad)

    # Dual-stateroot deployments keep the first booted entry and scope rollback.
    dual = rpmostree_status.parse_deployments_variant(
        [
            {"id": "fedora-0", "osname": "fedora", "booted": True},
            {"id": "kinoite-0", "osname": "kinoite", "booted": True},
            {"id": "kinoite-1", "osname": "kinoite", "pinned": True},
            {"id": "fedora-1", "osname": "fedora", "pinned": True},
        ]
    )
    assert dual.booted.deployment_id == "fedora-0"
    assert dual.rollback is not None
    assert dual.rollback.deployment_id == "fedora-1"

    status = rpmostree_status.parse_deployments_variant(
        [
            {
                "id": "fedora-0",
                "booted": True,
                "base-local-replacements": [
                    (
                        ("pkg", "²", "1.0", "1.fc45", "x86_64"),
                        ("pkg", "0", "0.9", "1.fc45", "x86_64"),
                    ),
                    (
                        ("pkg2", "٢", "1.0", "1.fc45", "x86_64"),
                        ("pkg2", "0", "0.9", "1.fc45", "x86_64"),
                    ),
                ],
            }
        ]
    )
    assert status.booted.overridden_packages == frozenset()
    assert status.booted.base_replacement_diffs == ()


def test_rpmostree_worker_autodelete_sanitizes_unexpected_error_and_cancels() -> None:
    failed: list[str] = []
    worker = rpmostree_status.RpmOstreeStatusWorker(
        loader=lambda: (_ for _ in ()).throw(RuntimeError("boom\x00\x1b[31m\nline2"))
    )
    assert worker.autoDelete() is True
    worker.signals.failed.connect(failed.append)
    worker.run()
    assert len(failed) == 1
    assert "\x00" not in failed[0]
    assert "\x1b" not in failed[0]

    loaded: list[object] = []
    cancelling_worker: rpmostree_status.RpmOstreeStatusWorker

    def _loader_that_cancels() -> rpmostree_status.RpmOstreeHostStatus:
        cancelling_worker.cancel()
        return rpmostree_status.parse_deployments_variant(
            [{"id": "fedora-0", "booted": True}]
        )

    cancelling_worker = rpmostree_status.RpmOstreeStatusWorker(
        loader=_loader_that_cancels
    )
    cancelling_worker.signals.loaded.connect(loaded.append)
    cancelling_worker.run()
    assert loaded == []


# ---------------------------------------------------------------------------
# system_reboot
# ---------------------------------------------------------------------------


def test_system_reboot_timeout_validation_and_error_propagation(tmp_path: Path) -> None:
    transport = system_reboot.JeepneyLogindTransport()
    for bad_timeout in (True, False, 0, -5, 1.5):
        with pytest.raises(ValueError, match="timeout_ms"):
            transport.call_method("CanReboot", (), (), timeout_ms=bad_timeout)  # type: ignore[arg-type]

    class _ErrorCanReboot:
        def call_method(self, method: str, *_a: Any, **_kw: Any) -> tuple[Any, ...]:
            assert method == "CanReboot"
            raise system_reboot.SystemRebootError(
                "System restart unavailable",
                "org.freedesktop.login1 denied access",
                dbus_name="org.freedesktop.DBus.Error.AccessDenied",
            )

    client = system_reboot.SystemRebootClient(
        transport=_ErrorCanReboot(),
        environment_detector=HostEnvironment.traditional,
        flatpak_detector=lambda: False,
    )
    assert (
        client.query_reboot_capability() is system_reboot.RebootCapability.UNAVAILABLE
    )
    with pytest.raises(system_reboot.SystemRebootError) as exc_info:
        client.trigger_reboot()
    assert exc_info.value.dbus_name == "org.freedesktop.DBus.Error.AccessDenied"
    assert "denied access" in exc_info.value.detail

    class _StringReply:
        def call_method(self, *_a: Any, **_kw: Any) -> Any:
            return "y"

    bad_client = system_reboot.SystemRebootClient(
        transport=_StringReply(),
        environment_detector=HostEnvironment.traditional,
        flatpak_detector=lambda: False,
    )
    assert (
        bad_client.query_reboot_capability()
        is system_reboot.RebootCapability.UNAVAILABLE
    )

    sock_path = tmp_path / "logind.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register(
            system_reboot.LOGIND_MANAGER_INTERFACE,
            "CanReboot",
            lambda _msg, _bus: ("s", ("yes",)),
        )
        daemon.register_error(
            system_reboot.LOGIND_MANAGER_INTERFACE,
            "Reboot",
            "org.freedesktop.login1.BlockedByInhibitorLock",
            "Operation denied due to active block inhibitor",
        )
        wire_client = system_reboot.SystemRebootClient(
            transport=system_reboot.JeepneyLogindTransport(address=daemon.address),
            environment_detector=HostEnvironment.traditional,
            flatpak_detector=lambda: False,
        )
        with pytest.raises(system_reboot.SystemRebootError) as race_exc:
            wire_client.trigger_reboot()
    assert race_exc.value.dbus_name == "org.freedesktop.login1.BlockedByInhibitorLock"
    assert "inhibited" in race_exc.value.title.lower()


# ---------------------------------------------------------------------------
# restart_awareness
# ---------------------------------------------------------------------------


def test_restart_awareness_parsers_binary_and_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert restart_awareness._decode_bounded_output(None) == ""
    assert restart_awareness._decode_bounded_output(bytearray(b"ok")) == "ok"
    assert restart_awareness.is_reboot_core_package(None) is False  # type: ignore[arg-type]
    assert restart_awareness.is_session_restart_package(123) is False  # type: ignore[arg-type]
    assert restart_awareness.mapped_service_units_for_package(None) == ()  # type: ignore[arg-type]

    assert restart_awareness.resolve_dnf5_binary("") is None
    assert restart_awareness.resolve_dnf5_binary("/usr/bin/dnf5\x00evil") is None
    assert restart_awareness.resolve_dnf5_binary(123) is None  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="must be text"):
        restart_awareness.parse_dnf5_needs_restarting_reboot_json(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="must be text"):
        restart_awareness.parse_dnf5_needs_restarting_services_json(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="omitted"):
        restart_awareness.parse_dnf5_needs_restarting_reboot_json(
            json.dumps([{"type": ["bad"], "reboot_required": True}])
        )
    assert (
        restart_awareness.parse_dnf5_needs_restarting_services_json(
            json.dumps([{"type": 42, "unit": "sshd.service"}])
        )
        == ()
    )

    with monkeypatch.context() as mp:
        mp.setattr(
            restart_awareness.json,
            "loads",
            lambda _text: (_ for _ in ()).throw(
                RecursionError("maximum recursion depth exceeded")
            ),
        )
        with pytest.raises(ValueError, match="deeply nested"):
            restart_awareness.parse_dnf5_needs_restarting_reboot_json("[]")

    for bad_timeout in (True, 0, -1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="timeout"):
            restart_awareness.probe_dnf5_needs_restarting(timeout=bad_timeout)

    monkeypatch.setattr(
        restart_awareness, "resolve_dnf5_binary", lambda _p=None: "/usr/bin/dnf5"
    )
    called: list[list[str]] = []

    def _forbid(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        called.append(cmd)
        raise AssertionError("must not spawn")

    for ostree_env in (
        HostEnvironment(
            kind=HostEnvironmentKind.TRADITIONAL_FEDORA, ostree_booted=True
        ),
        HostEnvironment(
            kind=HostEnvironmentKind.TRADITIONAL_FEDORA, bootc_composefs=True
        ),
    ):
        res = restart_awareness.probe_dnf5_needs_restarting(
            environment=ostree_env, runner=_forbid
        )
        assert res.cli_available is False
    assert called == []

    # Cancel between --reboothint and --services: second subprocess never runs.
    detect_calls = 0

    def _detect() -> HostEnvironment:
        nonlocal detect_calls
        detect_calls += 1
        return HostEnvironment.traditional()

    monkeypatch.setattr(restart_awareness, "detect_host_environment", _detect)
    worker: restart_awareness.RestartImpactWorker
    seen_cmds: list[list[str]] = []
    emitted: list[object] = []

    def _cancel_after_first(
        cmd: list[str], **_kw: Any
    ) -> subprocess.CompletedProcess[bytes]:
        seen_cmds.append(list(cmd))
        worker.cancel()
        payload = json.dumps(
            [{"type": "reboot", "reboot_required": True, "packages": ["glibc"]}]
        ).encode("utf-8")
        return subprocess.CompletedProcess(cmd, 1, stdout=payload, stderr=b"")

    worker = restart_awareness.RestartImpactWorker((), runner=_cancel_after_first)
    assert detect_calls == 0  # Deferred out of __init__!
    worker.signals.completed.connect(emitted.append)
    worker.run()
    assert detect_calls == 1
    assert len(seen_cmds) == 1
    assert "--reboothint" in seen_cmds[0]
    assert emitted == []


# ---------------------------------------------------------------------------
# offline_diagnostics
# ---------------------------------------------------------------------------


def test_offline_diagnostics_state_file_and_limits(tmp_path: Path) -> None:
    bool_ver = tmp_path / "bool.toml"
    bool_ver.write_text(
        '[offline-transaction-state]\nstate_version = true\nstatus = "ready"\n',
        encoding="utf-8",
    )
    snap = offline_diagnostics.read_offline_state_file(str(bool_ver))
    assert snap is not None
    assert snap.is_readable is False
    assert snap.state_version == 0
    assert "unsupported state version" in snap.read_error

    assert offline_diagnostics._coerce_int(True) == 0
    assert offline_diagnostics._coerce_int("٢") == 0
    assert offline_diagnostics._coerce_int("²") == 0

    nul_snap = offline_diagnostics.read_offline_state_file("/tmp/bad\x00.toml")
    assert nul_snap is not None and nul_snap.read_error != ""

    dir_snap = offline_diagnostics.read_offline_state_file(str(tmp_path))
    assert dir_snap is not None and "regular file" in dir_snap.read_error

    fifo_path = tmp_path / "state.fifo"
    os.mkfifo(fifo_path)
    fifo_snap = offline_diagnostics.read_offline_state_file(str(fifo_path))
    assert fifo_snap is not None and "regular file" in fifo_snap.read_error

    huge = tmp_path / "huge.toml"
    huge.write_text(
        '[offline-transaction-state]\nstate_version = 2\ncmd_line = "'
        + ("x" * (129 * 1024))
        + '"\n',
        encoding="utf-8",
    )
    huge_snap = offline_diagnostics.read_offline_state_file(str(huge))
    assert huge_snap is not None and "maximum supported size" in huge_snap.read_error


def test_offline_diagnostics_runner_env_truncation_and_fast_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    captured_kwargs: list[dict[str, Any]] = []

    def _capture_runner(
        args: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        captured_kwargs.append(kwargs)
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    offline_diagnostics.list_offline_boot_entries(runner=_capture_runner)
    assert captured_kwargs[0]["stdin"] is subprocess.DEVNULL
    assert "LD_PRELOAD" not in captured_kwargs[0]["env"]

    with pytest.raises(ValueError, match="max_entries"):
        offline_diagnostics.list_offline_boot_entries(
            runner=_capture_runner,
            max_entries=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="max_lines"):
        offline_diagnostics.read_offline_boot_log(
            "a" * 32,
            runner=_capture_runner,
            max_lines=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="max_bytes"):
        offline_diagnostics.read_offline_boot_log(
            "a" * 32,
            runner=_capture_runner,
            max_bytes=False,  # type: ignore[arg-type]
        )

    # max_lines=0 must clamp to 1 (never dump all lines via lines[-0:]).
    log_zero = offline_diagnostics.read_offline_boot_log(
        "a" * 32,
        runner=lambda args, **_kw: subprocess.CompletedProcess(
            args, 0, stdout="line0\nline1\nline2\n", stderr=""
        ),
        max_lines=0,
    )
    assert log_zero.truncated is True
    assert log_zero.text == "line2"

    # Byte overflow keeps tail (newest) lines instead of discarding them.
    log_bytes = offline_diagnostics.read_offline_boot_log(
        "a" * 32,
        runner=lambda args, **_kw: subprocess.CompletedProcess(
            args, 0, stdout=("old\n" * 50) + "newest-tail\n", stderr=""
        ),
        max_bytes=20,
    )
    assert log_bytes.truncated is True
    assert "newest-tail" in log_bytes.text

    # TimeoutExpired / FileNotFoundError on primary command must NOT run fallback.
    for exc in (
        FileNotFoundError("journalctl"),
        subprocess.TimeoutExpired(cmd="journalctl", timeout=20),
    ):
        calls = 0

        def _failing(
            args: list[str], _exc: Exception = exc, **_kw: Any
        ) -> subprocess.CompletedProcess[str]:
            nonlocal calls
            calls += 1
            raise _exc

        res = offline_diagnostics.read_offline_boot_log("b" * 32, runner=_failing)
        assert calls == 1
        assert res.error != ""


# ---------------------------------------------------------------------------
# network_updates
# ---------------------------------------------------------------------------


def test_network_updates_real_qt_api_and_hardening(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Real PyQt6.QtNetwork interface checks (no full-module mocks).
    # In PyQt6, QNetworkInformation.Feature is a plain enum.Enum (not Flag),
    # so bitwise OR raises TypeError; ensure_network_information_backend must
    # request individual Feature values instead of OR'ing them.
    assert hasattr(QNetworkInformation, "loadBackendByFeatures")
    assert hasattr(QNetworkInformation, "loadDefaultBackend")
    with pytest.raises(TypeError):
        _ = (
            QNetworkInformation.Feature.Metered  # type: ignore[operator]
            | QNetworkInformation.Feature.Reachability
        )

    assert (
        network_updates.normalize_check_interval_hours(6.9)
        == network_updates.DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    )
    assert (
        network_updates.normalize_check_interval_hours(0.5)
        == network_updates.DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    )
    assert network_updates.normalize_check_interval_hours("12") == 12

    requested_features: list[Any] = []
    fake_backend = object()
    loaded = False

    def _load_by_features(features: Any) -> bool:
        nonlocal loaded
        requested_features.append(features)
        if features == QNetworkInformation.Feature.Reachability:
            loaded = True
            return True
        return False

    # Patch the module-level QCoreApplication/QNetworkInformation bindings
    # (never QCoreApplication.instance on the C++ class, which pytest-qt reads
    # via QApplication.instance().processEvents() during teardown).
    fake_qnet = SimpleNamespace(
        Feature=QNetworkInformation.Feature,
        Reachability=QNetworkInformation.Reachability,
        instance=lambda: fake_backend if loaded else None,
        loadBackendByFeatures=_load_by_features,
        loadDefaultBackend=lambda: False,
    )
    with monkeypatch.context() as mp:
        mp.setattr(
            network_updates,
            "QCoreApplication",
            SimpleNamespace(instance=lambda: object()),
        )
        mp.setattr(network_updates, "QNetworkInformation", fake_qnet)
        assert network_updates.ensure_network_information_backend() is fake_backend
    assert requested_features == [
        QNetworkInformation.Feature.Metered,
        QNetworkInformation.Feature.Reachability,
    ]

    # Deleted C++ object (both probes raise RuntimeError) -> backend_available=False.
    class _DeadInfo:
        def supports(self, _feature: Any) -> bool:
            raise RuntimeError("wrapped C/C++ object has been deleted")

    dead_state = network_updates.read_network_check_state(_DeadInfo())  # type: ignore[arg-type]
    assert dead_state.backend_available is False

    # Offline hint takes precedence even when metered status is unsupported.
    hint = network_updates.format_network_status_hint(
        skip_on_metered=True,
        network_state=network_updates.NetworkCheckState(
            backend_available=True,
            supports_metered=False,
            supports_reachability=True,
            is_offline=True,
        ),
    )
    assert "offline" in hint.lower()

    # Partial connect failure rolls back isMeteredChanged cleanly.
    class _FailingSignal:
        def connect(self, _slot: Any) -> None:
            raise RuntimeError("boom")

    class _HalfBrokenInfo(QObject):
        isMeteredChanged = pyqtSignal(bool, arguments=["isMetered"])
        reachabilityChanged = _FailingSignal()

    half_broken = _HalfBrokenInfo()
    broken_monitor = network_updates.MeteredNetworkMonitor(info=half_broken)  # type: ignore[arg-type]
    assert broken_monitor._connected is False
    assert half_broken.receivers(half_broken.isMeteredChanged) == 0

    # Normal monitor disconnects cleanly on idempotent shutdown().
    class _GoodInfo(QObject):
        isMeteredChanged = pyqtSignal(bool, arguments=["isMetered"])
        reachabilityChanged = pyqtSignal(object, arguments=["reachability"])

        def supports(self, _feature: Any) -> bool:
            return True

        def isMetered(self) -> bool:
            return True

        def reachability(self) -> QNetworkInformation.Reachability:
            return QNetworkInformation.Reachability.Online

    good = _GoodInfo()
    monitor = network_updates.MeteredNetworkMonitor(info=good)  # type: ignore[arg-type]
    events: list[object] = []
    monitor.network_state_changed.connect(events.append)
    good.isMeteredChanged.emit(True)
    assert len(events) == 1
    monitor.shutdown()
    monitor.shutdown()
    assert good.receivers(good.isMeteredChanged) == 0
    assert good.receivers(good.reachabilityChanged) == 0
    good.isMeteredChanged.emit(False)
    assert len(events) == 1


# ---------------------------------------------------------------------------
# fedora_releases
# ---------------------------------------------------------------------------


def test_fedora_releases_ascii_digits_dedup_and_https_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert fedora_releases.CurrentFedoraRelease(version_id="²").numeric_version is None
    assert fedora_releases.CurrentFedoraRelease(version_id="٢").numeric_version is None
    assert fedora_releases.parse_iso_support_date(None) is None  # type: ignore[arg-type]
    assert fedora_releases.parse_iso_support_date(20270101) is None  # type: ignore[arg-type]
    assert fedora_releases.parse_iso_support_date("٢٠٢٧-١٢-٠٨") is None
    assert fedora_releases.parse_iso_support_date("2027-12-08") == date(2027, 12, 8)

    current = fedora_releases.CurrentFedoraRelease(distro_id="fedora", version_id="44")
    norm, err, _ = fedora_releases.validate_target_releasever(None, current)  # type: ignore[arg-type]
    assert norm == "" and err != ""
    _, err_uni, _ = fedora_releases.validate_target_releasever("²", current)
    assert err_uni != ""

    # Duplicate Bodhi entries: keep stable "current" + EOL over trailing "pending".
    bodhi = {
        "releases": [
            {
                "id_prefix": "FEDORA",
                "name": "F45",
                "version": "45",
                "state": "current",
                "eol": "2027-12-08",
            },
            {
                "id_prefix": "FEDORA",
                "name": "F45C",
                "version": "45",
                "state": "pending",
                "eol": "",
            },
        ]
    }
    parsed = fedora_releases.parse_bodhi_releases(bodhi, current)
    assert len(parsed) == 1
    assert parsed[0].status == "stable"
    assert parsed[0].eol == "2027-12-08"
    assert (
        fedora_releases.parse_bodhi_releases({"releases": bytearray(b"abc")}, current)
        == ()
    )

    # Word-boundary pre-release matching ("rc" inside "arch" must not trigger).
    rel_json = fedora_releases.parse_fedora_releases_json(
        [
            {"version": "45 arch"},
            {"version": "46 RC1"},
            {"version": "47-rc"},
        ],
        current,
    )
    by_ver = {t.releasever: t for t in rel_json}
    assert by_ver["45"].is_prerelease is False
    assert by_ver["46"].is_prerelease is True
    assert by_ver["47"].is_prerelease is True

    # Strict initial URL + cancellation + shared deadline checks.
    for bad_url in (
        "http://example.test/",
        "https://user:pass@example.test/",
        "https://example.test/\r\n",
        "https://bad host.test/",
        "https://",
    ):
        with pytest.raises(ValueError):
            fedora_releases._fetch_https_json(bad_url)

    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(RuntimeError, match="Cancelled"):
        fedora_releases._fetch_https_json(
            "https://example.test/", cancellation=cancelled
        )

    monkeypatch.setattr(fedora_releases, "_monotonic", lambda: 100.0)
    with pytest.raises(TimeoutError):
        fedora_releases._fetch_https_json("https://example.test/", deadline=99.0)

    class _Resp:
        def __init__(
            self,
            body: bytes = b"{}",
            *,
            status: int = 200,
            url: str = "https://example.test/",
            headers: dict[str, str] | None = None,
        ) -> None:
            self._body = body
            self._pos = 0
            self.status = status
            self._url = url
            self.headers = headers or {}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: Any) -> Literal[False]:
            return False

        def geturl(self) -> str:
            return self._url

        def read(self, n: int = -1) -> bytes:
            if self._pos >= len(self._body):
                return b""
            chunk = (
                self._body[self._pos :]
                if n < 0
                else self._body[self._pos : self._pos + n]
            )
            self._pos += len(chunk)
            return chunk

    for resp, exc_type in (
        (_Resp(status=503), URLError),
        (_Resp(url="http://downgrade.test/"), URLError),
        (
            _Resp(
                headers={
                    "Content-Length": str(
                        fedora_releases.MAX_RELEASE_METADATA_BYTES + 1
                    )
                }
            ),
            ValueError,
        ),
    ):
        monkeypatch.setattr(
            fedora_releases,
            "build_strict_https_opener",
            lambda _h, _r=resp: SimpleNamespace(open=lambda _req, timeout=None: _r),
        )
        with pytest.raises(exc_type):
            fedora_releases._fetch_https_json("https://example.test/")

    with monkeypatch.context() as mp:
        mp.setattr(
            fedora_releases,
            "build_strict_https_opener",
            lambda _h: SimpleNamespace(open=lambda _req, timeout=None: _Resp(b"[]")),
        )
        mp.setattr(
            fedora_releases.json,
            "loads",
            lambda _text: (_ for _ in ()).throw(
                RecursionError("maximum recursion depth exceeded")
            ),
        )
        with pytest.raises(ValueError, match="deeply nested"):
            fedora_releases._fetch_https_json("https://example.test/")

    # Shared deadline across paginated Bodhi pages.
    seen_deadlines: list[float | None] = []

    def _fake_fetch(
        url: str,
        *,
        cancellation: threading.Event | None = None,
        deadline: float | None = None,
    ) -> Any:
        seen_deadlines.append(deadline)
        if "page=2" in url:
            return {"releases": [], "pages": 2}
        return {
            "releases": [
                {"id_prefix": "FEDORA", "version": "45", "state": "current"},
                {"id_prefix": "FEDORA", "version": "44", "state": "current"},
            ],
            "pages": 2,
        }

    monkeypatch.setattr(fedora_releases, "_fetch_https_json", _fake_fetch)
    result = fedora_releases.discover_fedora_releases(current)
    assert result.source == "online"
    assert len(seen_deadlines) == 2
    assert (
        seen_deadlines[0]
        == seen_deadlines[1]
        == 100.0 + fedora_releases.NETWORK_TOTAL_TIMEOUT_SECONDS
    )


# ---------------------------------------------------------------------------
# release_upgrade_readiness
# ---------------------------------------------------------------------------


def test_release_upgrade_readiness_counts_disk_delta_network_and_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    items = [
        TransactionItem(
            "Package",
            "Remove",
            "Dependency",
            {},
            {
                "name": f"old-{i}\x1b[31m",
                "version": "1",
                "release": "1",
                "arch": "noarch",
            },
        )
        for i in range(50)
    ] + [
        TransactionItem(
            "Package",
            "Replaced",
            "Dependency",
            {},
            {"name": f"rep-{i}", "version": "1", "release": "1", "arch": "noarch"},
        )
        for i in range(15)
    ]
    plan = TransactionPlan(
        token="tok",
        session_path="/org/rpm/dnf/v0/Session/1",
        request=TransactionRequest(
            system_upgrade_releasever="45", system_upgrade_mode="distrosync"
        ),
        items=tuple(items),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    impact = release_upgrade_readiness.analyze_plan_repo_impact(plan, ())
    assert len(impact.removed_package_nevras) == 41
    assert impact.total_removed_count == 50
    assert impact.total_replaced_count == 15
    assert "\x1b" not in impact.removed_package_nevras[0]
    findings = release_upgrade_readiness.plan_impact_findings(impact)
    assert any("65 package(s)" in f.detail for f in findings)

    # Install delta is respected when /var/lib/dnf shares root.
    checks = [
        release_upgrade_readiness.DiskSpaceCheck(
            path="/var/lib/dnf",
            label="cache",
            available_bytes=12 * 1024**3,
            total_bytes=100 * 1024**3,
            mount_point="/",
        ),
        release_upgrade_readiness.DiskSpaceCheck(
            path="/",
            label="root",
            available_bytes=12 * 1024**3,
            total_bytes=100 * 1024**3,
            mount_point="/",
        ),
    ]
    tight = release_upgrade_readiness._disk_space_findings(
        checks,
        in_flatpak=False,
        required_download_bytes=5 * 1024**3,
        required_install_delta_bytes=9 * 1024**3,
    )
    assert any(
        f.severity is release_upgrade_readiness.ReadinessSeverity.WARNING for f in tight
    )

    # /boot < 300 MiB yields a single dedicated warning, not two duplicates.
    boot_only = [
        release_upgrade_readiness.DiskSpaceCheck(
            path="/",
            label="root",
            available_bytes=50 * 1024**3,
            total_bytes=100 * 1024**3,
        ),
        release_upgrade_readiness.DiskSpaceCheck(
            path="/boot",
            label="boot",
            available_bytes=100 * 1024**2,
            total_bytes=1024**3,
        ),
    ]
    boot_findings = release_upgrade_readiness._disk_space_findings(
        boot_only, in_flatpak=False
    )
    warnings = [
        f
        for f in boot_findings
        if f.severity is release_upgrade_readiness.ReadinessSeverity.WARNING
    ]
    assert len(warnings) == 1
    assert "/boot" in warnings[0].title

    # Synthetic disk_usage_fn/exists_fn must not invoke real os.stat.
    monkeypatch.setattr(
        os, "stat", lambda _p: (_ for _ in ()).throw(AssertionError("no real stat"))
    )
    synth_checks = release_upgrade_readiness._check_disk_space(
        in_flatpak=False,
        disk_usage_fn=lambda _p: SimpleNamespace(free=20 * 1024**3, total=50 * 1024**3),
        exists_fn=lambda _p: True,
    )
    assert len(synth_checks) == 4

    # Network probe validation, cancellation, redirect check, and >64 KiB prefix.
    for bad in (True, 0, -1, float("nan")):
        with pytest.raises(ValueError):
            release_upgrade_readiness._probe_network(
                in_flatpak=False, timeout_seconds=bad
            )
    bad_scheme = release_upgrade_readiness._probe_network(
        in_flatpak=False,
        url="http://example.test/",
        opener_builder=lambda _h: (_ for _ in ()).throw(
            AssertionError("must not open")
        ),
    )
    assert bad_scheme.severity is release_upgrade_readiness.ReadinessSeverity.WARNING

    cancel_ev = threading.Event()

    class _LargeThenCancelResp:
        def __init__(self, cancel_mid: bool = False) -> None:
            self._cancel_mid = cancel_mid
            self._chunks = 0
            self.status = 200

        def __enter__(self) -> _LargeThenCancelResp:
            return self

        def __exit__(self, *_a: Any) -> Literal[False]:
            return False

        def geturl(self) -> str:
            return "https://example.test/releases.json"

        def read(self, n: int = -1) -> bytes:
            self._chunks += 1
            if self._cancel_mid and self._chunks == 2:
                cancel_ev.set()
            return b"x" * max(1, n)

    ok_large = release_upgrade_readiness._probe_network(
        in_flatpak=False,
        url="https://example.test/releases.json",
        opener_builder=lambda _h: SimpleNamespace(
            open=lambda _req, timeout=None: _LargeThenCancelResp()
        ),
    )
    assert ok_large.severity is release_upgrade_readiness.ReadinessSeverity.OK

    cancelled_finding = release_upgrade_readiness._probe_network(
        in_flatpak=False,
        url="https://example.test/releases.json",
        cancellation=cancel_ev,
        opener_builder=lambda _h: SimpleNamespace(
            open=lambda _req, timeout=None: _LargeThenCancelResp(cancel_mid=True)
        ),
    )
    assert (
        cancelled_finding.severity
        is release_upgrade_readiness.ReadinessSeverity.UNAVAILABLE
    )

    # assess_release_upgrade_readiness: empty probe URL when probe_network=False,
    # non-ASCII target digits do not crash.
    report = release_upgrade_readiness.assess_release_upgrade_readiness(
        current_release=fedora_releases.CurrentFedoraRelease(
            distro_id="fedora", version_id="44"
        ),
        target_releasever="²",
        environment=HostEnvironment.traditional(),
        repositories=[],
        in_flatpak=False,
        probe_network=False,
        disk_usage_fn=lambda _p: SimpleNamespace(
            free=50 * 1024**3, total=100 * 1024**3
        ),
        exists_fn=lambda _p: True,
    )
    assert report.network_probe_url == ""

    # Worker degrades on Dnf5DaemonError from list_repositories(), surfaces TypeError.
    class _DaemonErrClient:
        def list_repositories(self) -> list[DnfRepository]:
            raise Dnf5DaemonCallError("Unavailable", "bus down")

    loaded_reports: list[Any] = []
    worker_ok = release_upgrade_readiness.ReleaseUpgradeReadinessWorker(
        current_release=fedora_releases.CurrentFedoraRelease(
            distro_id="fedora", version_id="44"
        ),
        target_releasever="45",
        environment=HostEnvironment.traditional(),
        dnf_client=_DaemonErrClient(),
        in_flatpak=True,
        probe_network=False,
    )
    worker_ok.signals.loaded.connect(loaded_reports.append)
    worker_ok.run()
    assert len(loaded_reports) == 1
    assert any(
        "Repository inventory not available" in f.title
        for f in loaded_reports[0].findings
    )

    class _BuggyClient:
        def list_repositories(self) -> list[DnfRepository]:
            raise TypeError("unexpected signature mismatch")

    failed_events: list[tuple[str, str]] = []
    worker_bug = release_upgrade_readiness.ReleaseUpgradeReadinessWorker(
        current_release=fedora_releases.CurrentFedoraRelease(
            distro_id="fedora", version_id="44"
        ),
        target_releasever="45",
        environment=HostEnvironment.traditional(),
        dnf_client=_BuggyClient(),
        in_flatpak=True,
        probe_network=False,
    )
    worker_bug.signals.failed.connect(lambda t, d: failed_events.append((t, d)))
    worker_bug.run()
    assert len(failed_events) == 1
    assert "unexpected signature mismatch" in failed_events[0][1]

    # Verify importlib cleanly imports the real primary module without errors.
    assert (
        importlib.import_module("PyQt6.QtNetwork").QNetworkInformation
        is QNetworkInformation
    )
