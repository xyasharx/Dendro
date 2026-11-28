"""Tests for post-update reboot, session, and service impact awareness."""

from __future__ import annotations

import json
import os
import subprocess

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from dendro.core.dnf5daemon_types import (
    TransactionItem,
    TransactionPlan,
    TransactionRequest,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.restart_awareness import (
    Dnf5NeedsRestartingCliResult,
    PlanChangeSnapshot,
    RestartImpactReport,
    analyze_changes_restart_impact,
    analyze_transaction_plan_restart_impact,
    merge_restart_impact_reports,
    parse_dnf5_needs_restarting_reboot_json,
    parse_dnf5_needs_restarting_services_json,
    probe_dnf5_needs_restarting,
    snapshot_plan_items,
)
from dendro.core.system_reboot import RebootCapability
from dendro.ui.main_window import MainWindow
from dendro.ui.restart_banner import RestartImpactBanner
from dendro.ui.transaction_plan_dialog import TransactionPlanReviewDialog


def _make_plan(items: tuple[TransactionItem, ...]) -> TransactionPlan:
    return TransactionPlan(
        token="tok-1",
        session_path="/org/rpm/dnf/v0/session/1",
        request=TransactionRequest.from_values(upgrades=("bash.x86_64",)),
        items=items,
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )


def test_transaction_plan_heuristic_detects_kernel_session_and_services() -> None:
    plan = _make_plan(
        (
            # Kernel upgrades in RPM are ``install`` actions (installonlypkgs).
            TransactionItem("package", "install", "user", {}, {"name": "kernel-core"}),
            TransactionItem(
                "package", "install", "user", {}, {"name": "kernel-headers"}
            ),
            TransactionItem("package", "install", "user", {}, {"name": "htop"}),
            TransactionItem("package", "upgrade", "user", {}, {"name": "glibc"}),
            TransactionItem("package", "upgrade", "user", {}, {"name": "mutter"}),
            TransactionItem(
                "package", "upgrade", "user", {}, {"name": "NetworkManager"}
            ),
            TransactionItem(
                "package", "upgrade", "user", {}, {"name": "openssh-server"}
            ),
            TransactionItem("package", "skipped", "user", {}, {"name": "systemd"}),
        )
    )
    report = analyze_transaction_plan_restart_impact(plan)
    assert report.reboot_required is True
    assert report.reboot_packages == ("glibc", "kernel-core")
    assert report.session_restart_recommended is True
    assert report.session_packages == ("mutter",)
    assert report.affected_services == ("NetworkManager.service", "sshd.service")
    assert report.phase == "reboot"

    snapshots = snapshot_plan_items(plan)
    assert len(snapshots) == 7  # skipped item excluded
    assert PlanChangeSnapshot("kernel-core", "install") in snapshots


def test_non_reboot_session_and_service_only_phases() -> None:
    session_report = analyze_changes_restart_impact(
        (PlanChangeSnapshot("mesa-dri-drivers", "upgrade"),)
    )
    assert session_report.reboot_required is False
    assert session_report.session_restart_recommended is True
    assert session_report.phase == "session"

    svc_report = analyze_changes_restart_impact(
        (PlanChangeSnapshot("firewalld", "upgrade"),)
    )
    assert svc_report.reboot_required is False
    assert svc_report.session_restart_recommended is False
    assert svc_report.affected_services == ("firewalld.service",)
    assert svc_report.phase == "services"

    clean_report = analyze_changes_restart_impact(
        (PlanChangeSnapshot("ripgrep", "install"),)
    )
    assert clean_report.has_any_impact is False
    assert clean_report.phase == "clean"


def test_dnf5_needs_restarting_json_parsers_and_cli_probe(monkeypatch) -> None:
    reboot_json = json.dumps(
        [
            {
                "type": "reboot",
                "reboot_required": True,
                "packages": ["kernel-core", "systemd\x00\n"],
                "documentation": "https://access.redhat.com/solutions/27943",
            }
        ]
    )
    req, pkgs = parse_dnf5_needs_restarting_reboot_json(reboot_json)
    assert req is True
    assert pkgs == ("kernel-core", "systemd")

    services_json = json.dumps(
        [
            {"type": "unit", "unit": "sshd.service"},
            {"type": "unit", "unit": "NetworkManager.service"},
            {"type": "unit", "unit": "sshd.service"},
            {"type": "other", "unit": "ignored"},
        ]
    )
    assert parse_dnf5_needs_restarting_services_json(services_json) == (
        "NetworkManager.service",
        "sshd.service",
    )

    monkeypatch.setattr(
        "dendro.core.restart_awareness.resolve_dnf5_binary",
        lambda _p=None: "/usr/bin/dnf5",
    )

    # Refuses CLI execution inside Flatpak / Atomic / read-only /usr / container
    # even when /usr/bin/dnf5 exists on disk.
    called: list[list[str]] = []

    def _forbid_runner(cmd, **_kwargs):
        called.append(cmd)
        raise AssertionError("CLI probe must not run outside traditional hosts")

    for restricted in (
        HostEnvironment.flatpak(),
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, usr_read_only=True),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, usr_read_only=True),
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER),
    ):
        res = probe_dnf5_needs_restarting(environment=restricted, runner=_forbid_runner)
        assert res.cli_available is False
        assert called == []

    # Accepts exit code 1 (reboot/services needed) and degrades gracefully if --services fails.
    def _mock_runner(cmd, **_kwargs):
        if "--reboothint" in cmd:
            return subprocess.CompletedProcess(
                cmd, 1, stdout=reboot_json.encode("utf-8"), stderr=b""
            )
        if "--services" in cmd:
            # Simulates dnf5 #2562 ENOTCONN on --services while reboot probe succeeded.
            return subprocess.CompletedProcess(
                cmd, 2, stdout=b"", stderr=b"Transport endpoint is not connected"
            )
        raise AssertionError(f"unexpected command: {cmd}")

    cli_res = probe_dnf5_needs_restarting(
        environment=HostEnvironment.traditional(), runner=_mock_runner
    )
    assert cli_res.cli_available is True
    assert cli_res.reboot_required is True
    assert cli_res.reboot_packages == ("kernel-core", "systemd")
    assert cli_res.affected_services == ()

    merged = merge_restart_impact_reports(
        analyze_changes_restart_impact(
            (PlanChangeSnapshot("NetworkManager", "upgrade"),)
        ),
        cli_res,
    )
    assert merged.source == "dnf5_cli_and_plan"
    assert merged.reboot_required is True
    assert merged.affected_services == ("NetworkManager.service",)


def test_restart_banner_and_plan_dialog_ui_behavior(qtbot) -> None:
    plan = _make_plan(
        (TransactionItem("package", "upgrade", "user", {}, {"name": "glibc"}),)
    )
    dialog = TransactionPlanReviewDialog(plan)
    qtbot.addWidget(dialog)
    assert dialog.restart_impact_note is not None
    assert dialog.restart_impact_note.isHidden() is False
    dialog.stage_checkbox.setChecked(True)
    assert dialog.restart_impact_note.isHidden() is True

    banner = RestartImpactBanner()
    qtbot.addWidget(banner)
    assert banner.isHidden() is True

    report = RestartImpactReport(
        source="dnf5_cli_and_plan",
        reboot_required=True,
        reboot_packages=("glibc", "kernel-core"),
        affected_services=("NetworkManager.service", "sshd.service"),
        cli_probe_available=True,
    )
    banner.set_restart_report(
        report,
        environment=HostEnvironment.traditional(),
        reboot_capability=RebootCapability.YES,
    )
    assert banner.isHidden() is False
    assert banner.reboot_btn.isHidden() is False
    assert banner.copy_services_btn.isHidden() is False

    copied_msgs: list[str] = []
    banner.command_copied.connect(copied_msgs.append)
    banner.copy_services_btn.click()
    assert copied_msgs == [
        "Copied command to clipboard: sudo systemctl restart NetworkManager.service sshd.service"
    ]

    # Flatpak / Atomic never expose host reboot button.
    banner.set_restart_report(
        report,
        environment=HostEnvironment.flatpak(),
        reboot_capability=RebootCapability.YES,
    )
    assert banner.reboot_btn.isHidden() is True

    banner.dismiss_btn.click()
    assert banner.isHidden() is True


def test_main_window_triggers_restart_check_after_live_transaction(
    qtbot, monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)

    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)
    monkeypatch.setattr(window.thread_pool, "start", lambda *_a, **_kw: None)

    recorded: list[tuple[PlanChangeSnapshot, ...]] = []
    monkeypatch.setattr(
        window,
        "_start_restart_impact_check",
        lambda changes: recorded.append(changes),
    )

    window._pending_transaction_kind = "staged"
    window._last_transaction_plan_items = (
        PlanChangeSnapshot("systemd", "upgrade"),
        PlanChangeSnapshot("cups", "upgrade"),
    )
    window._on_transaction_finished(True, "")
    assert recorded == [
        (
            PlanChangeSnapshot("systemd", "upgrade"),
            PlanChangeSnapshot("cups", "upgrade"),
        )
    ]
    assert window._last_transaction_plan_items == ()

    # Offline next-boot stage must not trigger live post-update check yet.
    recorded.clear()
    window._pending_transaction_kind = "stage_offline"
    window._last_transaction_plan_items = (
        PlanChangeSnapshot("kernel-core", "install"),
    )
    window._on_transaction_finished(True, "")
    assert recorded == []
    window.close()


def test_merge_cli_only_without_plan_items() -> None:
    cli = Dnf5NeedsRestartingCliResult(
        cli_available=True,
        reboot_required=True,
        reboot_packages=("linux-firmware",),
        affected_services=("dbus-broker.service",),
    )
    merged = merge_restart_impact_reports(analyze_changes_restart_impact(()), cli)
    assert merged.source == "dnf5_cli"
    assert merged.reboot_packages == ("linux-firmware",)
    assert merged.affected_services == ("dbus-broker.service",)
