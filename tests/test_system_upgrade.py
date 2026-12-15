"""Comprehensive unit and headless Qt tests for 2.1 Fedora System Release Upgrade Assistant."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date
from types import SimpleNamespace
from typing import Any
from urllib.error import URLError

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QDialog, QFormLayout, QLabel

import dendro.core.fedora_releases as fedora_releases_mod
import dendro.core.i18n as core_i18n
from dendro.core.dnf5daemon import (
    GOAL_INTERFACE,
    OFFLINE_INTERFACE,
    ROOT_PATH,
    RPM_INTERFACE,
    SESSION_MANAGER_INTERFACE,
    Dnf5DaemonClient,
    Dnf5DaemonPlanError,
    Dnf5DaemonUnsupportedError,
    Dnf5DaemonValidationError,
    OfflineTransactionStatus,
    TransactionItem,
    TransactionPlan,
    TransactionRequest,
)
from dendro.core.dnf5daemon_parsers import _offline_rpm_diagnostic_guidance
from dendro.core.fedora_releases import (
    BODHI_RELEASES_URL,
    CurrentFedoraRelease,
    FedoraReleaseDiscoveryResult,
    FedoraReleasesQueryWorker,
    FedoraTargetRelease,
    _fetch_https_json,
    _HTTPSOnlyRedirectHandler,
    build_local_fallback_targets,
    detect_current_fedora_release,
    discover_fedora_releases,
    evaluate_current_release_support,
    merge_canonical_upgrade_targets,
    parse_bodhi_current_release_support,
    parse_bodhi_releases,
    parse_fedora_releases_json,
    parse_iso_support_date,
    validate_target_releasever,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.transaction_controller import (
    DnfTransactionController,
    TransactionState,
)
from dendro.ui.header import HeaderBar
from dendro.ui.main_window import MainWindow
from dendro.ui.main_window_transactions import MainWindowTransactionsMixin
from dendro.ui.system_upgrade_dialog import SystemReleaseUpgradeDialog
from dendro.ui.transaction_plan_dialog import TransactionPlanReviewDialog
from tests.test_host_environment import FakeHostProbe


@pytest.fixture(autouse=True)
def _restore_locale():
    core_i18n.clear_cache()
    core_i18n.set_active_locale("en")
    yield
    core_i18n.clear_cache()
    core_i18n.set_active_locale("en")


@dataclass
class _SystemUpgradeTransport:
    """In-memory D-Bus transport stub tracking open_session & Rpm.system_upgrade."""

    unsupported_system_upgrade: bool = False
    emit_key_prompt: bool = False
    calls: list[tuple[str, str, str, tuple[str, ...], tuple[Any, ...]]] = field(
        default_factory=list
    )
    callbacks: dict[object, Any] = field(default_factory=dict)
    _next_token: int = 0

    def call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: tuple[str, ...],
        arguments: tuple[Any, ...],
    ) -> tuple[Any, ...]:
        self.calls.append(
            (path, interface, method, tuple(signatures), tuple(arguments))
        )
        if interface == SESSION_MANAGER_INTERFACE and method == "open_session":
            return (f"{ROOT_PATH}/session/sysup1",)
        if interface == SESSION_MANAGER_INTERFACE and method == "close_session":
            return (True,)
        if interface == RPM_INTERFACE and method == "system_upgrade":
            if self.unsupported_system_upgrade:
                raise Dnf5DaemonUnsupportedError(
                    "DNF5 daemon interface unsupported",
                    "UnknownMethod: org.rpm.dnf.v0.rpm.Rpm.system_upgrade",
                    dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                )
            return ()
        if interface == GOAL_INTERFACE and method == "resolve":
            if self.emit_key_prompt:
                for (_s_path, _s_iface, signal_name), cb in tuple(
                    self.callbacks.items()
                ):
                    if signal_name == "repo_key_import_request":
                        cb(
                            (
                                path,
                                "FEDORA45-KEY",
                                ["Fedora (45) <fedora-45-primary@fedoraproject.org>"],
                                "AABBCCDDEEFF00112233445566778899",
                                "https://fedoraproject.org/fedora.gpg",
                                1730000000,
                            )
                        )
            items = [
                (
                    "Package",
                    "Upgrade",
                    "User",
                    {},
                    {
                        "name": "fedora-release",
                        "version": "45",
                        "release": "1",
                        "arch": "noarch",
                        "download_size": 102400,
                        "install_size": 50000,
                    },
                ),
                (
                    "Package",
                    "Install",
                    "Dependency",
                    {},
                    {
                        "name": "kernel-core",
                        "version": "6.17.1",
                        "release": "100.fc45",
                        "arch": "x86_64",
                        "download_size": 25_000_000,
                        "install_size": 95_000_000,
                    },
                ),
                (
                    "Package",
                    "Downgrade",
                    "External User",
                    {},
                    {
                        "name": "mesa-dri-drivers",
                        "version": "25.2.0",
                        "release": "1.fc45",
                        "arch": "x86_64",
                    },
                ),
                (
                    "Package",
                    "Remove",
                    "Dependency",
                    {"obsolete": True},
                    {
                        "name": "legacy-shim",
                        "version": "1.0",
                        "release": "1.fc44",
                        "arch": "x86_64",
                    },
                ),
                (
                    "Package",
                    "Removed",
                    "Dependency",
                    {"replaced_by": ["fedora-release-45-1.noarch"]},
                    {
                        "name": "fedora-release",
                        "version": "44",
                        "release": "1",
                        "arch": "noarch",
                    },
                ),
                (
                    "Group",
                    "Upgrade",
                    "User",
                    {},
                    {"id": "workstation-product", "name": "Fedora Workstation"},
                ),
            ]
            return (items, 0)
        if interface == GOAL_INTERFACE and method == "do_transaction":
            return ()
        if interface == OFFLINE_INTERFACE and method in {
            "clean",
            "set_finish_action",
            "set_finish_action_with_options",
        }:
            return (True, "")
        return ()

    def subscribe(
        self, path: str, interface: str, signal_name: str, callback
    ) -> object:
        self._next_token += 1
        token = (path, interface, signal_name, self._next_token)
        # Keep simple match key for key-import trigger lookup
        self.callbacks[(path, interface, signal_name)] = callback
        return token

    def unsubscribe(self, token: object) -> None:
        return None


def test_transaction_request_system_upgrade_validation_and_mutual_exclusion() -> None:
    req = TransactionRequest(
        system_upgrade_releasever="45",
        system_upgrade_mode="distrosync",
        allow_erasing=True,
    )
    req.validate()
    assert req.system_upgrade_releasever == "45"
    assert req.system_upgrade_mode == "distrosync"
    assert req.allow_erasing is True
    assert req.is_system_upgrade is True

    rawhide = TransactionRequest.from_values(
        system_upgrade_releasever="rawhide",
        system_upgrade_mode="upgrade",
    )
    assert rawhide.is_system_upgrade is True
    assert rawhide.system_upgrade_mode == "upgrade"

    for bad_rel in (" 45 ", "../etc", "45/beta", "45\\foo", "45\n46"):
        with pytest.raises(Dnf5DaemonValidationError):
            TransactionRequest.from_values(system_upgrade_releasever=bad_rel)

    with pytest.raises(Dnf5DaemonValidationError, match="distrosync"):
        TransactionRequest.from_values(
            system_upgrade_releasever="45", system_upgrade_mode="rebase"
        )

    with pytest.raises(Dnf5DaemonValidationError, match="combined"):
        TransactionRequest.from_values(
            installs=["htop"], system_upgrade_releasever="45"
        )

    with pytest.raises(Dnf5DaemonValidationError, match="combined"):
        TransactionRequest.from_values(upgrade_all=True, system_upgrade_releasever="45")


def test_transaction_plan_breakdown_and_preview_text_for_system_upgrade() -> None:
    req = TransactionRequest.from_values(
        system_upgrade_releasever="45", system_upgrade_mode="distrosync"
    )
    items = (
        TransactionItem(
            object_type="Package",
            action="Upgrade",
            reason="User",
            attributes={},
            package={
                "name": "bash",
                "version": "5.3",
                "release": "1.fc45",
                "arch": "x86_64",
            },
        ),
        TransactionItem(
            object_type="Package",
            action="Install",
            reason="Dependency",
            attributes={},
            package={
                "name": "kernel",
                "version": "6.17",
                "release": "1.fc45",
                "arch": "x86_64",
            },
        ),
        TransactionItem(
            object_type="Package",
            action="Downgrade",
            reason="User",
            attributes={},
            package={
                "name": "mesa",
                "version": "25.1",
                "release": "1.fc45",
                "arch": "x86_64",
            },
        ),
        TransactionItem(
            object_type="Package",
            action="Remove",
            reason="Dependency",
            attributes={},
            package={
                "name": "explicit-drop",
                "version": "1.0",
                "release": "1.fc44",
                "arch": "x86_64",
            },
        ),
        TransactionItem(
            object_type="Package",
            action="Replaced",
            reason="Dependency",
            attributes={},
            package={
                "name": "old-shim",
                "version": "1.0",
                "release": "1.fc44",
                "arch": "x86_64",
            },
        ),
        TransactionItem(
            object_type="Package",
            action="Replaced",
            reason="Dependency",
            attributes={},
            package={
                "name": "bash",
                "version": "5.2",
                "release": "1.fc44",
                "arch": "x86_64",
            },
        ),
        TransactionItem(
            object_type="Group",
            action="Upgrade",
            reason="User",
            attributes={},
            package={"id": "core", "name": "Core"},
        ),
        TransactionItem(
            object_type="Skipped",
            action="Skipped",
            reason="Unavailable",
            attributes={},
            package={"name": "ignored-pkg"},
        ),
    )
    plan = TransactionPlan(
        token="sysup-plan",
        session_path="/org/rpm/dnf/v0/session/sysup1",
        request=req,
        items=items,
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )

    breakdown = plan.summary_breakdown()
    assert breakdown.upgrades == 1
    assert breakdown.installs == 1
    assert breakdown.downgrades == 1
    assert breakdown.removals == 1
    assert breakdown.obsoletes == 1
    assert breakdown.replaced_paired == 1
    assert breakdown.groups == 1
    assert breakdown.skipped == 1
    assert plan.obsolete_names() == ["old-shim-1.0-1.fc44.x86_64"]

    preview = plan.preview_text()
    assert "Target Fedora release: 45 (mode: distrosync)" in preview
    assert "Upgrade summary:" in preview
    assert "Obsolete: old-shim-1.0-1.fc44.x86_64" in preview

    guidance = _offline_rpm_diagnostic_guidance(req)
    assert "dnf5 system-upgrade download --releasever=45" in guidance


def test_dnf5_client_system_upgrade_resolve_key_prompt_and_offline_only_guards() -> (
    None
):
    transport = _SystemUpgradeTransport(emit_key_prompt=True)
    accepted_prompts: list[str] = []

    def _confirm_key(prompt) -> bool:
        accepted_prompts.append(prompt.key_id)
        return True

    client = Dnf5DaemonClient(
        transport=transport,
        key_import_prompt=_confirm_key,
        environment_detector=HostEnvironment.traditional,
    )
    request = TransactionRequest.from_values(
        system_upgrade_releasever="45",
        system_upgrade_mode="distrosync",
        allow_erasing=True,
    )
    plan = client.resolve(request, {"systemd"})

    assert accepted_prompts == ["FEDORA45-KEY"]
    open_calls = [c for c in transport.calls if c[2] == "open_session"]
    assert len(open_calls) == 1
    assert open_calls[0][4][0].get("releasever") == "45"

    sysup_calls = [c for c in transport.calls if c[2] == "system_upgrade"]
    assert len(sysup_calls) == 1
    assert sysup_calls[0][1] == RPM_INTERFACE
    assert sysup_calls[0][4][0]["mode"] == "distrosync"
    assert sysup_calls[0][4][0]["interactive"] is True

    resolve_calls = [c for c in transport.calls if c[2] == "resolve"]
    assert len(resolve_calls) == 1
    assert resolve_calls[0][4][0]["allow_erasing"] is True

    # Live execute MUST be blocked cleanly.
    with pytest.raises(Dnf5DaemonPlanError, match="offline"):
        client.execute(plan)

    # Offline staging executes Goal.do_transaction({"offline": True}).
    client.execute_offline(plan, finish_action="poweroff")
    do_tx_calls = [c for c in transport.calls if c[2] == "do_transaction"]
    assert len(do_tx_calls) == 1
    assert do_tx_calls[0][4][0]["offline"] is True
    finish_calls = [
        c
        for c in transport.calls
        if c[2] in {"set_finish_action_with_options", "set_finish_action"}
    ]
    assert finish_calls and finish_calls[0][4][0] == "poweroff"


def test_dnf5_client_reports_unsupported_system_upgrade_for_old_daemons() -> None:
    transport = _SystemUpgradeTransport(unsupported_system_upgrade=True)
    client = Dnf5DaemonClient(
        transport=transport,
        environment_detector=HostEnvironment.traditional,
    )
    request = TransactionRequest.from_values(system_upgrade_releasever="45")
    with pytest.raises(Dnf5DaemonUnsupportedError, match=r"5\.2\.8"):
        client.resolve(request, set())


def test_transaction_controller_enforces_offline_execution_for_system_upgrade(
    qtbot,
) -> None:
    transport = _SystemUpgradeTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        environment_detector=HostEnvironment.traditional,
    )
    controller = DnfTransactionController(
        client=client, protected_packages_provider=set
    )

    ready_plans: list[TransactionPlan] = []
    finished: list[tuple[bool, str]] = []
    controller.plan_ready.connect(ready_plans.append)
    controller.transaction_finished.connect(lambda ok, msg: finished.append((ok, msg)))

    req = TransactionRequest.from_values(
        system_upgrade_releasever="45", allow_erasing=True
    )
    controller.resolve(req)
    qtbot.waitUntil(lambda: len(ready_plans) == 1, timeout=4000)
    assert controller.state == TransactionState.READY

    with pytest.raises(Dnf5DaemonPlanError, match="offline"):
        controller.execute_ready_plan()

    controller.stage_ready_plan(download_only=False, finish_action="reboot")
    qtbot.waitUntil(lambda: len(finished) == 1, timeout=4000)
    assert finished == [(True, "")]


def test_fedora_release_detection_discovery_validation_and_security() -> None:
    # Flatpak prefers /run/host/os-release over container /etc/os-release.
    flatpak_probe = FakeHostProbe(
        files={
            "/run/host/os-release": 'ID=fedora\nVERSION_ID=43\nPRETTY_NAME="Fedora Linux 43 (Workstation Edition)"\n',
            "/etc/os-release": "ID=org.fedoraproject.Platform\nVERSION_ID=42\n",
        }
    )
    cur_fp = detect_current_fedora_release(flatpak_probe, in_flatpak=True)
    assert cur_fp.version_id == "43"
    assert cur_fp.is_fedora is True
    assert cur_fp.numeric_version == 43

    # Fallback to OfflineTransactionStatus.system_releasever if file missing.
    cur_fallback = detect_current_fedora_release(
        FakeHostProbe(),
        in_flatpak=False,
        offline_status=OfflineTransactionStatus(pending=False, system_releasever="44"),
    )
    assert cur_fallback.version_id == "44"

    # Bodhi parsing filters non-Fedora, archived, and <= current releases.
    current = CurrentFedoraRelease(
        distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
    )
    bodhi_payload = {
        "releases": [
            {"id_prefix": "FEDORA", "version": "42", "state": "archived"},
            {"id_prefix": "FEDORA", "version": "43", "state": "current"},
            {
                "id_prefix": "FEDORA",
                "version": "44",
                "state": "current",
                "long_name": "Fedora 44",
                "eol": "2027-06-01",
            },
            {
                "id_prefix": "FEDORA",
                "version": "45",
                "state": "frozen",
                "long_name": "Fedora 45 Beta",
            },
            {
                "id_prefix": "FEDORA",
                "version": "46",
                "state": "pending",
                "long_name": "Fedora 46 Branched",
            },
            {"id_prefix": "FEDORA", "version": "rawhide", "state": "pending"},
            {"id_prefix": "FEDORA-EPEL", "version": "10", "state": "current"},
        ]
    }
    parsed_bodhi = parse_bodhi_releases(bodhi_payload, current)
    assert [t.releasever for t in parsed_bodhi] == ["44", "45", "46", "rawhide"]
    assert [t.label for t in parsed_bodhi] == [
        "Fedora Linux 44",
        "Fedora Linux 45",
        "Fedora Linux 46",
        "Fedora Rawhide",
    ]
    assert parsed_bodhi[0].status == "stable" and parsed_bodhi[0].is_prerelease is False
    assert parsed_bodhi[1].status == "beta" and parsed_bodhi[1].is_prerelease is True
    assert (
        parsed_bodhi[2].status == "branched" and parsed_bodhi[2].is_prerelease is True
    )
    assert parsed_bodhi[3].status == "rawhide" and parsed_bodhi[3].is_prerelease is True

    # releases.json parsing prefers stable over beta for same numeric version.
    rel_json = parse_fedora_releases_json(
        [
            {"version": "44 Beta"},
            {"version": "44"},
            {"version": "45 Beta"},
            {"version": "rawhide"},
            {"version": "43"},
        ],
        current,
    )
    assert [t.releasever for t in rel_json] == ["44", "45", "rawhide"]
    assert [t.label for t in rel_json] == [
        "Fedora Linux 44",
        "Fedora Linux 45",
        "Fedora Rawhide",
    ]
    assert rel_json[0].is_prerelease is False
    assert rel_json[1].is_prerelease is True

    # Local fallback N+1 / N+2 / rawhide
    fallback = build_local_fallback_targets(current)
    assert [t.releasever for t in fallback] == ["44", "45", "rawhide"]
    assert (
        build_local_fallback_targets(
            CurrentFedoraRelease(distro_id="fedora", version_id="rawhide")
        )
        == ()
    )

    # Validation & warnings
    assert validate_target_releasever("", current)[1] != ""
    assert validate_target_releasever("43", current)[1] != ""
    assert validate_target_releasever("41", current)[1] != ""
    norm, err, warn = validate_target_releasever("44", current)
    assert (norm, err, warn) == ("44", "", "")
    _, err_jump, warn_jump = validate_target_releasever("46", current)
    assert err_jump == "" and "sequentially" in warn_jump.lower()
    _, err_raw, warn_raw = validate_target_releasever("rawhide", current)
    assert err_raw == "" and "rawhide" in warn_raw.lower()

    # Discovery chain: Bodhi -> releases.json -> local fallback
    res_online = discover_fedora_releases(
        current, json_fetcher=lambda _u: bodhi_payload
    )
    assert res_online.source == "online" and len(res_online.targets) == 4

    def _only_releases_json(url: str):
        if "bodhi" in url:
            raise URLError("bodhi down")
        return [{"version": "44"}, {"version": "rawhide"}]

    res_secondary = discover_fedora_releases(current, json_fetcher=_only_releases_json)
    assert res_secondary.source == "online"
    assert [t.releasever for t in res_secondary.targets] == ["44", "45", "rawhide"]

    res_offline = discover_fedora_releases(
        current, json_fetcher=lambda _u: (_ for _ in ()).throw(URLError("offline"))
    )
    assert res_offline.source == "local"
    assert [t.releasever for t in res_offline.targets] == ["44", "45", "rawhide"]

    # Security: HTTPS-only checks
    with pytest.raises(ValueError):
        _fetch_https_json("http://fedoraproject.org/releases.json")

    handler = _HTTPSOnlyRedirectHandler(
        fedora_releases_mod.threading.Event(),
        fedora_releases_mod._monotonic() + 30.0,
    )
    with pytest.raises(URLError, match="non-HTTPS"):
        handler.redirect_request(None, None, 302, "", {}, "http://evil.invalid/")
    with pytest.raises(URLError, match="credentials"):
        handler.redirect_request(
            None, None, 302, "", {}, "https://user:pass@evil.invalid/"
        )


def test_fedora_releases_query_worker_emits_and_respects_cancel(qtbot) -> None:
    current = CurrentFedoraRelease(distro_id="fedora", version_id="43")
    worker = FedoraReleasesQueryWorker(
        current,
        json_fetcher=lambda _u: {
            "releases": [{"id_prefix": "FEDORA", "version": "44", "state": "current"}]
        },
    )
    received: list[FedoraReleaseDiscoveryResult] = []
    worker.signals.loaded.connect(received.append)
    worker.run()
    assert len(received) == 1 and received[0].targets[0].releasever == "44"

    cancelled_worker = FedoraReleasesQueryWorker(
        current,
        json_fetcher=lambda _u: {
            "releases": [{"id_prefix": "FEDORA", "version": "44", "state": "current"}]
        },
    )
    received2: list[FedoraReleaseDiscoveryResult] = []
    cancelled_worker.signals.loaded.connect(received2.append)
    cancelled_worker.cancel()
    cancelled_worker.run()
    assert received2 == []


def test_system_upgrade_wizard_and_review_dialog_ui_flows(qtbot) -> None:
    current = CurrentFedoraRelease(
        distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
    )
    dlg = SystemReleaseUpgradeDialog(current)
    qtbot.addWidget(dlg)

    assert dlg.current_step() == 0
    assert dlg.target_list.count() == 3
    assert dlg.target_input.text() == "44"
    assert dlg.next_button.isEnabled() is True

    # Invalid/matching release blocks progression with error tone
    dlg.target_input.setText("43")
    dlg._on_target_input_edited("43")
    assert dlg.next_button.isEnabled() is False
    assert dlg.step1_notice_card.property("noticeTone") == "error"

    # Manual custom edit is preserved when async discovery completes
    dlg.target_input.setText("46")
    dlg._on_target_input_edited("46")
    assert dlg.next_button.isEnabled() is True
    assert dlg.step1_notice_card.property("noticeTone") == "warn"

    dlg.set_discovery_result(
        FedoraReleaseDiscoveryResult(
            targets=(
                FedoraTargetRelease(
                    releasever="44",
                    label="Fedora Linux 44",
                    status="stable",
                    status_badge="Stable",
                    detail="Supported stable release.",
                ),
            ),
            source="online",
            notice="Loaded available Fedora releases from Bodhi metadata.",
        )
    )
    assert dlg.target_input.text() == "46"

    # Select row 0 -> updates target_input to 44 cleanly
    dlg.target_list.setCurrentRow(0)
    assert dlg.target_input.text() == "44"

    # Advance to Step 2
    dlg.next_button.click()
    assert dlg.current_step() == 1
    assert dlg.step_badge.text() == "Step 2 of 2"
    assert dlg.back_button.isHidden() is False
    assert dlg.resolve_button.isHidden() is False

    dlg.upgrade_radio.setChecked(True)
    dlg.allow_erasing_checkbox.setChecked(True)
    req = dlg.selected_request()
    assert req.system_upgrade_releasever == "44"
    assert req.system_upgrade_mode == "upgrade"
    assert req.allow_erasing is True

    # Review dialog shows breakdown and locks offline boot staging
    plan = TransactionPlan(
        token="plan-sysup-ui",
        session_path="/org/rpm/dnf/v0/session/ui",
        request=TransactionRequest.from_values(
            system_upgrade_releasever="44", system_upgrade_mode="distrosync"
        ),
        items=(
            TransactionItem(
                object_type="Package",
                action="Upgrade",
                reason="User",
                attributes={},
                package={
                    "name": "glibc",
                    "version": "2.41",
                    "release": "1.fc44",
                    "arch": "x86_64",
                },
            ),
            TransactionItem(
                object_type="Package",
                action="Remove",
                reason="Dependency",
                attributes={"obsolete": True},
                package={
                    "name": "compat-old",
                    "version": "1",
                    "release": "1.fc43",
                    "arch": "x86_64",
                },
            ),
        ),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    review = TransactionPlanReviewDialog(plan)
    qtbot.addWidget(review)
    assert review.windowTitle() == "Review Fedora 44 System Upgrade Plan"
    assert review.stage_checkbox.isChecked() is True
    assert review.stage_checkbox.isEnabled() is False
    assert review.stage_for_next_boot() is True
    assert review.offline_options_frame.isHidden() is False
    assert review.execute_button.text() == "Stage for Next Boot"

    review.download_only_checkbox.setChecked(True)
    assert review.stage_download_only() is True
    assert review.execute_button.text() == "Download and Pre-Stage"


def test_header_button_gating_and_mainwindow_system_upgrade_wiring(
    qtbot, monkeypatch
) -> None:
    header = HeaderBar()
    qtbot.addWidget(header)
    emitted: list[bool] = []
    header.system_upgrade_requested.connect(lambda: emitted.append(True))

    header.configure_host_environment(HostEnvironment.traditional())
    assert header.system_upgrade_action in header.system_menu.actions()
    assert header.system_upgrade_action.isVisible() is True
    header.system_upgrade_action.trigger()
    assert emitted == [True]

    header.configure_host_environment(HostEnvironment.flatpak())
    assert header.system_upgrade_action.isVisible() is True

    header.configure_host_environment(
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True)
    )
    assert header.system_upgrade_action.isVisible() is False

    # MainWindowTransactionsMixin gating & forced offline routing
    import dendro.ui.main_window as main_win_mod
    import dendro.ui.main_window_transactions as tx_mod

    monkeypatch.setattr(
        main_win_mod,
        "_window_host_environment",
        lambda _w: HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True
        ),
    )
    info_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        tx_mod.QMessageBox,
        "information",
        lambda _p, title, detail: info_calls.append((title, detail)),
    )
    fake_win = SimpleNamespace(
        transaction_controller=SimpleNamespace(is_busy=False, has_ready_plan=False),
        status_bar=SimpleNamespace(showMessage=lambda *_a: None),
    )
    MainWindowTransactionsMixin._open_system_release_upgrade_dialog(fake_win)
    assert len(info_calls) == 1

    # Mutable host + stub dialog forcing stage_ready_plan even if dialog returns False
    staged_calls: list[tuple[bool, str]] = []

    class _DishonestDialog:
        def __init__(self, plan, parent=None) -> None:
            self.plan = plan

        def exec(self) -> int:
            return int(QDialog.DialogCode.Accepted)

        def stage_for_next_boot(self) -> bool:
            return False

        def stage_download_only(self) -> bool:
            return False

        def stage_finish_action(self) -> str:
            return "reboot"

    monkeypatch.setattr(
        main_win_mod,
        "TransactionPlanReviewDialog",
        _DishonestDialog,
        raising=False,
    )
    fake_tx_win = SimpleNamespace(
        _pending_transaction_kind="",
        transaction_drawer=SimpleNamespace(
            set_transaction_preview=lambda *_a: None,
            start_execution_mode=lambda: None,
            finish_execution_mode=lambda _ok: None,
        ),
        status_bar=SimpleNamespace(showMessage=lambda *_a: None),
        transaction_controller=SimpleNamespace(
            stage_ready_plan=lambda download_only=False, finish_action="reboot": (
                staged_calls.append((download_only, finish_action))
            ),
            execute_ready_plan=lambda: (_ for _ in ()).throw(
                AssertionError("Live execute must never run for system upgrades")
            ),
            discard_ready_plan=lambda: None,
        ),
    )
    plan = TransactionPlan(
        token="force-offline",
        session_path="/org/rpm/dnf/v0/session/force",
        request=TransactionRequest.from_values(system_upgrade_releasever="45"),
        items=(
            TransactionItem(
                object_type="Package",
                action="Upgrade",
                reason="User",
                attributes={},
                package={
                    "name": "bash",
                    "version": "5.3",
                    "release": "1.fc45",
                    "arch": "x86_64",
                },
            ),
        ),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    MainWindowTransactionsMixin._on_dnf_plan_ready(fake_tx_win, plan)
    assert staged_calls == [(False, "reboot")]
    assert fake_tx_win._pending_transaction_kind == "stage_offline"


def test_mainwindow_real_system_upgrade_shortcut_and_wizard_launch(
    qtbot, monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)
    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)

    started_workers: list[object] = []
    resolved_requests: list[tuple[TransactionRequest, str]] = []

    class _FakeWizard:
        def __init__(self, current_release, parent=None) -> None:
            self.current_release = current_release
            self.refresh_releases_requested = SimpleNamespace(connect=lambda _cb: None)
            self.loading_calls = 0

        def set_discovery_loading(self) -> None:
            self.loading_calls += 1

        def set_discovery_result(self, _result) -> None:
            return None

        def exec(self) -> int:
            return int(QDialog.DialogCode.Accepted)

        def selected_request(self) -> TransactionRequest:
            return TransactionRequest.from_values(
                system_upgrade_releasever="45", system_upgrade_mode="distrosync"
            )

        def deleteLater(self) -> None:
            return None

    monkeypatch.setattr(
        window.thread_pool,
        "start",
        lambda worker: started_workers.append(worker),
    )
    import dendro.ui.main_window as main_win_mod

    monkeypatch.setattr(main_win_mod, "SystemReleaseUpgradeDialog", _FakeWizard)
    monkeypatch.setattr(
        window,
        "_begin_transaction_resolution",
        lambda req, kind: resolved_requests.append((req, kind)),
    )

    window._open_system_release_upgrade_dialog()
    assert len(started_workers) == 1
    assert isinstance(started_workers[0], FedoraReleasesQueryWorker)
    assert len(resolved_requests) == 1
    assert resolved_requests[0][0].system_upgrade_releasever == "45"
    assert resolved_requests[0][1] == "fedora_release_upgrade"
    assert window.current_fedora_releases_worker is None
    window.close()


def test_support_end_detection_parsing_and_eol_evaluation() -> None:
    # os-release SUPPORT_END=YYYY-MM-DD is extracted on traditional and Flatpak hosts.
    traditional_probe = FakeHostProbe(
        files={
            "/etc/os-release": (
                "ID=fedora\n"
                "VERSION_ID=45\n"
                'PRETTY_NAME="Fedora Linux 45 (Workstation Edition)"\n'
                "SUPPORT_END=2027-12-08\n"
            ),
        }
    )
    rel = detect_current_fedora_release(traditional_probe, in_flatpak=False)
    assert rel.support_end == "2027-12-08"
    assert rel.support_end_source == "os-release"
    assert rel.support_end_date == date(2027, 12, 8)

    # Flatpak ignores runtime /etc/os-release and uses /run/host fallback paths.
    flatpak_probe = FakeHostProbe(
        files={
            "/run/host/etc/os-release": (
                "ID=fedora\nVERSION_ID=44\nSUPPORT_END=2027-06-01\n"
            ),
            "/etc/os-release": "ID=org.fedoraproject.Platform\nVERSION_ID=42\nSUPPORT_END=2025-01-01\n",
        }
    )
    rel_fp = detect_current_fedora_release(flatpak_probe, in_flatpak=True)
    assert rel_fp.version_id == "44"
    assert rel_fp.support_end == "2027-06-01"
    assert rel_fp.support_end_source == "os-release"

    # Malformed dates are rejected safely without leaking invalid values.
    assert parse_iso_support_date("2027-02-30") is None
    assert parse_iso_support_date("20271208") is None
    assert parse_iso_support_date("TBD") is None
    bad_probe = FakeHostProbe(
        files={"/etc/os-release": "ID=fedora\nVERSION_ID=44\nSUPPORT_END=2027-99-99\n"}
    )
    rel_bad = detect_current_fedora_release(bad_probe, in_flatpak=False)
    assert rel_bad.support_end == ""
    assert rel_bad.support_end_source == ""

    # Per os-release(5), SUPPORT_END is the first day on which support is NOT provided.
    status_ok = evaluate_current_release_support(rel, today=date(2027, 11, 7))
    assert status_ok.state == "supported"
    assert status_ok.tone == "ok"
    assert status_ok.days_remaining == 31

    status_soon = evaluate_current_release_support(rel, today=date(2027, 11, 8))
    assert status_soon.state == "ending_soon"
    assert status_soon.tone == "warn"
    assert status_soon.days_remaining == 30

    status_last_day_warn = evaluate_current_release_support(
        rel, today=date(2027, 12, 7)
    )
    assert status_last_day_warn.state == "ending_soon"
    assert status_last_day_warn.days_remaining == 1

    status_exact_eol = evaluate_current_release_support(rel, today=date(2027, 12, 8))
    assert status_exact_eol.state == "eol"
    assert status_exact_eol.tone == "error"
    assert status_exact_eol.days_remaining == 0

    status_past_eol = evaluate_current_release_support(rel, today=date(2027, 12, 20))
    assert status_past_eol.state == "eol"
    assert status_past_eol.tone == "error"
    assert status_past_eol.days_remaining == -12

    # Rawhide & archived/unknown fallbacks
    assert (
        evaluate_current_release_support(
            CurrentFedoraRelease(distro_id="fedora", version_id="rawhide")
        ).state
        == "rolling"
    )
    archived_no_date = CurrentFedoraRelease(
        distro_id="fedora", version_id="35", is_archived_upstream=True
    )
    assert evaluate_current_release_support(archived_no_date).state == "eol"
    assert (
        evaluate_current_release_support(
            CurrentFedoraRelease(distro_id="fedora", version_id="44")
        ).state
        == "unknown"
    )


def test_bodhi_current_release_eol_enrichment_and_single_release_fallback() -> None:
    # Prefer primary F<version> release over container/flatpak entries.
    current_41 = CurrentFedoraRelease(distro_id="fedora", version_id="41")
    bodhi_payload = {
        "releases": [
            {
                "id_prefix": "FEDORA",
                "name": "F41F",
                "version": "41",
                "state": "archived",
                "eol": "2025-11-01",
            },
            {
                "id_prefix": "FEDORA",
                "name": "F41",
                "version": "41",
                "state": "archived",
                "eol": "2025-12-15",
            },
            {
                "id_prefix": "FEDORA",
                "name": "F43",
                "version": "43",
                "state": "current",
                "eol": "2026-12-09",
            },
        ]
    }
    eol, archived, matched = parse_bodhi_current_release_support(
        bodhi_payload, current_41
    )
    assert (eol, archived, matched) == ("2025-12-15", True, True)

    res = discover_fedora_releases(current_41, json_fetcher=lambda _u: bodhi_payload)
    assert res.current_support_end == "2025-12-15"
    assert res.current_release_archived is True

    # Local os-release SUPPORT_END remains primary when present, while Bodhi fills gaps.
    with_local = CurrentFedoraRelease(
        distro_id="fedora",
        version_id="43",
        support_end="2026-12-08",
        support_end_source="os-release",
    ).with_upstream_support_info(support_end="2026-12-09", is_archived=False)
    assert with_local.support_end == "2026-12-08"
    assert with_local.support_end_source == "os-release"

    without_local = current_41.with_upstream_support_info(
        support_end=res.current_support_end,
        is_archived=res.current_release_archived,
    )
    assert without_local.support_end == "2025-12-15"
    assert without_local.support_end_source == "bodhi"
    assert without_local.is_archived_upstream is True

    # Single-release fallback executes when page 1 omits old current release and SUPPORT_END is unset.
    seen_urls: list[str] = []

    def _paged_fetcher(url: str) -> Any:
        seen_urls.append(url)
        if url.endswith("/releases/F40"):
            return {
                "id_prefix": "FEDORA",
                "name": "F40",
                "version": "40",
                "state": "archived",
                "eol": "2025-05-13",
            }
        return {
            "releases": [
                {
                    "id_prefix": "FEDORA",
                    "name": "F44",
                    "version": "44",
                    "state": "current",
                }
            ]
        }

    res_old = discover_fedora_releases(
        CurrentFedoraRelease(distro_id="fedora", version_id="40"),
        json_fetcher=_paged_fetcher,
    )
    assert any(u.endswith("/releases/F40") for u in seen_urls)
    assert res_old.current_support_end == "2025-05-13"
    assert res_old.current_release_archived is True


@pytest.mark.parametrize("theme_key", ("dark", "light", "dark_hc", "light_hc"))
def test_system_upgrade_dialog_displays_support_end_and_eol_status_across_themes(
    qtbot, qapp, theme_key: str
) -> None:
    from dendro.ui.styles import get_theme_stylesheet

    qapp.setStyleSheet(get_theme_stylesheet(theme_key))

    # Supported host OS renders exact date and ok badge immediately before network finishes.
    supported_os = CurrentFedoraRelease(
        distro_id="fedora",
        version_id="45",
        pretty_name="Fedora Linux 45 (Workstation Edition)",
        support_end="2027-12-08",
        support_end_source="os-release",
    )
    dlg = SystemReleaseUpgradeDialog(
        supported_os,
        today_provider=lambda: date(2026, 11, 17),
    )
    qtbot.addWidget(dlg)
    dlg.resize(560, 520)
    dlg.show()
    for _ in range(2):
        qapp.processEvents()
        if (dlg_layout := dlg.layout()) is not None:
            dlg_layout.activate()
        if (card_layout := dlg.current_card.layout()) is not None:
            card_layout.activate()
    assert dlg.current_support_heading_label.text() == "OS support end date"
    assert dlg.current_support_date_label.wordWrap() is True
    assert dlg.current_support_badge.wordWrap() is True
    assert (
        dlg.current_support_summary_layout.rowWrapPolicy()
        == QFormLayout.RowWrapPolicy.WrapLongRows
    )
    assert "2027-12-08" in dlg.current_support_date_label.text()
    assert dlg.current_support_badge.text() == "Supported"
    assert dlg.current_support_badge.accessibleName() == "Supported"
    assert (
        dlg.current_support_badge.accessibleDescription()
        == "Installed OS support status"
    )
    assert dlg.current_support_badge.property("supportTone") == "ok"
    assert dlg.current_support_panel.property("supportTone") == "ok"
    assert "386 days" in dlg.current_support_detail_label.text()

    # Ending soon (<= 30 days) transitions to warn badge (both singular & plural).
    soon_dlg = SystemReleaseUpgradeDialog(
        supported_os,
        today_provider=lambda: date(2027, 11, 20),
    )
    qtbot.addWidget(soon_dlg)
    assert soon_dlg.current_support_badge.text() == "Ending soon"
    assert soon_dlg.current_support_badge.property("supportTone") == "warn"
    assert soon_dlg.current_support_panel.property("supportTone") == "warn"
    assert "18 days" in soon_dlg.current_support_detail_label.text()

    one_day_dlg = SystemReleaseUpgradeDialog(
        supported_os,
        today_provider=lambda: date(2027, 12, 7),
    )
    qtbot.addWidget(one_day_dlg)
    assert one_day_dlg.current_support_badge.text() == "Ending soon"
    assert "1 day." in one_day_dlg.current_support_detail_label.text()

    # Past or at EOL renders clear 'End of life reached' error state on Step 1 & Step 2.
    eol_os = CurrentFedoraRelease(
        distro_id="fedora",
        version_id="41",
        pretty_name="Fedora Linux 41 (Workstation Edition)",
        support_end="2025-12-15",
        support_end_source="os-release",
    )
    eol_dlg = SystemReleaseUpgradeDialog(
        eol_os,
        today_provider=lambda: date(2026, 11, 17),
    )
    qtbot.addWidget(eol_dlg)
    eol_dlg.resize(560, 520)
    eol_dlg.show()
    for _ in range(4):
        qapp.processEvents()
        if (dlg_layout := eol_dlg.layout()) is not None:
            dlg_layout.activate()
        if (card_layout := eol_dlg.current_card.layout()) is not None:
            card_layout.activate()
    assert "2025-12-15" in eol_dlg.current_support_date_label.text()
    assert eol_dlg.current_support_badge.text() == "End of life reached"
    assert eol_dlg.current_support_badge.accessibleName() == "End of life reached"
    assert eol_dlg.current_support_badge.property("supportTone") == "error"
    assert eol_dlg.current_support_panel.property("supportTone") == "error"
    assert "end of life" in eol_dlg.current_support_detail_label.text().lower()
    assert (
        eol_dlg.current_support_detail_label.height()
        >= eol_dlg.current_support_detail_label.heightForWidth(
            eol_dlg.current_support_detail_label.width()
        )
    )
    eol_dlg.next_button.click()
    assert eol_dlg.current_step() == 1
    assert eol_dlg.current_support_badge.isVisible() is True

    # Missing local SUPPORT_END updates cleanly once async discovery returns Bodhi EOL.
    unknown_os = CurrentFedoraRelease(distro_id="fedora", version_id="40")
    async_dlg = SystemReleaseUpgradeDialog(
        unknown_os,
        today_provider=lambda: date(2026, 11, 17),
    )
    qtbot.addWidget(async_dlg)
    assert async_dlg.current_support_badge.text() == "Checking…"
    async_dlg.set_discovery_result(
        FedoraReleaseDiscoveryResult(
            targets=(
                FedoraTargetRelease(
                    releasever="41",
                    label="Fedora Linux 41",
                    status="stable",
                    status_badge="Stable",
                    detail="Supported release.",
                ),
            ),
            source="online",
            notice="Loaded available Fedora releases from Bodhi metadata.",
            current_support_end="2025-05-13",
            current_release_archived=True,
        )
    )
    assert "2025-05-13" in async_dlg.current_support_date_label.text()
    assert async_dlg.current_support_badge.text() == "End of life reached"
    assert async_dlg.current_support_badge.property("supportTone") == "error"

    rawhide_dlg = SystemReleaseUpgradeDialog(
        CurrentFedoraRelease(distro_id="fedora", version_id="rawhide"),
        today_provider=lambda: date(2026, 11, 17),
    )
    qtbot.addWidget(rawhide_dlg)
    assert rawhide_dlg.current_support_date_label.text() == "No fixed end date"
    assert rawhide_dlg.current_support_badge.text() == "Rolling release"

    unknown_dlg = SystemReleaseUpgradeDialog(
        CurrentFedoraRelease(distro_id="fedora", version_id="42"),
        today_provider=lambda: date(2026, 11, 17),
    )
    qtbot.addWidget(unknown_dlg)
    assert unknown_dlg.current_support_date_label.text() == "Checking…"
    unknown_dlg.set_discovery_result(
        FedoraReleaseDiscoveryResult(targets=(), source="local")
    )
    assert unknown_dlg.current_support_date_label.text() == "Unavailable"
    assert unknown_dlg.current_support_badge.text() == "Unknown"


def test_system_upgrade_dialog_localizes_support_status_in_all_shipped_locales(
    qtbot, qapp
) -> None:
    from dendro.ui.styles import get_theme_stylesheet

    qapp.setStyleSheet(get_theme_stylesheet("dark"))
    eol_os = CurrentFedoraRelease(
        distro_id="fedora",
        version_id="41",
        pretty_name="Fedora Linux 41",
        support_end="2025-12-15",
        support_end_source="os-release",
    )
    for locale in ("de", "es", "fr", "hi", "pt_BR", "pt_PT", "ru"):
        core_i18n.set_active_locale(locale)
        dlg = SystemReleaseUpgradeDialog(
            eol_os,
            today_provider=lambda: date(2026, 11, 17),
        )
        qtbot.addWidget(dlg)
        dlg.resize(560, 520)
        dlg.show()
        for _ in range(4):
            qapp.processEvents()
            if (dlg_layout := dlg.layout()) is not None:
                dlg_layout.activate()
            if (card_layout := dlg.current_card.layout()) is not None:
                card_layout.activate()
        assert dlg.current_support_heading_label.text() != "OS support end date", locale
        assert "2025-12-15" in dlg.current_support_date_label.text()
        assert dlg.current_support_badge.text() != "End of life reached"
        assert dlg.current_support_date_label.wordWrap() is True
        assert dlg.current_support_badge.wordWrap() is True
        support_label = dlg.current_support_date_label
        assert support_label.height() >= support_label.heightForWidth(
            support_label.width()
        ), locale
        for support_widget in (support_label, dlg.current_support_badge):
            support_rect = support_widget.geometry()
            assert support_rect.left() >= 0, locale
            assert support_rect.right() < dlg.current_support_panel.width(), locale
            assert support_rect.bottom() < dlg.current_support_panel.height(), locale
        assert not support_label.geometry().intersects(
            dlg.current_support_badge.geometry()
        ), locale
        detail_label = dlg.current_support_detail_label
        required_height = detail_label.heightForWidth(detail_label.width())
        assert detail_label.height() >= required_height, (
            f"{locale}: detail label is {detail_label.height()}px high, "
            f"but needs {required_height}px at width {detail_label.width()}; "
            f"card={dlg.current_card.size()}, "
            f"card minimum={dlg.current_card.minimumSizeHint()}, "
            f"dialog={dlg.size()}"
        )
        dlg.close()


def test_bodhi_state_filtering_pagination_and_canonical_target_merging() -> None:
    assert "state=current" in BODHI_RELEASES_URL
    assert "state=frozen" in BODHI_RELEASES_URL
    assert "state=pending" in BODHI_RELEASES_URL
    assert "rows_per_page=100" in BODHI_RELEASES_URL

    current_44 = CurrentFedoraRelease(
        distro_id="fedora",
        version_id="44",
        pretty_name="Fedora Linux 44",
    )

    # Multi-page Bodhi pagination combines releases across pages and still keeps Rawhide.
    seen_urls: list[str] = []

    def _paginated_bodhi(url: str) -> Any:
        seen_urls.append(url)
        if "page=2" in url:
            return {
                "page": 2,
                "pages": 2,
                "releases": [
                    {
                        "id_prefix": "FEDORA",
                        "name": "F46",
                        "version": "46",
                        "state": "pending",
                    }
                ],
            }
        return {
            "page": 1,
            "pages": 2,
            "releases": [
                {
                    "id_prefix": "FEDORA",
                    "name": "ELN",
                    "version": "eln",
                    "state": "pending",
                    "long_name": "Fedora ELN",
                },
                {
                    "id_prefix": "FEDORA",
                    "name": "F44",
                    "version": "44",
                    "state": "current",
                    "eol": "2027-05-19",
                },
                {
                    "id_prefix": "FEDORA",
                    "name": "F45",
                    "version": "45",
                    "state": "current",
                    "eol": "2027-12-08",
                },
            ],
        }

    res_paged = discover_fedora_releases(current_44, json_fetcher=_paginated_bodhi)
    assert len(seen_urls) == 2
    assert any("page=2" in url for url in seen_urls)
    assert [t.releasever for t in res_paged.targets] == ["45", "46", "rawhide"]
    assert res_paged.targets[0].eol == "2027-12-08"
    assert res_paged.targets[1].status == "branched"
    assert res_paged.targets[2].status == "rawhide"

    # When Bodhi returns only N+1 (e.g., before F46 branches) and omits Rawhide,
    # both N+2 and Rawhide remain available while preserving N+1's online EOL metadata.
    res_single_online = discover_fedora_releases(
        current_44,
        json_fetcher=lambda _u: {
            "releases": [
                {
                    "id_prefix": "FEDORA",
                    "name": "F45",
                    "version": "45",
                    "state": "current",
                    "eol": "2027-12-08",
                }
            ]
        },
    )
    assert [t.releasever for t in res_single_online.targets] == ["45", "46", "rawhide"]
    assert res_single_online.targets[0].eol == "2027-12-08"

    # When Bodhi fails (e.g., Anubis 403) and releases.json only lists N+1,
    # N+2 and Rawhide are still retained alongside N+1.
    def _releases_json_only_n_plus_1(url: str) -> Any:
        if "bodhi" in url:
            raise URLError("HTTP 403")
        return [{"version": "45"}, {"version": "44"}]

    res_fallback_json = discover_fedora_releases(
        current_44, json_fetcher=_releases_json_only_n_plus_1
    )
    assert res_fallback_json.source == "online"
    assert [t.releasever for t in res_fallback_json.targets] == ["45", "46", "rawhide"]

    # On an older EOL host (Fedora 41), archived N+1 (42) is never injected ahead of
    # the oldest active stable online release (43), while Rawhide stays available.
    current_41 = CurrentFedoraRelease(distro_id="fedora", version_id="41")
    res_eol = discover_fedora_releases(
        current_41,
        json_fetcher=lambda _u: {
            "releases": [
                {"id_prefix": "FEDORA", "version": "43", "state": "current"},
                {"id_prefix": "FEDORA", "version": "44", "state": "current"},
                {"id_prefix": "FEDORA", "version": "45", "state": "current"},
                {"id_prefix": "FEDORA", "version": "46", "state": "pending"},
            ]
        },
    )
    assert [t.releasever for t in res_eol.targets] == [
        "43",
        "44",
        "45",
        "46",
        "rawhide",
    ]

    # On a Rawhide host, no synthetic targets are injected.
    current_rawhide = CurrentFedoraRelease(distro_id="fedora", version_id="rawhide")
    assert merge_canonical_upgrade_targets((), current_rawhide) == ()


def test_system_upgrade_dialog_refresh_keeps_targets_steady_and_preserves_selection(
    qtbot,
) -> None:
    current = CurrentFedoraRelease(
        distro_id="fedora",
        version_id="44",
        pretty_name="Fedora Linux 44",
    )
    dlg = SystemReleaseUpgradeDialog(current)
    qtbot.addWidget(dlg)

    def _listed_releasevers() -> list[str]:
        return [
            dlg.target_list.item(i).data(Qt.ItemDataRole.UserRole).releasever
            for i in range(dlg.target_list.count())
        ]

    # Initial loading view already presents N+1, N+2, and Rawhide.
    assert _listed_releasevers() == ["45", "46", "rawhide"]
    assert "Fedora Linux 45" in dlg.target_list.item(0).text()
    assert "N+1 / Next Release" in dlg.target_list.item(0).text()

    # Selecting N+2 during loading stays selected when partial online data arrives.
    dlg.target_list.setCurrentRow(1)
    assert dlg.target_input.text() == "46"

    partial_online = FedoraReleaseDiscoveryResult(
        targets=(
            FedoraTargetRelease(
                releasever="45",
                label="Fedora Linux 45",
                status="stable",
                status_badge="Stable",
                detail="Supported stable release.",
                eol="2027-12-08",
            ),
        ),
        source="online",
        notice="Loaded available Fedora releases from Bodhi metadata.",
    )
    dlg.set_discovery_result(partial_online)
    assert _listed_releasevers() == ["45", "46", "rawhide"]
    online_n_plus_one_text = dlg.target_list.item(0).text()
    assert "Fedora Linux 45" in online_n_plus_one_text
    assert "N+1 / Stable" in online_n_plus_one_text
    assert dlg.target_input.text() == "46"
    assert dlg.target_list.currentRow() == 1

    # Selecting Rawhide and clicking Refresh neither flashes the list nor snaps back to row 0.
    dlg.target_list.setCurrentRow(2)
    assert dlg.target_input.text() == "rawhide"
    online_item_snapshots = [
        dlg.target_list.item(i).text() for i in range(dlg.target_list.count())
    ]

    dlg.set_discovery_loading()
    assert _listed_releasevers() == ["45", "46", "rawhide"]
    assert [
        dlg.target_list.item(i).text() for i in range(dlg.target_list.count())
    ] == online_item_snapshots
    assert dlg.target_input.text() == "rawhide"
    assert dlg.target_list.currentRow() == 2

    dlg.set_discovery_result(partial_online)
    assert _listed_releasevers() == ["45", "46", "rawhide"]
    assert dlg.target_input.text() == "rawhide"
    assert dlg.target_list.currentRow() == 2


def test_transaction_plan_review_dialog_shows_release_upgrade_safeguards(qtbot) -> None:
    plan = TransactionPlan(
        token="demo",
        session_path="/org/dnf5/Session/5",
        request=TransactionRequest(
            system_upgrade_releasever="45",
            system_upgrade_mode="distrosync",
            allow_erasing=False,
        ),
        items=(
            TransactionItem(
                object_type="Package",
                action="Upgrade",
                reason="User",
                attributes={},
                package={
                    "name": "glibc",
                    "version": "2.42",
                    "release": "1.fc45",
                    "arch": "x86_64",
                },
            ),
        ),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    review = TransactionPlanReviewDialog(plan)
    qtbot.addWidget(review)

    labels = review.findChildren(QLabel)
    texts = [label.text().lower() for label in labels]
    assert any("safeguards" in t for t in texts)
    assert any("rebooting only starts" in t or "recovery" in t for t in texts)
    assert any("disk space" in t or "free space" in t for t in texts)


def test_system_upgrade_dialog_readiness_report_disables_resolve_on_blocker(
    qtbot,
) -> None:
    from dendro.core.release_upgrade_readiness import (
        ReadinessFinding,
        ReadinessSeverity,
        ReleaseUpgradeReadinessReport,
    )

    current = CurrentFedoraRelease(
        distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
    )
    dialog = SystemReleaseUpgradeDialog(current)
    qtbot.addWidget(dialog)
    dialog.set_discovery_result(
        FedoraReleaseDiscoveryResult(
            targets=(
                FedoraTargetRelease(
                    releasever="44",
                    label="Fedora Linux 44",
                    status="stable",
                    status_badge="Stable",
                    detail="Supported stable release.",
                ),
            ),
            source="online",
            notice="Loaded available Fedora releases from Bodhi metadata.",
        )
    )
    dialog.target_list.setCurrentRow(0)
    dialog._go_to_step(1)

    report = ReleaseUpgradeReadinessReport(
        target_releasever="44",
        findings=(
            ReadinessFinding(
                severity=ReadinessSeverity.BLOCKER,
                title="Not enough free space for the download",
                detail="Only 2 GiB available.",
                guidance="Free space.",
            ),
        ),
    )
    dialog.set_readiness_report(report)

    assert dialog.resolve_button.isEnabled() is False
    assert "blocker" in dialog.readiness_status_label.text().lower()
    assert dialog.readiness_details_label.isVisible() is True


def test_system_upgrade_dialog_readiness_warning_keeps_resolve_enabled(qtbot) -> None:
    from dendro.core.release_upgrade_readiness import (
        ReadinessFinding,
        ReadinessSeverity,
        ReleaseUpgradeReadinessReport,
    )

    current = CurrentFedoraRelease(
        distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
    )
    dialog = SystemReleaseUpgradeDialog(current)
    qtbot.addWidget(dialog)
    dialog.set_discovery_result(
        FedoraReleaseDiscoveryResult(
            targets=(
                FedoraTargetRelease(
                    releasever="44",
                    label="Fedora Linux 44",
                    status="stable",
                    status_badge="Stable",
                    detail="Supported stable release.",
                ),
            ),
            source="online",
            notice="Loaded available Fedora releases from Bodhi metadata.",
        )
    )
    dialog.target_list.setCurrentRow(0)
    dialog._go_to_step(1)

    report = ReleaseUpgradeReadinessReport(
        target_releasever="44",
        findings=(
            ReadinessFinding(
                severity=ReadinessSeverity.WARNING,
                title="Third-party repositories are enabled",
                detail="rpmfusion-free is enabled.",
                guidance="Review before upgrading.",
            ),
        ),
    )
    dialog.set_readiness_report(report)

    assert dialog.resolve_button.isEnabled() is True
    assert "warning" in dialog.readiness_status_label.text().lower()
