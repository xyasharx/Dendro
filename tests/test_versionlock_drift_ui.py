"""Qt UI tests for VersionlockDialog, ConfigDriftDialog, inspector & settings."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from PyQt6.QtWidgets import QMessageBox

from dendro.core.config_drift import (
    ConfigDriftItem,
    ConfigDriftKind,
    ConfigDriftScanReport,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.versionlock import parse_versionlock_toml
from dendro.ui.config_drift_dialog import ConfigDriftDialog
from dendro.ui.inspector_panel import PackageInspectorPanel
from dendro.ui.settings_dialog import DendroSettingsDialog
from dendro.ui.versionlock_dialog import VersionlockDialog


def test_versionlock_dialog_renders_rules_and_gates_read_only_hosts(qtbot) -> None:
    snap = parse_versionlock_toml(
        'version = "1.0"\n'
        '[[packages]]\nname = "bash"\ncomment = "Pin shell"\n'
        '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "0:5.2.15-5.fc44"\n'
    )
    dlg = VersionlockDialog(
        host_environment=HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE,
            ostree_booted=True,
            usr_read_only=True,
        ),
        helper_installed=False,
    )
    qtbot.addWidget(dlg)
    dlg.set_snapshot(snap)
    assert dlg.table.rowCount() == 1
    assert dlg.table.item(0, 0).text() == "bash"
    assert not dlg.btn_add_lock.isEnabled()
    assert not dlg.btn_delete_rule.isEnabled()
    assert dlg.btn_filter_locked.isEnabled()

    dlg_rw = VersionlockDialog(
        host_environment=HostEnvironment.traditional(),
        helper_installed=True,
    )
    qtbot.addWidget(dlg_rw)
    dlg_rw.set_snapshot(snap)
    dlg_rw.prefill_package("bash", "0:5.2.15-5.fc44", "x86_64")
    assert dlg_rw.btn_add_lock.isEnabled()
    assert dlg_rw.btn_exclude_ver.isEnabled()
    dlg_rw.table.selectRow(0)
    assert dlg_rw.btn_delete_rule.isEnabled()
    assert dlg_rw.btn_clear_all.isEnabled()


def test_versionlock_dialog_clear_requires_confirmation(qtbot, monkeypatch) -> None:
    snap = parse_versionlock_toml(
        'version = "1.0"\n[[packages]]\nname = "bash"\n'
        '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "0:5.2.15-5.fc44"\n'
    )
    dlg = VersionlockDialog(
        host_environment=HostEnvironment.traditional(),
        helper_installed=True,
    )
    qtbot.addWidget(dlg)
    dlg.set_snapshot(snap)

    cleared: list[bool] = []
    dlg.clear_all_requested.connect(lambda: cleared.append(True))
    monkeypatch.setattr(
        QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Cancel
    )
    dlg.btn_clear_all.click()
    assert cleared == []

    monkeypatch.setattr(
        QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes
    )
    dlg.btn_clear_all.click()
    assert cleared == [True]


def test_config_drift_dialog_displays_diff_and_unreadable_entries(
    qtbot, tmp_path: Path, monkeypatch
) -> None:
    active = tmp_path / "sshd_config"
    active.write_text("PermitRootLogin no\n", encoding="utf-8")
    rpmnew = tmp_path / "sshd_config.rpmnew"
    rpmnew.write_text("PermitRootLogin prohibit-password\n", encoding="utf-8")
    secret = tmp_path / "shadow"
    secret.write_text("root:*:19000:0:99999:7:::\n", encoding="utf-8")
    secret_rpmnew = tmp_path / "shadow.rpmnew"
    secret_rpmnew.write_text("root:!:19000:0:99999:7:::\n", encoding="utf-8")

    real_os_open = os.open

    def _deny_secret(path: Any, *args: Any, **kwargs: Any) -> int:
        if str(path) in {str(secret), str(secret_rpmnew)}:
            raise PermissionError(13, "Permission denied")
        return real_os_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", _deny_secret)

    report = ConfigDriftScanReport(
        scanned_packages=2,
        scanned_config_files=2,
        rpmnew_count=1,
        rpmsave_count=0,
        unreadable_count=1,
        items=(
            ConfigDriftItem(
                package_name="openssh-server",
                package_nevra="openssh-server-9.9-1.fc44.x86_64",
                config_path=str(active),
                sibling_path=str(rpmnew),
                kind=ConfigDriftKind.RPMNEW,
                is_noreplace=True,
            ),
            ConfigDriftItem(
                package_name="shadow-utils",
                package_nevra="shadow-utils-4.16-1.fc44.x86_64",
                config_path=str(secret),
                sibling_path=str(secret_rpmnew),
                kind=ConfigDriftKind.UNREADABLE,
                is_unreadable=True,
                unreadable_reason="Permission denied",
            ),
        ),
    )

    dlg = ConfigDriftDialog()
    qtbot.addWidget(dlg)
    dlg.set_report(report)
    assert dlg.table.rowCount() == 2
    assert "+PermitRootLogin prohibit-password" in dlg.diff_viewer.toPlainText()

    dlg.table.selectRow(1)
    assert "UNREADABLE" in dlg.diff_meta_label.text().upper()


def test_inspector_versionlock_card_and_settings_buttons(qtbot) -> None:
    panel = PackageInspectorPanel()
    qtbot.addWidget(panel)
    snap = parse_versionlock_toml(
        'version = "1.0"\n[[packages]]\nname = "bash"\ncomment = "Hold bash"\n'
        '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "0:5.2.15-5.fc44"\n'
    )
    pkg = PackageInfo(
        name="bash",
        version="5.2.15",
        arch="x86_64",
        summary="The GNU Bourne Again shell",
        state=PackageState.INSTALLED,
        epoch="0",
        release="5.fc44",
        is_versionlocked=True,
    )
    panel.set_versionlock_snapshot(snap, helper_installed=True)
    panel.set_package_info(pkg)
    assert "Hold bash" in panel.versionlock_rules_label.text()
    assert not panel.btn_unlock_version.isHidden()
    assert panel.btn_config_drift.isEnabled()

    settings_dlg = DendroSettingsDialog(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(settings_dlg)
    assert settings_dlg.btn_manage_versionlocks is not None
    assert settings_dlg.btn_scan_config_drift is not None
