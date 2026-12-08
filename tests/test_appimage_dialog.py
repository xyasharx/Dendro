"""Qt UI tests for the isolated AppImage companion dialog and header integration."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from dendro.core.appimage_elf import parse_update_info
from dendro.core.appimage_inventory import (
    AppImageEntry,
    AppImageInventory,
    ExternalAppImageTools,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.ui.appimage_dialog import AppImageManagerDialog
from dendro.ui.header import HeaderBar
from dendro.ui.host_dialogs import HostModeBanner


def test_header_and_banner_expose_appimage_companion_safely(qtbot) -> None:
    header = HeaderBar()
    qtbot.addWidget(header)
    assert header.appimage_btn.text() == "AppImage"
    assert header.appimage_btn.isEnabled() is True

    clicked = {"count": 0}
    header.appimage_clicked.connect(
        lambda: clicked.__setitem__("count", clicked["count"] + 1)
    )
    header.appimage_btn.click()
    assert clicked["count"] == 1

    # Flatpak sandbox disables host AppImage management cleanly
    header.configure_host_environment(HostEnvironment.flatpak())
    assert header.appimage_btn.isEnabled() is False
    assert "Flatpak" in header.appimage_btn.toolTip()

    # Atomic host banner exposes Manage AppImages alongside Manage Flatpaks
    banner = HostModeBanner()
    qtbot.addWidget(banner)
    banner.configure(
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True)
    )
    assert banner.appimage_action_btn.isHidden() is False
    assert banner.flatpak_action_btn.isHidden() is False


def test_appimage_manager_dialog_populates_table_and_controls(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()
    QApplication.processEvents()

    spec = parse_update_info(
        "gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync"
    )
    entry = AppImageEntry(
        name="Dendro",
        file_path=str(tmp_path / "Dendro-2.25.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="2.25.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=52 * 1024 * 1024,
        executable=True,
        signed_elf=True,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=spec,
        raw_update_info=spec.raw_info if spec else "",
    )
    inventory = AppImageInventory(
        entries=(entry,),
        scan_dirs=(str(tmp_path),),
        tools=ExternalAppImageTools(),
    )

    dialog._on_inventory_loaded(dialog._request_serial, inventory)
    QApplication.processEvents()

    assert dialog.table.rowCount() == 1
    assert dialog.table.item(0, 0).text() == "Dendro"
    assert dialog.table.item(0, 1).text() == "2.25.0"
    assert dialog.table.item(0, 2).text() == "x86_64"
    assert "Type 2" in dialog.table.item(0, 3).text()
    assert dialog.check_updates_btn.isEnabled() is True

    dialog.table.selectRow(0)
    QApplication.processEvents()
    assert dialog.remove_btn.isEnabled() is True
    assert dialog.toggle_exec_btn.isEnabled() is True
    assert dialog.desktop_btn.isEnabled() is True
    assert dialog.inspect_btn.isEnabled() is True
    dialog.close()
