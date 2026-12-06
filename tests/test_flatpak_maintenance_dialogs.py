"""UI tests for Feature 7 Flatpak Masks, History, Repair, and masked-row rendering."""

from __future__ import annotations

from PyQt6.QtCore import QThreadPool

from dendro.core.flatpak_advanced import (
    FlatpakHistoryEntry,
    FlatpakMaskEntry,
    FlatpakRepairReport,
)
from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventory
from dendro.ui.flatpak_dialog import FlatpakInventoryDialog
from dendro.ui.flatpak_maintenance_dialogs import (
    FlatpakHistoryDialog,
    FlatpakMasksDialog,
    FlatpakRepairDialog,
)


def _sample_entry(
    app_id: str = "org.mozilla.firefox", installation: str = "user"
) -> FlatpakEntry:
    return FlatpakEntry(
        kind="app",
        name="Firefox",
        application_id=app_id,
        version="135.0",
        branch="stable",
        arch="x86_64",
        origin="flathub",
        installation=installation,
        ref=f"app/{app_id}/x86_64/stable",
        installed_size_text="300.0 MB",
        installed_size_bytes=300_000_000,
        runtime="org.freedesktop.Platform/x86_64/24.08",
    )


def test_flatpak_inventory_dialog_keeps_3_tabs_and_marks_masked_entries(qtbot) -> None:
    dlg = FlatpakInventoryDialog()
    qtbot.addWidget(dlg)

    assert dlg.tab_widget.count() == 3
    assert dlg.table.columnCount() == 9

    entry = _sample_entry()
    serial = dlg.begin_loading()
    dlg.show_inventory_if_current(serial, FlatpakInventory(entries=(entry,)))
    dlg._on_masks_loaded(
        dlg._mask_serial,
        (FlatpakMaskEntry(pattern="org.mozilla.firefox", scope="user"),),
    )

    name_item = dlg.table.item(0, 0)
    assert name_item is not None
    assert "masked" in name_item.toolTip().lower()
    assert not name_item.icon().isNull()


def test_flatpak_masks_dialog_populates_and_rejects_bad_pattern(qtbot) -> None:
    dlg = FlatpakMasksDialog(
        thread_pool=QThreadPool(),
        prefill_pattern="org.mozilla.firefox",
        prefill_scope="user",
    )
    qtbot.addWidget(dlg)

    assert dlg.pattern_input.text() == "org.mozilla.firefox"
    dlg.set_masks(
        (
            FlatpakMaskEntry("org.mozilla.firefox", "user"),
            FlatpakMaskEntry("org.gnome.Platform//47", "system"),
        )
    )
    assert dlg.table.rowCount() == 2
    dlg.table.selectRow(0)
    assert dlg.selected_mask() == FlatpakMaskEntry("org.mozilla.firefox", "user")
    assert dlg.remove_mask_btn.isEnabled()

    dlg.pattern_input.setText("--bad-option")
    dlg._on_add_mask_clicked()
    assert dlg.status_label.text() != ""


def test_flatpak_history_dialog_filters_and_populates_commit_details(qtbot) -> None:
    dlg = FlatpakHistoryDialog(thread_pool=QThreadPool())
    qtbot.addWidget(dlg)

    entries = (
        FlatpakHistoryEntry(
            time="2026-12-02 10:00:00 +0000",
            change="install",
            ref="app/org.gnome.Calculator/x86_64/stable",
            application="org.gnome.Calculator",
            arch="x86_64",
            branch="stable",
            installation="user",
            remote="flathub",
            old_commit="",
            commit="11112222333344445555",
            user="alice",
            tool="flatpak",
        ),
        FlatpakHistoryEntry(
            time="2026-12-01 09:00:00 +0000",
            change="update",
            ref="runtime/org.gnome.Platform/x86_64/47",
            application="org.gnome.Platform",
            arch="x86_64",
            branch="47",
            installation="system",
            remote="fedora",
            old_commit="aaaa1111bbbb2222",
            commit="cccc3333dddd4444",
            user="root",
            tool="dendro",
        ),
    )
    dlg.set_entries(entries)
    assert dlg.table.rowCount() == 2

    dlg.scope_combo.setCurrentIndex(dlg.scope_combo.findData("system"))
    assert dlg.table.rowCount() == 1
    dlg.table.selectRow(0)
    assert "cccc3333dddd4444" in dlg.detail_view.toPlainText()
    assert dlg.copy_commit_btn.isEnabled()


def test_flatpak_repair_dialog_enforces_system_dry_run_and_shows_manual_command(
    qtbot,
) -> None:
    dlg = FlatpakRepairDialog(thread_pool=QThreadPool())
    qtbot.addWidget(dlg)

    assert dlg.repair_user_btn.isEnabled()
    assert not dlg.terminal_frame.isVisible()

    dlg.scope_combo.setCurrentIndex(dlg.scope_combo.findData("system"))
    assert not dlg.repair_user_btn.isEnabled()
    assert not dlg.terminal_frame.isHidden()
    assert dlg.terminal_label.text() == "sudo flatpak repair --system"

    dlg.reinstall_all_chk.setChecked(True)
    assert dlg.terminal_label.text() == "sudo flatpak repair --system --reinstall-all"

    dlg._serial = 1
    dlg._on_repair_finished(
        1,
        FlatpakRepairReport(
            scope="system",
            dry_run=True,
            reinstall_all=True,
            command=("/usr/bin/flatpak", "repair", "--system", "--dry-run"),
            exit_code=0,
            lines=("Checking remotes...",),
            issues_found=0,
            manual_command="sudo flatpak repair --system --reinstall-all",
        ),
    )
    assert "Checking remotes" in dlg.output_view.toPlainText()
    assert not isinstance(dlg.property("_unused"), FlatpakInventory)
