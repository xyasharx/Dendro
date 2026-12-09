"""Qt UI tests for granular cache actions, transaction comments, and kernel cleanup."""

from __future__ import annotations

from types import SimpleNamespace

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QMessageBox

from dendro.core.dnf5daemon import (
    InstalledKernelsInventory,
    TransactionItem,
    TransactionPlan,
    TransactionRequest,
    build_installed_kernels_inventory,
)
from dendro.ui.header import HeaderBar
from dendro.ui.kernel_cleanup_dialog import KernelCleanupDialog
from dendro.ui.main_window_dialogs import MainWindowDialogsMixin
from dendro.ui.main_window_transactions import MainWindowTransactionsMixin
from dendro.ui.repo_dialog import RepoManagerDialog
from dendro.ui.transaction_plan_dialog import TransactionPlanReviewDialog


def _sample_plan() -> TransactionPlan:
    return TransactionPlan(
        token="ui-plan-1",
        session_path="/org/rpm/dnf/v0/session/ui1",
        request=TransactionRequest.from_values(installs=["ripgrep"]),
        items=(
            TransactionItem(
                object_type="Package",
                action="Install",
                reason="User",
                attributes={},
                package={
                    "name": "ripgrep",
                    "epoch": "0",
                    "version": "14.1.1",
                    "release": "1.fc44",
                    "arch": "x86_64",
                    "install_size": 4_200_000,
                    "download_size": 1_800_000,
                },
            ),
        ),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )


def _sample_kernel_inventory() -> InstalledKernelsInventory:
    return build_installed_kernels_inventory(
        [
            {
                "name": "kernel",
                "epoch": "0",
                "version": "6.14.2",
                "release": "300.fc44",
                "arch": "x86_64",
                "install_size": 0,
                "install_time": 1_750_000_200,
                "provides": ["installonlypkg(kernel)"],
            },
            {
                "name": "kernel-core",
                "epoch": "0",
                "version": "6.14.2",
                "release": "300.fc44",
                "arch": "x86_64",
                "install_size": 72_000_000,
                "install_time": 1_750_000_200,
                "provides": [
                    "installonlypkg(kernel)",
                    "kernel-uname-r = 6.14.2-300.fc44.x86_64",
                ],
            },
            {
                "name": "kernel-core",
                "epoch": "0",
                "version": "6.13.9",
                "release": "200.fc44",
                "arch": "x86_64",
                "install_size": 71_000_000,
                "install_time": 1_748_000_100,
                "provides": [
                    "installonlypkg(kernel)",
                    "kernel-uname-r = 6.13.9-200.fc44.x86_64",
                ],
            },
            {
                "name": "kernel-core",
                "epoch": "0",
                "version": "6.12.4",
                "release": "200.fc44",
                "arch": "x86_64",
                "install_size": 70_000_000,
                "install_time": 1_745_000_000,
                "provides": [
                    "installonlypkg(kernel)",
                    "kernel-uname-r = 6.12.4-200.fc44.x86_64",
                ],
            },
        ],
        running_release="6.13.9-200.fc44.x86_64",
    )


def test_repo_dialog_exposes_granular_cache_menu_actions(qtbot, monkeypatch) -> None:
    dialog = RepoManagerDialog()
    qtbot.addWidget(dialog)

    emitted: list[str] = []
    dialog.clean_cache_requested.connect(emitted.append)

    assert dialog.btn_clean_cache.menu() is dialog.clean_cache_menu
    assert [
        action.text()
        for action in dialog.clean_cache_menu.actions()
        if not action.isSeparator()
    ] == [
        "Refresh Metadata",
        "Clean Downloaded Packages",
        "Clean All Caches",
    ]

    # Expire-cache runs directly without confirmation prompt.
    dialog.action_refresh_metadata.trigger()
    assert emitted == ["expire-cache"]

    # Destructive cleans confirm first.
    monkeypatch.setattr(
        QMessageBox, "question", lambda *_args, **_kwargs: QMessageBox.StandardButton.No
    )
    dialog.action_clean_packages.trigger()
    assert emitted == ["expire-cache"]

    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes,
    )
    dialog.action_clean_packages.trigger()
    dialog.action_clean_all.trigger()
    assert emitted == ["expire-cache", "packages", "all"]


def test_transaction_plan_dialog_comment_roundtrips_to_controller(
    qtbot, monkeypatch
) -> None:
    plan = _sample_plan()
    dialog = TransactionPlanReviewDialog(plan)
    qtbot.addWidget(dialog)

    assert dialog.transaction_comment() == ""
    dialog.comment_input.setText("  Before updating Wayland  ")
    assert dialog.transaction_comment() == "Before updating Wayland"

    executed: list[str] = []
    staged: list[tuple[bool, str, str]] = []

    class _FakeDialog:
        def __init__(self, *, plan, parent=None) -> None:
            self.plan = plan
            self.staged = False
            self.comment = "Security note"

        def exec(self) -> int:
            return int(TransactionPlanReviewDialog.DialogCode.Accepted)

        def stage_for_next_boot(self) -> bool:
            return self.staged

        def stage_download_only(self) -> bool:
            return False

        def stage_finish_action(self) -> str:
            return "reboot"

        def transaction_comment(self) -> str:
            return self.comment

        def deleteLater(self) -> None:
            pass

    monkeypatch.setattr(
        "dendro.ui.main_window_transactions.TransactionPlanReviewDialog", _FakeDialog
    )

    fake_win = SimpleNamespace(
        _pending_transaction_kind="",
        _last_transaction_upgrades=[],
        _last_transaction_removals=[],
        _last_transaction_plan_items=(),
        transaction_drawer=SimpleNamespace(
            set_transaction_preview=lambda *_args: None,
            start_execution_mode=lambda: None,
        ),
        status_bar=SimpleNamespace(showMessage=lambda *_args: None),
        transaction_controller=SimpleNamespace(
            execute_ready_plan=lambda *, comment="": executed.append(comment),
            stage_ready_plan=lambda *, download_only=False, finish_action="reboot", comment="": (
                staged.append((download_only, finish_action, comment))
            ),
            discard_ready_plan=lambda: None,
        ),
        _show_transaction_error=lambda *_args: None,
    )

    MainWindowTransactionsMixin._on_dnf_plan_ready(fake_win, plan)
    assert executed == ["Security note"]

    class _StagedDialog(_FakeDialog):
        def stage_for_next_boot(self) -> bool:
            return True

    monkeypatch.setattr(
        "dendro.ui.main_window_transactions.TransactionPlanReviewDialog", _StagedDialog
    )
    MainWindowTransactionsMixin._on_dnf_plan_ready(fake_win, plan)
    assert staged == [(False, "reboot", "Security note")]


def test_kernel_cleanup_dialog_protects_running_kernel_and_emits_selected_nevras(
    qtbot,
) -> None:
    dialog = KernelCleanupDialog()
    qtbot.addWidget(dialog)
    inv = _sample_kernel_inventory()
    dialog.set_inventory(inv)

    assert "6.13.9-200.fc44.x86_64" in dialog.running_kernel_label.text()
    assert dialog.table.rowCount() == 3

    # Row 0: 6.14.2 (Latest Installed)
    # Row 1: 6.13.9 (Running - Protected, non-checkable!)
    # Row 2: 6.12.4 (Older Release)
    running_item = dialog.table.item(1, 0)
    assert running_item is not None
    assert not bool(running_item.flags() & Qt.ItemFlag.ItemIsUserCheckable)
    assert running_item.data(Qt.ItemDataRole.CheckStateRole) is None
    assert dialog.table.item(1, 2).text() == "Running (Protected)"
    assert dialog.table.item(0, 2).text() == "Latest Installed"
    assert dialog.table.item(2, 2).text() == "Older Release"

    # Quick-select older kernels (default keep_latest=2) checks only 6.12.4.
    dialog.btn_select_older.click()
    assert dialog.selected_nevras() == ("kernel-core-6.12.4-200.fc44.x86_64",)
    assert dialog.btn_remove.isEnabled() is True

    # Retranslate preserves selection.
    dialog.retranslate()
    assert dialog.selected_nevras() == ("kernel-core-6.12.4-200.fc44.x86_64",)

    emitted: list[tuple[str, ...]] = []
    dialog.remove_kernels_requested.connect(lambda specs: emitted.append(tuple(specs)))
    dialog.btn_remove.click()
    assert emitted == [("kernel-core-6.12.4-200.fc44.x86_64",)]


def test_kernel_cleanup_checkbox_visible_on_alternating_dark_and_light_rows(
    qtbot, qapp, monkeypatch
) -> None:
    from PyQt6.QtGui import QColor

    from dendro.ui.styles import get_theme_stylesheet
    from dendro.ui.theme_palettes import THEMES_CONFIG

    # 3 releases where Row 0 is running, Row 1 (odd alternating row) & Row 2 are older!
    inv = build_installed_kernels_inventory(
        [
            {
                "name": "kernel-core",
                "epoch": "0",
                "version": "7.3.6",
                "release": "300.fc45",
                "arch": "x86_64",
                "install_size": 72_000_000,
                "install_time": 1_750_000_300,
                "provides": [
                    "installonlypkg(kernel)",
                    "kernel-uname-r = 7.3.6-300.fc45.x86_64",
                ],
            },
            {
                "name": "kernel-core",
                "epoch": "0",
                "version": "7.3.4",
                "release": "300.fc45",
                "arch": "x86_64",
                "install_size": 71_000_000,
                "install_time": 1_749_000_200,
                "provides": [
                    "installonlypkg(kernel)",
                    "kernel-uname-r = 7.3.4-300.fc45.x86_64",
                ],
            },
            {
                "name": "kernel-core",
                "epoch": "0",
                "version": "7.3.3",
                "release": "300.fc45",
                "arch": "x86_64",
                "install_size": 70_000_000,
                "install_time": 1_748_000_100,
                "provides": [
                    "installonlypkg(kernel)",
                    "kernel-uname-r = 7.3.3-300.fc45.x86_64",
                ],
            },
        ],
        running_release="7.3.6-300.fc45.x86_64",
    )

    for theme in ("dark", "light"):
        monkeypatch.setattr(
            "dendro.ui.kernel_cleanup_dialog.get_app_settings",
            lambda _theme=theme: SimpleNamespace(
                value=lambda _k, default=None, **_kw: _theme
            ),
        )
        qapp.setStyleSheet(get_theme_stylesheet(theme))
        dialog = KernelCleanupDialog()
        qtbot.addWidget(dialog)
        dialog.set_inventory(inv)
        dialog.resize(760, 420)
        dialog.show()
        for _ in range(4):
            qapp.processEvents()

        viewport = dialog.table.viewport()
        assert viewport is not None
        image = viewport.grab().toImage()

        # Row 1 is the odd alternating row (bg_surface) and MUST have a visible unchecked checkbox!
        rect1 = dialog.table.visualRect(dialog.table.model().index(1, 0))
        row_bg = QColor(THEMES_CONFIG[theme]["bg_surface"])
        best_delta = 0
        for y in range(rect1.top() + 2, rect1.bottom() - 1):
            for x in range(rect1.left() + 2, rect1.right() - 1):
                px = image.pixelColor(x, y)
                delta = max(
                    abs(px.red() - row_bg.red()),
                    abs(px.green() - row_bg.green()),
                    abs(px.blue() - row_bg.blue()),
                )
                best_delta = max(best_delta, delta)
        assert best_delta >= 40, (
            f"Unchecked checkbox on odd row in {theme} theme is invisible (delta={best_delta})"
        )

        # Clicking column 0 on Row 1 toggles it to Checked, and clicking again unchecks it.
        qtbot.mouseClick(viewport, Qt.MouseButton.LeftButton, pos=rect1.center())
        assert dialog.table.item(1, 0).checkState() == Qt.CheckState.Checked
        qtbot.mouseClick(viewport, Qt.MouseButton.LeftButton, pos=rect1.center())
        assert dialog.table.item(1, 0).checkState() == Qt.CheckState.Unchecked

        # Clicking "Select Older Kernels" (keep=1) checks Row 2 AND renders the accent fill.
        dialog.keep_spinbox.setValue(1)
        dialog.btn_select_older.click()
        assert dialog.table.item(2, 0).checkState() == Qt.CheckState.Checked
        for _ in range(4):
            qapp.processEvents()
        checked_img = viewport.grab().toImage()
        rect2 = dialog.table.visualRect(dialog.table.model().index(2, 0))
        accent = QColor(THEMES_CONFIG[theme]["accent"])
        accent_pixels = 0
        for y in range(rect2.top() + 2, rect2.bottom() - 1):
            for x in range(rect2.left() + 2, rect2.right() - 1):
                px = checked_img.pixelColor(x, y)
                if (
                    abs(px.red() - accent.red()) <= 18
                    and abs(px.green() - accent.green()) <= 18
                    and abs(px.blue() - accent.blue()) <= 18
                ):
                    accent_pixels += 1
        assert accent_pixels >= 20, (
            f"Checked checkbox after Select Older Kernels did not render accent fill in {theme} theme"
        )
        dialog.close()


def test_kernel_cleanup_dialog_read_only_and_header_button(qtbot) -> None:
    dialog = KernelCleanupDialog()
    qtbot.addWidget(dialog)
    dialog.set_read_only_mode(True, note="Disabled on Fedora Atomic.")
    dialog.set_inventory(_sample_kernel_inventory())

    assert dialog.warning_label.isHidden() is False
    assert "Disabled on Fedora Atomic." in dialog.warning_label.text()
    assert dialog.btn_remove.isEnabled() is False
    assert dialog.btn_select_older.isEnabled() is False

    header = HeaderBar()
    qtbot.addWidget(header)
    clicked: list[bool] = []
    header.kernels_clicked.connect(lambda: clicked.append(True))
    assert header.kernels_action in header.system_menu.actions()
    assert header.kernels_action.text() == "Installed Kernels…"
    header.kernels_action.trigger()
    assert clicked == [True]


def test_main_window_clean_cache_and_kernel_removal_wiring() -> None:
    calls: list[tuple[str, object]] = []

    class _FakeRepoDialog:
        def start_operation(
            self, status: str, *, cancellable: bool, cancel_tooltip: str = ""
        ) -> None:
            calls.append(("start_op", (status, cancellable)))

        def finish_operation(self, *_args, **_kwargs) -> None:
            pass

    win = SimpleNamespace(
        _active_repo_dialog=_FakeRepoDialog(),
        _repo_dialog_op_kind="",
        transaction_drawer=SimpleNamespace(
            start_execution_mode=lambda: None,
            finish_execution_mode=lambda _ok: None,
        ),
        transaction_controller=SimpleNamespace(
            clean_cache=lambda mode="all": calls.append(("clean_cache", mode))
        ),
        _open_transaction_drawer=lambda: None,
        _show_transaction_error=lambda *_args: None,
        _begin_transaction_resolution=lambda req, kind: calls.append(
            ("resolve", (req, kind))
        ),
    )

    MainWindowDialogsMixin._on_clean_cache_requested(win, "expire-cache")
    MainWindowDialogsMixin._on_clean_cache_requested(win, "packages")
    MainWindowDialogsMixin._on_remove_kernels_requested(
        win, ("kernel-core-6.12.4-200.fc44.x86_64",)
    )

    assert calls[0] == (
        "start_op",
        ("Refreshing DNF repository metadata through DNF5…", False),
    )
    assert calls[1] == ("clean_cache", "expire-cache")
    assert calls[2] == (
        "start_op",
        ("Cleaning downloaded DNF packages through DNF5…", False),
    )
    assert calls[3] == ("clean_cache", "packages")
    assert calls[4][0] == "resolve"
    req, kind = calls[4][1]  # type: ignore[misc]
    assert kind == "kernel_cleanup"
    assert req.removals == ("kernel-core-6.12.4-200.fc44.x86_64",)
