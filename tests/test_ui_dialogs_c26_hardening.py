"""Hardening regression tests for Component 26 dialog modules.

Covers:
- ``dendro.ui.groups_dialog``
- ``dendro.ui.history_dialog``
- ``dendro.ui.kernel_cleanup_dialog``
- ``dendro.ui.repo_dialog``
- ``dendro.ui.transaction_plan_dialog``
"""

from __future__ import annotations

import ast
import math
import os
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C26_MODULES = (
    "groups_dialog",
    "history_dialog",
    "kernel_cleanup_dialog",
    "repo_dialog",
    "transaction_plan_dialog",
)


def _read_module_ast(module_name: str) -> tuple[str, ast.Module]:
    path = _REPO_ROOT / "dendro" / "ui" / f"{module_name}.py"
    source = path.read_text(encoding="utf-8")
    return source, ast.parse(source, filename=str(path))


def _find_func(
    tree: ast.Module, func_name: str, *, cls_name: str | None = None
) -> ast.FunctionDef:
    nodes: list[ast.stmt] = list(tree.body)
    if cls_name is not None:
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                nodes = list(node.body)
                break
        else:
            raise AssertionError(f"Class {cls_name!r} not found")
    for node in nodes:
        if isinstance(node, ast.FunctionDef) and node.name == func_name:
            return node
    raise AssertionError(f"Function {func_name!r} (class={cls_name!r}) not found")


def _extract_dunder_all(tree: ast.Module) -> list[str]:
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
            and isinstance(node.value, (ast.Tuple, ast.List))
        ):
            return [
                elt.value
                for elt in node.value.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
    return []


# ---------------------------------------------------------------------------
# Static / AST checks (execute even on hosts without QtGui system libraries)
# ---------------------------------------------------------------------------


def test_c26_exports_no_redundant_row_fitter_no_raw_theme_or_state_changed() -> None:
    expected = {
        "groups_dialog": {"COLUMN_HEADERS", "CompsGroupsDialog"},
        "history_dialog": {
            "COLUMN_HEADERS",
            "DIFF_COLUMN_HEADERS",
            "RECENT_COLUMN_HEADERS",
            "DnfHistoryDialog",
        },
        "kernel_cleanup_dialog": {"COLUMN_HEADERS", "KernelCleanupDialog"},
        "repo_dialog": {"COLUMN_HEADERS", "RepoManagerDialog"},
        "transaction_plan_dialog": {"TransactionPlanReviewDialog"},
    }
    for module_name, required in expected.items():
        source, tree = _read_module_ast(module_name)
        exported = set(_extract_dunder_all(tree))
        assert required.issubset(exported), (
            f"{module_name}.__all__ missing {required - exported}"
        )
        assert "_row_fitter)" not in source or "installEventFilter(self._" not in source
        assert "stateChanged" not in source
        assert "self.resize(" not in source
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), (
                f"{module_name} contains runtime assert statement"
            )
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "value"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "theme"
            ):
                raise AssertionError(
                    f"{module_name} reads 'theme' via raw QSettings.value(); "
                    "use _read_theme_setting"
                )


def test_c26_change_events_guard_none_and_handle_language_change() -> None:
    targets = (
        ("transaction_plan_dialog", "TransactionPlanReviewDialog", False),
        ("kernel_cleanup_dialog", "KernelCleanupDialog", True),
        ("repo_dialog", "RepoManagerDialog", True),
        ("groups_dialog", "CompsGroupsDialog", True),
        ("history_dialog", "DnfHistoryDialog", True),
    )
    for module_name, cls_name, expects_lang in targets:
        source, tree = _read_module_ast(module_name)
        fn = _find_func(tree, "changeEvent", cls_name=cls_name)
        stmts = fn.body
        if (
            stmts
            and isinstance(stmts[0], ast.Expr)
            and isinstance(stmts[0].value, ast.Constant)
            and isinstance(stmts[0].value.value, str)
        ):
            stmts = stmts[1:]
        assert stmts, f"{cls_name}.changeEvent is empty"
        first = stmts[0]
        assert isinstance(first, ast.If), (
            f"{cls_name}.changeEvent must guard event is None first"
        )
        assert isinstance(first.test, ast.Compare)
        assert any(isinstance(op, ast.Is) for op in first.test.ops)
        assert len(first.body) == 1 and isinstance(first.body[0], ast.Return)
        segment = ast.get_source_segment(source, fn) or ""
        assert "apply_labelled_fonts(self)" in segment
        if expects_lang:
            assert "QEvent.Type.LanguageChange" in segment
            assert "self.retranslate()" in segment


def test_c26_minimum_size_clamped_after_fit_geometry() -> None:
    targets = (
        ("transaction_plan_dialog", "TransactionPlanReviewDialog"),
        ("kernel_cleanup_dialog", "KernelCleanupDialog"),
        ("repo_dialog", "RepoManagerDialog"),
        ("groups_dialog", "CompsGroupsDialog"),
        ("history_dialog", "DnfHistoryDialog"),
    )
    for module_name, cls_name in targets:
        source, tree = _read_module_ast(module_name)
        fn = _find_func(tree, "__init__", cls_name=cls_name)
        assert fn.returns is not None, f"{cls_name}.__init__ lacks return annotation"
        segment = ast.get_source_segment(source, fn) or ""
        fit_pos = segment.find("fit_size_to_available_geometry(")
        min_pos = segment.find("self.setMinimumSize(min(")
        assert fit_pos != -1 and min_pos != -1 and fit_pos < min_pos, (
            f"{cls_name}.__init__ must clamp setMinimumSize after "
            "fit_size_to_available_geometry"
        )


def test_c26_tables_and_trees_guard_sorting_in_try_finally() -> None:
    targets = (
        ("kernel_cleanup_dialog", "KernelCleanupDialog", "_populate_table"),
        ("repo_dialog", "RepoManagerDialog", "_populate_table"),
        ("groups_dialog", "CompsGroupsDialog", "_populate_packages_table"),
        ("history_dialog", "DnfHistoryDialog", "_populate_table"),
        ("history_dialog", "DnfHistoryDialog", "_populate_recent_table"),
        ("history_dialog", "DnfHistoryDialog", "_populate_diff_tree"),
    )
    for module_name, cls_name, method in targets:
        source, tree = _read_module_ast(module_name)
        fn = _find_func(tree, method, cls_name=cls_name)
        segment = ast.get_source_segment(source, fn) or ""
        assert "setSortingEnabled(False)" in segment
        assert "setSortingEnabled(sorting_enabled)" in segment
        assert any(
            isinstance(node, ast.Try) and bool(node.finalbody) for node in ast.walk(fn)
        ), f"{cls_name}.{method} must restore sorting inside try/finally"


def test_c26_transaction_plan_hardening_contracts() -> None:
    source, tree = _read_module_ast("transaction_plan_dialog")
    init_src = (
        ast.get_source_segment(
            source, _find_func(tree, "__init__", cls_name="TransactionPlanReviewDialog")
        )
        or ""
    )
    assert "self.setModal(True)" in init_src
    assert "setOpenExternalLinks(False)" in source
    assert "self.execute_button.setDefault(False)" in source
    assert "html.escape(" in source
    for legacy_hex in ("#b42318", "#b54708", "#175cd3", "#027a48", "#475467"):
        assert legacy_hex not in source
    readiness_fn = _find_func(
        tree, "_build_plan_readiness_report", cls_name="TransactionPlanReviewDialog"
    )
    assert not any(
        isinstance(node, ast.ImportFrom) for node in ast.walk(readiness_fn)
    ), "assess_release_upgrade_plan_readiness should be imported at module top level"


def test_c26_cross_dialog_contracts_preserved() -> None:
    hist_src, _ = _read_module_ast("history_dialog")
    assert "QApplication.clipboard()" in hist_src
    assert "diff_tree.itemDoubleClicked" not in hist_src

    groups_src, groups_tree = _read_module_ast("groups_dialog")
    assert "setChildrenCollapsible(False)" in groups_src
    retranslate_src = (
        ast.get_source_segment(
            groups_src,
            _find_func(groups_tree, "retranslate", cls_name="CompsGroupsDialog"),
        )
        or ""
    )
    assert "emit_signal=False" in retranslate_src

    repo_src, repo_tree = _read_module_ast("repo_dialog")
    assert "QMessageBox.question(" in repo_src
    clean_src = (
        ast.get_source_segment(
            repo_src,
            _find_func(
                repo_tree, "_on_clean_cache_mode_selected", cls_name="RepoManagerDialog"
            ),
        )
        or ""
    )
    assert 'elif cache_type == "all":' in clean_src

    kernel_src, _ = _read_module_ast("kernel_cleanup_dialog")
    assert "_read_theme_setting(get_app_settings())" in kernel_src


# ---------------------------------------------------------------------------
# Live PyQt6 regression checks (run on Fedora CI; skip only on missing libs)
# ---------------------------------------------------------------------------


@pytest.fixture
def qt_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    try:
        from PyQt6.QtWidgets import QApplication
    except ImportError as exc:
        msg = str(exc)
        if any(lib in msg for lib in ("libxkbcommon", "libGL", "libEGL")):
            pytest.skip(f"Headless QtGui system library unavailable: {msg}")
        raise
    app: Any = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


def test_transaction_plan_dialog_modal_comment_finish_and_critical_default(
    qt_env: Any,
) -> None:
    from dendro.core.dnf5daemon import (
        TransactionItem,
        TransactionPlan,
        TransactionRequest,
    )
    from dendro.ui.transaction_plan_dialog import TransactionPlanReviewDialog

    plan = TransactionPlan(
        token="tok-1",
        session_path="/org/rpm/dnf/v0/session/1",
        request=TransactionRequest(removals=("glibc",)),
        items=(
            TransactionItem(
                object_type="Package",
                action="Remove",
                reason="User",
                attributes={},
                package={
                    "name": "glibc",
                    "version": "2.41",
                    "release": "1.fc44",
                    "arch": "x86_64",
                    "repo_id": "@System",
                    "install_size": 1024,
                    "download_size": 0,
                },
            ),
        ),
        resolver_result=0,
        warnings=(),
        critical_removals=("glibc",),
    )
    dlg = TransactionPlanReviewDialog(plan)
    try:
        assert dlg.isModal() is True
        assert dlg.execute_button.autoDefault() is False
        assert dlg.execute_button.isDefault() is False
        assert dlg.cancel_button.isDefault() is True

        dlg.comment_input.setText("  patch\x00note  ")
        assert dlg.transaction_comment() == "patchnote"

        dlg.stage_checkbox.setChecked(True)
        dlg.finish_action_combo.addItem("Bogus", "rm -rf /")
        dlg.finish_action_combo.setCurrentIndex(dlg.finish_action_combo.count() - 1)
        assert dlg.stage_finish_action() == "reboot"

        dlg.changeEvent(None)
        dlg._on_execute_clicked()
        assert dlg.execute_button.isEnabled() is False
    finally:
        dlg.close()

    # System upgrade stays staged even if stage_checkbox is unchecked programmatically.
    upgrade_plan = TransactionPlan(
        token="tok-2",
        session_path="/org/rpm/dnf/v0/session/2",
        request=TransactionRequest(system_upgrade_releasever="45"),
        items=(),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    up_dlg = TransactionPlanReviewDialog(upgrade_plan)
    try:
        up_dlg.stage_checkbox.setChecked(False)
        up_dlg._sync_offline_controls()
        assert up_dlg.stage_for_next_boot() is True
        assert not up_dlg.offline_options_frame.isHidden()
    finally:
        up_dlg.close()


def test_kernel_cleanup_dialog_error_clearing_and_running_protection(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtCore import Qt

    from dendro.core.dnf5daemon import (
        InstalledKernelPackage,
        InstalledKernelsInventory,
        KernelReleaseGroup,
    )
    from dendro.ui import kernel_cleanup_dialog as mod
    from dendro.ui.kernel_cleanup_dialog import KernelCleanupDialog

    # Non-finite / bool timestamps return Unknown rather than raising.
    assert mod._format_install_timestamp(True) == "Unknown"
    assert mod._format_install_timestamp(math.nan) == "Unknown"
    assert mod._format_install_timestamp(math.inf) == "Unknown"

    # Malformed INI comma list in theme setting must not raise.
    monkeypatch.setattr(
        mod,
        "get_app_settings",
        lambda: SimpleNamespace(
            value=lambda _k, default=None, **_kw: ["dark", "light"]
        ),
    )

    running = KernelReleaseGroup(
        release_id="6.14.2-300.fc44.x86_64",
        version="6.14.2",
        release="300.fc44",
        arch="x86_64",
        variant="",
        evr_tuple=("0", "6.14.2", "300.fc44"),
        packages=(
            InstalledKernelPackage("kernel-core", "0", "6.14.2", "300.fc44", "x86_64"),
        ),
        total_size_bytes=50_000_000,
        install_time=1_700_000_000,
        is_running=True,
        is_latest=True,
    )
    older = KernelReleaseGroup(
        release_id="6.14.1-300.fc44.x86_64",
        version="6.14.1",
        release="300.fc44",
        arch="x86_64",
        variant="",
        evr_tuple=("0", "6.14.1", "300.fc44"),
        packages=(
            InstalledKernelPackage("kernel-core", "0", "6.14.1", "300.fc44", "x86_64"),
        ),
        total_size_bytes=48_000_000,
        install_time=1_699_000_000,
        is_running=False,
        is_latest=False,
    )
    inv = InstalledKernelsInventory(
        running_kernel=running.release_id,
        running_kernel_matched=True,
        groups=(running, older),
        total_size_bytes=98_000_000,
    )

    dlg = KernelCleanupDialog()
    try:
        refreshes: list[bool] = []
        removals: list[tuple[str, ...]] = []
        dlg.refresh_requested.connect(lambda: refreshes.append(True))
        dlg.remove_kernels_requested.connect(removals.append)

        assert dlg.btn_remove.autoDefault() is False
        assert dlg.btn_remove.isDefault() is False
        assert dlg.btn_close.isDefault() is True

        dlg.set_loading(True)
        dlg._on_refresh_clicked()
        assert refreshes == []

        dlg.set_inventory(inv)
        assert dlg.table.rowCount() == 2

        # Programmatically checking the running kernel clears CheckStateRole to None.
        run_item = dlg.table.item(0, 0)
        assert run_item is not None
        run_item.setCheckState(Qt.CheckState.Checked)
        assert run_item.data(Qt.ItemDataRole.CheckStateRole) is None
        assert dlg.selected_groups() == ()

        # Select older kernel, then load error clears stale rows and disarms controls.
        older_item = dlg.table.item(1, 0)
        assert older_item is not None
        older_item.setCheckState(Qt.CheckState.Checked)
        assert len(dlg.selected_groups()) == 1

        dlg.set_load_error("Daemon offline", "Bus timed out")
        assert dlg.table.rowCount() == 0
        assert dlg.selected_groups() == ()
        assert dlg.btn_remove.isEnabled() is False

        # retranslate() must preserve the active error instead of overwriting it.
        dlg.retranslate()
        assert dlg.running_kernel_label.text() == "Daemon offline"

        # Empty loading finish clears stuck loading message.
        dlg.set_loading(True)
        dlg.set_loading(False)
        assert dlg.running_kernel_label.text() == ""

        dlg._on_remove_clicked()
        assert removals == []
        dlg.changeEvent(None)
    finally:
        dlg.close()


def test_repo_dialog_guards_unknown_cache_hidden_row_and_state_transitions(
    qt_env: Any,
) -> None:
    from PyQt6.QtCore import Qt

    from dendro.core.dnf5daemon import DnfRepository
    from dendro.ui.repo_dialog import RepoManagerDialog

    dlg = RepoManagerDialog()
    try:
        refreshes: list[bool] = []
        cancels: list[bool] = []
        cleans: list[str] = []
        removals: list[tuple[str, str]] = []
        dlg.refresh_requested.connect(lambda: refreshes.append(True))
        dlg.cancel_operation_requested.connect(lambda: cancels.append(True))
        dlg.clean_cache_requested.connect(cleans.append)
        dlg.repo_remove_requested.connect(
            lambda rid, path: removals.append((rid, path))
        )

        # Starts loading: refresh is blocked; non-cancellable cancel is blocked.
        dlg._on_refresh_clicked()
        assert refreshes == []
        dlg._on_cancel_operation_clicked()
        assert cancels == []

        # Unknown cache_type is silently ignored rather than treated as "all".
        dlg._on_clean_cache_mode_selected("bogus-mode")
        assert cleans == []

        dlg.start_operation("Working…", cancellable=False)
        dlg._on_cancel_operation_clicked()
        assert cancels == []
        dlg.finish_operation(True, "Done")

        dlg.set_repositories(
            [
                DnfRepository(
                    identifier="fedora",
                    name="Fedora 44",
                    enabled=True,
                    baseurl="https://example.invalid/fedora",
                    repo_file="/usr/share/dnf5/repos.d/fedora.repo",
                ),
                DnfRepository(
                    identifier="custom",
                    name="Custom Repo",
                    enabled=False,
                    baseurl="https://example.invalid/custom",
                    repo_file="/etc/yum.repos.d/custom.repo",
                ),
            ]
        )
        assert dlg.btn_refresh.isEnabled() is True

        # Filtering hides selected row and clears selection.
        for row in range(dlg.table.rowCount()):
            cell = dlg.table.item(row, 0)
            if cell is not None and cell.data(Qt.ItemDataRole.UserRole) == "custom":
                dlg.table.selectRow(row)
                break
        assert dlg._selected_repo_id() == "custom"
        dlg.filter_input.setText("fedora")
        assert dlg._selected_repo_id() is None

        # Read-only round-trip restores default capability notice.
        default_cap = dlg.capability_label.text()
        dlg.set_read_only_mode(True, note="Read-only host")
        assert dlg.capability_label.text() == "Read-only host"
        dlg.set_read_only_mode(False)
        assert dlg.capability_label.text() == default_cap

        # set_load_error clears cached repos and suppresses stale retranslate count.
        dlg.set_load_error("Failed", "")
        assert dlg.table.rowCount() == 0
        assert dlg.status_label.text() == "Failed"
        dlg.retranslate()
        assert dlg.status_label.text() == "Failed"
        assert removals == []
        dlg.changeEvent(None)
    finally:
        dlg.close()


def test_groups_dialog_loading_pruning_bad_size_and_retranslate_no_signal(
    qt_env: Any,
) -> None:
    from dendro.core.dnf5daemon import DnfCompsGroup, DnfCompsPackage
    from dendro.ui.groups_dialog import CompsGroupsDialog

    grp_a = DnfCompsGroup(
        groupid="dev-tools",
        name="Development Tools",
        uservisible=True,
        packages=(DnfCompsPackage("gcc", 4), DnfCompsPackage("git", 2)),
    )
    grp_b = DnfCompsGroup(
        groupid="editors",
        name="Editors",
        uservisible=True,
        packages=(DnfCompsPackage("vim", 4),),
    )

    dlg = CompsGroupsDialog()
    try:
        selected: list[str] = []
        refreshes: list[bool] = []
        dlg.group_selected.connect(lambda g: selected.append(g.groupid))
        dlg.refresh_requested.connect(lambda: refreshes.append(True))

        dlg.set_groups([grp_a, grp_b])
        dlg.set_enriched_package_metadata(
            "dev-tools",
            {"gcc": {"version": "15", "release": "1", "install_size": "not-a-number"}},
        )
        assert dlg.packages_table.rowCount() >= 2

        # Loading clears info notice even when groups are non-empty.
        dlg.set_loading(True)
        dlg._on_refresh_clicked()
        assert refreshes == []
        dlg.set_loading(False)
        assert dlg.notice_card.isHidden()

        # retranslate() must not re-emit group_selected.
        before = len(selected)
        dlg.retranslate()
        assert len(selected) == before

        # Removing grp_a prunes its stale metadata and check state.
        dlg.set_groups([grp_b])
        assert "dev-tools" not in dlg._group_check_states
        assert "dev-tools" not in dlg._enriched_metadata
        dlg.changeEvent(None)
    finally:
        dlg.close()


def test_history_dialog_timestamps_none_clipboard_and_retranslate(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dendro.core.backend import HistoryEntry, HistoryPackageChange
    from dendro.ui import history_dialog as mod
    from dendro.ui.history_dialog import DnfHistoryDialog

    assert mod._format_unix_timestamp(True) == "—"
    assert mod._format_unix_timestamp(math.nan) == "—"
    assert mod._format_unix_timestamp(math.inf) == "—"

    entry1 = HistoryEntry(
        id=101,
        command_line="dnf install ripgrep",
        date_time="2026-12-01 10:00",
        action="Install",
        altered_count=1,
        return_code=0,
    )
    entry2 = HistoryEntry(
        id=102,
        command_line="dnf upgrade",
        date_time="2026-12-02 10:00",
        action="Upgrade",
        altered_count=1,
        return_code=0,
    )

    dlg = DnfHistoryDialog(initial_package="ripgrep")
    try:
        refreshes: list[bool] = []
        dlg.refresh_requested.connect(lambda: refreshes.append(True))
        dlg.set_history_loading()
        dlg._on_refresh_clicked()
        assert refreshes == []

        dlg.set_history_entries([entry1, entry2])
        assert "ripgrep" in dlg.status_label.text()

        # Select row 1 (entry2) and verify retranslate preserves selection & package scope text.
        dlg.table.selectRow(1)
        dlg._open_detail_for_selected()
        assert not dlg.detail_panel.isHidden()
        dlg.retranslate()
        assert "ripgrep" in dlg.status_label.text()
        assert not dlg.detail_panel.isHidden()
        current = dlg._selected_entry()
        assert current is not None and current.id == 102

        # set_transaction_packages_if_current updates matching entry cleanly.
        assert dlg.set_transaction_packages_if_current(
            102, (HistoryPackageChange(name="ripgrep", action="Upgrade"),)
        )

        # When clipboard is None, _on_copy_undo_clicked must NOT claim success.
        orig_app = mod.QApplication
        monkeypatch.setattr(
            mod,
            "QApplication",
            SimpleNamespace(clipboard=staticmethod(lambda: None)),
        )
        prev_status = dlg.status_label.text()
        dlg._on_copy_undo_clicked()
        monkeypatch.setattr(mod, "QApplication", orig_app)
        assert dlg._copied_undo_command is None
        assert dlg.status_label.text() == prev_status

        # Error state is preserved across retranslate().
        dlg.set_history_error("", "Backend error")
        err_text = dlg.status_label.text()
        dlg.retranslate()
        assert dlg.status_label.text() == err_text
        dlg.changeEvent(None)
    finally:
        dlg.close()
