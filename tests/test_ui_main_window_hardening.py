"""Hardening regression tests for Component 24 MainWindow modules.

Covers:
- ``dendro.ui.main_window``
- ``dendro.ui.main_window_dialogs``
- ``dendro.ui.main_window_maintenance_dialogs``
- ``dendro.ui.main_window_transactions``
"""

from __future__ import annotations

import ast
import os
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C24_MODULES = (
    "main_window",
    "main_window_dialogs",
    "main_window_maintenance_dialogs",
    "main_window_transactions",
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
    raise AssertionError("__all__ not found")


def _require_qt_widgets() -> tuple[Any, Any, Any, Any, Any]:
    """Import PyQt6 widgets or skip solely when native GUI libs are absent."""
    try:
        from PyQt6 import QtCore, QtGui, QtWidgets, sip
    except ImportError as exc:
        msg = str(exc)
        if any(lib in msg for lib in ("libxkbcommon", "libGL", "libEGL")):
            pytest.skip(f"Headless environment lacks native Qt GUI library: {msg}")
        raise
    app: Any = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])
    return QtCore, QtGui, QtWidgets, sip, app


@pytest.fixture
def qt_env() -> Iterator[tuple[Any, Any, Any, Any, Any]]:
    env = _require_qt_widgets()
    yield env
    _QtCore, QtGui, _QtWidgets, _sip, app = env
    while QtGui.QGuiApplication.overrideCursor() is not None:
        QtGui.QGuiApplication.restoreOverrideCursor()
    app.processEvents()


class _FakeSignal:
    def __init__(self) -> None:
        self.slots: list[Any] = []

    def connect(self, slot: Any) -> None:
        self.slots.append(slot)

    def disconnect(self, slot: Any) -> None:
        if slot in self.slots:
            self.slots.remove(slot)

    def emit(self, *args: Any) -> None:
        for slot in list(self.slots):
            slot(*args)


class _CancellableWorker:
    def __init__(self) -> None:
        self.cancelled = False

    def cancel(self) -> None:
        self.cancelled = True


# ---------------------------------------------------------------------------
# Static AST / structural checks (always run, including without libxkbcommon)
# ---------------------------------------------------------------------------


def test_c24_modules_parse_and_share_canonical_helpers() -> None:
    trees = {name: _read_module_ast(name)[1] for name in _C24_MODULES}
    for name, tree in trees.items():
        exports = _extract_dunder_all(tree)
        assert len(exports) == len(set(exports)), f"Duplicate __all__ in {name}"

    maint_all = set(_extract_dunder_all(trees["main_window_maintenance_dialogs"]))
    assert {
        "MainWindowMaintenanceDialogsMixin",
        "_cancel_tracked_worker",
        "_delete_dialog_later",
        "_live_tracked_dialog",
        "_mw_hook",
    } <= maint_all

    tx_top_funcs = {
        node.name
        for node in trees["main_window_transactions"].body
        if isinstance(node, ast.FunctionDef)
    }
    assert "_mw_hook" not in tx_top_funcs

    tx_imported = {
        alias.name
        for node in trees["main_window_transactions"].body
        if isinstance(node, ast.ImportFrom)
        and node.module == "dendro.ui.main_window_maintenance_dialogs"
        for alias in node.names
    }
    assert {"_delete_dialog_later", "_live_tracked_dialog", "_mw_hook"} <= tx_imported

    tx_all = set(_extract_dunder_all(trees["main_window_transactions"]))
    assert {
        "MainWindowTransactionsMixin",
        "QMessageBox",
        "TransactionPlanReviewDialog",
        "_window_host_environment",
    } <= tx_all


def test_c24_no_duplicate_method_defs_including_type_checking() -> None:
    for name in _C24_MODULES:
        _src, tree = _read_module_ast(name)
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            seen: set[str] = set()
            for stmt in node.body:
                if isinstance(stmt, ast.FunctionDef):
                    assert stmt.name not in seen, (
                        f"Duplicate method {node.name}.{stmt.name} in {name}"
                    )
                    seen.add(stmt.name)
                elif isinstance(stmt, ast.If):
                    tc_seen: set[str] = set()
                    for sub in stmt.body:
                        if isinstance(sub, ast.FunctionDef):
                            assert sub.name not in tc_seen, (
                                f"Duplicate TYPE_CHECKING def {node.name}.{sub.name} in {name}"
                            )
                            tc_seen.add(sub.name)


def test_c24_tray_menu_parented_and_bool_settings_use_helper() -> None:
    _src, tree = _read_module_ast("main_window")
    init_tray = _find_func(tree, "_init_system_tray", cls_name="MainWindow")
    qmenu_calls = [
        node
        for node in ast.walk(init_tray)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "QMenu"
    ]
    assert len(qmenu_calls) == 1
    assert len(qmenu_calls[0].args) == 1
    assert isinstance(qmenu_calls[0].args[0], ast.Name)
    assert qmenu_calls[0].args[0].id == "self"

    retains_tray_menu = any(
        isinstance(node, ast.Attribute) and node.attr == "_tray_menu"
        for node in ast.walk(init_tray)
    )
    assert retains_tray_menu

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "value"
        ):
            kw_names = {kw.arg for kw in node.keywords}
            assert "type" not in kw_names, "Use _read_bool_setting instead of type=bool"


def test_c24_null_event_guards_precede_super_calls() -> None:
    _src, tree = _read_module_ast("main_window")
    for method_name in (
        "resizeEvent",
        "changeEvent",
        "showEvent",
        "dragEnterEvent",
        "dropEvent",
        "closeEvent",
    ):
        fn = _find_func(tree, method_name, cls_name="MainWindow")
        stmts = fn.body
        if (
            stmts
            and isinstance(stmts[0], ast.Expr)
            and isinstance(stmts[0].value, ast.Constant)
            and isinstance(stmts[0].value.value, str)
        ):
            stmts = stmts[1:]
        first = stmts[0]
        assert isinstance(first, ast.If), f"{method_name} must guard a0 is None first"
        assert isinstance(first.test, ast.Compare)
        assert isinstance(first.test.left, ast.Name) and first.test.left.id == "a0"
        assert len(first.body) == 1 and isinstance(first.body[0], ast.Return)


def test_c24_close_event_shuts_down_network_monitor_and_tracks_all_workers() -> None:
    _src, tree = _read_module_ast("main_window")
    init_fn = _find_func(tree, "__init__", cls_name="MainWindow")
    close_fn = _find_func(tree, "closeEvent", cls_name="MainWindow")

    assigned_workers: set[str] = set()
    for node in ast.walk(init_fn):
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Attribute)
            and isinstance(node.target.value, ast.Name)
            and node.target.value.id == "self"
            and node.target.attr.startswith("current_")
            and node.target.attr.endswith("_worker")
        ):
            assigned_workers.add(node.target.attr)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "self"
                    and target.attr.startswith("current_")
                    and target.attr.endswith("_worker")
                ):
                    assigned_workers.add(target.attr)

    assert "current_repository_worker" in assigned_workers
    assert "current_kernels_worker" in assigned_workers
    assert "current_advisories_worker" in assigned_workers

    close_constants = {
        node.value
        for node in ast.walk(close_fn)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    missing = assigned_workers - close_constants
    assert not missing, (
        f"closeEvent forgot to cancel tracked workers: {sorted(missing)}"
    )
    assert "_network_monitor" in close_constants
    assert "sync" in close_constants

    calls = {
        node.func.id
        for node in ast.walk(close_fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert {"_restore_wait_cursor_if_owned", "_has_active_mutating_operation"} <= calls


def test_c24_modal_dialogs_use_delete_helper_without_raw_delete_later() -> None:
    for mod_name in _C24_MODULES:
        _src, tree = _read_module_ast(mod_name)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "deleteLater"
            ):
                raise AssertionError(
                    f"Raw .deleteLater() found in {mod_name}; use _delete_dialog_later"
                )

    for mod_name, cls_name, fn_name in (
        ("main_window_dialogs", "MainWindowDialogsMixin", "_ask_about_repository_key"),
        (
            "main_window_transactions",
            "MainWindowTransactionsMixin",
            "_on_dnf_plan_ready",
        ),
    ):
        _src, tree = _read_module_ast(mod_name)
        fn = _find_func(tree, fn_name, cls_name=cls_name)
        has_delete_in_finally = any(
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Name)
            and sub.func.id == "_delete_dialog_later"
            for node in ast.walk(fn)
            if isinstance(node, ast.Try)
            for stmt in node.finalbody
            for sub in ast.walk(stmt)
        )
        assert has_delete_in_finally, (
            f"{fn_name} must call _delete_dialog_later in finally"
        )


def test_c24_offline_diagnostics_uses_scoped_methods() -> None:
    _src, tree = _read_module_ast("main_window_dialogs")
    fn = _find_func(
        tree, "_open_offline_diagnostics_dialog", cls_name="MainWindowDialogsMixin"
    )
    fn_src = ast.unparse(fn)
    assert "worker.signals.loaded.connect(" not in fn_src
    assert "_on_offline_boots_loaded" in fn_src
    assert "_on_offline_boot_log_loaded" in fn_src


def test_c24_runner_cancel_and_close_continuation_wired() -> None:
    _src, tx_tree = _read_module_ast("main_window_transactions")
    cancel_src = ast.unparse(
        _find_func(tx_tree, "_on_drawer_cancel", cls_name="MainWindowTransactionsMixin")
    )
    assert "versionlock_runner" in cancel_src
    assert "mark_runner" in cancel_src

    _src, maint_tree = _read_module_ast("main_window_maintenance_dialogs")
    for fn_name in ("_on_versionlock_runner_finished", "_on_mark_runner_finished"):
        body_src = ast.unparse(
            _find_func(
                maint_tree, fn_name, cls_name="MainWindowMaintenanceDialogsMixin"
            )
        )
        assert "_continue_close_if_requested" in body_src

    stage_src = ast.unparse(
        _find_func(
            maint_tree,
            "_stage_comps_group_install",
            cls_name="MainWindowMaintenanceDialogsMixin",
        )
    )
    assert "_non_negative_int" in stage_src
    assert 'int(meta.get("install_size"' not in stage_src


def test_c24_restore_geometry_and_splitters_check_return_value() -> None:
    _src, tree = _read_module_ast("main_window")
    for fn_name, attr_name in (
        ("__init__", "restoreGeometry"),
        ("_init_ui", "restoreState"),
    ):
        fn = _find_func(tree, fn_name, cls_name="MainWindow")
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == attr_name
            ):
                raise AssertionError(
                    f"{fn_name} discards the bool return value of {attr_name}()"
                )


def test_c24_no_forbidden_rollback_strings_and_status_width_deduplicated() -> None:
    tx_src, _ = _read_module_ast("main_window_transactions")
    assert "_on_undo_transaction_requested" not in tx_src
    assert "History Undo Is Not Available" not in tx_src

    _src, mw_tree = _read_module_ast("main_window")
    for fn_name in ("_configure_tree_columns", "retranslate", "changeEvent"):
        fn_src = ast.unparse(_find_func(mw_tree, fn_name, cls_name="MainWindow"))
        assert "_ensure_status_column_min_width" in fn_src


# ---------------------------------------------------------------------------
# Live PyQt6 behavioral tests (executed on Fedora CI; skipped without GUI libs)
# ---------------------------------------------------------------------------


def test_qt_close_event_reentrancy_monitor_cursor_workers_and_race(
    qt_env: tuple[Any, Any, Any, Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    QtCore, QtGui, QtWidgets, _sip, _app = qt_env
    from dendro.ui import main_window as mw_mod
    from dendro.ui.main_window import MainWindow

    monitor_shutdowns: list[bool] = []
    settings_synced: list[bool] = []
    drawer_cancels: list[bool] = []
    accepted: list[bool] = []
    ignored: list[bool] = []
    workers = {
        attr: _CancellableWorker()
        for attr in (
            "current_repository_worker",
            "current_history_worker",
            "current_history_info_worker",
            "current_recent_changes_worker",
            "current_advisories_worker",
            "current_kernels_worker",
        )
    }

    def _make_stub(*, busy: bool = False) -> Any:
        state = SimpleNamespace(saveState=lambda: QtCore.QByteArray(b"ok"))
        return SimpleNamespace(
            transaction_controller=SimpleNamespace(is_busy=busy, has_ready_plan=False),
            repository_addition_runner=SimpleNamespace(is_running=False),
            repository_deletion_runner=SimpleNamespace(is_running=False),
            versionlock_runner=SimpleNamespace(is_running=False),
            mark_runner=SimpleNamespace(is_running=False),
            _close_to_tray_enabled=False,
            _close_after_transaction=False,
            _is_closing=False,
            _inspector_generation=0,
            _busy_operations={"package-load"},
            _owns_wait_cursor=True,
            _network_monitor=SimpleNamespace(
                shutdown=lambda: monitor_shutdowns.append(True)
            ),
            settings=SimpleNamespace(
                setValue=lambda *_a: None,
                sync=lambda: settings_synced.append(True),
            ),
            saveGeometry=lambda: QtCore.QByteArray(b"geom"),
            main_splitter=state,
            workspace_splitter=state,
            tree_view=SimpleNamespace(header=lambda: state),
            thread_pool=SimpleNamespace(
                clear=lambda: None, waitForDone=lambda _ms: True
            ),
            _on_drawer_cancel=lambda: drawer_cancels.append(True),
            **workers,
        )

    def _event() -> Any:
        return SimpleNamespace(
            accept=lambda: accepted.append(True),
            ignore=lambda: ignored.append(True),
        )

    # Active op finishes while modal confirmation is open -> clicking Yes closes immediately.
    stub = _make_stub(busy=True)
    QtGui.QGuiApplication.setOverrideCursor(QtCore.Qt.CursorShape.WaitCursor)

    def _question_finish_mid_dialog(*_a: Any, **_k: Any) -> Any:
        stub.transaction_controller.is_busy = False
        return QtWidgets.QMessageBox.StandardButton.Yes

    monkeypatch.setattr(
        mw_mod.QMessageBox, "question", staticmethod(_question_finish_mid_dialog)
    )
    MainWindow.closeEvent(stub, _event())

    assert accepted == [True]
    assert ignored == []
    assert drawer_cancels == []
    assert stub._close_after_transaction is False
    assert stub._is_closing is True
    assert monitor_shutdowns == [True]
    assert stub._network_monitor is None
    assert settings_synced == [True]
    assert stub._owns_wait_cursor is False
    assert stub._busy_operations == set()
    assert QtGui.QGuiApplication.overrideCursor() is None
    for attr, worker in workers.items():
        assert worker.cancelled is True
        assert getattr(stub, attr) is None

    # Re-entrant closeEvent accepts without repeating shutdown side effects.
    MainWindow.closeEvent(stub, _event())
    assert accepted == [True, True]
    assert monitor_shutdowns == [True]
    assert settings_synced == [True]


def test_qt_drawer_cancel_and_runner_finish_unblock_close(
    qt_env: tuple[Any, Any, Any, Any, Any],
) -> None:
    _QtCore, _QtGui, QtWidgets, sip, _app = qt_env
    from dendro.ui.main_window_maintenance_dialogs import (
        MainWindowMaintenanceDialogsMixin,
    )
    from dendro.ui.main_window_transactions import MainWindowTransactionsMixin

    vl_cancelled: list[bool] = []
    mk_cancelled: list[bool] = []
    close_checks: list[bool] = []
    vl_queries: list[bool] = []
    aux_queries: list[bool] = []
    messages: list[tuple[Any, ...]] = []
    errors: list[tuple[str, str]] = []

    dead_dlg = QtWidgets.QDialog()
    sip.delete(dead_dlg)

    stub: Any = SimpleNamespace(
        repository_addition_runner=SimpleNamespace(is_running=False),
        repository_deletion_runner=SimpleNamespace(is_running=False),
        versionlock_runner=SimpleNamespace(
            is_running=True, cancel=lambda: vl_cancelled.append(True)
        ),
        mark_runner=SimpleNamespace(
            is_running=True, cancel=lambda: mk_cancelled.append(True)
        ),
        transaction_controller=SimpleNamespace(is_busy=False, has_ready_plan=False),
        _active_versionlock_dialog=dead_dlg,
        _close_after_transaction=True,
        status_bar=SimpleNamespace(showMessage=lambda *a: messages.append(a)),
        _start_versionlock_query=lambda: vl_queries.append(True),
        _start_auxiliary_queries=lambda: aux_queries.append(True),
        _show_transaction_error=lambda t, d: errors.append((t, d)),
        _continue_close_if_requested=lambda: close_checks.append(True),
        _close_transaction_drawer=lambda: None,
    )

    MainWindowTransactionsMixin._on_drawer_cancel(stub)
    assert vl_cancelled == [True]
    assert mk_cancelled == []

    stub.versionlock_runner.is_running = False
    MainWindowTransactionsMixin._on_drawer_cancel(stub)
    assert mk_cancelled == [True]

    MainWindowMaintenanceDialogsMixin._on_versionlock_runner_finished(stub, True, "ok")
    assert stub._active_versionlock_dialog is None
    assert vl_queries == []  # skipped while closing
    assert close_checks == [True]

    MainWindowMaintenanceDialogsMixin._on_mark_runner_finished(stub, True, "ok")
    assert aux_queries == []  # skipped while closing
    assert close_checks == [True, True]
    assert errors == []


def test_qt_plan_ready_deletes_dialog_handles_closing_and_empty_plan(
    qt_env: tuple[Any, Any, Any, Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _QtCore, _QtGui, QtWidgets, _sip, _app = qt_env
    from dendro.core.dnf5daemon import (
        Dnf5DaemonError,
        TransactionItem,
        TransactionPlan,
        TransactionRequest,
    )
    from dendro.ui import main_window as mw_mod
    from dendro.ui import main_window_transactions as tx_mod
    from dendro.ui.main_window_transactions import MainWindowTransactionsMixin

    req = TransactionRequest.from_values(installs=["ripgrep"])
    item = TransactionItem(
        object_type="Package",
        action="Install",
        reason="User",
        attributes={},
        package={"name": "ripgrep", "evr": "14.1.0-1.fc44", "arch": "x86_64"},
    )
    plan = TransactionPlan(
        token="tok",
        session_path="/org/rpm/dnf/v0/1",
        request=req,
        items=(item,),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    empty_plan = TransactionPlan(
        token="tok-empty",
        session_path="/org/rpm/dnf/v0/2",
        request=req,
        items=(),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )

    deleted_dialogs: list[object] = []
    discarded: list[bool] = []
    executed: list[str] = []
    errors: list[tuple[str, str]] = []

    def _make_win(*, closing: bool = False, fail_exec: bool = False) -> Any:
        def _exec(*, comment: str = "") -> None:
            if fail_exec:
                raise Dnf5DaemonError("Boom", "Auth failed")
            executed.append(comment)

        return SimpleNamespace(
            _is_closing=closing,
            _pending_transaction_kind="staged",
            _last_transaction_plan_items=(),
            transaction_controller=SimpleNamespace(
                discard_ready_plan=lambda: discarded.append(True),
                execute_ready_plan=_exec,
            ),
            transaction_drawer=SimpleNamespace(
                set_transaction_preview=lambda *_a: None,
                start_execution_mode=lambda: None,
                finish_execution_mode=lambda _ok: None,
            ),
            status_bar=SimpleNamespace(showMessage=lambda *_a: None),
            _show_transaction_error=lambda t, d: errors.append((t, d)),
        )

    # 1. Empty plan still discards even if QMessageBox.information raises.
    def _boom_info(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("modal interrupted")

    monkeypatch.setattr(tx_mod.QMessageBox, "information", staticmethod(_boom_info))
    with pytest.raises(RuntimeError, match="modal interrupted"):
        MainWindowTransactionsMixin._on_dnf_plan_ready(_make_win(), empty_plan)
    assert discarded == [True]

    # 2. Accepted dialog while closing discards plan and schedules deleteLater.
    class _AcceptDialog:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def exec(self) -> Any:
            return QtWidgets.QDialog.DialogCode.Accepted

        def transaction_comment(self) -> str:
            return "audit"

        def stage_for_next_boot(self) -> bool:
            return False

        def deleteLater(self) -> None:
            deleted_dialogs.append(self)

    monkeypatch.setattr(mw_mod, "TransactionPlanReviewDialog", _AcceptDialog)
    MainWindowTransactionsMixin._on_dnf_plan_ready(_make_win(closing=True), plan)
    assert len(deleted_dialogs) == 1
    assert discarded == [True, True]
    assert executed == []

    # 3. execute_ready_plan Dnf5DaemonError resets pending metadata and deletes dialog.
    fail_win = _make_win(fail_exec=True)
    MainWindowTransactionsMixin._on_dnf_plan_ready(fail_win, plan)
    assert len(deleted_dialogs) == 2
    assert fail_win._pending_transaction_kind == ""
    assert fail_win._last_transaction_plan_items == ()
    assert errors == [("Boom", "Auth failed")]


def test_qt_orphan_snapshot_and_stale_dialog_guards(
    qt_env: tuple[Any, Any, Any, Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    QtCore, _QtGui, QtWidgets, sip, _app = qt_env
    from dendro.core.host_environment import HostEnvironment
    from dendro.ui import main_window as mw_mod
    from dendro.ui import main_window_transactions as tx_mod
    from dendro.ui.main_window import MainWindow
    from dendro.ui.main_window_transactions import MainWindowTransactionsMixin

    resolved: list[tuple[tuple[str, ...], str]] = []
    dead_repo = QtWidgets.QDialog()
    sip.delete(dead_repo)

    win: Any = SimpleNamespace(
        _orphan_cache={"alpha-1-1.x86_64", "beta-1-1.x86_64"},
        _active_repo_dialog=dead_repo,
        _repo_dialog_op_kind="toggle",
        _repo_inline_error_handled=False,
        _pending_transaction_kind="staged",
        _last_transaction_upgrades=["curl.x86_64"],
        _last_transaction_removals=[object()],
        _last_transaction_plan_items=(object(),),
        transaction_drawer=SimpleNamespace(
            append_log=lambda _t: None,
            finish_execution_mode=lambda _ok: None,
        ),
        status_bar=SimpleNamespace(showMessage=lambda *_a: None),
        _begin_transaction_resolution=lambda req, kind: resolved.append(
            (tuple(req.removals), kind)
        ),
        _show_transaction_error=lambda *_a: None,
        _continue_close_if_requested=lambda: None,
    )

    monkeypatch.setattr(
        mw_mod, "_window_host_environment", lambda _w: HostEnvironment.traditional()
    )

    def _mutate_during_prompt(*_a: Any, **_k: Any) -> Any:
        win._orphan_cache.clear()
        win._orphan_cache.add("gamma-9-9.x86_64")
        return QtWidgets.QMessageBox.StandardButton.Yes

    monkeypatch.setattr(
        tx_mod.QMessageBox, "question", staticmethod(_mutate_during_prompt)
    )
    MainWindowTransactionsMixin._on_clean_all_orphans_clicked(win)
    assert resolved == [(("alpha-1-1.x86_64", "beta-1-1.x86_64"), "orphan_cleanup")]

    MainWindowTransactionsMixin._on_transaction_log_received(win, "line\n")
    assert win._active_repo_dialog is None

    MainWindowTransactionsMixin._on_transaction_finished(win, False, "cancelled")
    assert win._pending_transaction_kind == ""
    assert win._last_transaction_upgrades == []
    assert win._last_transaction_removals == []
    assert win._last_transaction_plan_items == ()

    # Dropped RPM extraction skips NUL bytes without raising ValueError.
    mime = QtCore.QMimeData()
    mime.setUrls(
        [
            QtCore.QUrl.fromLocalFile("/tmp/bad\x00name.rpm"),
            QtCore.QUrl.fromLocalFile("/tmp/definitely-missing-dendro-test.rpm"),
        ]
    )
    event: Any = SimpleNamespace(mimeData=lambda: mime)
    assert MainWindow._extract_dropped_rpm_paths(event) == []


def test_qt_dialog_mixin_lifecycle_and_validation(
    qt_env: tuple[Any, Any, Any, Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _QtCore, _QtGui, QtWidgets, sip, _app = qt_env
    from dendro.core.dnf5daemon import RepositoryKeyPrompt
    from dendro.core.host_environment import HostEnvironment
    from dendro.ui import main_window as mw_mod
    from dendro.ui import main_window_maintenance_dialogs as maint_mod
    from dendro.ui.main_window_dialogs import MainWindowDialogsMixin
    from dendro.ui.main_window_maintenance_dialogs import (
        MainWindowMaintenanceDialogsMixin,
    )

    # Deleted non-modal dialogs are replaced instead of crashing.
    dead_vl = QtWidgets.QDialog()
    sip.delete(dead_vl)
    created_vl: list[object] = []

    class _FakeVLDialog:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            self.refresh_requested = _FakeSignal()
            self.add_rule_requested = _FakeSignal()
            self.exclude_rule_requested = _FakeSignal()
            self.delete_rule_requested = _FakeSignal()
            self.clear_all_requested = _FakeSignal()
            self.filter_locked_requested = _FakeSignal()
            self.inspect_package_requested = _FakeSignal()
            self.finished = _FakeSignal()
            self.shown = False
            created_vl.append(self)

        def set_snapshot(self, _snap: Any) -> None:
            pass

        def set_busy(self, *_a: Any, **_k: Any) -> None:
            pass

        def show(self) -> None:
            self.shown = True

    monkeypatch.setattr(mw_mod, "VersionlockDialog", _FakeVLDialog)
    monkeypatch.setattr(maint_mod, "is_versionlock_helper_installed", lambda: True)
    monkeypatch.setattr(
        mw_mod, "_window_host_environment", lambda _w: HostEnvironment.traditional()
    )

    class _MaintHost(MainWindowMaintenanceDialogsMixin):
        def __init__(self) -> None:
            self._active_versionlock_dialog: Any = dead_vl
            self._active_kernel_dialog: Any = None
            self.current_kernels_worker: Any = None
            self.errors: list[tuple[str, str]] = []
            self.resolved: list[Any] = []

        def _start_versionlock_query(self) -> None:
            pass

        def _navigate_to_package(self, _pkg: Any) -> None:
            pass

        def _show_transaction_error(self, title: str, detail: str) -> None:
            self.errors.append((title, detail))

        def _begin_transaction_resolution(
            self,
            request: Any,
            transaction_kind: str,
            *,
            allow_erasing: bool = False,
        ) -> None:
            self.resolved.append((request, transaction_kind, allow_erasing))

    mh = _MaintHost()
    mh._open_versionlock_dialog()
    assert len(created_vl) == 1
    assert mh._active_versionlock_dialog is created_vl[0]

    # Kernel worker cancelled when active kernel dialog clears.
    k_worker = _CancellableWorker()
    k_dlg = object()
    mh._active_kernel_dialog = k_dlg
    mh.current_kernels_worker = k_worker
    mh._clear_active_kernel_dialog(k_dlg)  # type: ignore[arg-type]
    assert k_worker.cancelled is True
    assert mh.current_kernels_worker is None

    # Bare string rejected by _on_remove_kernels_requested; invalid spec surfaces error.
    mh._on_remove_kernels_requested("kernel-core-6.12")
    assert mh.resolved == []
    assert mh.errors == []
    mh._on_remove_kernels_requested(("bad\x00spec",))
    assert len(mh.errors) == 1

    # _ask_about_repository_key schedules deleteLater and open_local_rpm rejects empty/NUL.
    key_deleted: list[bool] = []

    class _KeyDialog:
        def __init__(self, _prompt: Any, _parent: Any) -> None:
            self.remembered = False

        def exec(self) -> Any:
            return QtWidgets.QDialog.DialogCode.Accepted

        def apply_remembered_choice(self) -> None:
            self.remembered = True

        def deleteLater(self) -> None:
            key_deleted.append(True)

    monkeypatch.setattr(mw_mod, "RepositoryKeyImportDialog", _KeyDialog)
    prompt = RepositoryKeyPrompt(
        session_path="/s", key_id="1", fingerprint="AA", key_url="https://example.test"
    )
    worker_built: list[bool] = []
    monkeypatch.setattr(
        mw_mod, "LocalRpmInspectionWorker", lambda _p: worker_built.append(True)
    )
    repo_worker = _CancellableWorker()
    repo_dlg = object()
    adv_workers: list[Any] = []

    class _AdvWorker(_CancellableWorker):
        def __init__(self) -> None:
            super().__init__()
            self.signals = SimpleNamespace(
                security_advisories_loaded=_FakeSignal(),
                error_occurred=_FakeSignal(),
            )
            adv_workers.append(self)

    monkeypatch.setattr(mw_mod, "SecurityAdvisoryWorker", _AdvWorker)
    monkeypatch.setattr(
        mw_mod, "_window_host_environment", lambda _w: HostEnvironment.traditional()
    )

    loaded_advisories: list[object] = []

    class _Pool:
        def start(self, _w: Any) -> None:
            pass

    class _DlgHost(MainWindowDialogsMixin):
        def __init__(self) -> None:
            self.thread_pool: Any = _Pool()
            self.status_bar: Any = SimpleNamespace(showMessage=lambda *_a: None)
            self._active_repo_dialog: Any = repo_dlg
            self._repository_refresh_after_current_worker = True
            self.current_repository_worker: Any = repo_worker
            self.current_advisories_worker: Any = None
            self.repository_addition_runner: Any = SimpleNamespace(is_running=False)
            self.repository_deletion_runner: Any = SimpleNamespace(is_running=False)
            self.transaction_controller: Any = SimpleNamespace(is_busy=False)
            self._local_rpm_inspection_request_serial = 0
            self.current_local_rpm_inspection_worker: Any = None
            self._is_closing = False

        def _on_advisories_loaded(self, advisories: object) -> None:
            loaded_advisories.append(advisories)

        def _show_transaction_error(self, *_a: Any) -> None:
            pass

    dh = _DlgHost()
    assert dh._ask_about_repository_key(prompt) is True
    assert key_deleted == [True]

    dh.open_local_rpm("   ")
    dh.open_local_rpm("/tmp/bad\x00.rpm")
    assert worker_built == []

    dh._clear_active_repo_dialog(repo_dlg)  # type: ignore[arg-type]
    assert repo_worker.cancelled is True
    assert dh.current_repository_worker is None
    assert dh._repository_refresh_after_current_worker is False

    # Rapid advisory clicks cancel prior worker and drop stale emissions.
    dh._open_advisories_dialog()
    dh._open_advisories_dialog()
    assert len(adv_workers) == 2
    assert adv_workers[0].cancelled is True
    assert adv_workers[1].cancelled is False
    adv_workers[0].signals.security_advisories_loaded.emit(["stale"])
    assert loaded_advisories == []
    adv_workers[1].signals.security_advisories_loaded.emit(["fresh"])
    assert loaded_advisories == [["fresh"]]
    adv_workers[1].signals.security_advisories_loaded.emit([])
    assert loaded_advisories == [["fresh"], []]
    dh._is_closing = True
    adv_workers[1].signals.security_advisories_loaded.emit(["after-close"])
    assert loaded_advisories == [["fresh"], []]
