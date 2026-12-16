"""Hardening regression tests for Component 28 Flatpak UI modules.

Covers:
- ``dendro.ui.flatpak_dialog``
- ``dendro.ui.flatpak_maintenance_dialogs``
- ``dendro.ui.flatpak_permissions_widget``
- ``dendro.ui.flatpak_remotes_widget``
"""

from __future__ import annotations

import ast
import gc
import inspect
import os
import weakref
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C28_MODULES = (
    "flatpak_dialog",
    "flatpak_maintenance_dialogs",
    "flatpak_permissions_widget",
    "flatpak_remotes_widget",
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


def _top_level_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


# ---------------------------------------------------------------------------
# Static / AST invariants (run in every environment, including headless CI)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("module_name", _C28_MODULES)
def test_c28_modules_define_valid_dunder_all_and_avoid_legacy_patterns(
    module_name: str,
) -> None:
    source, tree = _read_module_ast(module_name)
    exports = _extract_dunder_all(tree)
    assert exports, f"{module_name} missing __all__"
    assert len(exports) == len(set(exports)), f"{module_name} duplicate __all__"
    defined = _top_level_names(tree)
    missing = set(exports) - defined
    assert not missing, f"{module_name} __all__ references undefined {missing}"
    assert "stateChanged" not in source
    assert "cast(Any, self." not in source
    assert "blockSignals(" not in source
    assert "installEventFilter(self._" not in source
    assert "DialogPrimaryBtn" not in source
    assert "DialogActionBtn" not in source
    assert "PlanWarningLabel" not in source
    if module_name.endswith(("_dialog", "_dialogs")):
        assert "self.resize(" not in source


@pytest.mark.parametrize("module_name", _C28_MODULES)
def test_c28_all_scoped_signal_connections_pass_worker_kwarg(
    module_name: str,
) -> None:
    _, tree = _read_module_ast(module_name)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"connect_scoped_signal", "_connect_dialog_worker"}
        ):
            kw_names = {kw.arg for kw in node.keywords}
            assert "worker" in kw_names, (
                f"{module_name}:{node.lineno} calls {node.func.id} without worker="
            )


def test_c28_event_handlers_guard_none_before_super() -> None:
    event_methods = {"changeEvent", "showEvent", "resizeEvent", "closeEvent"}
    for module_name in _C28_MODULES:
        source, tree = _read_module_ast(module_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in event_methods:
                segment = ast.get_source_segment(source, node) or ""
                if "super()." not in segment:
                    continue
                none_pos = segment.find("is None")
                super_pos = segment.find("super().")
                assert none_pos != -1 and none_pos < super_pos, (
                    f"{module_name}.{node.name} calls super() before None guard"
                )


def test_c28_structural_hardening_invariants() -> None:
    maint_src, maint_tree = _read_module_ast("flatpak_maintenance_dialogs")
    assert "output_view.append(" not in maint_src
    assert "self._masks[row]" not in maint_src
    assert "self._visible_entries[row]" not in maint_src
    assert "QTextCursor" in maint_src
    for cls_name, method_name in (
        ("FlatpakMasksDialog", "set_masks"),
        ("FlatpakHistoryDialog", "_apply_filters"),
    ):
        seg = (
            ast.get_source_segment(
                maint_src, _find_func(maint_tree, method_name, cls_name=cls_name)
            )
            or ""
        )
        assert "QSignalBlocker" in seg
        assert "clearSelection()" in seg
        assert "clearContents()" in seg
        assert "setSortingEnabled(was_sorting)" in seg
        assert "Qt.ItemDataRole.UserRole" in seg

    rem_src, rem_tree = _read_module_ast("flatpak_remotes_widget")
    assert "action_started" not in rem_src
    assert "inventory_changed" not in rem_src
    assert "deleteLater()" in (
        ast.get_source_segment(
            rem_src,
            _find_func(
                rem_tree, "_on_add_remote_clicked", cls_name="FlatpakRemotesWidget"
            ),
        )
        or ""
    )
    for method_name in ("_populate_remotes_table", "_populate_apps_table"):
        seg = (
            ast.get_source_segment(
                rem_src,
                _find_func(rem_tree, method_name, cls_name="FlatpakRemotesWidget"),
            )
            or ""
        )
        assert "QSignalBlocker" in seg
        assert "clearSelection()" in seg
        assert "clearContents()" in seg
        assert "setSortingEnabled(was_sorting)" in seg

    perm_src, perm_tree = _read_module_ast("flatpak_permissions_widget")
    init_seg = (
        ast.get_source_segment(
            perm_src,
            _find_func(perm_tree, "_init_ui", cls_name="FlatpakPermissionsWidget"),
        )
        or ""
    )
    set_widget_pos = init_seg.find("self.scroll_area.setWidget(content)")
    autofill_pos = init_seg.find("content.setAutoFillBackground(False)")
    assert set_widget_pos != -1 and autofill_pos > set_widget_pos

    dlg_src, dlg_tree = _read_module_ast("flatpak_dialog")
    assert "progress_line_handler(worker.report_progress)" not in dlg_src
    assert "_weak_progress_callback" in dlg_src
    dlg_init = (
        ast.get_source_segment(
            dlg_src, _find_func(dlg_tree, "_init_ui", cls_name="FlatpakInventoryDialog")
        )
        or ""
    )
    check_pos = dlg_init.find("if not flatpak_icon.isNull():")
    icon_pos = dlg_init.find("icon = QLabel(self)")
    assert check_pos != -1 and icon_pos > check_pos
    dlg_targets: tuple[tuple[str | None, str], ...] = (
        (None, "confirm_uninstall"),
        ("FlatpakInventoryDialog", "_on_update_all_clicked"),
        ("FlatpakInventoryDialog", "show_unused_preview_if_current"),
        ("FlatpakInventoryDialog", "_on_open_masks_clicked"),
        ("FlatpakInventoryDialog", "_on_open_history_clicked"),
        ("FlatpakInventoryDialog", "_on_open_repair_clicked"),
    )
    for owner_name, method_name in dlg_targets:
        seg = (
            ast.get_source_segment(
                dlg_src, _find_func(dlg_tree, method_name, cls_name=owner_name)
            )
            or ""
        )
        assert "deleteLater()" in seg, f"flatpak_dialog.{method_name} lacks deleteLater"


def test_c28_real_core_worker_interfaces_and_weakref_support() -> None:
    from dendro.core.flatpak_advanced import (
        FlatpakHistoryWorker,
        FlatpakMaskActionWorker,
        FlatpakMasksWorker,
        FlatpakRepairWorker,
    )
    from dendro.core.flatpak_cancel import CancellableRunner
    from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventoryWorker
    from dendro.core.flatpak_maintenance import (
        FlatpakMaintenanceWorker,
        FlatpakUnusedPreviewWorker,
    )
    from dendro.core.flatpak_permissions import (
        FlatpakPermissionActionWorker,
        FlatpakPermissionsWorker,
    )
    from dendro.core.flatpak_progress import FlatpakProgress, progress_line_handler
    from dendro.core.flatpak_remotes import (
        FlatpakRemoteActionWorker,
        FlatpakRemoteAppsWorker,
        FlatpakRemotesWorker,
    )
    from dendro.core.flatpak_system_uninstall import FlatpakSystemUninstallWorker
    from dendro.core.flatpak_system_update import FlatpakSystemUpdateWorker
    from dendro.core.flatpak_uninstall import FlatpakUserActionWorker
    from dendro.core.operation_gate import HostOperationGate
    from dendro.core.worker_lifecycle import WorkerScope

    assert (
        "worker"
        in inspect.signature(
            __import__(
                "dendro.core.worker_lifecycle", fromlist=["connect_scoped_signal"]
            ).connect_scoped_signal
        ).parameters
    )
    assert "wait" in inspect.signature(WorkerScope.shutdown).parameters
    assert "timeout_ms" in inspect.signature(WorkerScope.shutdown).parameters

    entry = FlatpakEntry(
        kind="app",
        name="Demo",
        application_id="org.example.Demo",
        version="1.0",
        branch="stable",
        arch="x86_64",
        origin="flathub",
        installation="user",
        ref="app/org.example.Demo/x86_64/stable",
        installed_size_text="1 MB",
        installed_size_bytes=1_000_000,
        runtime="",
    )
    gate = HostOperationGate()
    workers = [
        FlatpakMasksWorker(1),
        FlatpakMaskActionWorker(1, "org.example.Demo", "user"),
        FlatpakHistoryWorker(1),
        FlatpakRepairWorker(1, "user"),
        FlatpakRemotesWorker(1),
        FlatpakRemoteAppsWorker(1, "flathub", scope="user", cached=True),
        FlatpakRemoteActionWorker(1, "remote", action=lambda: "ok"),
        FlatpakPermissionsWorker(1, "org.example.Demo", installation="user"),
        FlatpakPermissionActionWorker(1, action=lambda: "ok"),
        FlatpakInventoryWorker(1),
        FlatpakUserActionWorker(1, entry, operation="update"),
        FlatpakSystemUninstallWorker(1, entry, delete_data=False, gate=gate),
        FlatpakSystemUpdateWorker(1, entry, gate=gate),
        FlatpakUnusedPreviewWorker(1),
        FlatpakMaintenanceWorker(1, "cleanup", action=lambda: "ok"),
    ]
    for worker in workers:
        assert hasattr(worker, "cancel") and callable(worker.cancel)
        assert weakref.ref(worker)() is worker

    # Verify weak progress callback avoids a worker <-> runner reference cycle.
    def _make_worker_ref() -> weakref.ref[FlatpakUserActionWorker]:
        runner = CancellableRunner()
        user_worker = FlatpakUserActionWorker(
            1, entry, operation="update", action=lambda: str(runner.cancel_requested)
        )
        user_worker._cancellable = runner
        ref = weakref.ref(user_worker)

        def _forward(snapshot: FlatpakProgress) -> None:
            active = ref()
            if active is not None:
                active.report_progress(snapshot)

        runner.set_on_line(progress_line_handler(_forward))
        return ref

    wref = _make_worker_ref()
    gc.collect()
    assert wref() is None


# ---------------------------------------------------------------------------
# Live PyQt6 regression checks (run on Fedora CI; skip only on missing libs)
# ---------------------------------------------------------------------------


def _flush_deferred_deletes(app: Any) -> None:
    """Deliver queued ``QObject.deleteLater()`` events outside ``exec()`` loops."""
    from PyQt6.QtCore import QCoreApplication, QEvent

    for _ in range(2):
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        app.processEvents()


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
    _flush_deferred_deletes(app)


def _sample_entry(
    app_id: str = "org.mozilla.firefox",
    *,
    name: str = "Firefox",
    installation: str = "user",
    kind: str = "app",
) -> Any:
    from dendro.core.flatpak_inventory import FlatpakEntry

    return FlatpakEntry(
        kind=kind,
        name=name,
        application_id=app_id,
        version="1.0",
        branch="stable",
        arch="x86_64",
        origin="flathub",
        installation=installation,
        ref=f"{kind}/{app_id}/x86_64/stable",
        installed_size_text="10 MB",
        installed_size_bytes=10_000_000,
        runtime="",
    )


class _RecordingPool:
    def __init__(self, *, fail: bool = False) -> None:
        self.started: list[Any] = []
        self.fail = fail

    def start(self, worker: Any) -> None:
        if self.fail:
            raise RuntimeError("pool closed")
        self.started.append(worker)


def test_flatpak_maintenance_dialogs_hardening(qt_env: Any) -> None:
    from PyQt6.QtCore import QEvent, Qt

    from dendro.core.flatpak_advanced import (
        FlatpakHistoryEntry,
        FlatpakMaskEntry,
        FlatpakRepairReport,
    )
    from dendro.ui import flatpak_maintenance_dialogs as md

    # ---- Masks dialog ----
    pool: Any = _RecordingPool()
    masks_dlg = md.FlatpakMasksDialog(thread_pool=pool)
    try:
        assert masks_dlg.isModal() is True
        assert masks_dlg.status_label.textFormat() == Qt.TextFormat.PlainText
        masks_dlg.set_masks(
            (
                FlatpakMaskEntry("org.example.One", "user"),
                FlatpakMaskEntry("org.example.Two", "system"),
            )
        )
        masks_dlg.table.selectRow(1)
        assert masks_dlg.selected_mask() == FlatpakMaskEntry(
            "org.example.Two", "system"
        )
        masks_dlg.table.clearSelection()
        assert masks_dlg.selected_mask() is None

        # Busy guard suppresses concurrent actions and refreshes.
        masks_dlg._busy = True
        masks_dlg.pattern_input.setText("org.example.Three")
        masks_dlg._on_add_mask_clicked()
        masks_dlg.refresh_masks()
        assert pool.started == []
        masks_dlg._busy = False

        # Stale serials and non-entry payloads are safely handled.
        masks_dlg._load_serial = 5
        masks_dlg._on_masks_loaded(4, (FlatpakMaskEntry("stale", "user"),))
        assert masks_dlg.table.rowCount() == 2
        masks_dlg._on_masks_loaded(5, ["not-an-entry", FlatpakMaskEntry("ok", "user")])
        assert masks_dlg.table.rowCount() == 1

        # Null events are safe no-ops.
        masks_dlg.changeEvent(None)
        masks_dlg.showEvent(None)
        masks_dlg.closeEvent(None)

        # After reject(), _closing blocks new refreshes.
        masks_dlg.reject()
        assert masks_dlg._closing is True
        masks_dlg.refresh_masks()
        assert pool.started == []
    finally:
        masks_dlg.reject()
        masks_dlg.deleteLater()

    # ---- History dialog ----
    hist_pool: Any = _RecordingPool()
    hist_dlg = md.FlatpakHistoryDialog(thread_pool=hist_pool)
    try:
        assert hist_dlg.isModal() is True
        assert md._matches_change_filter("install", "install") is True
        assert md._matches_change_filter("install bundle", "install") is True
        assert md._matches_change_filter("uninstall", "install") is False
        assert md._matches_change_filter("uninstall", "uninstall") is True

        install_entry = FlatpakHistoryEntry(
            time="2026-12-01 10:00",
            change="install",
            ref="app/org.a.App/x86_64/stable",
            application="org.a.App",
            arch="x86_64",
            branch="stable",
            installation="user",
            remote="flathub",
            old_commit="",
            commit="aaaa1111",
            user="u",
            tool="flatpak",
        )
        uninstall_entry = FlatpakHistoryEntry(
            time="2026-12-02 10:00",
            change="uninstall",
            ref="app/org.b.App/x86_64/stable",
            application="org.b.App",
            arch="x86_64",
            branch="stable",
            installation="user",
            remote="flathub",
            old_commit="bbbb2222",
            commit="",
            user="u",
            tool="flatpak",
        )
        hist_dlg.set_entries((install_entry, uninstall_entry))
        hist_dlg.change_combo.setCurrentIndex(hist_dlg.change_combo.findData("install"))
        assert hist_dlg.table.rowCount() == 1
        hist_dlg.table.selectRow(0)
        assert "aaaa1111" in hist_dlg.detail_view.toPlainText()
        assert hist_dlg.copy_commit_btn.isEnabled() is True

        hist_dlg.table.clearSelection()
        assert hist_dlg.copy_commit_btn.isEnabled() is False

        hist_dlg.changeEvent(None)
        hist_dlg.changeEvent(QEvent(QEvent.Type.FontChange))
        hist_dlg.showEvent(None)
        hist_dlg.reject()
        hist_dlg.refresh_history()
        assert hist_pool.started == []
    finally:
        hist_dlg.reject()
        hist_dlg.deleteLater()

    # ---- Repair dialog ----
    rep_pool: Any = _RecordingPool()
    rep_dlg = md.FlatpakRepairDialog(thread_pool=rep_pool)
    try:
        assert rep_dlg.isModal() is True
        rep_dlg.scope_combo.setCurrentIndex(rep_dlg.scope_combo.findData("system"))
        rep_dlg.reinstall_all_chk.setChecked(True)
        assert rep_dlg.terminal_label.text().endswith("--reinstall-all")
        # System non-dry-run repair is refused.
        rep_dlg._on_repair_user_clicked()
        assert rep_pool.started == []

        # Start dry run; second call while active is ignored.
        rep_dlg._on_verify_clicked()
        assert len(rep_pool.started) == 1
        active = rep_dlg._active_worker
        assert active is not None
        rep_dlg._on_verify_clicked()
        assert len(rep_pool.started) == 1

        # Output lines are inserted as literal plain text, never parsed as HTML.
        rep_dlg._on_repair_line(rep_dlg._serial, "<b>raw tag</b>")
        assert rep_dlg.output_view.toPlainText() == "<b>raw tag</b>"
        rep_dlg._on_repair_line(rep_dlg._serial - 1, "stale")
        assert "stale" not in rep_dlg.output_view.toPlainText()

        # Cancel disables button immediately and cancels worker.
        rep_dlg._on_cancel_clicked()
        assert rep_dlg.cancel_btn.isEnabled() is False
        assert active.cancellable is not None
        assert active.cancellable.cancel_requested is True

        # Finished clears active worker and re-enables controls.
        rep_dlg._on_repair_finished(
            rep_dlg._serial,
            FlatpakRepairReport(
                scope="system",
                dry_run=True,
                reinstall_all=True,
                command=(),
                exit_code=0,
                lines=(),
                issues_found=0,
                manual_command="sudo flatpak repair --system --reinstall-all",
            ),
        )
        assert rep_dlg._active_worker is None
        assert rep_dlg.verify_btn.isEnabled() is True

        # Start failure recovers cleanly.
        rep_pool.fail = True
        rep_dlg._on_verify_clicked()
        assert rep_dlg._active_worker is None
        assert rep_dlg.verify_btn.isEnabled() is True
        assert "Could not start Flatpak repair" in rep_dlg.status_label.text()
    finally:
        rep_dlg.reject()
        rep_dlg.deleteLater()

    _flush_deferred_deletes(qt_env)


def test_flatpak_remotes_widget_hardening(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtWidgets import QDialog, QMessageBox

    from dendro.core.flatpak_remotes import FlatpakRemote
    from dendro.ui import flatpak_remotes_widget as rw_mod

    assert not hasattr(rw_mod.FlatpakRemotesWidget, "action_started")
    assert not hasattr(rw_mod.FlatpakRemotesWidget, "inventory_changed")

    pool: Any = _RecordingPool()
    done_returns = [False]
    serial_box = [0]
    done_calls: list[tuple[int, str, str]] = []
    failed_calls: list[tuple[int, str, str]] = []

    def _begin(op: str, msg: str, cancel: Any) -> int:
        serial_box[0] += 1
        return serial_box[0]

    def _done(s: int, op: str, msg: str) -> bool:
        done_calls.append((s, op, msg))
        return done_returns[0]

    def _failed(s: int, op: str, detail: str) -> bool:
        failed_calls.append((s, op, detail))
        return True

    widget = rw_mod.FlatpakRemotesWidget(
        on_begin_action=_begin,
        on_action_done=_done,
        on_action_failed=_failed,
        thread_pool=pool,
    )
    refresh_calls = [0]
    monkeypatch.setattr(
        widget,
        "refresh_remotes",
        lambda: refresh_calls.__setitem__(0, refresh_calls[0] + 1),
    )
    try:
        # Stale / unknown mutation serial is ignored.
        widget._on_mutation_succeeded(999, "ghost")
        assert done_calls == []
        assert refresh_calls == [0]

        # When parent rejects a mutation result, refresh_remotes is NOT called.
        widget._start_mutation("remote", "Adding…", lambda: "ok")
        assert len(pool.started) == 1
        done_returns[0] = False
        widget._on_mutation_succeeded(1, "ok")
        assert refresh_calls == [0]
        # Duplicate delivery for same serial is ignored (popped).
        widget._on_mutation_succeeded(1, "ok")
        assert len(done_calls) == 1

        # When parent accepts, refresh_remotes runs even if _busy flipped True.
        widget._start_mutation("remote", "Toggling…", lambda: "ok")
        widget.set_parent_busy(True)
        done_returns[0] = True
        widget._on_mutation_succeeded(2, "ok")
        assert refresh_calls == [1]
        widget.set_parent_busy(False)

        # Invalid picker scope is rejected.
        widget.remote_picker.addItem("bad", ("flathub", "bogus"))
        widget.remote_picker.setCurrentIndex(0)
        before = len(pool.started)
        widget._on_load_apps_clicked()
        assert len(pool.started) == before

        # Loaded remotes filter invalid entries and preserve selection across retranslate.
        r1 = FlatpakRemote(
            name="flathub",
            title="Flathub",
            url="https://flathub.org",
            installation="user",
            enabled=True,
            subset="",
            filter_path="",
            options=(),
        )
        r2 = FlatpakRemote(
            name="fedora",
            title="Fedora",
            url="oci+https://registry.fedoraproject.org",
            installation="system",
            enabled=False,
            subset="",
            filter_path="",
            options=("disabled",),
        )
        widget._remotes_serial = 3
        widget._on_remotes_loaded(3, [r1, "bad", r2])
        assert widget.remotes_table.rowCount() == 2
        widget.remotes_table.selectRow(1)
        widget.retranslate()
        assert widget.selected_remote() == r2

        # Nested QMessageBox.question re-checks busy/closing before mutating.
        def _busy_yes(*_a: Any, **_k: Any) -> QMessageBox.StandardButton:
            widget.set_parent_busy(True)
            return QMessageBox.StandardButton.Yes

        monkeypatch.setattr(rw_mod.QMessageBox, "question", _busy_yes)
        before = len(pool.started)
        widget._on_remove_remote_clicked()
        assert len(pool.started) == before
        widget.set_parent_busy(False)

        # Nested _AddRemoteDialog re-checks busy after exec().
        def _busy_exec(self_dlg: Any) -> int:
            self_dlg.name_edit.setText("extra")
            self_dlg.url_edit.setText("https://example.org/repo.flatpakrepo")
            widget.set_parent_busy(True)
            return int(QDialog.DialogCode.Accepted)

        monkeypatch.setattr(rw_mod._AddRemoteDialog, "exec", _busy_exec)
        before = len(pool.started)
        widget._on_add_remote_clicked()
        assert len(pool.started) == before
        widget.set_parent_busy(False)

        # Install start failure passes install-specific template and cleans pending map.
        pool.fail = True
        widget._start_mutation(
            "install",
            "Installing…",
            lambda: "ok",
            refresh_remotes_after=False,
            start_error_template="Could not start Flatpak install: {error_type}: {error}",
        )
        assert not widget._pending_mutations
        assert "Could not start Flatpak install: RuntimeError" in failed_calls[-1][2]
        assert refresh_calls == [1]

        widget.resizeEvent(None)
        widget.changeEvent(None)
        widget.closeEvent(None)
    finally:
        widget.shutdown()
        assert widget._worker_scope._state.closed is True
        widget.deleteLater()

    # Standalone widget collects cleanly without reference cycles.
    def _build_standalone() -> weakref.ref[Any]:
        w = rw_mod.FlatpakRemotesWidget()
        ref = weakref.ref(w)
        w.shutdown()
        w.deleteLater()
        return ref

    ref = _build_standalone()
    _flush_deferred_deletes(qt_env)
    assert ref() is None


def test_flatpak_permissions_widget_hardening(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtWidgets import QMessageBox

    from dendro.core.flatpak_permissions import combine_permissions
    from dendro.ui import flatpak_permissions_widget as pw_mod

    pool: Any = _RecordingPool()
    widget = pw_mod.FlatpakPermissionsWidget(thread_pool=pool)
    try:
        content = widget.scroll_area.widget()
        assert content is not None and content.autoFillBackground() is False
        vp = widget.scroll_area.viewport()
        assert vp is not None and vp.autoFillBackground() is False
        assert widget.app_label.buddy() is widget.app_combo

        reloads: list[tuple[str, str]] = []
        orig_reload = widget.reload_current

        def _track_reload() -> None:
            reloads.append((widget.selected_app_id(), widget.selected_app_scope()))

        monkeypatch.setattr(widget, "reload_current", _track_reload)
        user_ff = _sample_entry("org.mozilla.firefox", installation="user")
        sys_ff = _sample_entry("org.mozilla.firefox", installation="system")
        calc = _sample_entry("org.gnome.Calculator", name="Calc", installation="user")
        widget.set_installed_entries((user_ff, sys_ff))
        widget.select_app("org.mozilla.firefox", installation="system")
        assert widget.selected_app_scope() == "system"

        # Mark system Firefox loaded; re-selecting same (id, scope) skips reload.
        widget._load_serial = 1
        widget._on_permissions_loaded(
            1, combine_permissions("org.mozilla.firefox", "", "")
        )
        reloads.clear()
        widget.select_app("org.mozilla.firefox", installation="system")
        assert reloads == []

        # Removing system Firefox preserves user Firefox and reloads (not stale perms).
        widget.set_installed_entries((user_ff, calc))
        assert widget.selected_app_scope() == "user"
        assert widget._current_perms is None
        assert reloads == [("org.mozilla.firefox", "user")]

        # Removing user Firefox altogether drops stale perms and reloads Calculator.
        widget._on_permissions_loaded(
            1, combine_permissions("org.mozilla.firefox", "", "")
        )
        reloads.clear()
        widget.set_installed_entries((calc,))
        assert widget.selected_app_id() == "org.gnome.Calculator"
        assert widget._current_perms is None
        assert reloads == [("org.gnome.Calculator", "user")]

        # Restore real reload_current to test input preservation on start failure.
        monkeypatch.setattr(widget, "reload_current", orig_reload)
        widget._on_permissions_loaded(
            1, combine_permissions("org.gnome.Calculator", "", "")
        )
        pool.fail = True
        widget.custom_fs_input.setText("~/Projects")
        widget._on_add_custom_fs_clicked()
        assert widget.custom_fs_input.text() == "~/Projects"
        pool.fail = False
        widget._on_add_custom_fs_clicked()
        assert widget.custom_fs_input.text() == ""
        widget._applying = False

        # Nested QMessageBox.question aborts if selected app changes during prompt.
        def _switch_app_and_yes(*_a: Any, **_k: Any) -> QMessageBox.StandardButton:
            widget.app_combo.setCurrentIndex(-1)
            return QMessageBox.StandardButton.Yes

        monkeypatch.setattr(pw_mod.QMessageBox, "question", _switch_app_and_yes)
        before = len(pool.started)
        widget._on_reset_overrides_clicked()
        assert len(pool.started) == before

        # Non-FlatpakAppPermissions payload is ignored safely.
        widget._load_serial = 9
        widget._on_permissions_loaded(9, "unexpected")
        assert widget._current_perms is None
        assert widget._loading is False

        widget._on_app_changed(-1)
        widget.changeEvent(None)
        widget.closeEvent(None)
    finally:
        widget.shutdown()
        assert widget._worker_scope._state.closed is True
        widget.deleteLater()

    def _build_standalone() -> weakref.ref[Any]:
        w = pw_mod.FlatpakPermissionsWidget()
        ref = weakref.ref(w)
        w.shutdown()
        w.deleteLater()
        return ref

    ref = _build_standalone()
    _flush_deferred_deletes(qt_env)
    assert ref() is None


def test_flatpak_dialog_hardening(qt_env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QDialog, QLabel

    from dendro.core.flatpak_advanced import FlatpakMaskEntry
    from dendro.core.flatpak_inventory import FlatpakInventory
    from dendro.core.flatpak_maintenance import UnusedRuntimesPreview
    from dendro.core.flatpak_progress import FlatpakProgress
    from dendro.ui import flatpak_dialog as fd

    # Null theme_icon must not leave an un-laid-out orphan QLabel child.
    monkeypatch.setattr(fd, "theme_icon", lambda *_a, **_k: QIcon())
    pool: Any = _RecordingPool()
    dialog = fd.FlatpakInventoryDialog()
    dialog._thread_pool = pool
    try:
        assert dialog.objectName() == "FlatpakInventoryDialog"
        assert dialog.title_label.textFormat() == Qt.TextFormat.PlainText
        direct_labels = [
            child for child in dialog.children() if isinstance(child, QLabel)
        ]
        assert all(lbl.objectName() != "" for lbl in direct_labels)

        # _UpdateAllScopeDialog disables Update All when both boxes are unchecked.
        scope_dlg = fd._UpdateAllScopeDialog(
            has_user=True, has_system=True, parent=dialog
        )
        try:
            assert scope_dlg.isModal() is True
            assert scope_dlg.update_btn.isEnabled() is True
            scope_dlg.user_box.setChecked(False)
            scope_dlg.system_box.setChecked(False)
            assert scope_dlg.update_btn.isEnabled() is False
            scope_dlg.user_box.setChecked(True)
            assert scope_dlg.update_btn.isEnabled() is True
        finally:
            scope_dlg.reject()
            scope_dlg.deleteLater()

        # Progress clamps to [0, 100] and rejects invalid payloads.
        entry = _sample_entry()
        other = _sample_entry("org.gimp.GIMP", name="GIMP")
        serial = dialog.begin_loading()
        monkeypatch.setattr(dialog, "_start_masks_refresh", lambda: None)
        dialog.show_inventory_if_current(
            serial, FlatpakInventory(entries=(entry, other))
        )
        dialog.table.selectRow(0)
        selected_before = dialog.selected_entry()
        assert selected_before is not None

        # Mask update preserves selected entry.
        dialog._mask_serial = 2
        dialog._on_masks_loaded(
            2, (FlatpakMaskEntry(selected_before.application_id, "user"),)
        )
        assert dialog.selected_entry() == selected_before

        # show_error_if_current bumps _mask_serial to discard late masks.
        stale_mask_serial = dialog._mask_serial
        err_serial = dialog.begin_loading()
        dialog.show_error_if_current(err_serial, "boom")
        assert dialog._mask_serial > stale_mask_serial
        dialog._on_masks_loaded(
            stale_mask_serial, (FlatpakMaskEntry("org.example.Stale", "user"),)
        )
        assert dialog._masks == ()

        # Reload entries for progress / re-entrancy / retranslate checks.
        s2 = dialog.begin_loading()
        dialog.show_inventory_if_current(s2, FlatpakInventory(entries=(entry,)))
        upd_serial = dialog.begin_action(entry, "update")
        assert (
            dialog.show_update_progress_if_current(upd_serial, "not-progress") is False
        )

        class _ExtremeProgress(FlatpakProgress):
            @property
            def overall_percent(self) -> int:
                return int(self.percent or 0)

        assert (
            dialog.show_update_progress_if_current(
                upd_serial,
                _ExtremeProgress(stage="updating", steps=("app",), percent=150),
            )
            is True
        )
        assert dialog.progress_bar.value() == 100
        assert (
            dialog.show_update_progress_if_current(
                upd_serial,
                _ExtremeProgress(stage="updating", steps=("app",), percent=-10),
            )
            is True
        )
        assert dialog.progress_bar.value() == 0

        # retranslate() preserves status text while an action is pending.
        dialog.status_label.setText("Keep busy status")
        dialog.retranslate()
        assert dialog.status_label.text() == "Keep busy status"

        # Busy guards suppress concurrent clicks.
        before = len(pool.started)
        dialog._on_refresh_clicked()
        dialog._on_clean_unused_clicked()
        assert len(pool.started) == before

        # Finish action so we can test nested modal re-entrancy guard.
        monkeypatch.setattr(fd, "start_flatpak_refresh", lambda *_a, **_k: None)
        dialog.show_update_done_if_current(upd_serial, "Updated")
        dialog.table.selectRow(0)

        def _mutate_during_confirm(*_a: Any, **_k: Any) -> fd.UninstallChoice:
            dialog._pending = "refresh"
            return fd.UninstallChoice(delete_data=False, remove_runtime=False)

        monkeypatch.setattr(fd, "confirm_uninstall", _mutate_during_confirm)
        started_uninstalls: list[Any] = []
        monkeypatch.setattr(
            fd,
            "start_flatpak_uninstall",
            lambda *a, **k: started_uninstalls.append(a),
        )
        dialog._on_uninstall_clicked()
        assert started_uninstalls == []
        dialog._pending = None

        # Unused preview rejects invalid payload and clears pending state.
        p_serial = dialog.begin_external_action(
            "cleanup_preview", "Checking…", show_progress=False
        )
        assert dialog.show_unused_preview_if_current(p_serial, "bad") is False
        assert dialog._pending is None

        # Unused preview re-entrancy: if another action begins during exec, skip cleanup.
        rt = _sample_entry("org.gnome.Platform", name="Platform", kind="runtime")
        p_serial2 = dialog.begin_external_action(
            "cleanup_preview", "Checking…", show_progress=False
        )

        def _accept_while_busy(_self: Any) -> int:
            dialog._pending = "refresh"
            return int(QDialog.DialogCode.Accepted)

        monkeypatch.setattr(fd._UnusedRuntimesDialog, "exec", _accept_while_busy)
        cleanup_calls: list[Any] = []
        monkeypatch.setattr(
            fd,
            "start_flatpak_unused_cleanup",
            lambda *a, **k: cleanup_calls.append(a),
        )
        assert (
            dialog.show_unused_preview_if_current(
                p_serial2, UnusedRuntimesPreview(entries=(rt,))
            )
            is True
        )
        assert cleanup_calls == []
        dialog._pending = None

        # Safe null events and negative tab index.
        dialog.changeEvent(None)
        dialog.showEvent(None)
        dialog.resizeEvent(None)
        dialog.closeEvent(None)
        dialog._on_tab_changed(-1)

        # Reject shuts down child widgets and dialog scope.
        dialog.reject()
        assert dialog._closing is True
        assert dialog.remotes_widget._closing is True
        assert dialog.permissions_widget._closing is True
        assert dialog._worker_scope._state.closed is True
    finally:
        dialog._pending = None
        dialog.reject()
        dialog.deleteLater()

    # Worker from start_flatpak_action(..., "update") has no reference cycle.
    def _start_and_drop_update_worker() -> tuple[weakref.ref[Any], weakref.ref[Any]]:
        d = fd.FlatpakInventoryDialog()
        p: Any = _RecordingPool()
        fd.start_flatpak_action(d, p, _sample_entry(), "update")
        wref = weakref.ref(p.started[0])
        dref = weakref.ref(d)
        p.started.clear()
        d._pending = None
        d.reject()
        d.deleteLater()
        return dref, wref

    dref, wref = _start_and_drop_update_worker()
    _flush_deferred_deletes(qt_env)
    gc.collect()
    assert dref() is None
    assert wref() is None
