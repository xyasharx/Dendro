"""Regression tests for Component 29 (``dendro.ui.appimage_dialog``) hardening."""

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

from dendro.core import appimage_workers as core_workers
from dendro.core.appimage_elf import AppImageUpdateSpec
from dendro.core.appimage_inventory import (
    AppImageEntry,
    AppImageInventory,
    ExternalAppImageTools,
)
from dendro.core.appimage_updater import AppImageError, AppImageUpdateCheckResult
from dendro.core.github_api import GitHubRateLimitCheckResult, GitHubRateLimitInfo

MODULE_PATH = Path(__file__).resolve().parents[1] / "dendro/ui/appimage_dialog.py"
_MISSING_QT_LIB_MARKERS = ("libxkbcommon", "libGL", "libEGL")


def _parse_module() -> tuple[str, ast.Module]:
    source = MODULE_PATH.read_text(encoding="utf-8")
    return source, ast.parse(source, filename=str(MODULE_PATH))


def _find_class(tree: ast.Module, name: str) -> ast.ClassDef:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"Class {name!r} not found")


def _find_method(cls: ast.ClassDef, name: str) -> ast.FunctionDef:
    for node in cls.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"Method {cls.name}.{name} not found")


def _import_qt_widgets_or_skip() -> tuple[Any, Any, Any, Any]:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PyQt6 import QtCore, QtGui, QtWidgets

        import dendro.ui.appimage_dialog as dialog_mod
    except ImportError as exc:
        msg = str(exc)
        if any(marker in msg for marker in _MISSING_QT_LIB_MARKERS):
            pytest.skip(f"Headless GUI library unavailable: {msg}")
        raise
    return QtCore, QtGui, QtWidgets, dialog_mod


@pytest.fixture
def qt_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[dict[str, Any]]:
    QtCore, QtGui, QtWidgets, dialog_mod = _import_qt_widgets_or_skip()
    app = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])

    scan_dir = tmp_path / "Applications"
    scan_dir.mkdir()
    monkeypatch.setattr(dialog_mod, "load_scan_directories", lambda: (str(scan_dir),))
    monkeypatch.setattr(
        dialog_mod, "default_scan_directories", lambda: (str(scan_dir),)
    )
    monkeypatch.setattr(dialog_mod, "load_include_prereleases", lambda: False)
    monkeypatch.setattr(dialog_mod, "save_include_prereleases", lambda v: bool(v))
    monkeypatch.setattr(dialog_mod, "get_cached_rate_limit", lambda: None)

    class _EmptyToken:
        token = ""
        backend = "none"

    monkeypatch.setattr(dialog_mod, "load_github_token", lambda: _EmptyToken())

    def _drain() -> None:
        for _ in range(2):
            QtCore.QCoreApplication.sendPostedEvents(
                None, QtCore.QEvent.Type.DeferredDelete
            )
            app.processEvents()

    yield {
        "QtCore": QtCore,
        "QtGui": QtGui,
        "QtWidgets": QtWidgets,
        "mod": dialog_mod,
        "app": app,
        "scan_dir": scan_dir,
        "drain": _drain,
    }
    _drain()


def _make_entry(
    base: Path,
    name: str = "DemoApp",
    version: str = "1.0.0",
    *,
    executable: bool = True,
    desktop_entry_path: str = "",
    custom_url: str = "",
) -> AppImageEntry:
    file_path = base / f"{name}.AppImage"
    spec = (
        AppImageUpdateSpec(
            transport="github_release",
            raw_info=custom_url,
            owner="example",
            repo=name.lower(),
            supported_builtin=True,
            source_origin="custom",
        )
        if custom_url
        else None
    )
    return AppImageEntry(
        name=name,
        file_path=str(file_path),
        directory=str(base),
        version=version,
        arch="x86_64",
        size_bytes=1024 * 1024,
        appimage_type="Type 2",
        payload_fs="squashfs",
        executable=executable,
        signed_elf=False,
        desktop_entry_path=desktop_entry_path,
        update_spec=spec,
        raw_update_info=custom_url,
        custom_update_url=custom_url,
        manager_source="Manual",
    )


# ---------------------------------------------------------------------------
# Static / AST & real-worker interface checks (always execute)
# ---------------------------------------------------------------------------


def test_real_core_workers_import_and_expose_cancel() -> None:
    expected = (
        "AppImageApplyUpdateWorker",
        "AppImageDigestWorker",
        "AppImageInventoryWorker",
        "AppImageUpdateCheckWorker",
        "GitHubRateLimitWorker",
    )
    for cls_name in expected:
        cls = getattr(core_workers, cls_name)
        assert inspect.isclass(cls)
        assert callable(getattr(cls, "cancel", None)), f"{cls_name} missing .cancel()"


def test_appimage_dialog_exports_and_static_cleanliness() -> None:
    source, tree = _parse_module()
    exported: tuple[str, ...] | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    exported = ast.literal_eval(node.value)
    assert exported == (
        "APPIMAGE_COLUMNS",
        "AppImageManagerDialog",
        "RemoveAppImageChoice",
        "start_appimage_refresh",
    )
    assert "_close_after_action" not in source
    assert "blockSignals(" not in source
    assert "cast(" not in source
    assert "installEventFilter(self._row_fitter)" not in source
    assert "self.resize(" not in source
    assert "DialogPrimaryBtn" not in source
    assert "DialogActionBtn" not in source
    assert "PlanWarningLabel" not in source

    # No inline lambdas on itemDoubleClicked or lazy PyQt6 imports inside methods.
    meta_cls = _find_class(tree, "_AppImageMetadataDialog")
    copy_fn = _find_method(meta_cls, "_on_copy_path")
    assert not any(
        isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(copy_fn)
    )
    mgr_cls = _find_class(tree, "AppImageManagerDialog")
    init_ui = _find_method(mgr_cls, "_init_ui")
    for call in ast.walk(init_ui):
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "connect"
            and isinstance(call.func.value, ast.Attribute)
            and call.func.value.attr == "itemDoubleClicked"
        ):
            assert not any(isinstance(arg, ast.Lambda) for arg in call.args)


def test_all_scoped_workers_guarded_and_signals_pass_worker() -> None:
    _, tree = _parse_module()
    parent_map: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent_map[child] = node

    start_calls = 0
    connect_calls = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id == "start_scoped_worker":
            start_calls += 1
            kw = {k.arg: k.value for k in node.keywords}
            assert (
                "raise_on_error" in kw
                and ast.literal_eval(kw["raise_on_error"]) is True
            )
            ancestors: list[ast.AST] = []
            cur: ast.AST | None = node
            while cur in parent_map:
                cur = parent_map[cur]
                ancestors.append(cur)
            assert any(isinstance(a, ast.Try) for a in ancestors), (
                f"start_scoped_worker at line {node.lineno} missing try/except"
            )
        elif (
            isinstance(node.func, ast.Name) and node.func.id == "connect_scoped_signal"
        ):
            connect_calls += 1
            kw_names = {k.arg for k in node.keywords}
            assert "worker" in kw_names, (
                f"connect_scoped_signal at line {node.lineno} missing worker="
            )

    assert start_calls == 5
    assert connect_calls >= 13


def test_metadata_dialog_uses_unowned_pool_and_shuts_down_in_done() -> None:
    source, tree = _parse_module()
    meta_cls = _find_class(tree, "_AppImageMetadataDialog")
    init_fn = _find_method(meta_cls, "__init__")
    scope_calls = [
        n
        for n in ast.walk(init_fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "WorkerScope"
    ]
    assert len(scope_calls) == 1
    kw = {k.arg: k.value for k in scope_calls[0].keywords}
    assert "thread_pool" in kw and ast.literal_eval(kw["thread_pool"]) is None

    for method_name in ("done", "closeEvent"):
        fn = _find_method(meta_cls, method_name)
        assert "_shutdown_workers" in (ast.get_source_segment(source, fn) or "")


def test_modal_subdialogs_cleaned_up_in_finally_with_liveness_checks() -> None:
    source, tree = _parse_module()
    mgr_cls = _find_class(tree, "AppImageManagerDialog")
    for method_name in ("_on_remove_clicked", "_on_inspect_clicked"):
        fn = _find_method(mgr_cls, method_name)
        seg = ast.get_source_segment(source, fn) or ""
        assert "deleteLater()" in seg
        assert "is_qobject_alive(self)" in seg
        assert any(isinstance(n, ast.Try) and n.finalbody for n in ast.walk(fn))

    for method_name in ("showEvent", "resizeEvent", "changeEvent", "closeEvent"):
        fn = _find_method(mgr_cls, method_name)
        seg = ast.get_source_segment(source, fn) or ""
        assert "if a0 is None:" in seg

    populate = _find_method(mgr_cls, "_populate_table")
    pop_seg = ast.get_source_segment(source, populate) or ""
    assert "QSignalBlocker" in pop_seg
    assert "nullcontext()" in pop_seg
    assert "setSortingEnabled(was_sorting)" in pop_seg


# ---------------------------------------------------------------------------
# Live PyQt6 GUI regression tests (run on Fedora 44/45 CI and GUI hosts)
# ---------------------------------------------------------------------------


def test_dialog_chrome_auto_default_object_names_and_scroll_autofill(
    qt_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    QtWidgets = qt_env["QtWidgets"]
    QtGui = qt_env["QtGui"]
    mod = qt_env["mod"]
    scan_dir = qt_env["scan_dir"]

    # Force null icon to verify no orphan QLabel(self) is created.
    monkeypatch.setattr(mod, "app_icon", lambda *a, **kw: QtGui.QIcon())
    dialog = mod.AppImageManagerDialog()
    try:
        assert dialog.objectName() == "AppImageManagerDialog"
        assert dialog.minimumWidth() <= dialog.width()
        assert dialog.minimumHeight() <= dialog.height()

        non_default_btns = [
            b for b in dialog.findChildren(QtWidgets.QPushButton) if not b.isDefault()
        ]
        assert non_default_btns
        assert all(not b.autoDefault() for b in non_default_btns)

        # Every direct child QLabel in the header without objectName should not be an orphan blank label.
        orphan_labels = [
            lbl
            for lbl in dialog.children()
            if isinstance(lbl, QtWidgets.QLabel)
            and lbl.objectName() == ""
            and lbl.text() == ""
            and lbl.pixmap().isNull()
        ]
        assert orphan_labels == []

        for sa in dialog.findChildren(QtWidgets.QScrollArea):
            widget = sa.widget()
            viewport = sa.viewport()
            assert widget is not None and not widget.autoFillBackground()
            assert viewport is not None and not viewport.autoFillBackground()

        entry = _make_entry(scan_dir, "Alpha")
        monkeypatch.setattr(mod, "start_scoped_worker", lambda *a, **kw: None)
        meta = mod._AppImageMetadataDialog(entry, dialog._thread_pool, dialog)
        try:
            assert meta.objectName() == "AppImageMetadataDialog"
            assert meta.isModal()
            for sa in meta.findChildren(QtWidgets.QScrollArea):
                assert sa.widget() is not None and not sa.widget().autoFillBackground()
                assert (
                    sa.viewport() is not None and not sa.viewport().autoFillBackground()
                )
        finally:
            meta.reject()
            meta.deleteLater()

        rem = mod._RemoveAppImageDialog(entry, dialog)
        try:
            assert rem.objectName() == "RemoveAppImageDialog"
            assert rem.isModal()
        finally:
            rem.reject()
            rem.deleteLater()
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_start_scoped_worker_failures_recover_all_paths(
    qt_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = qt_env["mod"]
    scan_dir = qt_env["scan_dir"]
    dialog = mod.AppImageManagerDialog()
    try:
        entry = _make_entry(scan_dir, "Alpha")
        dialog._on_inventory_loaded(
            dialog._request_serial,
            AppImageInventory(
                entries=(entry,),
                scan_dirs=(str(scan_dir),),
                tools=ExternalAppImageTools(),
            ),
        )

        def _boom(*_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("pool shut down")

        monkeypatch.setattr(mod, "start_scoped_worker", _boom)

        dialog.start_refresh()
        assert dialog._pending is None
        assert dialog._cancel is None
        assert dialog.progress_bar.isHidden()
        assert "pool shut down" in dialog.status_label.text()

        dialog._on_check_updates_clicked()
        assert dialog._pending is None
        assert dialog._cancel is None
        assert dialog.progress_bar.isHidden()
        assert "pool shut down" in dialog.status_label.text()

        dialog._start_apply_updates(((entry, None),), use_external_manager=False)
        assert dialog._pending is None
        assert dialog._cancel is None
        assert dialog.progress_bar.isHidden()
        assert "pool shut down" in dialog.status_label.text()

        dialog._on_test_token_clicked()
        assert dialog._pending is None
        assert dialog._cancel is None
        assert "pool shut down" in dialog.github_quota_label.text()

        meta = mod._AppImageMetadataDialog(entry, dialog._thread_pool, dialog)
        try:
            assert "pool shut down" in meta._digest_label.text()
        finally:
            meta.reject()
            meta.deleteLater()
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_malformed_payload_progress_clamp_and_cancel_exception(
    qt_env: dict[str, Any],
) -> None:
    mod = qt_env["mod"]
    dialog = mod.AppImageManagerDialog()
    try:
        dialog._request_serial = 3
        dialog._pending = "refresh"
        dialog.progress_bar.setVisible(True)
        dialog._on_inventory_loaded(3, "not-an-inventory")
        assert dialog._pending is None
        assert dialog.progress_bar.isHidden()

        dialog._request_serial = 4
        dialog._pending = "test_github_token"
        dialog._on_rate_limit_test_completed(4, "not-a-result")
        assert dialog._pending is None

        # Valid result clears _pending and records quota.
        dialog._request_serial = 5
        dialog._pending = "test_github_token"
        info = GitHubRateLimitInfo(limit=60, remaining=55, used=5, reset_epoch=0)
        dialog._on_rate_limit_test_completed(
            5, GitHubRateLimitCheckResult(status="ok", rate_limit=info, detail="ok")
        )
        assert dialog._pending is None

        # Progress clamping and indeterminate range.
        dialog._on_check_progress(5, 99, 10, "Alpha")
        assert dialog.progress_bar.maximum() == 10
        assert dialog.progress_bar.value() == 10
        dialog._on_check_progress(5, -5, 10, "Alpha")
        assert dialog.progress_bar.value() == 0

        dialog._on_apply_progress(5, 5, -3, "working")
        assert dialog.progress_bar.minimum() == 0
        assert dialog.progress_bar.maximum() == 0
        dialog._on_apply_progress(5, 250, 100, "done")
        assert dialog.progress_bar.maximum() == 100
        assert dialog.progress_bar.value() == 100

        # Cancel callback raising must not leave dialog wedged.
        dialog._pending = "apply_update"
        dialog._request_serial = 10
        dialog._cancel_requested = False

        def _bad_cancel() -> None:
            raise RuntimeError("cancel boom")

        dialog._cancel = _bad_cancel
        dialog._on_cancel_clicked()
        assert dialog._pending is None
        assert dialog._cancel is None
        assert dialog._request_serial == 11
        assert dialog.progress_bar.isHidden()
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_selection_preservation_and_no_ghost_selection(
    qt_env: dict[str, Any],
) -> None:
    mod = qt_env["mod"]
    scan_dir = qt_env["scan_dir"]
    dialog = mod.AppImageManagerDialog()
    try:
        a = _make_entry(scan_dir, "Alpha", "1.0")
        b = _make_entry(scan_dir, "Zeta", "2.0")
        dialog._on_inventory_loaded(
            dialog._request_serial,
            AppImageInventory(
                entries=(a, b),
                scan_dirs=(str(scan_dir),),
                tools=ExternalAppImageTools(),
            ),
        )
        dialog.table.selectRow(1)
        selected_before = dialog._selected_entry()
        assert selected_before is not None

        signals_fired = 0

        def _on_sel() -> None:
            nonlocal signals_fired
            signals_fired += 1

        dialog.table.itemSelectionChanged.connect(_on_sel)
        dialog._on_single_checked(
            dialog._request_serial,
            AppImageUpdateCheckResult(
                file_path=selected_before.file_path,
                status="up_to_date",
                available_version=selected_before.version,
            ),
        )
        selected_after = dialog._selected_entry()
        assert selected_after is not None
        assert selected_after.file_path == selected_before.file_path
        assert signals_fired == 0

        dialog.table.clearSelection()
        assert dialog._selected_entry() is None
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_modal_guards_busy_guards_and_drop_dedup(
    qt_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    QtCore = qt_env["QtCore"]
    QtWidgets = qt_env["QtWidgets"]
    mod = qt_env["mod"]
    scan_dir = qt_env["scan_dir"]
    other_dir = scan_dir.parent / "Extra"
    other_dir.mkdir()

    dialog = mod.AppImageManagerDialog()
    try:
        entry = _make_entry(scan_dir, "Alpha")
        dialog._on_inventory_loaded(
            dialog._request_serial,
            AppImageInventory(
                entries=(entry,),
                scan_dirs=(str(scan_dir), str(other_dir)),
                tools=ExternalAppImageTools(),
            ),
        )
        dialog.table.selectRow(0)

        # Double-click while busy does not open metadata dialog.
        opened = {"count": 0}

        def _fake_meta_exec(_self: Any) -> int:
            opened["count"] += 1
            return 0

        monkeypatch.setattr(mod._AppImageMetadataDialog, "exec", _fake_meta_exec)
        dialog._pending = "refresh"
        dialog._on_table_item_double_clicked(None)
        assert opened["count"] == 0

        # Prerelease toggle while busy reverts checkbox cleanly.
        dialog._on_prerelease_toggled(True)
        assert dialog.prerelease_checkbox.isChecked() is False
        dialog._pending = None

        # Remove dialog: entry vanished during exec -> remove_appimage NOT called.
        removed = {"called": False}
        monkeypatch.setattr(
            mod,
            "remove_appimage",
            lambda *a, **kw: removed.__setitem__("called", True),
        )

        def _fake_remove_exec(self: Any) -> int:
            dialog._entries = ()
            return int(QtWidgets.QDialog.DialogCode.Accepted)

        monkeypatch.setattr(mod._RemoveAppImageDialog, "exec", _fake_remove_exec)
        dialog._on_remove_clicked()
        assert removed["called"] is False

        # Add dir returning unchanged tuple does not trigger refresh.
        refreshed = {"called": False}
        monkeypatch.setattr(
            dialog, "start_refresh", lambda: refreshed.__setitem__("called", True)
        )
        monkeypatch.setattr(
            QtWidgets.QFileDialog, "getExistingDirectory", lambda *a, **kw: "/usr"
        )
        monkeypatch.setattr(mod, "save_scan_directories", lambda _d: dialog._scan_dirs)
        dialog._on_add_dir_clicked()
        assert refreshed["called"] is False

        # Drop deduplication and directory rejection.
        app_dir = scan_dir / "Fake.AppImage"
        app_dir.mkdir()
        app_file = scan_dir / "Real.AppImage"
        mime = QtCore.QMimeData()
        mime.setUrls(
            [
                QtCore.QUrl.fromLocalFile(str(app_file)),
                QtCore.QUrl.fromLocalFile(str(app_file)),
                QtCore.QUrl.fromLocalFile(str(app_dir)),
                QtCore.QUrl("https://example.com/remote.AppImage"),
                QtCore.QUrl.fromLocalFile(str(scan_dir / "notes.txt")),
            ]
        )

        class _FakeEvent:
            def mimeData(self) -> Any:
                return mime

        assert dialog._dropped_appimage_paths(_FakeEvent()) == [str(app_file)]

        # Drop install closes dialog during warning -> no refresh.
        calls = {"n": 0}

        def _install(p: str, _d: str) -> Path:
            calls["n"] += 1
            if calls["n"] == 1:
                return Path(p)
            raise AppImageError("bad image")

        monkeypatch.setattr(mod, "install_local_appimage", _install)

        def _warn_close(*_a: Any, **_kw: Any) -> Any:
            dialog._closing = True
            return QtWidgets.QMessageBox.StandardButton.Ok

        monkeypatch.setattr(QtWidgets.QMessageBox, "warning", _warn_close)
        dialog._install_dropped_appimages(
            [str(app_file), str(scan_dir / "Bad.AppImage")]
        )
        assert refreshed["called"] is False
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_metadata_dialog_clear_custom_oserror_and_done_shutdown(
    qt_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = qt_env["mod"]
    scan_dir = qt_env["scan_dir"]
    dialog = mod.AppImageManagerDialog()
    try:
        monkeypatch.setattr(mod, "start_scoped_worker", lambda *a, **kw: None)
        entry = _make_entry(
            scan_dir,
            "CustomApp",
            custom_url="https://github.com/example/customapp",
        )
        meta = mod._AppImageMetadataDialog(entry, dialog._thread_pool, dialog)
        try:

            def _fail_save(*_a: Any, **_kw: Any) -> None:
                raise OSError("disk full")

            monkeypatch.setattr(mod, "save_custom_appimage_override", _fail_save)
            meta._on_clear_custom_url()
            assert meta.metadata_changed is False
            assert "disk full" in meta.source_feedback_label.text()

            monkeypatch.setattr(
                mod, "save_custom_appimage_override", lambda *a, **kw: None
            )
            meta._on_clear_custom_url()
            assert meta.metadata_changed is True
            assert "Custom" not in meta.update_source_label.text()
            assert "github.com" not in meta.update_locator_label.text()

            # accept() triggers done() -> shutdown without blocking parent pool.
            meta.accept()
            assert meta._closing is True
            assert meta._worker_scope._state.closed is True
            meta._on_digest_computed(entry.file_path, "deadbeef")
            assert meta._digest_label.text() != "deadbeef"
        finally:
            meta.deleteLater()
    finally:
        dialog.reject()
        dialog.deleteLater()


def test_clear_token_oserror_and_shutdown_gc(
    qt_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = qt_env["mod"]
    drain = qt_env["drain"]

    dialog = mod.AppImageManagerDialog()
    ref = weakref.ref(dialog)
    dialog._token_backend = "file"
    monkeypatch.setattr(
        mod,
        "clear_github_token",
        lambda: (_ for _ in ()).throw(OSError("readonly")),
    )
    dialog._on_clear_token_clicked()
    assert dialog._token_backend == "file"
    assert "readonly" in dialog.github_quota_label.text()

    # Shutdown stops quota timer, bumps serial, blocks late restart, and tolerates cancel error.
    dialog._quota_timer.start()
    dialog._cancel = lambda: (_ for _ in ()).throw(RuntimeError("cancel err"))
    serial_before = dialog._request_serial
    dialog.reject()
    assert dialog._closing is True
    assert dialog._request_serial > serial_before
    assert not dialog._quota_timer.isActive()

    # Late update_rate_limit_views and start_appimage_refresh must be no-ops.
    dialog._rate_limit_info = GitHubRateLimitInfo(
        limit=60,
        remaining=0,
        used=60,
        reset_epoch=9_999_999_999,
        rate_limited=True,
    )
    dialog._rate_limit_banner_dismissed = False
    dialog._update_rate_limit_views()
    assert not dialog._quota_timer.isActive()
    dialog._on_quota_tick()
    assert not dialog._quota_timer.isActive()
    mod.start_appimage_refresh(dialog)
    assert dialog._pending is None

    # Null events are safe.
    dialog.showEvent(None)
    dialog.resizeEvent(None)
    dialog.changeEvent(None)
    dialog.closeEvent(None)
    dialog.dragEnterEvent(None)
    dialog.dragMoveEvent(None)
    dialog.dropEvent(None)

    dialog.deleteLater()
    del dialog
    drain()
    gc.collect()
    assert ref() is None
