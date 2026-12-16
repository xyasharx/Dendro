"""Hardening regression tests for Component 23 MainWindow mixin modules.

Covers:
- ``dendro.ui.main_window_actions``
- ``dendro.ui.main_window_inspector``
- ``dendro.ui.main_window_queries``
"""

from __future__ import annotations

import ast
import contextlib
import inspect
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C23_MODULES = (
    "main_window_actions",
    "main_window_inspector",
    "main_window_queries",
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


def _require_qt_widgets() -> tuple[Any, Any, Any, Any]:
    """Import PyQt6 widgets or skip solely when native GUI libs are absent."""
    try:
        from PyQt6 import QtCore, QtGui, QtWidgets
    except ImportError as exc:
        msg = str(exc)
        if any(lib in msg for lib in ("libxkbcommon", "libGL", "libEGL")):
            pytest.skip(f"Headless host lacks native GUI library: {msg}")
        raise

    app: Any = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])
    return QtCore, QtGui, QtWidgets, app


@pytest.fixture
def qt_env():
    """Provide ``(QtCore, QtGui, QtWidgets, track)`` without requiring ``pytest-qt``."""
    QtCore, QtGui, QtWidgets, _app = _require_qt_widgets()
    tracked: list[object] = []

    def _track(widget: Any) -> Any:
        tracked.append(widget)
        return widget

    yield QtCore, QtGui, QtWidgets, _track
    for widget in reversed(tracked):
        with contextlib.suppress(RuntimeError):
            close = getattr(widget, "close", None)
            if callable(close):
                close()
            delete_later = getattr(widget, "deleteLater", None)
            if callable(delete_later):
                delete_later()


# ---------------------------------------------------------------------------
# Static AST / contract tests (always run, including headless without QtGui)
# ---------------------------------------------------------------------------


def test_c23_modules_declare_future_annotations_and_exports() -> None:
    for name in _C23_MODULES:
        _src, tree = _read_module_ast(name)
        has_future = any(
            isinstance(node, ast.ImportFrom)
            and node.module == "__future__"
            and any(alias.name == "annotations" for alias in node.names)
            for node in tree.body
        )
        assert has_future, f"{name} missing from __future__ import annotations"
        has_all = any(
            isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "__all__"
                for target in node.targets
            )
            for node in tree.body
        )
        assert has_all, f"{name} missing __all__"

    _insp_src, insp_tree = _read_module_ast("main_window_inspector")
    insp_all: set[str] = set()
    for node in insp_tree.body:
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
            and isinstance(node.value, (ast.Tuple, ast.List))
        ):
            insp_all = {
                elt.value
                for elt in node.value.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            }
    assert "_mw_hook" in insp_all

    for caller in ("main_window_actions", "main_window_queries"):
        _src, tree = _read_module_ast(caller)
        imports_dialogs = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            and node.module == "dendro.ui.main_window_dialogs"
        ]
        assert not imports_dialogs, f"{caller} should import _mw_hook from inspector"


def test_c23_no_duplicate_method_defs_including_type_checking() -> None:
    for name in _C23_MODULES:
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


def test_c23_no_private_proxy_category_or_raw_qsettings_bool() -> None:
    for name in _C23_MODULES:
        _src, tree = _read_module_ast(name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "_category":
                raise AssertionError(f"{name}:{node.lineno} reads private ._category")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "value"
            ):
                for kw in node.keywords:
                    if (
                        kw.arg == "type"
                        and isinstance(kw.value, ast.Name)
                        and kw.value.id == "bool"
                    ):
                        raise AssertionError(
                            f"{name}:{node.lineno} uses raw QSettings.value(..., type=bool)"
                        )


def test_context_menu_actions_parented_to_menus_and_use_persistent_index() -> None:
    _src, tree = _read_module_ast("main_window_actions")
    fn = _find_func(tree, "_on_tree_context_menu", cls_name="MainWindowActionsMixin")

    allowed_parents = {"menu", "mark_menu", "vl_menu"}
    qaction_count = 0
    weak_slot_count = 0
    uses_persistent = False
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "QAction"
        ):
            qaction_count += 1
            assert len(node.args) >= 2, f"QAction missing parent at line {node.lineno}"
            parent = node.args[-1]
            assert isinstance(parent, ast.Name) and parent.id in allowed_parents, (
                f"QAction at line {node.lineno} must be parented to a QMenu, "
                f"got {ast.dump(parent)}"
            )
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "WeakBoundSlot"
        ):
            weak_slot_count += 1
            for arg in node.args:
                assert not (isinstance(arg, ast.Name) and arg.id == "source_index"), (
                    f"WeakBoundSlot at line {node.lineno} captures transient source_index"
                )
        elif isinstance(node, ast.Name) and node.id == "QPersistentModelIndex":
            uses_persistent = True

    assert qaction_count >= 15
    assert weak_slot_count >= 10
    assert uses_persistent


def test_force_queue_removal_delegates_to_tree_model() -> None:
    _src, tree = _read_module_ast("main_window_actions")
    fn = _find_func(tree, "_force_queue_removal", cls_name="MainWindowActionsMixin")
    calls = {
        node.func.attr
        for node in ast.walk(fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "set_package_queue_state" in calls
    assert "isValid" in calls
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute):
                    assert target.attr not in {
                        "state",
                        "queued_target_spec",
                        "queued_target_version",
                    }, f"Direct mutation of .{target.attr} in _force_queue_removal"


def test_batch_queue_and_discard_guard_modal_dialogs() -> None:
    _src, tree = _read_module_ast("main_window_actions")
    batch_fn = _find_func(
        tree, "_batch_queue_packages", cls_name="MainWindowActionsMixin"
    )
    names = {node.id for node in ast.walk(batch_fn) if isinstance(node, ast.Name)}
    assert "QPersistentModelIndex" in names
    assert "is_qobject_alive" in names

    discard_fn = _find_func(
        tree, "_on_discard_all_clicked", cls_name="MainWindowActionsMixin"
    )
    discard_names = {
        node.id for node in ast.walk(discard_fn) if isinstance(node, ast.Name)
    }
    assert "is_qobject_alive" in discard_names


def test_queries_no_broad_runtime_error_swallow_on_dialogs() -> None:
    _src, tree = _read_module_ast("main_window_queries")
    for fn_name in (
        "_on_versionlock_loaded",
        "_on_versionlock_failed",
        "_on_offline_status_loaded",
    ):
        fn = _find_func(tree, fn_name, cls_name="MainWindowQueriesMixin")
        names = {node.id for node in ast.walk(fn) if isinstance(node, ast.Name)}
        assert "is_qobject_alive" in names
        assert "is_deleted_qobject_error" in names


def test_queries_search_busy_and_load_packages_contracts() -> None:
    src, tree = _read_module_ast("main_window_queries")
    assert 'removeprefix("file:")' not in src

    search_fn = _find_func(
        tree, "_on_search_query_changed", cls_name="MainWindowQueriesMixin"
    )
    has_nul_check = any(
        isinstance(node, ast.Constant) and node.value == "\x00"
        for node in ast.walk(search_fn)
    )
    has_oserror = any(
        isinstance(node, ast.ExceptHandler)
        and isinstance(node.type, ast.Name)
        and node.type.id == "OSError"
        for node in ast.walk(search_fn)
    )
    assert has_nul_check and has_oserror

    busy_fn = _find_func(tree, "_set_busy_state", cls_name="MainWindowQueriesMixin")
    busy_calls = {
        node.func.attr
        for node in ast.walk(busy_fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert {"instance", "overrideCursor", "restoreOverrideCursor"} <= busy_calls

    load_fn = _find_func(tree, "_load_packages", cls_name="MainWindowQueriesMixin")
    cancelled_attrs = {
        node.args[1].value
        for node in ast.walk(load_fn)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_cancel_worker"
        and len(node.args) >= 2
        and isinstance(node.args[1], ast.Constant)
        and isinstance(node.args[1].value, str)
    }
    assert {
        "current_query_worker",
        "current_orphan_worker",
        "current_userinstalled_worker",
        "current_updates_worker",
        "current_offline_status_worker",
        "current_rpmostree_worker",
        "current_versionlock_worker",
        "current_restart_impact_worker",
    } <= cancelled_attrs


def test_inspector_simple_worker_dispatch_is_centralized() -> None:
    _src, tree = _read_module_ast("main_window_inspector")
    for method_name in (
        "_on_fetch_capabilities_requested",
        "_on_inspect_files_requested",
        "_on_fetch_changelog_requested",
        "_on_fetch_scriptlets_requested",
    ):
        fn = _find_func(tree, method_name, cls_name="MainWindowInspectorMixin")
        calls = {
            node.func.attr
            for node in ast.walk(fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        assert calls == {"_dispatch_simple_inspector_worker"}


def test_backend_worker_signal_and_model_contracts_pure_qtcore() -> None:
    """Verify every worker signal and model contract wired by C23 mixins."""
    from dendro.core.backend import (
        DependencyTreeWorker,
        FileOwnerLookupWorker,
        OfflineStatusQueryWorker,
        OrphanQueryWorker,
        PackageCapabilitiesWorker,
        PackageChangelogWorker,
        PackageFilesWorker,
        PackageInfo,
        PackageQueryWorker,
        PackageScriptletsWorker,
        PackageVerifyWorker,
        RemotePackageSearchWorker,
        ReverseDependencyWorker,
        SystemUpdatesCheckWorker,
        UserInstalledQueryWorker,
        VersionlockQueryWorker,
    )
    from dendro.core.models import (
        DependencyTreeModel,
        PackageState,
        _read_bool_setting,
    )
    from dendro.core.restart_awareness import RestartImpactWorker
    from dendro.core.rpmostree_status import RpmOstreeStatusWorker

    # Constructor keyword contracts referenced by the three mixins
    assert {"root_package", "max_depth", "target_index", "package_info"} <= set(
        inspect.signature(DependencyTreeWorker).parameters
    )
    assert {"target_package", "package_info"} <= set(
        inspect.signature(ReverseDependencyWorker).parameters
    )
    for cls in (
        PackageCapabilitiesWorker,
        PackageFilesWorker,
        PackageChangelogWorker,
        PackageScriptletsWorker,
    ):
        assert {"package_name", "package_info"} <= set(
            inspect.signature(cls).parameters
        )
    assert {"package_name", "package_info", "ignore_mtime"} <= set(
        inspect.signature(PackageVerifyWorker).parameters
    )
    assert {"category", "search_query"} <= set(
        inspect.signature(PackageQueryWorker).parameters
    )
    assert {"force_refresh"} <= set(
        inspect.signature(SystemUpdatesCheckWorker).parameters
    )
    assert {"query"} <= set(inspect.signature(RemotePackageSearchWorker).parameters)
    assert {"changes", "environment", "probe_cli"} <= set(
        inspect.signature(RestartImpactWorker).parameters
    )

    # Real signal attributes on instantiated workers
    assert hasattr(PackageQueryWorker().signals, "packages_loaded")
    assert hasattr(UserInstalledQueryWorker().signals, "userinstalled_loaded")
    assert hasattr(UserInstalledQueryWorker().signals, "install_reasons_loaded")
    assert hasattr(OrphanQueryWorker().signals, "orphans_loaded")
    assert hasattr(VersionlockQueryWorker().signals, "loaded")
    assert hasattr(SystemUpdatesCheckWorker().signals, "system_updates_loaded")
    assert hasattr(OfflineStatusQueryWorker().signals, "loaded")
    assert hasattr(OfflineStatusQueryWorker().signals, "failed")
    assert hasattr(RpmOstreeStatusWorker().signals, "loaded")
    assert hasattr(RpmOstreeStatusWorker().signals, "failed")
    assert hasattr(FileOwnerLookupWorker("/tmp").signals, "resolved")
    assert hasattr(FileOwnerLookupWorker("/tmp").signals, "failed")
    assert hasattr(RemotePackageSearchWorker("foo").signals, "remote_search_finished")
    assert hasattr(RestartImpactWorker(()).signals, "completed")
    assert hasattr(
        PackageCapabilitiesWorker("foo").signals, "package_capabilities_loaded"
    )
    assert hasattr(PackageFilesWorker("foo").signals, "package_files_loaded")
    assert hasattr(PackageChangelogWorker("foo").signals, "package_changelog_loaded")
    assert hasattr(PackageScriptletsWorker("foo").signals, "package_scriptlets_loaded")
    assert hasattr(PackageVerifyWorker("foo").signals, "package_verification_finished")

    # DependencyTreeModel.set_package_queue_state clears queued_target_repo too
    model = DependencyTreeModel()
    pkg = PackageInfo(
        name="curl",
        version="8.0",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.QUEUED_DOWNGRADE,
        queued_target_spec="curl-7.9-1.fc44.x86_64",
        queued_target_version="7.9-1.fc44",
        queued_target_repo="fedora",
    )
    model.set_packages([pkg])
    idx = model.index(0, 0)
    queue_events: list[bool] = []
    model.queue_state_changed.connect(lambda: queue_events.append(True))
    assert model.set_package_queue_state(idx, PackageState.QUEUED_REMOVE) is True
    assert pkg.state == PackageState.QUEUED_REMOVE
    assert pkg.queued_target_spec == ""
    assert pkg.queued_target_version == ""
    assert pkg.queued_target_repo == ""
    assert queue_events == [True]

    # _read_bool_setting tolerates PyQt6 INI list-return quirk
    fake_settings = SimpleNamespace(value=lambda _k, _d, type=None: [True, False])
    assert _read_bool_setting(fake_settings, "updates/skip", False) is False
    assert _read_bool_setting(fake_settings, "updates/skip", True) is True


# ---------------------------------------------------------------------------
# Live mixin behavior tests (skip solely when native GUI libs are missing)
# ---------------------------------------------------------------------------


def test_force_queue_removal_and_copy_cycle_and_toggle_guards(qt_env) -> None:
    QtCore, _QtGui, _QtWidgets, _track = qt_env
    from dendro.core.backend import DependencyNode, PackageInfo
    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.core.models import DependencyTreeModel, PackageState, TreeItem
    from dendro.ui.main_window_actions import MainWindowActionsMixin

    model = DependencyTreeModel()
    installed = PackageInfo(
        name="vim",
        version="9.1",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.QUEUED_DOWNGRADE,
        queued_target_spec="vim-9.0-1.fc44.x86_64",
        queued_target_version="9.0-1.fc44",
        queued_target_repo="fedora",
    )
    available = PackageInfo(
        name="nano",
        version="8.0",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.AVAILABLE,
    )
    model.set_packages([installed, available])

    copied: list[str] = []
    reset_calls: list[bool] = []
    filter_calls: list[bool] = []

    class _Host(MainWindowActionsMixin):
        pass

    host: Any = _Host()
    host.tree_model = model
    host.host_environment = HostEnvironment.traditional()
    host._copy_to_clipboard = copied.append
    host._reset_to_all_packages = lambda: reset_calls.append(True)
    host._filter_to_updates = lambda: filter_calls.append(True)

    # Invalid index & AVAILABLE package are ignored
    host._force_queue_removal(QtCore.QModelIndex())
    host._force_queue_removal(model.index(1, 0))
    assert available.state == PackageState.AVAILABLE

    # Atomic host blocks removal
    host.host_environment = HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE)
    host._force_queue_removal(model.index(0, 0))
    assert installed.state == PackageState.QUEUED_DOWNGRADE

    # Traditional host clears queued_target_spec/version/repo via model
    host.host_environment = HostEnvironment.traditional()
    host._force_queue_removal(model.index(0, 0))
    assert installed.state == PackageState.QUEUED_REMOVE  # type: ignore[comparison-overlap]
    assert installed.queued_target_spec == ""
    assert installed.queued_target_version == ""
    assert installed.queued_target_repo == ""

    # _toggle_sidebar survives empty splitter sizes without IndexError
    hidden: list[bool] = []
    host.sidebar = SimpleNamespace(  # type: ignore[assignment]
        minimumWidth=lambda: 180,
        isVisible=lambda: True,
        hide=lambda: hidden.append(True),
    )
    host.inspector_panel = SimpleNamespace(minimumWidth=lambda: 320)  # type: ignore[assignment]
    host.main_splitter = SimpleNamespace(sizes=list)  # type: ignore[assignment]
    host.width = lambda: 1000  # type: ignore[method-assign]
    host._toggle_sidebar()
    assert hidden == [True]

    # _toggle_updates_view reads public category_filter (not _category)
    host.proxy_model = SimpleNamespace(category_filter="updates_available")  # type: ignore[assignment]
    host._toggle_updates_view()
    assert reset_calls == [True]
    host.proxy_model.category_filter = "all"  # type: ignore[misc]
    host._toggle_updates_view()
    assert filter_calls == [True]

    # _copy_dependency_chain handles invalid index and cyclic TreeItem graph
    host._copy_dependency_chain(QtCore.QModelIndex())
    assert copied == []
    root_item = model.root_item.child_items[0]
    child = TreeItem(
        DependencyNode(raw_requirement="libx", resolved_package_name="libx"),
        parent=root_item,
        is_dependency=True,
    )
    root_item.child_items.append(child)
    child.child_items.append(child)  # direct self-cycle
    try:
        host._copy_dependency_chain(model.index(0, 0))
        assert len(copied) == 1
        assert "Cycle" in copied[0]
    finally:
        child.child_items.clear()
        root_item.child_items.clear()


def test_context_menu_ownership_and_stale_index_after_reload(
    qt_env, monkeypatch
) -> None:
    _QtCore, QtGui, QtWidgets, track = qt_env
    from dendro.core.backend import PackageInfo
    from dendro.core.host_environment import HostEnvironment
    from dendro.core.models import (
        DependencyTreeModel,
        PackageFilterProxyModel,
        PackageState,
    )
    from dendro.ui import main_window_actions as actions_mod

    widget_base: Any = QtWidgets.QWidget

    class _Host(widget_base, actions_mod.MainWindowActionsMixin):
        pass

    host: Any = track(_Host())
    host.host_environment = HostEnvironment.traditional()
    host.tree_model = DependencyTreeModel()
    host.proxy_model = PackageFilterProxyModel()
    host.proxy_model.set_category_filter("all")
    host.proxy_model.setSourceModel(host.tree_model)
    host.tree_view = track(QtWidgets.QTreeView(host))
    host.tree_view.setModel(host.proxy_model)
    host.status_bar = track(QtWidgets.QStatusBar(host))
    host.resize(600, 400)
    host.tree_view.resize(600, 400)

    pkg = PackageInfo(
        name="openssl",
        version="3.2&1",
        release="1.fc44",
        arch="x86_64",
        state=PackageState.INSTALLED,
        has_update=True,
        available_update_version="3.3&0",
    )
    host.tree_model.set_packages([pkg])
    host.show()
    QtWidgets.QApplication.processEvents()

    reinstall_calls: list[object] = []
    host._queue_package_reinstall = reinstall_calls.append  # type: ignore[method-assign]

    before_actions = set(host.findChildren(QtGui.QAction))
    captured_menus: list[Any] = []
    reinstall_action: list[Any] = []

    def _fake_exec(self_menu: Any, _pos: Any = None) -> None:
        captured_menus.append(self_menu)
        reinstall_action.extend(
            act for act in self_menu.actions() if act.text() == "Queue Reinstall"
        )
        # Simulate background model reset while the modal context menu is open
        host.tree_model.set_packages([])
        if reinstall_action:
            reinstall_action[0].trigger()

    monkeypatch.setattr(actions_mod.QMenu, "exec", _fake_exec)
    pos = host.tree_view.visualRect(host.proxy_model.index(0, 0)).center()
    assert host.tree_view.indexAt(pos).isValid()
    host._on_tree_context_menu(pos)

    after_actions = set(host.findChildren(QtGui.QAction))
    assert captured_menus, "QMenu.exec was not invoked"
    menu = captured_menus[0]
    for act in menu.actions():
        sub = act.menu()
        if sub is not None:
            assert act.parent() in {menu, sub}
            for sub_act in sub.actions():
                assert sub_act.parent() is sub
        else:
            assert act.parent() is menu
    # Every newly created QAction must live under menu/submenus, never on host
    for new_act in after_actions - before_actions:
        assert new_act.parent() is not host
    # Stale index trigger after model reset must be ignored safely
    assert reinstall_calls == []
    # Dynamic '&' in version label is escaped
    assert any("3.3&&0" in act.text() for act in menu.actions())


def test_inspector_mixin_guards_and_constructor_errors(qt_env, monkeypatch) -> None:
    QtCore, _QtGui, QtWidgets, track = qt_env
    from PyQt6 import sip

    from dendro.core.backend import PackageInfo
    from dendro.core.models import DependencyTreeModel, PackageState
    from dendro.ui import main_window_inspector as insp_mod

    class _Host(insp_mod.MainWindowInspectorMixin):
        pass

    host: Any = _Host()
    host._package_tree_generation = 1
    host._inspector_generation = 1
    host._inspector_request_serials = {}
    host.tree_model = DependencyTreeModel()
    host.status_bar = SimpleNamespace(showMessage=lambda *_a: None)
    host.thread_pool = SimpleNamespace(start=lambda _w: None)

    pkg = PackageInfo(name="bash", state=PackageState.INSTALLED)
    host.tree_model.set_packages([pkg])
    item = host.tree_model.root_item.child_items[0]

    # Invalid persistent index is a no-op
    host._on_fetch_dependencies_requested("bash", QtCore.QPersistentModelIndex())

    # Empty pkg_name resets is_loading_dependencies
    item.is_loading_dependencies = True
    pidx = QtCore.QPersistentModelIndex(host.tree_model.index(0, 0))
    host._on_fetch_dependencies_requested("", pidx)
    assert item.is_loading_dependencies is False

    # Worker constructor failure resets loading state via tree_model
    def _boom_worker(**_kw: Any) -> Any:
        raise RuntimeError("boom-ctor")

    item.is_loading_dependencies = True
    monkeypatch.setattr(
        insp_mod,
        "_mw_hook",
        lambda name, default: (
            _boom_worker
            if name in {"DependencyTreeWorker", "PackageFilesWorker"}
            else default
        ),
    )
    host._on_fetch_dependencies_requested("bash", pidx)
    assert item.is_loading_dependencies is False

    # _dispatch_simple_inspector_worker reports constructor failure cleanly
    file_errors: list[tuple[str, str]] = []
    query_errors: list[tuple[str, str]] = []
    host._on_query_error = lambda p, d: query_errors.append((p, d))
    host.inspector_panel = SimpleNamespace(
        _current_package=pkg,
        set_package_files_error=lambda p, d: file_errors.append((p, d)),
    )
    host._on_inspect_files_requested(pkg)
    assert len(file_errors) == 1
    assert "boom-ctor" in file_errors[0][1]
    assert len(query_errors) == 1

    # Deleted inspector_panel QObject returns False from _is_current_inspector_request
    panel = track(QtWidgets.QWidget())
    panel._current_package = pkg  # type: ignore[attr-defined]
    host.inspector_panel = panel  # type: ignore[assignment]
    sip.delete(panel)
    assert host._is_current_inspector_request("files", 1, 1, "bash") is False

    # _on_tree_selection_changed tolerates None selection
    host.tree_view = SimpleNamespace(selectionModel=lambda: None)  # type: ignore[assignment]
    host._on_tree_selection_changed(None, None)  # type: ignore[arg-type]


def test_queries_cancellation_search_dialogs_and_busy_cursor(
    qt_env, monkeypatch
) -> None:
    _QtCore, QtGui, QtWidgets, track = qt_env
    from PyQt6 import sip

    from dendro.core.backend import AvailableUpdateInfo, PackageInfo
    from dendro.core.dnf5daemon import OfflineTransactionStatus
    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.core.network_updates import (
        UPDATE_CHECK_INTERVAL_PREFERENCE,
        NetworkCheckState,
    )
    from dendro.core.restart_awareness import RestartImpactReport
    from dendro.core.system_reboot import RebootCapability
    from dendro.core.versionlock import VersionlockSnapshot
    from dendro.ui import main_window_queries as q_mod

    class _FakeWorker:
        def __init__(self) -> None:
            self.cancelled = False

        def cancel(self) -> None:
            self.cancelled = True

    class _Host(q_mod.MainWindowQueriesMixin):
        pass

    host: Any = _Host()
    host._package_tree_generation = 0
    host._update_request_serial = 0
    host._offline_status_request_serial = 0
    host._restart_impact_request_serial = 0
    host._file_owner_request_serial = 0
    host._catalog_loaded = False
    host._catalog_error = ""
    host._busy_operations = set()
    host._owns_wait_cursor = False

    w_orphan = _FakeWorker()
    w_user = _FakeWorker()
    w_vl = _FakeWorker()
    w_restart = _FakeWorker()
    host.current_query_worker = None
    host.current_orphan_worker = w_orphan  # type: ignore[assignment]
    host.current_userinstalled_worker = w_user  # type: ignore[assignment]
    host.current_updates_worker = None
    host.current_versionlock_worker = w_vl  # type: ignore[assignment]
    host.current_restart_impact_worker = w_restart  # type: ignore[assignment]
    host.current_remote_search_worker = None
    host.current_file_owner_worker = None

    busy_log: list[tuple[bool, str]] = []
    errors: list[tuple[str, str]] = []
    host._set_busy_state = lambda b, op="default": busy_log.append((b, op))  # type: ignore[method-assign]
    host._on_query_error = lambda p, m: errors.append((p, m))  # type: ignore[method-assign]
    host.status_bar = SimpleNamespace(showMessage=lambda *_a: None)  # type: ignore[assignment]
    host.thread_pool = SimpleNamespace(start=lambda _w: None)  # type: ignore[assignment]

    def _boom_pkg(**_kw: Any) -> Any:
        raise RuntimeError("pkg-ctor-fail")

    monkeypatch.setattr(q_mod, "PackageQueryWorker", _boom_pkg)
    host._load_packages()
    assert w_orphan.cancelled and host.current_orphan_worker is None
    assert w_user.cancelled and host.current_userinstalled_worker is None
    assert w_vl.cancelled and host.current_versionlock_worker is None
    assert w_restart.cancelled and host.current_restart_impact_worker is None
    assert busy_log == [(True, "package-load"), (False, "package-load")]
    assert "pkg-ctor-fail" in host._catalog_error
    assert len(errors) == 1

    # _on_remote_search_requested releases busy state if constructor raises
    busy_log.clear()
    host.host_environment = HostEnvironment.traditional()
    monkeypatch.setattr(
        q_mod,
        "RemotePackageSearchWorker",
        lambda **_kw: (_ for _ in ()).throw(RuntimeError("remote-ctor-fail")),
    )
    host._on_remote_search_requested("ripgrep")
    assert busy_log == [(True, "remote-search"), (False, "remote-search")]

    # _on_search_query_changed handles uppercase FILE: prefix, NUL byte, and OSError
    started: list[Any] = []
    host.proxy_model = SimpleNamespace(set_search_query=lambda _q: None)
    host.thread_pool = SimpleNamespace(start=started.append)
    host._on_search_query_changed("file:/tmp/bad\x00path")
    assert started == []
    with monkeypatch.context() as mp:
        mp.setattr(
            q_mod.os.path,
            "exists",
            lambda _p: (_ for _ in ()).throw(PermissionError("denied")),
        )
        host._on_search_query_changed("file:/tmp/protected")
    assert started == []
    host._on_search_query_changed("FILE:/tmp")
    assert len(started) == 1

    # Deleted versionlock/offline dialogs are cleared; unrelated RuntimeError propagates
    vl_worker = _FakeWorker()
    host.current_versionlock_worker = vl_worker  # type: ignore[assignment]
    deleted_dlg = track(QtWidgets.QWidget())
    sip.delete(deleted_dlg)
    host._active_versionlock_dialog = deleted_dlg
    host._on_versionlock_failed(vl_worker, "read error")  # type: ignore[arg-type]
    assert host._active_versionlock_dialog is None

    vl_worker2 = _FakeWorker()
    host.current_versionlock_worker = vl_worker2  # type: ignore[assignment]
    host._active_versionlock_dialog = SimpleNamespace(
        set_busy=lambda _b: (_ for _ in ()).throw(RuntimeError("unrelated-bug")),
        set_operation_status=lambda *_a, **_kw: None,
    )
    with pytest.raises(RuntimeError, match="unrelated-bug"):
        host._on_versionlock_failed(vl_worker2, "read error")  # type: ignore[arg-type]

    off_worker = _FakeWorker()
    host.current_offline_status_worker = off_worker  # type: ignore[assignment]
    host._offline_status_request_serial = 3
    host._prompt_reboot_after_offline_refresh = False
    host._offline_diagnostics_dialog = SimpleNamespace(  # type: ignore[assignment]
        set_status=lambda _s: (_ for _ in ()).throw(RuntimeError("offline-bug"))
    )
    with pytest.raises(RuntimeError, match="offline-bug"):
        host._on_offline_status_loaded(
            off_worker,  # type: ignore[arg-type]
            3,
            OfflineTransactionStatus(pending=False),
            RebootCapability.UNAVAILABLE,
        )

    # _set_busy_state never underflows override cursor stack
    stack: list[Any] = []
    fake_gui = SimpleNamespace(
        instance=lambda: object(),
        overrideCursor=lambda: stack[-1] if stack else None,
        setOverrideCursor=stack.append,
        restoreOverrideCursor=stack.pop,
    )
    monkeypatch.setattr(q_mod, "QGuiApplication", fake_gui)
    real_set_busy = q_mod.MainWindowQueriesMixin._set_busy_state.__get__(host, _Host)
    real_set_busy(True, "a")
    real_set_busy(True, "b")
    assert len(stack) == 1
    stack.clear()  # simulate external pop
    real_set_busy(False, "a")
    real_set_busy(False, "b")  # must not pop empty stack
    assert host._owns_wait_cursor is False

    # _sync_background_update_timer clears deferred flag & tooltip when disabled
    tooltips: list[str] = []
    stopped: list[bool] = []
    host._deferred_scheduled_update_check = True
    host.tray_icon = SimpleNamespace(setToolTip=tooltips.append)  # type: ignore[assignment]
    host._background_update_timer = SimpleNamespace(  # type: ignore[assignment]
        stop=lambda: stopped.append(True), start=lambda _ms: None
    )
    host.settings = SimpleNamespace(  # type: ignore[assignment]
        value=lambda k, d=None, **_kw: 0 if k == UPDATE_CHECK_INTERVAL_PREFERENCE else d
    )
    host._sync_background_update_timer()
    assert stopped == [True]
    assert host._deferred_scheduled_update_check is False
    assert tooltips and "\n" not in tooltips[-1]

    # _on_network_state_changed ignores atomic hosts without calling _start_update_check
    update_starts: list[bool] = []
    host._start_update_check = lambda **_kw: update_starts.append(True)  # type: ignore[method-assign]
    host.host_environment = HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE)
    host._deferred_scheduled_update_check = True
    host._on_network_state_changed(NetworkCheckState())
    assert update_starts == []

    # _start_restart_impact_check cancels prior worker & ignores stale completion
    prev_restart = _FakeWorker()
    host.current_restart_impact_worker = prev_restart  # type: ignore[assignment]
    host.host_environment = HostEnvironment.traditional()
    host.thread_pool = SimpleNamespace(start=lambda _w: None)  # type: ignore[assignment]
    host._restart_impact_report = None
    host._start_restart_impact_check(())
    assert prev_restart.cancelled is True
    host._on_restart_impact_ready(
        prev_restart,  # type: ignore[arg-type]
        host._restart_impact_request_serial - 1,
        RestartImpactReport(reboot_required=True),
    )
    assert host._restart_impact_report is None

    # Incoming collections are copied defensively
    src_pkgs = [PackageInfo(name="zsh", version="5.9", release="1.fc44", arch="x86_64")]
    pkg_worker = _FakeWorker()
    host.current_query_worker = pkg_worker  # type: ignore[assignment]
    host._user_installed_cache = set()
    host._orphan_cache = set()
    host._pending_updates_map = {}
    host._versionlock_snapshot = VersionlockSnapshot()
    host.tree_model = SimpleNamespace(  # type: ignore[assignment]
        set_packages=lambda _p: None,
        update_available_upgrades=lambda *_a, **_kw: None,
        update_user_installed=lambda _s: None,
        update_orphans=lambda _s: None,
    )
    host.sidebar = SimpleNamespace(update_category_counts=lambda _c: None)  # type: ignore[assignment]
    host.header = SimpleNamespace(  # type: ignore[assignment]
        update_available_updates_badge=lambda *_a, **_kw: None,
        set_orphan_clean_visible=lambda *_a, **_kw: None,
    )
    host.proxy_model = SimpleNamespace(  # type: ignore[assignment]
        category_filter="all", refresh_filter=lambda: None
    )
    host.inspector_panel = SimpleNamespace(_current_package=None)  # type: ignore[assignment]
    host._sync_queue_states = lambda: None  # type: ignore[method-assign]
    host._refresh_active_inspector_status = lambda: None  # type: ignore[method-assign]
    host._start_auxiliary_queries = lambda: None  # type: ignore[method-assign]
    host._update_sidebar_counts = lambda _p: None  # type: ignore[method-assign]
    host._on_packages_loaded(pkg_worker, src_pkgs)  # type: ignore[arg-type]
    src_pkgs.clear()
    assert len(host._all_packages_cache) == 1

    up_worker = _FakeWorker()
    host.current_updates_worker = up_worker  # type: ignore[assignment]
    host._update_request_serial = 5
    src_updates = {"zsh.x86_64": AvailableUpdateInfo(name="zsh", new_version="5.10")}
    host._on_updates_loaded(up_worker, 5, src_updates, False)  # type: ignore[arg-type]
    src_updates.clear()
    assert "zsh.x86_64" in host._pending_updates_map

    assert QtGui is not None
