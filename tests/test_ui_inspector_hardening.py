"""Hardening regression tests for Component 22 inspector modules.

Covers:
- ``dendro.ui.inspector_renderers``
- ``dendro.ui.inspector_widgets``
- ``dendro.ui.inspector_tabs``
- ``dendro.ui.inspector_manifest``
- ``dendro.ui.inspector_panel``
"""

from __future__ import annotations

import ast
import contextlib
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C22_MODULES = (
    "inspector_renderers",
    "inspector_widgets",
    "inspector_tabs",
    "inspector_manifest",
    "inspector_panel",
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


def _require_qt_widgets():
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

    def _track(widget):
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


@pytest.mark.parametrize("module_name", _C22_MODULES)
def test_c22_modules_parse_and_declare_all(module_name: str) -> None:
    _source, tree = _read_module_ast(module_name)
    all_nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
    ]
    assert len(all_nodes) == 1, f"{module_name} should declare a single __all__"
    value = all_nodes[0].value
    assert isinstance(value, (ast.Tuple, ast.List))
    names = [ast.literal_eval(elt) for elt in value.elts]
    assert all(isinstance(name, str) and name for name in names)
    assert len(names) == len(set(names))


def test_placeholder_and_error_renderers_escape_html() -> None:
    _source, tree = _read_module_ast("inspector_renderers")
    fn = _find_func(tree, "placeholder_document_html")
    calls = [
        ast.unparse(node.func) for node in ast.walk(fn) if isinstance(node, ast.Call)
    ]
    assert "html.escape" in calls

    err_fn = _find_func(tree, "_error_document_html")
    err_calls = [
        ast.unparse(node.func)
        for node in ast.walk(err_fn)
        if isinstance(node, ast.Call)
    ]
    assert err_calls.count("html.escape") >= 2

    scripts_src = ast.get_source_segment(_source, _find_func(tree, "scriptlets_html"))
    assert scripts_src is not None
    assert "if blocks else empty_html" in scripts_src


def test_scriptlets_browser_disables_link_navigation() -> None:
    source, tree = _read_module_ast("inspector_tabs")
    fn = _find_func(tree, "_init_scriptlets_tab", cls_name="_InspectorTabsMixin")
    segment = ast.get_source_segment(source, fn) or ""
    assert "scriptlets_browser.setOpenLinks(False)" in segment
    assert "scriptlets_browser.setOpenExternalLinks(False)" in segment


@pytest.mark.parametrize(
    ("module_name", "cls_name", "func_name", "cleanup_attr"),
    [
        ("inspector_widgets", None, "_disclosure_chevron_icon", "end"),
        ("inspector_widgets", "_CollapsibleSectionButton", "paintEvent", "end"),
        ("inspector_widgets", "ChevronTreeWidget", "drawBranches", "restore"),
        ("inspector_manifest", "ManifestHeaderView", "paintSection", "restore"),
    ],
)
def test_painter_cleanup_wrapped_in_try_finally(
    module_name: str, cls_name: str | None, func_name: str, cleanup_attr: str
) -> None:
    _source, tree = _read_module_ast(module_name)
    fn = _find_func(tree, func_name, cls_name=cls_name)
    found_finally = False
    for node in ast.walk(fn):
        if isinstance(node, ast.Try) and node.finalbody:
            for stmt in node.finalbody:
                for sub in ast.walk(stmt):
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == cleanup_attr
                    ):
                        found_finally = True
    assert found_finally, (
        f"{module_name}.{cls_name or ''}.{func_name} missing finally painter.{cleanup_attr}()"
    )


@pytest.mark.parametrize(
    ("module_name", "cls_name", "func_name"),
    [
        ("inspector_widgets", "_CollapsibleSectionButton", "keyPressEvent"),
        ("inspector_widgets", "_CollapsibleSectionButton", "paintEvent"),
        ("inspector_widgets", "ChevronTreeWidget", "changeEvent"),
        ("inspector_panel", "PackageInspectorPanel", "changeEvent"),
        ("inspector_panel", "PackageInspectorPanel", "resizeEvent"),
    ],
)
def test_event_overrides_guard_none_before_super(
    module_name: str, cls_name: str, func_name: str
) -> None:
    _source, tree = _read_module_ast(module_name)
    fn = _find_func(tree, func_name, cls_name=cls_name)
    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    assert body, f"{func_name} has empty body"
    first = body[0]
    assert isinstance(first, ast.If), f"{func_name} must start with a None guard"
    test_src = ast.unparse(first.test)
    assert "is None" in test_src
    assert any(isinstance(stmt, ast.Return) for stmt in first.body)


@pytest.mark.parametrize(
    ("module_name", "cls_name", "func_name"),
    [
        ("inspector_tabs", "_InspectorTabsMixin", "_copy_capability_text"),
        ("inspector_panel", "PackageInspectorPanel", "_copy_package_name"),
    ],
)
def test_clipboard_helpers_return_early_when_clipboard_missing(
    module_name: str, cls_name: str, func_name: str
) -> None:
    source, tree = _read_module_ast(module_name)
    fn = _find_func(tree, func_name, cls_name=cls_name)
    segment = ast.get_source_segment(source, fn) or ""
    assert "if clipboard is None:" in segment
    assert segment.index("if clipboard is None:") < segment.index("text_copied.emit")


def test_panel_uses_qsignalblocker_for_toggle_and_search_clear() -> None:
    source, tree = _read_module_ast("inspector_panel")
    for func_name in ("_apply_metadata_expanded", "clear", "set_package_info"):
        fn = _find_func(tree, func_name, cls_name="PackageInspectorPanel")
        segment = ast.get_source_segment(source, fn) or ""
        assert "QSignalBlocker(" in segment, (
            f"PackageInspectorPanel.{func_name} should use QSignalBlocker"
        )
        assert "blockSignals(" not in segment


def test_manifest_model_reset_and_hbar_and_null_guards() -> None:
    source, tree = _read_module_ast("inspector_manifest")
    set_files_fn = _find_func(tree, "set_files", cls_name="PackageFilesTableModel")
    assert any(
        isinstance(node, ast.Try)
        and any(
            isinstance(sub, ast.Attribute) and sub.attr == "endResetModel"
            for stmt in node.finalbody
            for sub in ast.walk(stmt)
        )
        for node in ast.walk(set_files_fn)
    )

    init_src = ast.get_source_segment(
        source, _find_func(tree, "_init_files_tab", cls_name="PackageManifestMixin")
    )
    assert init_src is not None
    assert "hbar is not self._files_hbar" in init_src

    snap_src = ast.get_source_segment(
        source, _find_func(tree, "_snap_manifest_rows", cls_name="PackageManifestMixin")
    )
    assert snap_src is not None
    assert "card_style is not None" in snap_src
    assert "hdr is not None" in snap_src

    icon_src = ast.get_source_segment(
        source, _find_func(tree, "icon_for_name", cls_name="PackageFilesTableModel")
    )
    assert icon_src is not None
    assert "self._icon_cache.clear()" in icon_src


def test_wrapping_layout_checks_widget_liveness() -> None:
    source, tree = _read_module_ast("inspector_widgets")
    fn = _find_func(tree, "_visible_entries", cls_name="_WrappingButtonRowLayout")
    segment = ast.get_source_segment(source, fn) or ""
    assert "is_qobject_alive(widget)" in segment


def test_capability_context_menu_escapes_mnemonics() -> None:
    source, tree = _read_module_ast("inspector_tabs")
    fn = _find_func(
        tree, "_on_capabilities_context_menu", cls_name="_InspectorTabsMixin"
    )
    segment = ast.get_source_segment(source, fn) or ""
    assert 'replace("&", "&&")' in segment


# ---------------------------------------------------------------------------
# Live PyQt6 widget tests (executed on Linux CI with offscreen QPA)
# ---------------------------------------------------------------------------


def _sample_pkg(name: str = "demo", **overrides: Any):
    from dendro.core.backend import PackageInfo, PackageState

    defaults: dict[str, Any] = {
        "name": name,
        "version": "1.2.3",
        "release": "1.fc44",
        "arch": "x86_64",
        "summary": "Demo package",
        "state": PackageState.INSTALLED,
    }
    defaults.update(overrides)
    return PackageInfo(**defaults)


def test_renderers_escaping_and_normalization(qt_env, monkeypatch) -> None:
    _QtCore, QtGui, _QtWidgets, _track = qt_env
    from dendro.core.backend import PackageChangelogEntry
    from dendro.ui import inspector_renderers as mod

    rendered = mod.placeholder_document_html("<img src=x> & note", QtGui.QColor("#aaa"))
    assert "<img" not in rendered
    assert "&lt;img src=x&gt; &amp; note" in rendered

    empty_stub = SimpleNamespace(has_any=True)
    scripts_out = mod.scriptlets_html(empty_stub, "dark")
    assert "No maintainer scriptlets" in scripts_out

    assert "Could not load RPM scriptlets." in mod.scriptlets_error_html(
        cast_none := "", "dark"
    )
    assert cast_none == ""
    assert "&lt;bad&gt;<br>line2" in mod.changelog_error_html("<bad>\nline2", "dark")

    monkeypatch.setattr(
        mod,
        "scaled_fixed_font",
        lambda: SimpleNamespace(family=lambda: "JetBrains';color:red"),
    )
    entry = PackageChangelogEntry(
        author="Alice <a@example.com>",
        timestamp=0,
        date_str="2026-01-01",
        text="Fix cve-2026-12345 and RHBZ #2345678 for <script>",
    )
    cl_html = mod.changelog_html([entry], "dark")
    assert "https://access.redhat.com/security/cve/CVE-2026-12345" in cl_html
    assert ">cve-2026-12345</a>" in cl_html
    assert "https://bugzilla.redhat.com/show_bug.cgi?id=2345678" in cl_html
    assert "<script>" not in cl_html
    assert "';color:red" not in cl_html


def test_panel_clipboard_absent_and_present(qt_env, monkeypatch) -> None:
    _QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.ui import inspector_panel as panel_mod
    from dendro.ui import inspector_tabs as tabs_mod
    from dendro.ui.inspector_panel import PackageInspectorPanel

    panel = track(PackageInspectorPanel())
    copied: list[str] = []
    panel.text_copied.connect(copied.append)
    panel.set_package_info(_sample_pkg("curl"))

    monkeypatch.setattr(
        panel_mod, "QGuiApplication", SimpleNamespace(clipboard=lambda: None)
    )
    monkeypatch.setattr(
        tabs_mod, "QGuiApplication", SimpleNamespace(clipboard=lambda: None)
    )
    panel._copy_package_name()
    panel._copy_capability_text("libcurl.so.4()(64bit)")
    assert copied == []
    assert panel.copy_btn.text() == "Copy"
    assert not panel.copy_btn.property("copied")


def test_panel_preserves_errors_across_retranslate_and_theme(qt_env) -> None:
    _QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.ui.inspector_panel import PackageInspectorPanel

    panel = track(PackageInspectorPanel())
    panel.set_package_info(_sample_pkg("vim"))
    panel.set_package_files_error("vim", "rpmdb locked")
    panel.set_package_verification_error("vim", "verify failed")
    panel.set_reverse_dependencies_error("vim", "revdep failed")
    panel.set_package_changelog_error("vim", "changelog failed")
    panel.set_package_scriptlets_error("vim", "scripts failed")
    panel.set_package_capabilities_error("vim", "caps failed")

    panel.retranslate()
    panel.set_theme("light")

    assert (
        "Could not load the installed file manifest." in panel.files_status_label.text()
    )
    assert panel.lbl_verify_status.text() == "Audit: Could not complete"
    assert panel.rev_status_label.text() == "Could not determine reverse dependencies."
    assert (
        "Could not load the package changelog." in panel.changelog_browser.toPlainText()
    )
    assert "Could not load RPM scriptlets." in panel.scriptlets_browser.toPlainText()
    assert (
        panel.capabilities_status_label.text()
        == "Could not inspect package capabilities."
    )


def test_panel_clear_crlf_and_empty_update_version(qt_env) -> None:
    _QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.core.backend import PackageState
    from dendro.core.versionlock import VersionlockSnapshot
    from dendro.ui.inspector_panel import PackageInspectorPanel

    panel = track(PackageInspectorPanel())
    panel.set_versionlock_snapshot(
        VersionlockSnapshot(rules=(), parse_error="broken toml"),
        helper_installed=True,
    )
    panel.set_package_info(
        _sample_pkg(
            "git",
            description="First line\r\ncontinued.\r\n\r\nSecond paragraph.",
            state=PackageState.INSTALLED,
            has_update=True,
            available_update_version="",
        )
    )
    assert panel.desc_text.toPlainText() == "First line continued.\n\nSecond paragraph."
    assert panel.queue_btn.text() == "Queue Removal"
    assert panel.versionlock_status_badge.text() == "Parse Error"

    panel.clear()
    assert panel.versionlock_status_badge.text() == "Unlocked"
    assert not panel.btn_lock_version.isEnabled()
    assert not panel.btn_exclude_version.isEnabled()
    assert not panel.btn_unlock_version.isEnabled()
    assert panel.btn_unlock_version.isHidden()
    assert panel.files_status_label.toolTip() == ""
    assert panel.rev_status_label.toolTip() == ""
    assert panel.lbl_verify_status.toolTip() == ""
    assert not panel.scriptlets_browser.openLinks()
    assert not panel.scriptlets_browser.openExternalLinks()


def test_manifest_filter_preserved_and_missing_precedence(qt_env) -> None:
    QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.core.backend import FileVerificationResult, PackageFileInfo
    from dendro.ui.inspector_panel import PackageInspectorPanel
    from dendro.ui.styles import get_delegate_palette

    panel = track(PackageInspectorPanel())
    panel.set_package_info(_sample_pkg("bash"))
    panel.set_package_files_error("bash", "temporary failure")
    assert not panel.file_search_input.isEnabled()

    panel.file_search_input.setText("etc")
    files = [
        PackageFileInfo(path="/usr/bin/bash", size_bytes=100),
        PackageFileInfo(path="/etc/bashrc", size_bytes=50),
    ]
    panel.set_package_files("bash", files)
    assert panel.file_search_input.isEnabled()
    assert panel.files_model.rowCount() == 1
    assert panel.files_model.index(0, 0).data() == "/etc/bashrc"

    # Mutating caller list after set_package_files does not corrupt inspector cache.
    files.clear()
    assert len(panel._all_files) == 2

    # Missing takes precedence over unreadable for foreground color.
    both_diff = FileVerificationResult(
        path="/etc/bashrc",
        status_flags="missing",
        is_config=True,
        is_missing=True,
        size_differs=False,
        mode_differs=False,
        digest_differs=False,
        mtime_differs=False,
        raw_line="missing c /etc/bashrc",
        is_unreadable=True,
    )
    panel.set_package_verification("bash", [both_diff])
    fg = panel.files_model.data(
        panel.files_model.index(0, 0), QtCore.Qt.ItemDataRole.ForegroundRole
    )
    pal = get_delegate_palette(panel._current_theme)
    assert fg.color().name() == pal["badge_fg_missing"].name()

    # Failed re-verification clears stale [MISSING] badge.
    panel.set_package_verification_error("bash", "rpm error")
    assert panel.files_model.index(0, 0).data() == "/etc/bashrc"

    panel.files_table.setRowCount(-1)
    assert panel.files_model.rowCount() == 0


def test_widgets_none_events_and_capability_mnemonic_escape(
    qt_env, monkeypatch
) -> None:
    QtCore, QtGui, QtWidgets, track = qt_env
    from dendro.core.backend import PackageCapabilities
    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.ui.inspector_manifest import ManifestHeaderView
    from dendro.ui.inspector_panel import PackageInspectorPanel
    from dendro.ui.inspector_widgets import ChevronTreeWidget, _CollapsibleSectionButton

    btn = track(_CollapsibleSectionButton("Section"))
    btn.keyPressEvent(None)
    btn.paintEvent(None)

    tree = track(ChevronTreeWidget())
    tree.changeEvent(None)

    header = track(ManifestHeaderView(QtCore.Qt.Orientation.Horizontal))
    pixmap = QtGui.QPixmap(20, 20)
    painter = QtGui.QPainter(pixmap)
    try:
        header.paintSection(painter, QtCore.QRect(0, 0, 0, 10), 0)
        header.paintSection(painter, QtCore.QRect(0, 0, 10, 10), -1)
    finally:
        painter.end()

    panel = track(PackageInspectorPanel())
    panel.changeEvent(None)
    panel.resizeEvent(None)

    # Disabled mutation handlers emit nothing even when invoked directly.
    panel.set_host_environment(HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE))
    panel.set_package_info(_sample_pkg("nano"))
    emitted: list[object] = []
    panel.package_action_requested.connect(emitted.append)
    panel.versionlock_add_requested.connect(emitted.append)
    panel.install_reason_change_requested.connect(
        lambda pkg, reason: emitted.append((pkg, reason))
    )
    panel._on_queue_btn_clicked()
    panel._on_lock_version_clicked()
    panel._on_mark_user_clicked()
    assert emitted == []

    # Capability context menu escapes '&' while emitting the unescaped query.
    panel.set_package_capabilities(
        "nano", PackageCapabilities(requires=("pkgconfig(foo&bar) >= 1.0",))
    )
    group = panel.capabilities_tree.topLevelItem(0)
    assert group is not None
    child = group.child(0)
    assert child is not None
    panel.tabs.setCurrentWidget(panel.tab_capabilities)
    panel.resize(600, 600)
    panel.show()
    group.setExpanded(True)
    panel.capabilities_tree.doItemsLayout()
    QtWidgets.QApplication.processEvents()
    rect = panel.capabilities_tree.visualItemRect(child)
    assert rect.isValid()
    action_texts: list[str] = []
    queries: list[str] = []
    panel.filter_query_requested.connect(queries.append)

    def _fake_exec(menu_self, _pos=None):
        action_texts.extend(act.text() for act in menu_self.actions())
        menu_self.actions()[0].trigger()
        return menu_self.actions()[0]

    monkeypatch.setattr(QtWidgets.QMenu, "exec", _fake_exec)
    panel._on_capabilities_context_menu(rect.center())
    assert any("pkgconfig(foo&&bar)" in text for text in action_texts)
    assert queries == ["whatprovides:pkgconfig(foo&bar)"]
