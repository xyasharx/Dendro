"""Hardening regression tests for Component 21 UI chrome and delegate modules.

Covers:
- ``dendro.ui.restart_banner``
- ``dendro.ui.transaction_drawer``
- ``dendro.ui.offline_banner``
- ``dendro.ui.sidebar``
- ``dendro.ui.delegates``
- ``dendro.ui.header``
"""

from __future__ import annotations

import ast
import contextlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C21_MODULES = (
    "restart_banner",
    "transaction_drawer",
    "offline_banner",
    "sidebar",
    "delegates",
    "header",
)


def _require_qt_widgets():
    """Import PyQt6 widgets or skip solely when native GUI libs are absent."""
    try:
        from PyQt6 import QtCore, QtGui, QtWidgets
    except ImportError as exc:
        msg = str(exc)
        if any(lib in msg for lib in ("libxkbcommon", "libGL", "libEGL")):
            pytest.skip(f"Headless host lacks native GUI library: {msg}")
        raise
    from typing import Any

    app: Any = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication([])
    return QtCore, QtGui, QtWidgets, app


@pytest.fixture
def qt_env():
    """Provide ``(QtCore, QtGui, QtWidgets, track)`` without requiring ``pytest-qt``."""
    QtCore, QtGui, QtWidgets, app = _require_qt_widgets()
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
    app.sendPostedEvents(None, QtCore.QEvent.Type.DeferredDelete)
    app.processEvents()


# ---------------------------------------------------------------------------
# Static contract checks (always execute, even without native GUI libraries)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("module_name", _C21_MODULES)
def test_c21_modules_define_explicit_all_exports(module_name: str) -> None:
    source = (_REPO_ROOT / "dendro" / "ui" / f"{module_name}.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source, filename=f"{module_name}.py")
    exports: list[str] | None = None
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "__all__"
        ):
            value = ast.literal_eval(node.value)
            assert isinstance(value, (tuple, list))
            exports = list(value)
    assert exports, f"dendro.ui.{module_name} must define a non-empty __all__"
    defined = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    defined.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)
    missing = [name for name in exports if name not in defined]
    assert not missing, f"dendro.ui.{module_name} __all__ references missing: {missing}"


@pytest.mark.parametrize("module_name", _C21_MODULES)
def test_c21_change_events_guard_none_before_super(module_name: str) -> None:
    """Every ``changeEvent`` override must return early on ``None`` before ``super()``."""
    source = (_REPO_ROOT / "dendro" / "ui" / f"{module_name}.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source, filename=f"{module_name}.py")
    checked = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "changeEvent":
                    checked += 1
                    body = item.body
                    if (
                        body
                        and isinstance(body[0], ast.Expr)
                        and isinstance(body[0].value, ast.Constant)
                        and isinstance(body[0].value.value, str)
                    ):
                        body = body[1:]
                    assert body, f"{node.name}.changeEvent has empty body"
                    first = body[0]
                    assert isinstance(first, ast.If), (
                        f"{node.name}.changeEvent must guard `event is None` first"
                    )
                    assert (
                        isinstance(first.test, ast.Compare)
                        and isinstance(first.test.left, ast.Name)
                        and first.test.left.id == "event"
                        and len(first.test.ops) == 1
                        and isinstance(first.test.ops[0], ast.Is)
                        and len(first.test.comparators) == 1
                        and isinstance(first.test.comparators[0], ast.Constant)
                        and first.test.comparators[0].value is None
                    ), (
                        f"{node.name}.changeEvent first statement is not `if event is None:`"
                    )
    assert checked >= 1


def test_c21_delegates_guard_none_and_end_painter() -> None:
    source = (_REPO_ROOT / "dendro" / "ui" / "delegates.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="delegates.py")
    tree_cls = next(
        n
        for n in tree.body
        if isinstance(n, ast.ClassDef) and n.name == "DendroTreeView"
    )
    for method_name in (
        "changeEvent",
        "focusInEvent",
        "focusOutEvent",
        "mousePressEvent",
        "keyPressEvent",
        "paintEvent",
    ):
        method = next(
            m
            for m in tree_cls.body
            if isinstance(m, ast.FunctionDef) and m.name == method_name
        )
        body = method.body
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
        ):
            body = body[1:]
        assert isinstance(body[0], ast.If), f"{method_name} missing None guard"
    assert "painter.isActive()" in source
    assert "painter.end()" in source
    assert "model.rowCount(self.rootIndex())" in source


def test_c21_transaction_drawer_avoids_block_under_cursor_newline_loss() -> None:
    source = (_REPO_ROOT / "dendro" / "ui" / "transaction_drawer.py").read_text(
        encoding="utf-8"
    )
    assert "BlockUnderCursor" not in source
    assert "StartOfBlock" in source
    assert "beginEditBlock" in source
    assert "endEditBlock" in source


def test_c21_header_no_assertions_and_escapes_tooltip_prose() -> None:
    source = (_REPO_ROOT / "dendro" / "ui" / "header.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="header.py")
    assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
    assert "html.escape(tr(message), quote=False)" in source


def test_c21_offline_banner_does_not_check_child_isvisible_while_hidden() -> None:
    source = (_REPO_ROOT / "dendro" / "ui" / "offline_banner.py").read_text(
        encoding="utf-8"
    )
    assert "self.details_btn.isVisible()" not in source


def test_c21_restart_banner_quotes_and_separates_dash_prefixed_units_in_source() -> (
    None
):
    source = (_REPO_ROOT / "dendro" / "ui" / "restart_banner.py").read_text(
        encoding="utf-8"
    )
    assert 'unit.startswith("-")' in source
    assert "sudo systemctl restart -- " in source


# ---------------------------------------------------------------------------
# Live Qt widget integration tests (run in full GUI/offscreen environments)
# ---------------------------------------------------------------------------


def test_restart_banner_clipboard_none_blank_units_and_clear_report(
    qt_env, monkeypatch
) -> None:
    _QtCore, _QtGui, _QtWidgets, track = qt_env
    import dendro.ui.restart_banner as rb_mod
    from dendro.core.host_environment import HostEnvironment
    from dendro.core.restart_awareness import RestartImpactReport
    from dendro.core.system_reboot import RebootCapability

    banner = track(rb_mod.RestartImpactBanner())

    # Blank-only services must hide the copy button and produce no command.
    blank_report = RestartImpactReport(
        source="plan",
        reboot_required=True,
        reboot_packages=("kernel-core",),
        affected_services=("", "   "),
        cli_probe_available=True,
    )
    banner.set_restart_report(
        blank_report,
        environment=HostEnvironment.traditional(),
        reboot_capability=RebootCapability.YES,
    )
    assert banner.copy_services_btn.isHidden() is True
    assert banner.copy_services_btn.toolTip() == ""

    # Leading-dash unit inserts `--` separator while standard units stay clean.
    dash_report = RestartImpactReport(
        source="plan",
        reboot_required=False,
        reboot_packages=(),
        affected_services=("-weird.service", "sshd.service"),
        cli_probe_available=True,
    )
    banner.set_restart_report(dash_report, environment=HostEnvironment.traditional())
    assert banner._service_restart_command() == (
        "sudo systemctl restart -- -weird.service sshd.service"
    )

    # Patch module-level QApplication (not PyQt6.QtWidgets.QApplication) so
    # pytest-qt teardown never sees a fake application instance.
    monkeypatch.setattr(rb_mod, "QApplication", SimpleNamespace(clipboard=lambda: None))
    copied: list[str] = []
    banner.command_copied.connect(copied.append)
    banner.copy_services_btn.click()
    assert copied == []

    # clear_report wipes stale labels, tooltips, and pixmap.
    banner.clear_report()
    assert banner.isHidden() is True
    assert banner.title_label.text() == ""
    assert banner.detail_label.text() == ""
    assert banner.badge_label.text() == ""
    assert banner.copy_services_btn.toolTip() == ""
    assert banner.reboot_btn.toolTip() == ""
    banner.changeEvent(None)


def test_transaction_drawer_log_crlf_cr_progress_clamp_and_reset(qt_env) -> None:
    _QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.ui.transaction_drawer import TransactionDrawer

    drawer = track(TransactionDrawer())

    # Initial reset state must keep commit disabled when nothing is queued.
    assert drawer.commit_btn.isEnabled() is False

    drawer.set_transaction_preview(["ripgrep"], [], [])
    assert drawer.commit_btn.isEnabled() is True

    drawer.start_execution_mode()
    drawer.set_progress(-25)
    assert drawer.progress_bar.value() == 0
    drawer.set_progress(140)
    assert drawer.progress_bar.value() == 100

    # CRLF preserves line breaks; subsequent \r overwrites only the active line.
    drawer.append_log("Line 1\r\nDownloading 10%")
    drawer.append_log("\rDownloading 50%\r\rDownloading 100%\nDone")
    assert drawer.console.toPlainText() == "Line 1\nDownloading 100%\nDone"

    # Trailing \r followed by text overwrites; trailing \r followed by \n keeps line.
    drawer.start_execution_mode()
    drawer.append_log("Step A\r")
    drawer.append_log("\nStep B 10%\r")
    drawer.append_log("Step B 90%")
    assert drawer.console.toPlainText() == "Step A\nStep B 90%"

    drawer.reset()
    assert drawer.commit_btn.isEnabled() is False
    assert drawer._preview_data is None
    assert drawer.console.toPlainText() == ""
    drawer.changeEvent(None)


def test_offline_banner_actions_visible_when_initially_hidden_and_guards(
    qt_env,
) -> None:
    _QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.core.dnf5daemon_types import (
        OfflineTransactionPhase,
        OfflineTransactionStatus,
    )
    from dendro.core.host_environment import HostEnvironment
    from dendro.core.system_reboot import RebootCapability
    from dendro.ui.offline_banner import OfflineUpdateBanner

    banner = track(OfflineUpdateBanner())

    read_only_query_env = SimpleNamespace(
        supports_dnf5_daemon_queries=True,
        supports_dnf5_daemon_mutations=False,
        supports_host_reboot_control=False,
        is_flatpak=False,
    )
    ready = OfflineTransactionStatus(
        pending=True,
        status="ready",
        phase=OfflineTransactionPhase.READY,
        poweroff_after=False,
    )
    banner.update_status(ready, read_only_query_env, RebootCapability.UNAVAILABLE)  # type: ignore[arg-type]
    assert banner.isHidden() is False
    assert banner.details_btn.isHidden() is False
    assert banner.actions_widget.isHidden() is False

    # Programmatic toggle while read-only or busy must not emit.
    requested: list[str] = []
    banner.finish_action_requested.connect(requested.append)
    banner._on_poweroff_clicked(True)
    banner.update_status(ready, HostEnvironment.traditional(), RebootCapability.YES)
    assert banner.reboot_btn.toolTip() != ""
    banner.set_busy(True)
    banner._on_poweroff_clicked(True)
    assert requested == []

    # Leaving scheduled state clears stale reboot tooltip.
    banner.set_busy(False)
    pre_staged = OfflineTransactionStatus(
        pending=False,
        status="download-complete",
        phase=OfflineTransactionPhase.DOWNLOAD_COMPLETE,
    )
    banner.update_status(
        pre_staged, HostEnvironment.traditional(), RebootCapability.YES
    )
    assert banner.reboot_btn.toolTip() == ""
    banner.changeEvent(None)


def test_sidebar_hardening_counts_headers_and_narrow_paint(qt_env) -> None:
    QtCore, QtGui, QtWidgets, track = qt_env
    from dendro.ui.sidebar import CategorySidebar, SidebarRoles

    sidebar = track(CategorySidebar())

    sidebar.update_category_counts({"all": -7, "updates_available": 12})
    assert sidebar._counts["all"] == 0
    assert sidebar._counts["updates_available"] == 12

    # Disabling a regular category row must not confuse header retranslation.
    all_item = sidebar._category_items["all"]
    all_item.setFlags(all_item.flags() & ~QtCore.Qt.ItemFlag.ItemIsSelectable)
    all_item.setData(SidebarRoles.CountRole, "not-an-int")
    all_item.setData(QtCore.Qt.ItemDataRole.DecorationRole, "not-an-icon")
    sidebar.retranslate()
    assert not bool(all_item.data(SidebarRoles.IsHeaderRole))

    # Painting into a very narrow/short rect must keep painter balanced.
    pixmap = QtGui.QPixmap(24, 24)
    painter = QtGui.QPainter(pixmap)
    option = QtWidgets.QStyleOptionViewItem()
    option.rect = QtCore.QRect(0, 0, 12, 8)
    option.state = (
        QtWidgets.QStyle.StateFlag.State_Selected
        | QtWidgets.QStyle.StateFlag.State_HasFocus
    )
    index = sidebar.indexFromItem(all_item)
    sidebar.sidebar_delegate.paint(painter, option, index)
    option.rect = QtCore.QRect(0, 0, 0, 0)
    sidebar.sidebar_delegate.paint(painter, option, index)
    assert painter.end() is True

    sidebar._on_item_clicked(None)
    sidebar.changeEvent(None)


def test_delegates_narrow_geometry_clamping_and_null_events(qt_env) -> None:
    QtCore, QtGui, QtWidgets, track = qt_env
    from dendro.ui.delegates import DendroTreeView, PackageTreeItemDelegate

    view = track(DendroTreeView())
    delegate = PackageTreeItemDelegate(view)
    view.setItemDelegate(delegate)

    view.set_empty_state(None, None)  # type: ignore[arg-type]
    assert view.empty_state() == ("", "")

    for handler in (
        view.changeEvent,
        view.focusInEvent,
        view.focusOutEvent,
        view.mousePressEvent,
        view.keyPressEvent,
        view.paintEvent,
    ):
        handler(None)

    pos_enum = QtWidgets.QStyleOptionViewItem.ViewItemPosition
    for pos in (pos_enum.Beginning, pos_enum.Middle, pos_enum.End, pos_enum.OnlyOne):
        r = delegate._clamped_radius(2.0, 4.0, 1.0, 5.0, 0.0, 6.0, pos)
        assert 0.0 <= r <= 2.0

    # Painting degenerate/narrow cells must never raise or leak painter state.
    pixmap = QtGui.QPixmap(20, 20)
    painter = QtGui.QPainter(pixmap)
    for pos in (pos_enum.Beginning, pos_enum.Middle, pos_enum.End, pos_enum.OnlyOne):
        delegate._paint_row_segment(
            painter,
            QtCore.QRect(0, 0, 4, 4),
            pos,
            fill=QtGui.QColor("#336699"),
            stroke=QtGui.QColor("#ffffff"),
            stroke_width=1.0,
        )
        delegate._paint_row_focus_ring(painter, QtCore.QRect(0, 0, 4, 4), pos)
    assert painter.end() is True


def test_header_hardening_validation_read_only_and_deleted_dialog(
    qt_env, monkeypatch
) -> None:
    QtCore, _QtGui, _QtWidgets, track = qt_env
    from dendro.core.host_environment import HostEnvironment
    from dendro.ui import header as header_mod

    header = track(header_mod.HeaderBar())

    # None-safe query classifiers and colon-containing file paths / Perl names.
    assert header_mod.is_file_lookup_query(None) is False  # type: ignore[arg-type]
    assert header_mod.is_structured_filter_query(None) is False  # type: ignore[arg-type]
    assert header_mod.is_structured_filter_query("/tmp/a:b") is False
    assert header_mod.should_trigger_remote_search_on_enter(None) is False  # type: ignore[arg-type]

    # Escapes translated prose in search_filter_tooltip without breaking <code>.
    with monkeypatch.context() as patch:
        patch.setattr(
            header_mod,
            "tr",
            lambda msg: (
                f"<injected> {msg}" if msg == "Use filters as {grammar}." else msg
            ),
        )
        rendered = header_mod.search_filter_tooltip()
    assert "&lt;injected&gt;" in rendered
    assert "<injected>" not in rendered
    assert "<code>" in rendered

    # Perl `::` and absolute paths with colons stay neutral (not invalid).
    for sample in ("perl-Net::HTTP", "/tmp/foo:bar"):
        header.search_input.setText(sample)
        assert header.search_input.property("filterState") == "neutral"

    # Negative badge counts are clamped to zero.
    header.update_queue_badge(-3)
    assert header._queued_count == 0
    assert header.apply_btn.isEnabled() is False

    # Query-only host (queries=True, mutations=False) hides Upgrade All CTA.
    query_only = SimpleNamespace(
        supports_dnf5_daemon_queries=True,
        supports_dnf5_daemon_mutations=False,
        supports_dnf_cli_queries=False,
        supports_appimage_management=True,
        is_flatpak=False,
        dnf5_daemon_unavailable=lambda _a: ("Read-Only", "Disabled"),
        feature_unavailable=lambda _f: "Unavailable",
    )
    header.configure_host_environment(query_only)  # type: ignore[arg-type]
    header.update_available_updates_badge(5, security_count=2)
    header.set_updates_view_active(True, 5, security_count=2)
    assert header.updates_btn.isHidden() is False
    assert header.upgrade_context_btn.isHidden() is True
    assert header.queue_security_updates_btn.isHidden() is True

    # Remote search trigger suppressed when CLI queries are unavailable.
    remote: list[str] = []
    header.remote_search_requested.connect(remote.append)
    header.search_input.setText("ripgrep")
    header._on_remote_search_triggered()
    assert remote == []

    # Switching back to mutable restores apply button text & enabled state.
    header._queued_count = 2
    header.configure_host_environment(HostEnvironment.traditional())
    assert header.apply_btn.isEnabled() is True
    assert header.discard_btn.isHidden() is False
    assert "Read-Only" not in header.apply_btn.text()

    # Deleted help dialog is recreated cleanly instead of raising RuntimeError.
    header._show_search_filter_help()
    first_dialog = header._filter_help_dialog
    assert first_dialog is not None
    first_dialog.deleteLater()
    QtCore.QCoreApplication.sendPostedEvents(None, QtCore.QEvent.Type.DeferredDelete)
    header.retranslate()
    header._show_search_filter_help()
    assert header._filter_help_dialog is not None
    assert header._filter_help_dialog is not first_dialog
    header._filter_help_dialog.close()

    header.changeEvent(None)
    header.mouseReleaseEvent(None)
