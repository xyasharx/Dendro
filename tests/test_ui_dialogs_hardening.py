"""Hardening regression tests for Component 25 dialog modules.

Covers:
- ``dendro.ui.advisory_dialog``
- ``dendro.ui.config_drift_dialog``
- ``dendro.ui.downgrade_dialog``
- ``dendro.ui.host_dialogs``
- ``dendro.ui.key_import_dialog``
"""

from __future__ import annotations

import ast
import math
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C25_MODULES = (
    "advisory_dialog",
    "config_drift_dialog",
    "downgrade_dialog",
    "host_dialogs",
    "key_import_dialog",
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


def test_c25_exports_and_no_redundant_row_fitter_or_raw_theme_read() -> None:
    expected = {
        "advisory_dialog": {
            "COLUMN_HEADERS",
            "SecurityAdvisoryDialog",
            "advisory_references",
            "reference_url",
        },
        "config_drift_dialog": {"COLUMN_HEADERS", "ConfigDriftDialog"},
        "downgrade_dialog": {
            "COLUMN_HEADERS",
            "DowngradePackageDialog",
            "InstallVersionDialog",
        },
        "host_dialogs": {"HostModeBanner", "LocalRpmInstallDialog", "_field_name"},
        "key_import_dialog": {"RepositoryKeyImportDialog", "_format_fingerprint"},
    }
    for module_name, required in expected.items():
        source, tree = _read_module_ast(module_name)
        exported = set(_extract_dunder_all(tree))
        assert required.issubset(exported), (
            f"{module_name}.__all__ missing {required - exported}"
        )
        assert "installEventFilter(self._row_fitter)" not in source
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "value"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "theme"
            ):
                raise AssertionError(
                    f"{module_name} reads 'theme' via raw QSettings.value(); use _read_theme_setting"
                )


def test_c25_change_events_guard_none_before_super() -> None:
    targets = (
        ("key_import_dialog", "RepositoryKeyImportDialog"),
        ("downgrade_dialog", "_BasePackageVersionDialog"),
        ("host_dialogs", "LocalRpmInstallDialog"),
        ("host_dialogs", "HostModeBanner"),
        ("config_drift_dialog", "ConfigDriftDialog"),
        ("advisory_dialog", "SecurityAdvisoryDialog"),
    )
    for module_name, cls_name in targets:
        _src, tree = _read_module_ast(module_name)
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


def test_c25_host_dialogs_typed_and_rich_text_escaped() -> None:
    source, tree = _read_module_ast("host_dialogs")
    for method in ("__init__", "_init_ui", "changeEvent", "_on_install_clicked"):
        fn = _find_func(tree, method, cls_name="LocalRpmInstallDialog")
        assert fn.returns is not None, (
            f"LocalRpmInstallDialog.{method} lacks return annotation"
        )
    init_src = ast.get_source_segment(
        source, _find_func(tree, "__init__", cls_name="LocalRpmInstallDialog")
    )
    assert init_src is not None and "self.setModal(True)" in init_src
    assert "setOpenExternalLinks(False)" in source
    assert 'html.escape(tr("Status:"))' in source
    assert "html.escape(tr('GPG Signature:'))" in source
    assert 'html.escape(tr("Native workflow guidance: {link}"))' in source


def test_c25_tables_use_signal_blocker_and_sorting_guard() -> None:
    targets = (
        ("downgrade_dialog", "_BasePackageVersionDialog", "set_versions"),
        ("config_drift_dialog", "ConfigDriftDialog", "_populate_table"),
        ("advisory_dialog", "SecurityAdvisoryDialog", "_populate"),
    )
    for module_name, cls_name, method in targets:
        source, tree = _read_module_ast(module_name)
        fn = _find_func(tree, method, cls_name=cls_name)
        segment = ast.get_source_segment(source, fn) or ""
        assert "QSignalBlocker(self.table)" in segment
        assert "setSortingEnabled(False)" in segment
        assert any(
            isinstance(node, ast.Try) and bool(node.finalbody) for node in ast.walk(fn)
        ), f"{cls_name}.{method} must restore sorting inside try/finally"


def test_c25_advisory_dialog_uses_gui_clipboard_and_stops_timer_on_done() -> None:
    source, tree = _read_module_ast("advisory_dialog")
    assert "from PyQt6.QtWidgets import QApplication" not in source
    assert "QGuiApplication.clipboard()" in source
    done_fn = _find_func(tree, "done", cls_name="SecurityAdvisoryDialog")
    done_src = ast.get_source_segment(source, done_fn) or ""
    assert "_copy_feedback_timer.stop()" in done_src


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


def test_key_import_dialog_plain_text_empty_details_and_reject_reset(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QLabel

    from dendro.core.dnf5daemon import (
        AUTOMATIC_KEY_IMPORT_PREFERENCE,
        RepositoryKeyPrompt,
    )
    from dendro.ui import key_import_dialog
    from dendro.ui.key_import_dialog import RepositoryKeyImportDialog

    class _SyncSettings:
        def __init__(self) -> None:
            self.values: dict[str, object] = {}
            self.sync_calls = 0

        def setValue(self, key: str, value: object) -> None:
            self.values[key] = value

        def sync(self) -> None:
            self.sync_calls += 1

    fake_settings = _SyncSettings()
    monkeypatch.setattr(key_import_dialog, "QSettings", lambda *_a: fake_settings)

    # All metadata labels must use PlainText so HTML inside OpenPGP UIDs is literal.
    prompt = RepositoryKeyPrompt(
        session_path="/org/rpm/dnf/v0/session/1",
        key_id="8ACFA0B7",
        fingerprint="abcd:ef01",
        key_url="https://example.invalid/key.asc",
        user_ids=("", "  ", "<b>Spoof</b> <attacker@example.invalid>"),
    )
    dlg = RepositoryKeyImportDialog(prompt)
    try:
        labels = dlg.findChildren(QLabel)
        assert labels
        assert all(lbl.textFormat() == Qt.TextFormat.PlainText for lbl in labels)
        assert not dlg._details_frame.isHidden()
        dlg.changeEvent(None)

        # Rejecting after _on_trust_clicked must block persistence.
        dlg.remember_checkbox.setChecked(True)
        dlg._on_trust_clicked()
        dlg.reject()
        dlg.apply_remembered_choice()
        assert AUTOMATIC_KEY_IMPORT_PREFERENCE not in fake_settings.values
        assert fake_settings.sync_calls == 0

        # Accepting with checkbox checked persists and flushes via sync().
        dlg._on_trust_clicked()
        dlg.apply_remembered_choice()
        assert fake_settings.values[AUTOMATIC_KEY_IMPORT_PREFERENCE] is True
        assert fake_settings.sync_calls == 1
    finally:
        dlg.close()

    # Whitespace/punctuation-only fields omit rows and hide the details card.
    empty_prompt = RepositoryKeyPrompt(
        session_path="/org/rpm/dnf/v0/session/2",
        key_id="   ",
        fingerprint=" ::: ",
        key_url="\t",
        user_ids=(" ", ""),
    )
    empty_dlg = RepositoryKeyImportDialog(empty_prompt)
    try:
        assert empty_dlg._details_frame.isHidden()
    finally:
        empty_dlg.close()


def test_downgrade_dialog_reload_sorting_empty_error_and_reject(qt_env: Any) -> None:
    from PyQt6.QtCore import Qt

    from dendro.core.dnf5daemon import DnfPackageRecord, PackageRepoVersions
    from dendro.core.package_types import PackageInfo, PackageState
    from dendro.ui.downgrade_dialog import (
        DowngradePackageDialog,
        InstallVersionDialog,
    )

    pkg = PackageInfo(
        name="<b>mesa</b>",
        version="24.3.1",
        release="1.fc44",
        arch="x86_64",
        summary="",
        state=PackageState.INSTALLED,
        repository="updates",
    )
    dlg = DowngradePackageDialog(pkg)
    try:
        for lbl in (dlg.heading, dlg.summary_label, dlg.status_label):
            assert lbl.textFormat() == Qt.TextFormat.PlainText
        dlg.changeEvent(None)

        first = DnfPackageRecord(
            name="mesa",
            version="24.2.5",
            release="1.fc44",
            arch="x86_64",
            repository="updates",
        )
        replacement = DnfPackageRecord(
            name="mesa",
            version="24.1.0",
            release="1.fc44",
            arch="x86_64",
            repository="fedora",
        )
        dlg.set_versions(
            PackageRepoVersions(package_name="mesa", arch="x86_64", downgrades=(first,))
        )
        assert dlg.selected_record() == first

        # Reloading with a single different record at row 0 must update selected_record().
        dlg.set_versions(
            PackageRepoVersions(
                package_name="mesa", arch="x86_64", downgrades=(replacement,)
            )
        )
        assert dlg.selected_record() == replacement

        # Clearing selection disables queue_button and drops selected_record().
        dlg.table.clearSelection()
        assert dlg.selected_record() is None
        assert dlg.queue_button.isEnabled() is False

        # Blank error detail clears stale rows and still shows an error (not empty-state text).
        dlg.set_error("   ")
        assert dlg.table.rowCount() == 0
        assert "Could not inspect repository versions" in dlg.status_label.text()

        # Reject clears any prior selected_record().
        dlg.set_versions(
            PackageRepoVersions(package_name="mesa", arch="x86_64", downgrades=(first,))
        )
        assert dlg.selected_record() == first
        dlg.reject()
        assert dlg.selected_record() is None
    finally:
        dlg.close()

    # Sorting enabled preserves mapping from visual row to DnfPackageRecord.
    queued = PackageInfo(
        name="demo",
        version="1.0",
        release="1.fc44",
        arch="x86_64",
        summary="",
        state=PackageState.QUEUED_INSTALL,
        queued_target_spec="demo-1.0-1.fc44.x86_64",
        queued_target_repo="copr",
    )
    rec_a = DnfPackageRecord(
        name="demo",
        version="2.0",
        release="1.fc44",
        arch="x86_64",
        repository="updates",
    )
    rec_b = DnfPackageRecord(
        name="demo", version="1.0", release="1.fc44", arch="x86_64", repository="copr"
    )
    install_dlg = InstallVersionDialog(queued)
    try:
        install_dlg.table.setSortingEnabled(True)
        install_dlg.table.sortItems(0, Qt.SortOrder.AscendingOrder)
        install_dlg.set_versions(
            PackageRepoVersions(
                package_name="demo", arch="x86_64", available=(rec_a, rec_b)
            )
        )
        assert install_dlg.selected_record() == rec_b
        sel_model = install_dlg.table.selectionModel()
        assert sel_model is not None
        assert sel_model.selectedRows()[0].row() == 0
    finally:
        install_dlg.close()


def test_host_dialogs_modal_path_guard_icon_and_retranslate_deployment(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtGui import QIcon

    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.core.package_types import LocalRpmInspectionResult
    from dendro.ui import host_dialogs
    from dendro.ui.host_dialogs import HostModeBanner, LocalRpmInstallDialog

    def _rpm(path: str) -> LocalRpmInspectionResult:
        return LocalRpmInspectionResult(
            file_path=path,
            name="demo",
            version="1.0",
            release="1.fc44",
            arch="x86_64",
            summary="Demo",
            description="",
            license="MIT",
            url="",
            size_bytes=1024,
        )

    for bad_path in ("", "/tmp/bad\x00.rpm"):
        dlg = LocalRpmInstallDialog(
            _rpm(bad_path), host_environment=HostEnvironment.traditional()
        )
        try:
            assert dlg.isModal() is True
            assert dlg.btn_install.isEnabled() is False
            emitted: list[str] = []
            dlg.install_requested.connect(emitted.append)
            dlg._on_install_clicked()
            assert emitted == []
            dlg.changeEvent(None)
        finally:
            dlg.close()

    ok_dlg = LocalRpmInstallDialog(
        _rpm("/tmp/ok.rpm"), host_environment=HostEnvironment.traditional()
    )
    try:
        emitted_ok: list[str] = []
        ok_dlg.install_requested.connect(emitted_ok.append)
        ok_dlg.btn_install.click()
        ok_dlg.btn_install.click()
        assert emitted_ok == ["/tmp/ok.rpm"]
        assert ok_dlg.btn_install.isEnabled() is False
    finally:
        ok_dlg.close()

    monkeypatch.setattr(host_dialogs, "theme_icon", lambda *_names: QIcon())
    banner = HostModeBanner()
    try:
        assert banner.icon_label.isHidden()
        assert banner.guidance_label.openExternalLinks() is False
        banner.changeEvent(None)

        atomic = HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE,
            os_pretty_name="Fedora Silverblue",
        )
        banner.configure(atomic)
        banner.set_deployment_summary("Active deployment: 44.20261215.0")
        banner.retranslate()
        assert banner.deployment_label.text() == "Active deployment: 44.20261215.0"
        assert not banner.deployment_label.isHidden()

        banner.configure(HostEnvironment.traditional())
        assert banner.title_label.text() == ""
        assert banner.detail_label.text() == ""
        assert banner.deployment_label.text() == ""
        assert banner.isHidden()
    finally:
        banner.close()


def test_config_drift_dialog_filter_refresh_theme_error_and_retranslate(
    qt_env: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtCore import Qt

    from dendro.core.config_drift import (
        ConfigDriftItem,
        ConfigDriftKind,
        ConfigDriftScanReport,
        compute_config_drift_diff,
    )
    from dendro.core.i18n import clear_cache, set_active_locale
    from dendro.core.settings import get_app_settings
    from dendro.ui import config_drift_dialog
    from dendro.ui.config_drift_dialog import ConfigDriftDialog, _format_mtime

    assert _format_mtime(None) == "—"
    assert _format_mtime(0.0) == "—"
    assert _format_mtime(math.nan) == "—"
    assert _format_mtime(math.inf) == "—"

    # Comma-separated INI theme produces a list under PyQt6; dialog must still construct.
    settings = get_app_settings()
    settings.setValue("theme", ["dark", "light"])
    try:
        dlg = ConfigDriftDialog()
    finally:
        settings.setValue("theme", "auto")

    try:
        for lbl in (
            dlg.title_label,
            dlg.summary_label,
            dlg.error_label,
            dlg.diff_header_label,
            dlg.diff_meta_label,
        ):
            assert lbl.textFormat() == Qt.TextFormat.PlainText
        dlg.changeEvent(None)

        # Busy rescan guard + set_error clears "Scanning..." summary.
        rescans: list[bool] = []
        dlg.rescan_requested.connect(lambda: rescans.append(True))
        dlg.set_scanning(True)
        dlg._on_rescan_clicked()
        assert rescans == []
        assert "Scanning" in dlg.summary_label.text()

        dlg.set_error("RPM database locked")
        assert not dlg.error_label.isHidden()
        assert "Scanning" not in dlg.summary_label.text()

        a_cfg = tmp_path / "alpha.conf"
        a_new = tmp_path / "alpha.conf.rpmnew"
        b_cfg = tmp_path / "beta.conf"
        b_new = tmp_path / "beta.conf.rpmnew"
        a_cfg.write_text("alpha=old\n", encoding="utf-8")
        a_new.write_text("alpha=new\n", encoding="utf-8")
        b_cfg.write_text("beta=old\n", encoding="utf-8")
        b_new.write_text("beta=new\n", encoding="utf-8")

        item_a = ConfigDriftItem(
            package_name="alpha",
            package_nevra="alpha-1-1.fc44.x86_64",
            config_path=str(a_cfg),
            sibling_path=str(a_new),
            kind=ConfigDriftKind.RPMNEW,
            is_noreplace=True,
        )
        item_b = ConfigDriftItem(
            package_name="beta",
            package_nevra="beta-1-1.fc44.x86_64",
            config_path=str(b_cfg),
            sibling_path=str(b_new),
            kind=ConfigDriftKind.RPMNEW,
            is_noreplace=True,
        )
        report = ConfigDriftScanReport(
            items=(item_a, item_b),
            scanned_packages=2,
            scanned_config_files=2,
            rpmnew_count=2,
            rpmsave_count=0,
            unreadable_count=0,
        )

        # set_report hides stale error banner and selects item_a.
        dlg.set_report(report)
        assert dlg.error_label.isHidden()
        assert "+alpha=new" in dlg.diff_viewer.toPlainText()

        # Filtering [alpha, beta] -> [beta] keeps row index 0, yet must show beta's diff.
        dlg.set_package_filter("beta")
        assert dlg.table.rowCount() == 1
        assert "+beta=new" in dlg.diff_viewer.toPlainText()

        # set_theme preserves selection without recomputing the diff from disk.
        dlg.set_package_filter("")
        dlg.table.selectRow(1)
        assert "+beta=new" in dlg.diff_viewer.toPlainText()
        diff_calls = 0

        def _counting_diff(item: ConfigDriftItem) -> Any:
            nonlocal diff_calls
            diff_calls += 1
            return compute_config_drift_diff(item)

        monkeypatch.setattr(
            config_drift_dialog, "compute_config_drift_diff", _counting_diff
        )
        dlg.set_theme("dark")
        assert diff_calls == 0
        assert "+beta=new" in dlg.diff_viewer.toPlainText()

        # Unexpected OSError in compute_config_drift_diff shows error; selecting good item clears it.
        def _flaky_diff(item: ConfigDriftItem) -> Any:
            if item.package_name == "alpha":
                raise OSError("stale handle")
            return compute_config_drift_diff(item)

        monkeypatch.setattr(
            config_drift_dialog, "compute_config_drift_diff", _flaky_diff
        )
        dlg.table.selectRow(0)
        assert not dlg.error_label.isHidden()
        assert "stale handle" in dlg.error_label.text()
        dlg.table.selectRow(1)
        assert dlg.error_label.isHidden()
        assert "+beta=new" in dlg.diff_viewer.toPlainText()

        # retranslate updates busy summary while scanning.
        dlg.set_scanning(True)
        en_busy = dlg.summary_label.text()
        try:
            set_active_locale("de")
            dlg.retranslate()
            assert dlg.summary_label.text() != en_busy
        finally:
            clear_cache()
            set_active_locale("en")
    finally:
        dlg.close()


def test_advisory_dialog_dedup_sorting_retranslate_clipboard_and_done(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtCore import Qt, QUrl

    from dendro.core.dnf5daemon import SecurityAdvisory
    from dendro.core.i18n import clear_cache, set_active_locale
    from dendro.core.settings import get_app_settings
    from dendro.ui import advisory_dialog
    from dendro.ui.advisory_dialog import SecurityAdvisoryDialog, advisory_references

    adv_low = SecurityAdvisory(
        advisory_id="FEDORA-2026-AAA",
        title="Alpha advisory",
        advisory_type="security",
        severity="Low",
        description="",
        cve_ids=("CVE-2026-1000", " CVE-2026-1000 ", ""),
        bugzilla_ids=("42", "42"),
        affected_packages=(" openssl-3.2.2-1.fc44.x86_64 ",),
    )
    adv_crit = SecurityAdvisory(
        advisory_id="FEDORA-2026-ZZZ",
        title="Zulu advisory",
        advisory_type="security",
        severity="Critical",
        description="",
        cve_ids=(),
        bugzilla_ids=(),
        affected_packages=("curl-8.9.0-1.fc44.x86_64",),
    )
    assert advisory_references(adv_low) == (
        ("cve", "CVE-2026-1000"),
        ("bugzilla", "42"),
    )

    settings = get_app_settings()
    settings.setValue("theme", ["dark", "light"])
    try:
        # Accepts a list and survives malformed INI theme value.
        dlg = SecurityAdvisoryDialog([adv_low, adv_crit])
    finally:
        settings.setValue("theme", "auto")

    try:
        for lbl in (dlg.heading, dlg.explanation, dlg.empty_hint):
            assert lbl.textFormat() == Qt.TextFormat.PlainText
        dlg.changeEvent(None)
        assert dlg._advisory_target_name_arches(adv_low) == ("openssl.x86_64",)

        # Sorting rows preserves accurate advisory lookup.
        dlg.table.setSortingEnabled(True)
        dlg.table.sortItems(1, Qt.SortOrder.DescendingOrder)
        dlg.table.selectRow(0)
        assert dlg._selected_advisory() == adv_crit

        # retranslate refreshes column 0 severity cell text.
        sev_item = dlg.table.item(0, 0)
        assert sev_item is not None
        en_sev = sev_item.text()
        try:
            set_active_locale("de")
            dlg.retranslate()
            sev_item_de = dlg.table.item(0, 0)
            assert sev_item_de is not None and sev_item_de.text() != en_sev
        finally:
            clear_cache()
            set_active_locale("en")
            dlg.retranslate()

        # Null clipboard must not emit advisory_copied or flip button caption.
        monkeypatch.setattr(
            advisory_dialog,
            "QGuiApplication",
            type("_FakeGuiApp", (), {"clipboard": staticmethod(lambda: None)}),
        )
        copied: list[str] = []
        dlg.advisory_copied.connect(copied.append)
        dlg._copy_advisory_id()
        assert copied == []
        assert dlg.copy_button.text() == "Copy Advisory ID"

        # Null/invalid anchor URLs are ignored without calling open_external_web_url.
        opened: list[str] = []
        monkeypatch.setattr(
            advisory_dialog,
            "open_external_web_url",
            lambda _parent, url, **_kw: opened.append(url),
        )
        dlg._on_anchor_clicked(None)
        dlg._on_anchor_clicked(QUrl())
        assert opened == []

        # done() stops any active copy-feedback timer.
        dlg._copy_feedback_timer.start()
        assert dlg._copy_feedback_timer.isActive() is True
        dlg.done(0)
        assert dlg._copy_feedback_timer.isActive() is False
    finally:
        dlg.close()
