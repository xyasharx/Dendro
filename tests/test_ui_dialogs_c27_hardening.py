"""Hardening regression tests for Component 27 dialog modules.

Covers:
- ``dendro.ui.manifest_export_dialog``
- ``dendro.ui.offline_diagnostics_dialog``
- ``dendro.ui.settings_dialog``
- ``dendro.ui.system_upgrade_dialog``
- ``dendro.ui.versionlock_dialog``
"""

from __future__ import annotations

import ast
import os
import re
import weakref
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parent.parent
_C27_MODULES = (
    "manifest_export_dialog",
    "offline_diagnostics_dialog",
    "settings_dialog",
    "system_upgrade_dialog",
    "versionlock_dialog",
)
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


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


def test_c27_exports_no_deprecated_signals_no_asserts_no_raw_reads() -> None:
    expected = {
        "manifest_export_dialog": {
            "ManifestCompareSignals",
            "ManifestCompareWorker",
            "SystemManifestDialog",
        },
        "offline_diagnostics_dialog": {"OfflineDiagnosticsDialog"},
        "settings_dialog": {"THEME_DISPLAY_OPTIONS", "DendroSettingsDialog"},
        "system_upgrade_dialog": {"SystemReleaseUpgradeDialog"},
        "versionlock_dialog": {"COLUMN_HEADERS", "VersionlockDialog"},
    }
    dialog_classes = {
        "manifest_export_dialog": "SystemManifestDialog",
        "offline_diagnostics_dialog": "OfflineDiagnosticsDialog",
        "settings_dialog": "DendroSettingsDialog",
        "system_upgrade_dialog": "SystemReleaseUpgradeDialog",
        "versionlock_dialog": "VersionlockDialog",
    }
    for module_name, required in expected.items():
        source, tree = _read_module_ast(module_name)
        exported = set(_extract_dunder_all(tree))
        assert required.issubset(exported), (
            f"{module_name}.__all__ missing {required - exported}"
        )
        assert "stateChanged" not in source, (
            f"{module_name} uses deprecated QCheckBox.stateChanged"
        )
        assert "self.resize(" not in source, (
            f"{module_name} calls bare self.resize(); use fit_size_to_available_geometry"
        )
        assert "cast(Any, parent)" not in source
        assert '.value("theme"' not in source, (
            f"{module_name} reads raw QSettings 'theme' instead of _read_theme_setting"
        )
        assert "type=bool)" not in source, (
            f"{module_name} reads raw QSettings bool instead of _read_bool_setting"
        )
        assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), (
            f"{module_name} contains runtime assert"
        )
        change_ev = _find_func(
            tree, "changeEvent", cls_name=dialog_classes[module_name]
        )
        change_src = ast.get_source_segment(source, change_ev) or ""
        assert "is None" in change_src, f"{module_name}.changeEvent must guard None"


def test_c27_minimum_sizes_clamped_after_fit() -> None:
    for module_name in _C27_MODULES:
        source, _ = _read_module_ast(module_name)
        fit_pos = source.find("fit_size_to_available_geometry(")
        min_pos = source.find("self.setMinimumSize(min(")
        assert fit_pos >= 0, f"{module_name} missing fit_size_to_available_geometry"
        assert min_pos > fit_pos, (
            f"{module_name} must clamp setMinimumSize after fit_size_to_available_geometry"
        )


def test_c27_scroll_area_rich_text_and_palette_safety() -> None:
    sys_src, sys_tree = _read_module_ast("system_upgrade_dialog")
    init_fn = _find_func(sys_tree, "_init_ui", cls_name="SystemReleaseUpgradeDialog")
    init_src = ast.get_source_segment(sys_src, init_fn) or ""
    set_widget_pos = init_src.find("scroll.setWidget(page)")
    auto_fill_pos = init_src.find("page.setAutoFillBackground(False)")
    assert 0 <= set_widget_pos < auto_fill_pos, (
        "Qt 6 QScrollArea.setWidget() resets autoFillBackground to True; "
        "page.setAutoFillBackground(False) must run after scroll.setWidget(page)"
    )
    assert "readiness_details_label.setOpenExternalLinks(False)" in sys_src
    assert "LinksAccessibleByMouse" not in sys_src
    for hardcoded in ("#b42318", "#b54708", "#175cd3", "#027a48", "#475467"):
        assert hardcoded not in sys_src, (
            f"Hardcoded severity color {hardcoded} found in system_upgrade_dialog"
        )
    assert "THEMES_CONFIG" in sys_src
    assert "html.escape(" in sys_src

    settings_src, settings_tree = _read_module_ast("settings_dialog")
    settings_init = _find_func(
        settings_tree, "_init_ui", cls_name="DendroSettingsDialog"
    )
    nested_names = {
        node.name
        for node in ast.walk(settings_init)
        if isinstance(node, ast.FunctionDef)
    }
    assert "field_name" not in nested_names, "dead nested field_name() must be removed"
    assert settings_src.count("self._apply_tab_font()") == 2  # _init_ui + changeEvent
    assert "epoch_desc.setOpenExternalLinks(False)" in settings_src
    assert "title_lbl.setOpenExternalLinks(False)" in settings_src
    assert "author_lbl.setOpenExternalLinks(False)" in settings_src
    assert (
        "self.setTabOrder(self.btn_export_manifest, self.btn_manage_versionlocks)"
        in settings_src
    )
    assert (
        "self.setTabOrder(self.btn_manage_versionlocks, self.btn_scan_config_drift)"
        in settings_src
    )


def test_c27_external_contracts_and_typing_preserved() -> None:
    settings_src, settings_tree = _read_module_ast("settings_dialog")
    assert "get_app_settings(QSettings)" in settings_src
    for method in (
        "__init__",
        "_init_ui",
        "_on_epoch_toggled",
        "_on_auto_import_keys_toggled",
    ):
        fn = _find_func(settings_tree, method, cls_name="DendroSettingsDialog")
        assert fn.returns is not None, (
            f"DendroSettingsDialog.{method} missing return type"
        )
    for lifecycle in ("done", "closeEvent"):
        fn = _find_func(settings_tree, lifecycle, cls_name="DendroSettingsDialog")
        body_src = ast.get_source_segment(settings_src, fn) or ""
        assert "self._refit_timer.stop()" in body_src

    manifest_src, manifest_tree = _read_module_ast("manifest_export_dialog")
    assert "QApplication.clipboard()" in manifest_src
    assert "QFileDialog.getSaveFileName(" in manifest_src
    assert "QFileDialog.getOpenFileName(" in manifest_src
    assert "QMessageBox.question(" in manifest_src
    assert "os.replace(" in manifest_src
    assert "worker=worker" in manifest_src
    run_fn = _find_func(manifest_tree, "run", cls_name="ManifestCompareWorker")
    run_src = ast.get_source_segment(manifest_src, run_fn) or ""
    assert run_src.count("_is_cancelled.is_set()") >= 5

    vl_src, _ = _read_module_ast("versionlock_dialog")
    assert "QMessageBox.question(" in vl_src

    od_src, _ = _read_module_ast("offline_diagnostics_dialog")
    # Keep _COLUMN_HEADERS private so dendro-i18n.py catalog keys remain untouched.
    assert "_COLUMN_HEADERS: Final" in od_src
    assert "\nCOLUMN_HEADERS" not in od_src


def test_c27_table_and_selection_guards() -> None:
    vl_src, vl_tree = _read_module_ast("versionlock_dialog")
    pop_src = (
        ast.get_source_segment(
            vl_src, _find_func(vl_tree, "_populate_table", cls_name="VersionlockDialog")
        )
        or ""
    )
    assert "QSignalBlocker(self.table)" in pop_src
    assert "setSortingEnabled(False)" in pop_src
    assert "finally:" in pop_src
    assert "setSortingEnabled(was_sorting)" in pop_src

    od_src, od_tree = _read_module_ast("offline_diagnostics_dialog")
    boots_src = (
        ast.get_source_segment(
            od_src,
            _find_func(
                od_tree, "set_boots_result", cls_name="OfflineDiagnosticsDialog"
            ),
        )
        or ""
    )
    assert "QSignalBlocker(self.attempts_table)" in boots_src
    assert "setSortingEnabled(False)" in boots_src
    assert "setSortingEnabled(was_sorting)" in boots_src
    assert "self._row_fitter.fit()" in boots_src
    select_src = (
        ast.get_source_segment(
            od_src,
            _find_func(
                od_tree, "_on_attempt_selected", cls_name="OfflineDiagnosticsDialog"
            ),
        )
        or ""
    )
    assert "Qt.ItemDataRole.UserRole" in select_src
    assert "self._boot_entries[row]" not in select_src


def test_c27_real_core_settings_and_theme_palette_tokens(tmp_path: Path) -> None:
    from PyQt6.QtCore import QSettings

    from dendro.core.models import _read_bool_setting
    from dendro.ui.theme_palettes import THEMES_CONFIG

    required_keys = (
        "badge_fg_missing",
        "badge_fg_queued_in",
        "badge_fg_update",
        "badge_fg_installed",
        "text_secondary",
    )
    for theme_key in ("light", "dark", "light_hc", "dark_hc"):
        palette = THEMES_CONFIG[theme_key]
        for key in required_keys:
            assert _HEX_COLOR_RE.match(palette[key]), (
                f"{theme_key}.{key}={palette[key]!r}"
            )

    ini_path = tmp_path / "settings.ini"
    ini_path.write_text(
        "[General]\ntheme=dark,light\nflag_list=true,false\nflag_off=false\nflag_on=true\n",
        encoding="utf-8",
    )
    settings = QSettings(str(ini_path), QSettings.Format.IniFormat)
    # PyQt6 returns a list for comma-separated INI strings even with type=str/bool.
    raw_theme = settings.value("theme", "auto", type=str)
    assert isinstance(raw_theme, list)
    assert _read_bool_setting(settings, "flag_list", False) is False
    assert _read_bool_setting(settings, "flag_list", True) is True
    assert _read_bool_setting(settings, "flag_off", True) is False
    assert _read_bool_setting(settings, "flag_on", False) is True
    # Stub raising TypeError/ValueError or returning an uncoerced string falls back safely.
    assert (
        _read_bool_setting(
            SimpleNamespace(
                value=lambda *_a, **_kw: (_ for _ in ()).throw(TypeError("bad"))
            ),
            "k",
            True,
        )
        is True
    )
    assert (
        _read_bool_setting(SimpleNamespace(value=lambda *_a, **_kw: "maybe"), "k", True)
        is True
    )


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


def test_versionlock_dialog_guards_busy_nested_modal_and_wildcards(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QMessageBox

    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.core.versionlock import VersionlockSnapshot, parse_versionlock_toml
    from dendro.ui import versionlock_dialog as vl_mod

    monkeypatch.setattr(vl_mod, "_read_theme_setting", lambda _s: ["dark", "light"])
    dlg = vl_mod.VersionlockDialog(
        host_environment=HostEnvironment.traditional(),
        helper_installed=True,
    )
    try:
        assert dlg._theme == "auto"
        assert dlg.title_label.textFormat() == Qt.TextFormat.PlainText
        assert dlg.summary_label.textFormat() == Qt.TextFormat.PlainText
        assert dlg.status_label.textFormat() == Qt.TextFormat.PlainText
        assert dlg.minimumWidth() <= dlg.width()
        assert dlg.minimumHeight() <= dlg.height()

        snap = parse_versionlock_toml(
            'version = "1.0"\n'
            '[[packages]]\nname = "kernel*"\n'
            '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "0:6.12.1-1.fc44"\n'
            '[[packages]]\nname = "bash"\n'
            '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "0:5.2.15-5.fc44"\n'
        )
        dlg.set_snapshot(snap)

        # Busy message clears on set_busy(False); explicit operation status persists.
        dlg.set_busy(True, "Loading…")
        assert not dlg.status_label.isHidden()
        dlg.set_busy(False)
        assert dlg.status_label.isHidden()

        dlg.set_operation_status("Saved.", tone="success")
        dlg.set_busy(False)
        assert not dlg.status_label.isHidden()
        assert dlg.status_label.text() == "Saved."

        # Selection preserved across theme update.
        dlg.table.selectRow(1)
        dlg.set_theme("dark")
        assert dlg.table.currentRow() == 1

        # Wildcard pattern cannot be inspected even when calling slot directly.
        inspected: list[str] = []
        dlg.inspect_package_requested.connect(inspected.append)
        dlg.table.selectRow(0)
        dlg._on_inspect_selected()
        dlg._on_row_double_clicked(None)
        assert inspected == []

        # NUL bytes stripped and busy blocks add/exclude/delete/refresh.
        added: list[tuple[str, str, str, str]] = []
        refreshed: list[bool] = []
        dlg.add_rule_requested.connect(lambda *args: added.append(args))
        dlg.refresh_requested.connect(lambda: refreshed.append(True))
        dlg.prefill_package(" ba\x00sh ", " 0:5.2\x00 ", "x86_64")
        dlg.set_busy(True)
        dlg._on_add_clicked()
        dlg._on_refresh_clicked()
        assert added == []
        assert refreshed == []
        dlg.set_busy(False)
        dlg._on_add_clicked()
        assert added == [("bash", "0:5.2", "x86_64", "")]

        # Read-only host blocks direct slot invocation.
        dlg.set_host_environment(
            HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, usr_read_only=True),
            helper_installed=False,
        )
        dlg._on_add_clicked()
        assert len(added) == 1

        # Post-QMessageBox.question re-check drops emit if snapshot clears mid-dialog.
        dlg.set_host_environment(HostEnvironment.traditional(), helper_installed=True)
        cleared: list[bool] = []
        dlg.clear_all_requested.connect(lambda: cleared.append(True))

        def _clear_during_prompt(*_args: Any, **_kwargs: Any) -> Any:
            dlg.set_snapshot(VersionlockSnapshot())
            return QMessageBox.StandardButton.Yes

        monkeypatch.setattr(vl_mod.QMessageBox, "question", _clear_during_prompt)
        dlg._on_clear_all_clicked()
        assert cleared == []

        dlg.changeEvent(None)
    finally:
        dlg.close()
        dlg.deleteLater()


def test_offline_diagnostics_dialog_state_loading_and_clipboard(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dendro.core.dnf5daemon_types import (
        OfflineTransactionPhase,
        OfflineTransactionStatus,
    )
    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.core.offline_diagnostics import (
        OfflineBootEntry,
        OfflineBootListResult,
        OfflineLogResult,
    )
    from dendro.ui import offline_diagnostics_dialog as od_mod

    dlg = od_mod.OfflineDiagnosticsDialog()
    try:
        # Initial standalone state hides all mutation buttons until status allows them.
        assert dlg.schedule_btn.isHidden()
        assert dlg.cancel_btn.isHidden()
        assert dlg.clean_btn.isHidden()
        assert dlg.reboot_btn.isHidden()
        assert dlg.minimumWidth() <= dlg.width()
        assert dlg.minimumHeight() <= dlg.height()

        emitted: list[str] = []
        dlg.schedule_requested.connect(lambda: emitted.append("schedule"))
        dlg.cancel_requested.connect(lambda: emitted.append("cancel"))
        dlg.clean_requested.connect(lambda: emitted.append("clean"))
        dlg.reboot_requested.connect(lambda: emitted.append("reboot"))
        dlg.refresh_requested.connect(lambda: emitted.append("refresh"))

        # Guard direct calls when status is None.
        dlg._on_schedule_clicked()
        dlg._on_cancel_clicked()
        dlg._on_clean_clicked()
        dlg._on_reboot_clicked()
        assert emitted == []

        # Pre-staged status enables only schedule + clean on writable host.
        dlg.set_status(
            OfflineTransactionStatus(
                pending=False, phase=OfflineTransactionPhase.DOWNLOAD_COMPLETE
            )
        )
        assert not dlg.schedule_btn.isHidden()
        assert dlg.cancel_btn.isHidden()
        assert not dlg.clean_btn.isHidden()
        assert dlg.reboot_btn.isHidden()

        # set_boots_loading(False) clears hint when empty without error.
        dlg.set_boots_loading(True)
        assert "Loading" in dlg.attempts_hint.text()
        dlg._on_schedule_clicked()
        dlg._on_refresh_clicked()
        assert emitted == []
        dlg.set_boots_loading(False)
        assert dlg.attempts_hint.text() == ""

        # Populate two boots and verify log loading / stale result / recovery.
        log_reqs: list[str] = []
        dlg.log_requested.connect(log_reqs.append)
        entry_a = OfflineBootEntry(boot_id="a" * 32, started=True, finished=True)
        entry_b = OfflineBootEntry(boot_id="b" * 32, started=True, finished=False)
        dlg.set_boots_result(OfflineBootListResult(entries=(entry_a, entry_b)))
        assert log_reqs == [entry_a.boot_id]
        assert dlg.current_selected_boot_id() == entry_a.boot_id

        # Start loading log A, then switch to boot B -> _logs_loading must not stay stuck.
        dlg.set_log_loading(entry_a.boot_id)
        assert not dlg.refresh_btn.isEnabled()
        dlg.attempts_table.selectRow(1)
        assert dlg.current_selected_boot_id() == entry_b.boot_id
        assert dlg.refresh_btn.isEnabled()
        assert log_reqs == [entry_a.boot_id, entry_b.boot_id]

        # Stale log result for boot A is ignored.
        dlg.set_log_result(
            OfflineLogResult(boot_id=entry_a.boot_id, text="STALE", command=())
        )
        assert "STALE" not in dlg.log_view.toPlainText()

        # Refresh preserves boot B selection and re-requests its log.
        dlg.set_boots_result(OfflineBootListResult(entries=(entry_a, entry_b)))
        assert dlg.current_selected_boot_id() == entry_b.boot_id
        assert log_reqs[-1] == entry_b.boot_id

        # Clipboard returning None must not claim the command was copied.
        monkeypatch.setattr(
            od_mod, "QApplication", SimpleNamespace(clipboard=lambda: None)
        )
        hint_before = dlg.log_hint.text()
        dlg._copy_log_command()
        assert dlg.log_hint.text() == hint_before
        assert not dlg.log_hint.text().startswith("Copied command:")

        # Error result clears _logs_loading and _boot_entries so actions stay usable.
        dlg.set_log_loading(entry_b.boot_id)
        dlg.set_boots_result(OfflineBootListResult(entries=(), error="journal denied"))
        assert dlg.refresh_btn.isEnabled()
        assert dlg.current_selected_boot_id() == ""
        assert not dlg.copy_command_btn.isEnabled()
        dlg.set_boots_loading(False)
        assert "Could not load" in dlg.attempts_hint.text()

        # Read-only host blocks schedule even when status is pre-staged.
        dlg.set_environment(
            HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, usr_read_only=True)
        )
        dlg._on_schedule_clicked()
        assert emitted == []

        dlg.changeEvent(None)
    finally:
        dlg.close()
        dlg.deleteLater()


def test_manifest_export_dialog_worker_recovery_serials_and_save_snapshot(
    qt_env: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
    from dendro.core.system_manifest import collect_system_manifest
    from dendro.ui import manifest_export_dialog as me_mod

    # 1. Worker start failure re-enables import_btn and clears tooltip.
    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("pool rejected")

    monkeypatch.setattr(me_mod, "start_scoped_worker", _boom)
    dlg_fail = me_mod.SystemManifestDialog(
        host_environment=HostEnvironment.traditional()
    )
    try:
        assert dlg_fail.import_btn.isEnabled()
        assert dlg_fail.import_btn.toolTip() == ""
        assert not dlg_fail.feedback_label.isHidden()
        assert dlg_fail.export_view_btn.isHidden()
    finally:
        dlg_fail.close()
        dlg_fail.deleteLater()

    # 2. Save snapshots preview before nested QFileDialog, clipboard=None is silent,
    #    stale manifest serial is ignored, and atomic write leaves no .tmp files.
    base_manifest = collect_system_manifest(
        packages=(),
        repositories=(),
        flatpak_remotes_loader=lambda _scopes: (),
        flatpak_inventory_loader=lambda: None,
        releasever_override="44",
    )

    def _run_save_and_guard_checks(mp: pytest.MonkeyPatch) -> weakref.ref[Any]:
        dlg = me_mod.SystemManifestDialog(
            host_environment=HostEnvironment(
                kind=HostEnvironmentKind.ATOMIC_OSTREE, usr_read_only=True
            ),
            initial_manifest=base_manifest,
        )
        weak = weakref.ref(dlg)
        try:
            original_text = dlg.preview_edit.toPlainText()
            out_file = tmp_path / "snap.json"

            def _mutate_during_save(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
                dlg.preview_edit.setPlainText('{"mutated": true}')
                return str(out_file), "JSON Manifest (*.json)"

            mp.setattr(me_mod.QFileDialog, "getSaveFileName", _mutate_during_save)
            dlg._save_to_file()
            assert out_file.read_text(encoding="utf-8") == original_text
            assert list(tmp_path.glob("*.tmp")) == []

            # Clipboard None must not report "Copied to clipboard."
            dlg.feedback_label.clear()
            dlg.feedback_label.hide()
            mp.setattr(me_mod, "QApplication", SimpleNamespace(clipboard=lambda: None))
            dlg._copy_to_clipboard()
            assert dlg.feedback_label.isHidden()

            # Stale manifest serial ignored.
            dlg.chk_rpm_ostree.setVisible(True)
            dlg.chk_rpm_ostree.setChecked(False)
            other_manifest = collect_system_manifest(
                packages=(),
                repositories=(),
                flatpak_remotes_loader=lambda _scopes: (),
                flatpak_inventory_loader=lambda: None,
                releasever_override="45",
            )
            dlg._on_manifest_loaded(dlg._manifest_serial - 1, other_manifest)
            assert dlg._manifest is base_manifest

            # Atomic host blocks _request_install_plan even if comparison exists.
            info_calls: list[str] = []
            mp.setattr(
                me_mod.QMessageBox,
                "information",
                lambda _p, title, _msg: info_calls.append(title),
            )
            mp.setattr(
                me_mod.QMessageBox,
                "question",
                lambda *_a, **_kw: (_ for _ in ()).throw(
                    AssertionError("must not prompt")
                ),
            )
            dlg._comparison = SimpleNamespace(
                availability_checked=False,
                available_missing_package_names=(),
                missing_package_install_specs=("ripgrep",),
                missing_package_names=("ripgrep",),
            )  # type: ignore[assignment]
            dlg._request_install_plan()
            assert info_calls == ["DNF5 Unavailable"]

            # Closing during QFileDialog.getOpenFileName aborts worker start.
            def _close_during_open(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
                dlg._closing = True
                return str(out_file), "JSON Manifest (*.json)"

            mp.setattr(me_mod.QFileDialog, "getOpenFileName", _close_during_open)
            dlg._import_manifest()
            assert dlg._active_compare_worker is None
            dlg.changeEvent(None)
        finally:
            dlg.reject()
            dlg.deleteLater()
        return weak

    with monkeypatch.context() as scoped_mp:
        ref = _run_save_and_guard_checks(scoped_mp)
    _flush_deferred_deletes(qt_env)
    assert ref() is None


def test_settings_dialog_malformed_settings_guards_and_timer_stop(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtCore import Qt
    from PyQt6.QtWidgets import QLabel

    from dendro.core.i18n import SYSTEM_LOCALE
    from dendro.ui import settings_dialog as sd_mod

    class _WeirdSettings:
        def __init__(self) -> None:
            self.written: dict[str, Any] = {}

        def value(
            self, key: str, default: object = None, *, type: type | None = None
        ) -> object:
            if key == "theme":
                return ["dark", "light"]
            if key == "language":
                return ["en", "de"]
            if key == "show_epoch":
                return ["true", "false"]
            return default

        def setValue(self, key: str, value: object) -> None:
            self.written[key] = value

    fake = _WeirdSettings()
    monkeypatch.setattr(sd_mod, "QSettings", lambda *_args: fake)
    dlg = sd_mod.DendroSettingsDialog()
    try:
        assert dlg.theme_selector.currentData() == "auto"
        assert dlg.language_selector.currentData() == SYSTEM_LOCALE
        assert dlg.chk_show_epoch.isChecked() is False
        assert dlg._theme_title.textFormat() == Qt.TextFormat.PlainText

        # Negative combo indices must not write or emit.
        themes: list[str] = []
        langs: list[str] = []
        intervals: list[int] = []
        dlg.theme_changed.connect(themes.append)
        dlg.language_changed.connect(langs.append)
        dlg.update_check_schedule_changed.connect(intervals.append)
        dlg._on_theme_changed(-1)
        dlg._on_language_changed(-1)
        dlg._on_update_interval_changed(-1)
        assert fake.written == {}
        assert themes == [] and langs == [] and intervals == []

        # Retranslate tolerates deleted widget entries without raising.
        ephemeral = QLabel("tmp")
        from PyQt6 import sip

        sip.delete(ephemeral)
        dlg._translatable.append((ephemeral, "setText", "Close"))
        dlg.retranslate()
        assert dlg._refit_timer.isActive()

        # done() stops _refit_timer; follow-up actions emit at most once.
        dlg.done(0)
        assert not dlg._refit_timer.isActive()

        exports: list[bool] = []
        locks: list[bool] = []
        dlg.export_manifest_requested.connect(lambda: exports.append(True))
        dlg.manage_versionlocks_requested.connect(lambda: locks.append(True))
        dlg._on_export_manifest_clicked()
        dlg._on_export_manifest_clicked()
        dlg._on_manage_versionlocks_clicked()
        assert exports == [True]
        assert locks == []

        dlg.changeEvent(None)
        dlg.closeEvent(None)
    finally:
        dlg.close()
        dlg.deleteLater()


def test_system_upgrade_dialog_stale_readiness_scroll_bg_and_palette(
    qt_env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from PyQt6.QtWidgets import QScrollArea

    from dendro.core.fedora_releases import (
        CurrentFedoraRelease,
        FedoraReleaseDiscoveryResult,
        FedoraTargetRelease,
    )
    from dendro.core.release_upgrade_readiness import (
        ReadinessFinding,
        ReadinessSeverity,
        ReleaseUpgradeReadinessReport,
    )
    from dendro.ui import system_upgrade_dialog as su_mod
    from dendro.ui.theme_palettes import THEMES_CONFIG

    monkeypatch.setattr(su_mod, "_read_theme_setting", lambda _s: "dark")
    current = CurrentFedoraRelease(
        distro_id="fedora", version_id="43", pretty_name="Fedora Linux 43"
    )
    dlg = su_mod.SystemReleaseUpgradeDialog(current)
    ref = weakref.ref(dlg)
    try:
        assert dlg.minimumWidth() <= dlg.width()
        assert dlg.minimumHeight() <= dlg.height()
        assert dlg.readiness_details_label.openExternalLinks() is False
        for scroll in dlg.findChildren(QScrollArea):
            inner = scroll.widget()
            assert inner is not None
            assert inner.autoFillBackground() is False

        # Discovery refresh is guarded while pending.
        refreshes: list[bool] = []
        dlg.refresh_releases_requested.connect(lambda: refreshes.append(True))
        dlg._on_refresh_releases_clicked()
        assert refreshes == []

        dlg.set_discovery_result(
            FedoraReleaseDiscoveryResult(
                targets=(
                    FedoraTargetRelease(
                        releasever="44",
                        label="Fedora Linux 44",
                        status="stable",
                        status_badge="Stable",
                        detail="Stable.",
                    ),
                    FedoraTargetRelease(
                        releasever="45",
                        label="Fedora Linux 45",
                        status="branched",
                        status_badge="Branched",
                        detail="Branched.",
                    ),
                ),
                source="online",
                notice="Loaded.",
            )
        )
        dlg._on_refresh_releases_clicked()
        assert refreshes == [True]

        # Invalid step indices ignored.
        dlg._go_to_step(-1)
        dlg._go_to_step(2)
        assert dlg.current_step() == 0

        # Advancing to step 2 requests readiness once; duplicate click is ignored.
        readiness_reqs: list[str] = []
        dlg.readiness_requested.connect(readiness_reqs.append)
        dlg.target_list.setCurrentRow(0)
        dlg._go_to_step(1)
        dlg._request_readiness_refresh()
        assert readiness_reqs == ["44"]
        assert dlg._readiness_pending is True

        # Switching target while readiness is pending invalidates in-flight check.
        dlg.target_list.setCurrentRow(1)
        assert dlg._readiness_pending is False
        assert dlg.readiness_refresh_btn.isEnabled()

        # Stale blocker report and error for 44 are ignored when target is 45.
        stale_blocker = ReleaseUpgradeReadinessReport(
            target_releasever="44",
            findings=(
                ReadinessFinding(
                    severity=ReadinessSeverity.BLOCKER,
                    title="Old blocker",
                    detail="Ignore me",
                ),
            ),
        )
        dlg.set_readiness_report(stale_blocker)
        assert dlg._readiness_report is None
        assert dlg.resolve_button.isEnabled() is True

        dlg.set_readiness_error("Old err", "Ignore", target="44")
        assert "Old err" not in dlg.readiness_status_label.text()

        # Matching blocker report for 45 disables resolve, blocks direct slot call,
        # escapes HTML, and uses dark theme palette token.
        blocker_45 = ReleaseUpgradeReadinessReport(
            target_releasever="45",
            findings=(
                ReadinessFinding(
                    severity=ReadinessSeverity.BLOCKER,
                    title="<script>alert(1)</script>",
                    detail="Low disk",
                ),
            ),
        )
        dlg.set_readiness_report(blocker_45)
        rendered = dlg.readiness_details_label.text()
        assert THEMES_CONFIG["dark"]["badge_fg_missing"] in rendered
        assert "<script>" not in rendered
        assert "&lt;script&gt;" in rendered
        accepted: list[bool] = []
        dlg.accepted.connect(lambda: accepted.append(True))
        dlg._on_resolve_clicked()
        assert accepted == []

        # Warning report re-enables resolve; double-click accepts only once.
        dlg.set_readiness_report(
            ReleaseUpgradeReadinessReport(target_releasever="45", findings=())
        )
        assert dlg.resolve_button.isEnabled() is True
        dlg._on_resolve_clicked()
        dlg._on_resolve_clicked()
        assert accepted == [True]
        dlg.changeEvent(None)
    finally:
        dlg.close()
        dlg.deleteLater()
    del dlg
    _flush_deferred_deletes(qt_env)
    assert ref() is None
