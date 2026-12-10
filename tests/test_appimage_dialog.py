"""Qt UI tests for the isolated AppImage companion dialog and header integration."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication, QFormLayout

from dendro.core.appimage_elf import parse_update_info, parse_user_update_source
from dendro.core.appimage_inventory import (
    AppImageEntry,
    AppImageInventory,
    ExternalAppImageTools,
    load_custom_appimage_overrides,
    load_include_prereleases,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.ui.appimage_dialog import (
    AppImageManagerDialog,
    _AppImageMetadataDialog,
    start_appimage_refresh,
)
from dendro.ui.header import HeaderBar
from dendro.ui.host_dialogs import HostModeBanner


def test_header_and_banner_expose_appimage_companion_safely(qtbot) -> None:
    header = HeaderBar()
    qtbot.addWidget(header)
    assert header.appimage_action in header.packages_menu.actions()
    assert header.appimage_action.text() == "AppImage Manager…"
    assert header.appimage_action.isEnabled() is True

    clicked = {"count": 0}
    header.appimage_clicked.connect(
        lambda: clicked.__setitem__("count", clicked["count"] + 1)
    )
    header.appimage_action.trigger()
    assert clicked["count"] == 1

    # Flatpak sandbox disables host AppImage management cleanly
    header.configure_host_environment(HostEnvironment.flatpak())
    assert header.appimage_action.isEnabled() is False
    assert "Flatpak" in header.appimage_action.toolTip()

    # Atomic host banner exposes Manage AppImages alongside Manage Flatpaks
    banner = HostModeBanner()
    qtbot.addWidget(banner)
    banner.configure(
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True)
    )
    assert banner.appimage_action_btn.isHidden() is False
    assert banner.flatpak_action_btn.isHidden() is False


def test_appimage_manager_dialog_populates_table_and_controls(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()
    QApplication.processEvents()

    spec = parse_update_info(
        "gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync"
    )
    entry = AppImageEntry(
        name="Dendro",
        file_path=str(tmp_path / "Dendro-2.25.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="2.25.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=52 * 1024 * 1024,
        executable=True,
        signed_elf=True,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=spec,
        raw_update_info=spec.raw_info if spec else "",
    )
    inventory = AppImageInventory(
        entries=(entry,),
        scan_dirs=(str(tmp_path),),
        tools=ExternalAppImageTools(),
    )

    dialog._on_inventory_loaded(dialog._request_serial, inventory)
    QApplication.processEvents()

    assert dialog.table.rowCount() == 1
    assert dialog.table.item(0, 0).text() == "Dendro"
    assert dialog.table.item(0, 1).text() == "2.25.0"
    assert dialog.table.item(0, 2).text() == "x86_64"
    assert "Type 2" in dialog.table.item(0, 3).text()
    assert dialog.check_updates_btn.isEnabled() is True

    dialog.table.selectRow(0)
    QApplication.processEvents()
    assert dialog.remove_btn.isEnabled() is True
    assert dialog.toggle_exec_btn.isEnabled() is True
    assert dialog.desktop_btn.isEnabled() is True
    assert dialog.inspect_btn.isEnabled() is True
    dialog.close()


def test_appimage_refresh_and_metadata_digest_run_scoped_workers(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    """Opening AppImage Manager and Inspect Details executes QThreadPool workers cleanly."""
    import hashlib
    import struct

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    app_path = apps_dir / "SampleTool-1.2.3-x86_64.AppImage"
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    header[8:11] = b"AI\x02"
    struct.pack_into("<H", header, 18, 0x3E)
    payload = bytes(header) + b"hsqs" + b"\x00" * 128
    app_path.write_bytes(payload)
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    monkeypatch.setattr(
        "dendro.core.appimage_inventory.default_scan_directories",
        lambda: (str(apps_dir),),
    )

    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()

    start_appimage_refresh(dialog, dialog._thread_pool)
    qtbot.waitUntil(
        lambda: dialog._pending is None and dialog.table.rowCount() == 1,
        timeout=5000,
    )
    assert dialog.table.item(0, 0).text() == "SampleTool"

    meta_dialog = _AppImageMetadataDialog(
        dialog._entries[0], dialog._thread_pool, dialog
    )
    qtbot.addWidget(meta_dialog)
    qtbot.waitUntil(
        lambda: meta_dialog._digest_label.text() == expected_sha256,
        timeout=5000,
    )

    # Trigger update-check worker path as well (with no embedded .upd_info)
    dialog.check_updates_btn.click()
    qtbot.waitUntil(lambda: dialog._pending is None, timeout=5000)

    # Live locale retranslation hook must execute cleanly without raising
    dialog.retranslate()
    assert dialog.table.rowCount() == 1

    meta_dialog.close()
    dialog.close()


def test_appimage_dialog_layout_columns_tab_label_and_metadata_editor(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()
    dialog.resize(1260, 760)
    QApplication.processEvents()

    # Issue #5: no single '&' mnemonic creating 'Scan Directories_Tools' on KDE
    assert dialog.tab_widget.tabText(1) == "Scan Directories and Tools"
    assert "&" not in dialog.tab_widget.tabText(1)

    # Issue #1: table expands descriptive columns across width instead of stretching Size
    h_header = dialog.table.horizontalHeader()
    assert h_header is not None
    assert h_header.stretchLastSection() is False
    assert dialog.table.wordWrap() is False

    # Issue #2: global pre-release toggle persists cleanly
    assert dialog.prerelease_checkbox.isChecked() is False
    dialog.prerelease_checkbox.setChecked(True)
    assert load_include_prereleases() is True

    long_bin = (
        tmp_path
        / "home"
        / "ibraheem"
        / "Applications"
        / "AppManager-v4.0.0-beta7-x86_64.AppImage"
    )
    long_bin.parent.mkdir(parents=True)
    long_bin.write_bytes(b"\x7fELF" + b"\x00" * 60)
    long_desktop = (
        tmp_path
        / "home"
        / "ibraheem"
        / ".local"
        / "share"
        / "applications"
        / "com.github.AppManager.desktop"
    )

    spec = parse_update_info(
        "gh-releases-zsync|kem-a|AppManager|latest|AppManager-*x86_64.AppImage.zsync"
    )
    entry = AppImageEntry(
        name="AppManager",
        file_path=str(long_bin),
        directory=str(long_bin.parent),
        version="4.0.0-beta7",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=24 * 1024 * 1024,
        executable=True,
        signed_elf=False,
        manager_source="AppManager",
        desktop_entry_path=str(long_desktop),
        update_spec=spec,
        raw_update_info=spec.raw_info if spec else "",
    )
    inventory = AppImageInventory(
        entries=(entry,),
        scan_dirs=(str(long_bin.parent),),
        tools=ExternalAppImageTools(),
    )
    dialog._on_inventory_loaded(dialog._request_serial, inventory)
    QApplication.processEvents()

    # Columns expand beyond the old 260px cap when dialog has room and Size does not eat surplus
    assert dialog.table.columnWidth(5) > 260
    assert dialog.table.columnWidth(0) > 120
    assert dialog.table.columnWidth(7) < dialog.table.columnWidth(5)

    # Issue #4: Metadata dialog shows full un-truncated paths and saves custom URL + channel
    meta = _AppImageMetadataDialog(entry, dialog._thread_pool, dialog)
    qtbot.addWidget(meta)
    meta.show()
    QApplication.processEvents()

    assert meta.binary_path_label.text() == str(long_bin)
    assert meta.desktop_path_label.text() == str(long_desktop)
    assert meta.binary_path_label.minimumWidth() >= 380
    assert meta.binary_path_label.width() >= 380
    form_layouts = meta.findChildren(QFormLayout)
    assert form_layouts
    assert (
        form_layouts[0].fieldGrowthPolicy()
        == QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow
    )

    # Reject non-HTTPS custom URL with clear feedback
    meta.custom_url_edit.setText("http://github.com/kem-a/AppManager")
    meta.save_source_btn.click()
    assert meta.metadata_changed is False
    assert meta.source_feedback_label.isHidden() is False

    # Save valid GitHub URL + pre-release channel
    meta.custom_url_edit.setText("https://github.com/kem-a/AppManager")
    meta.channel_combo.setCurrentIndex(2)
    meta.save_source_btn.click()
    assert meta.metadata_changed is True
    overrides = load_custom_appimage_overrides()
    saved = overrides.get(str(long_bin.resolve())) or overrides.get(str(long_bin))
    assert saved is not None
    assert saved.update_url == "https://github.com/kem-a/AppManager"
    assert saved.prerelease is True

    # Clear custom override cleanly
    meta.clear_source_btn.click()
    overrides_after = load_custom_appimage_overrides()
    assert str(long_bin.resolve()) not in overrides_after

    meta.close()
    dialog.close()


def test_appimage_update_check_worker_short_circuits_github_on_rate_limit(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    import time

    from dendro.core.appimage_updater import AppImageUpdateCheckResult
    from dendro.core.appimage_workers import AppImageUpdateCheckWorker
    from dendro.core.github_api import GitHubRateLimitInfo

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    gh_a = AppImageEntry(
        name="Alpha",
        file_path=str(tmp_path / "Alpha-1.0.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="1.0.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=100,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=parse_update_info(
            "gh-releases-zsync|org|alpha|latest|Alpha-*.AppImage.zsync"
        ),
        raw_update_info="gh-releases-zsync|org|alpha|latest|Alpha-*.AppImage.zsync",
    )
    gh_b = AppImageEntry(
        name="Beta",
        file_path=str(tmp_path / "Beta-1.0.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="1.0.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=100,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=parse_user_update_source("https://github.com/org/beta"),
        raw_update_info="https://github.com/org/beta",
    )
    direct_c = AppImageEntry(
        name="Gamma",
        file_path=str(tmp_path / "Gamma-1.0.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="1.0.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=100,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=parse_update_info("zsync|https://cdn.example.org/gamma.zsync"),
        raw_update_info="zsync|https://cdn.example.org/gamma.zsync",
    )

    calls: list[str] = []
    rl_info = GitHubRateLimitInfo(
        limit=60,
        remaining=0,
        used=60,
        reset_epoch=int(time.time()) + 300,
        authenticated=False,
        rate_limited=True,
    )

    def _fake_check(entry: AppImageEntry, **_kw: object) -> AppImageUpdateCheckResult:
        calls.append(entry.name)
        if entry.name == "Alpha":
            return AppImageUpdateCheckResult(
                file_path=entry.file_path,
                status="rate_limited",
                detail="GitHub rate limit reached.",
                rate_limit=rl_info,
            )
        if entry.name == "Gamma":
            return AppImageUpdateCheckResult(
                file_path=entry.file_path,
                status="up_to_date",
                detail="Up to date.",
            )
        raise AssertionError(
            f"GitHub entry {entry.name} should have been short-circuited"
        )

    monkeypatch.setattr(
        "dendro.core.appimage_workers.check_appimage_update", _fake_check
    )

    worker = AppImageUpdateCheckWorker((gh_a, gh_b, direct_c), ExternalAppImageTools())
    checked_results: list[AppImageUpdateCheckResult] = []
    rate_limit_events: list[GitHubRateLimitInfo] = []
    finished_batches: list[list[AppImageUpdateCheckResult]] = []

    worker.signals.checked.connect(checked_results.append)
    worker.signals.rate_limited.connect(rate_limit_events.append)
    worker.signals.finished.connect(finished_batches.append)
    worker.run()

    assert calls == ["Alpha", "Gamma"]
    assert len(rate_limit_events) == 1
    assert len(checked_results) == 3
    by_path = {r.file_path: r for r in checked_results}
    assert by_path[gh_a.file_path].status == "rate_limited"
    assert by_path[gh_b.file_path].status == "rate_limited"
    assert by_path[direct_c.file_path].status == "up_to_date"
    assert len(finished_batches) == 1


def test_appimage_dialog_rate_limit_banner_and_github_pat_controls(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    import time

    from PyQt6.QtWidgets import QLineEdit

    from dendro.core.appimage_updater import AppImageUpdateCheckResult
    from dendro.core.github_api import (
        GitHubRateLimitCheckResult,
        GitHubRateLimitInfo,
        load_github_token,
        reset_github_api_state,
    )
    from dendro.core.i18n import set_active_locale

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    reset_github_api_state()

    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()
    QApplication.processEvents()

    spec = parse_update_info(
        "gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync"
    )
    entry = AppImageEntry(
        name="Dendro",
        file_path=str(tmp_path / "Dendro-2.26.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="2.26.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=52 * 1024 * 1024,
        executable=True,
        signed_elf=True,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=spec,
        raw_update_info=spec.raw_info if spec else "",
    )
    inventory = AppImageInventory(
        entries=(entry,),
        scan_dirs=(str(tmp_path),),
        tools=ExternalAppImageTools(),
    )
    dialog._on_inventory_loaded(dialog._request_serial, inventory)

    rl_info = GitHubRateLimitInfo(
        limit=60,
        remaining=0,
        used=60,
        reset_epoch=int(time.time()) + 420,
        authenticated=False,
        rate_limited=True,
    )
    dialog._on_single_checked(
        dialog._request_serial,
        AppImageUpdateCheckResult(
            file_path=entry.file_path,
            status="rate_limited",
            detail="GitHub unauthenticated API limit reached.",
            rate_limit=rl_info,
        ),
    )
    dialog._on_checks_finished(dialog._request_serial, [])
    QApplication.processEvents()

    assert dialog.rate_limit_banner.isHidden() is False
    assert dialog.table.item(0, 5).text() == "Rate limited"

    # Configure Token… navigates directly to Scan Directories and Tools tab
    dialog.rate_limit_config_btn.click()
    assert dialog.tab_widget.currentIndex() == 1

    # Dismiss hides the banner cleanly
    dialog.rate_limit_dismiss_btn.click()
    assert dialog.rate_limit_banner.isHidden() is True

    # Reveal toggle flips EchoMode cleanly
    assert dialog.github_token_edit.echoMode() == QLineEdit.EchoMode.Password
    dialog.github_token_reveal_btn.click()
    assert dialog.github_token_edit.echoMode() == QLineEdit.EchoMode.Normal
    dialog.github_token_reveal_btn.click()
    assert dialog.github_token_edit.echoMode() == QLineEdit.EchoMode.Password

    # Save Token stores PAT securely and runs live /rate_limit test worker
    valid_info = GitHubRateLimitInfo(
        limit=5000,
        remaining=4998,
        used=2,
        reset_epoch=int(time.time()) + 1800,
        authenticated=True,
        rate_limited=False,
    )
    monkeypatch.setattr(
        "dendro.core.appimage_workers.fetch_github_rate_limit",
        lambda token=None: GitHubRateLimitCheckResult(
            status="valid",
            detail="Token valid — 4,998 / 5,000 requests remaining.",
            rate_limit=valid_info,
            authenticated=True,
        ),
    )

    dialog.github_token_edit.setText("ghp_dialog_test_1234567890")
    dialog.github_token_save_btn.click()
    qtbot.waitUntil(lambda: dialog._pending is None, timeout=5000)

    assert load_github_token().token == "ghp_dialog_test_1234567890"
    assert "4,998" in dialog.github_quota_label.text()
    assert "5,000" in dialog.github_quota_label.text()

    # Clear removes stored PAT and resets quota display
    dialog.github_token_clear_btn.click()
    assert load_github_token().token == ""
    assert dialog.github_token_edit.text() == ""

    # Retranslate cleanly updates new GitHub PAT / rate-limit UI strings
    try:
        set_active_locale("de")
        dialog.retranslate()
        assert dialog.github_token_save_btn.text() != "Save Token"
    finally:
        set_active_locale("en")
        dialog.retranslate()

    dialog.close()


def test_appimage_dialog_open_folder_button_and_drop_paths(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()

    assert dialog.open_folder_btn.text() == "Open Folder"
    assert dialog.open_folder_btn.isEnabled() is False

    spec = parse_update_info(
        "gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync"
    )
    entry = AppImageEntry(
        name="Dendro",
        file_path=str(tmp_path / "Dendro-2.25.0-x86_64.AppImage"),
        directory=str(tmp_path),
        version="2.25.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=52 * 1024 * 1024,
        executable=True,
        signed_elf=True,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=spec,
        raw_update_info=spec.raw_info if spec else "",
    )
    dialog._on_inventory_loaded(
        dialog._request_serial,
        AppImageInventory(
            entries=(entry,),
            scan_dirs=(str(tmp_path),),
            tools=ExternalAppImageTools(),
        ),
    )
    dialog.table.selectRow(0)
    QApplication.processEvents()
    assert dialog.open_folder_btn.isEnabled() is True

    # Dropped-path filter accepts local .AppImage files only.
    from PyQt6.QtCore import QMimeData, QUrl

    mime = QMimeData()
    mime.setUrls(
        [
            QUrl.fromLocalFile(str(tmp_path / "foo.AppImage")),
            QUrl.fromLocalFile(str(tmp_path / "notes.txt")),
            QUrl("https://example.com/bar.AppImage"),
        ]
    )

    class _FakeDropEvent:
        def mimeData(self):
            return mime

    assert dialog._dropped_appimage_paths(_FakeDropEvent()) == [  # type: ignore[arg-type]
        str(tmp_path / "foo.AppImage")
    ]

    dialog.close()


def test_appimage_metadata_dialog_copy_path_updates_feedback(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)

    app_path = tmp_path / "Sample-1.0-x86_64.AppImage"
    app_path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    entry = AppImageEntry(
        name="Sample",
        file_path=str(app_path),
        directory=str(tmp_path),
        version="1.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=app_path.stat().st_size,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=None,
        raw_update_info="",
    )

    meta = _AppImageMetadataDialog(entry, dialog._thread_pool, dialog)
    qtbot.addWidget(meta)
    meta._on_copy_path()
    QApplication.processEvents()

    clipboard = QApplication.clipboard()
    assert clipboard is not None
    assert clipboard.text() == str(app_path)
    assert meta.source_feedback_label.isHidden() is False

    meta.close()
    dialog.close()


def test_appimage_dialog_cancel_invalidates_stale_worker_signals(
    qtbot, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    dialog = AppImageManagerDialog()
    qtbot.addWidget(dialog)
    dialog.show()

    cancelled = {"called": False}
    dialog._request_serial = 7
    dialog._pending = "check_updates"
    dialog._cancel = lambda: cancelled.__setitem__("called", True)
    dialog._cancel_requested = False

    dialog._on_cancel_clicked()

    assert cancelled["called"] is True
    assert dialog._pending is None
    assert dialog._cancel is None
    assert dialog._request_serial == 8

    # A stale worker signal from the pre-cancel serial must be ignored.
    dialog.status_label.setText("stale")
    dialog._on_operation_failed(7, "late failure")
    assert dialog.status_label.text() == "stale"

    dialog.close()
