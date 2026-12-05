"""Tests for scheduled background update checks and QNetworkInformation metered gating."""

from __future__ import annotations

import os
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QObject, QSettings, pyqtSignal
from PyQt6.QtNetwork import QNetworkInformation

from dendro.core.host_environment import HostEnvironment
from dendro.core.network_updates import (
    BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE,
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
    SKIP_METERED_UPDATES_PREFERENCE,
    UPDATE_CHECK_INTERVAL_PREFERENCE,
    MeteredNetworkMonitor,
    NetworkCheckState,
    evaluate_scheduled_check_gate,
    format_network_status_hint,
    interval_milliseconds,
    normalize_check_interval_hours,
    read_network_check_state,
    should_show_tray_notification,
)
from dendro.core.package_types import AvailableUpdateInfo
from dendro.core.settings import CLOSE_TO_TRAY_PREFERENCE
from dendro.ui import main_window as main_window_module
from dendro.ui.main_window import MainWindow
from dendro.ui.settings_dialog import DendroSettingsDialog


class _FakeNetworkInfo(QObject):
    isMeteredChanged = pyqtSignal(bool)
    reachabilityChanged = pyqtSignal(object)

    def __init__(
        self,
        *,
        supports_metered: bool = True,
        metered: bool = False,
        supports_reachability: bool = True,
        reachability: QNetworkInformation.Reachability = (
            QNetworkInformation.Reachability.Online
        ),
    ) -> None:
        super().__init__()
        self._supports_metered = supports_metered
        self._metered = metered
        self._supports_reachability = supports_reachability
        self._reachability = reachability

    def supports(self, feature: QNetworkInformation.Feature) -> bool:
        if feature == QNetworkInformation.Feature.Metered:
            return self._supports_metered
        if feature == QNetworkInformation.Feature.Reachability:
            return self._supports_reachability
        return False

    def isMetered(self) -> bool:
        return self._metered

    def reachability(self) -> QNetworkInformation.Reachability:
        return self._reachability

    def set_state(
        self,
        *,
        metered: bool | None = None,
        reachability: QNetworkInformation.Reachability | None = None,
    ) -> None:
        if metered is not None:
            self._metered = metered
            self.isMeteredChanged.emit(metered)
        if reachability is not None:
            self._reachability = reachability
            self.reachabilityChanged.emit(reachability)


def test_normalize_interval_and_milliseconds() -> None:
    assert normalize_check_interval_hours(None) == DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    assert normalize_check_interval_hours(True) == DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    assert (
        normalize_check_interval_hours("bogus") == DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    )
    assert normalize_check_interval_hours(99) == DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
    assert normalize_check_interval_hours(0) == 0
    assert normalize_check_interval_hours("12") == 12
    assert interval_milliseconds(6) == 6 * 3_600_000
    assert interval_milliseconds(0) == 0


def test_read_network_check_state_and_gate_policies(qtbot) -> None:
    missing = read_network_check_state(None)
    if missing.backend_available is False:
        # When no explicit fake is supplied and headless has no backend: never block.
        gate = evaluate_scheduled_check_gate(
            interval_hours=6,
            skip_on_metered=True,
            network_state=NetworkCheckState(),
        )
        assert gate.allowed is True

    fake = _FakeNetworkInfo(
        supports_metered=True,
        metered=True,
        supports_reachability=True,
        reachability=QNetworkInformation.Reachability.Online,
    )
    state = read_network_check_state(fake)
    assert state.backend_available is True
    assert state.supports_metered is True
    assert state.is_metered is True
    assert state.is_offline is False

    paused = evaluate_scheduled_check_gate(
        interval_hours=6, skip_on_metered=True, network_state=state
    )
    assert paused.allowed is False
    assert paused.reason == "metered"

    forced = evaluate_scheduled_check_gate(
        interval_hours=6, skip_on_metered=False, network_state=state
    )
    assert forced.allowed is True

    disabled = evaluate_scheduled_check_gate(
        interval_hours=0,
        skip_on_metered=False,
        network_state=NetworkCheckState(backend_available=True),
    )
    assert disabled.allowed is False
    assert disabled.reason == "disabled"

    offline_fake = _FakeNetworkInfo(
        metered=False,
        reachability=QNetworkInformation.Reachability.Disconnected,
    )
    offline_decision = evaluate_scheduled_check_gate(
        interval_hours=6,
        skip_on_metered=True,
        network_state=read_network_check_state(offline_fake),
    )
    assert offline_decision.allowed is False
    assert offline_decision.reason == "offline"

    unknown_fake = _FakeNetworkInfo(
        supports_metered=False,
        metered=True,  # must be ignored because feature is unsupported
        supports_reachability=True,
        reachability=QNetworkInformation.Reachability.Unknown,
    )
    unknown_state = read_network_check_state(unknown_fake)
    assert unknown_state.is_metered is False
    assert unknown_state.is_offline is False
    assert (
        evaluate_scheduled_check_gate(
            interval_hours=6, skip_on_metered=True, network_state=unknown_state
        ).allowed
        is True
    )


def test_tray_notification_gating_on_metered_connections() -> None:
    metered = NetworkCheckState(
        backend_available=True, supports_metered=True, is_metered=True
    )
    unmetered = NetworkCheckState(
        backend_available=True, supports_metered=True, is_metered=False
    )
    # Background timer alert stays quiet on metered links when skipping is enabled.
    assert (
        should_show_tray_notification(
            notify_requested=True,
            tray_notifications_enabled=True,
            skip_on_metered=True,
            network_state=metered,
            user_initiated=False,
        )
        is False
    )
    # User clicking Tray -> Check for Updates still receives feedback.
    assert (
        should_show_tray_notification(
            notify_requested=True,
            tray_notifications_enabled=True,
            skip_on_metered=True,
            network_state=metered,
            user_initiated=True,
        )
        is True
    )
    # Global mute off suppresses all update tray alerts.
    assert (
        should_show_tray_notification(
            notify_requested=True,
            tray_notifications_enabled=False,
            skip_on_metered=True,
            network_state=unmetered,
            user_initiated=True,
        )
        is False
    )
    assert (
        "metered"
        in format_network_status_hint(
            skip_on_metered=True, network_state=metered
        ).lower()
    )


def test_settings_dialog_persists_update_schedule_and_metered_options(
    qtbot, monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    settings = QSettings("FedoraCommunity", "Dendro")
    previous = {
        key: settings.value(key)
        for key in (
            UPDATE_CHECK_INTERVAL_PREFERENCE,
            SKIP_METERED_UPDATES_PREFERENCE,
            BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE,
        )
    }
    try:
        dialog = DendroSettingsDialog(host_environment=HostEnvironment.traditional())
        qtbot.addWidget(dialog)

        schedule_signals: list[int] = []
        metered_signals: list[bool] = []
        tray_signals: list[bool] = []
        export_signals: list[bool] = []

        dialog.update_check_schedule_changed.connect(schedule_signals.append)
        dialog.metered_network_policy_changed.connect(metered_signals.append)
        dialog.tray_notifications_toggled.connect(tray_signals.append)
        dialog.export_manifest_requested.connect(lambda: export_signals.append(True))

        idx_24h = dialog.update_interval_selector.findData(24)
        assert idx_24h >= 0
        dialog.update_interval_selector.setCurrentIndex(idx_24h)
        dialog.chk_skip_metered.setChecked(False)
        dialog.chk_tray_notifications.setChecked(False)
        dialog.btn_export_manifest.click()

        assert settings.value(UPDATE_CHECK_INTERVAL_PREFERENCE, type=int) == 24
        assert settings.value(SKIP_METERED_UPDATES_PREFERENCE, type=bool) is False
        assert (
            settings.value(BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE, type=bool) is False
        )
        assert schedule_signals == [24]
        assert metered_signals == [False]
        assert tray_signals == [False]
        assert export_signals == [True]
    finally:
        for key, value in previous.items():
            if value is None:
                settings.remove(key)
            else:
                settings.setValue(key, value)
        settings.sync()


def test_close_to_tray_preference_defaults_off_persists_and_loads(qtbot, monkeypatch):
    settings = QSettings("FedoraCommunity", "Dendro")
    had_preference = settings.contains(CLOSE_TO_TRAY_PREFERENCE)
    previous_preference = settings.value(CLOSE_TO_TRAY_PREFERENCE)
    settings.remove(CLOSE_TO_TRAY_PREFERENCE)
    settings.sync()

    window: MainWindow | None = None
    try:
        dialog = DendroSettingsDialog(host_environment=HostEnvironment.traditional())
        qtbot.addWidget(dialog)
        assert not dialog.chk_close_to_tray.isChecked()

        changes: list[bool] = []
        dialog.close_to_tray_toggled.connect(changes.append)
        dialog.chk_close_to_tray.setChecked(True)

        assert settings.value(CLOSE_TO_TRAY_PREFERENCE, type=bool) is True
        assert changes == [True]

        monkeypatch.setattr(MainWindow, "_load_packages", lambda _self: None)
        window = MainWindow(host_environment=HostEnvironment.traditional())
        qtbot.addWidget(window)
        assert window._close_to_tray_enabled is True

        # The Settings dialog signal updates the live window immediately too.
        def turn_off_preference(dialog):
            assert dialog.chk_close_to_tray.isChecked()
            dialog.chk_close_to_tray.setChecked(False)

        monkeypatch.setattr(DendroSettingsDialog, "exec", turn_off_preference)
        window._open_settings_dialog()
        assert window._close_to_tray_enabled is False
        assert settings.value(CLOSE_TO_TRAY_PREFERENCE, type=bool) is False
        assert window.close()
    finally:
        if window is not None and not window._is_closing:
            window._on_close_to_tray_toggled(False)
            window.close()
        if had_preference:
            settings.setValue(CLOSE_TO_TRAY_PREFERENCE, previous_preference)
        else:
            settings.remove(CLOSE_TO_TRAY_PREFERENCE)
        settings.sync()


def test_close_to_tray_hides_live_main_window_without_stopping_runtime(
    qtbot, monkeypatch
):
    tray_api = SimpleNamespace(isSystemTrayAvailable=lambda: False)
    monkeypatch.setattr(main_window_module, "QSystemTrayIcon", tray_api)
    monkeypatch.setattr(MainWindow, "_load_packages", lambda _self: None)

    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)
    window._close_to_tray_enabled = True
    window.tray_icon = SimpleNamespace(isVisible=lambda: True)
    tray_api.isSystemTrayAvailable = lambda: True

    try:
        window.show()
        assert window.isVisible()
        assert not window.close()
        assert not window.isVisible()
        assert not window._is_closing
        assert window._background_update_timer.isActive()
    finally:
        if not window._is_closing:
            window._on_close_to_tray_toggled(False)
            window.close()


def test_main_window_scheduled_check_defers_while_metered_and_resumes_when_unmetered(
    qtbot, monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)

    settings = QSettings("FedoraCommunity", "Dendro")
    settings.setValue(UPDATE_CHECK_INTERVAL_PREFERENCE, 6)
    settings.setValue(SKIP_METERED_UPDATES_PREFERENCE, True)
    settings.setValue(BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE, True)

    window = MainWindow(host_environment=HostEnvironment.traditional())
    qtbot.addWidget(window)
    monkeypatch.setattr(window.thread_pool, "start", lambda *_a, **_kw: None)

    fake_info = _FakeNetworkInfo(supports_metered=True, metered=True)
    window._network_monitor = MeteredNetworkMonitor(window, info=fake_info)
    window._network_monitor.network_state_changed.connect(
        window._on_network_state_changed
    )

    started_checks: list[tuple[bool, bool, bool]] = []
    monkeypatch.setattr(
        window,
        "_start_update_check",
        lambda *, force_refresh, notify, user_initiated=True: started_checks.append(
            (force_refresh, notify, user_initiated)
        ),
    )

    # Scheduled tick while metered defers instead of consuming cellular data.
    window._on_scheduled_update_timer_tick()
    assert started_checks == []
    assert window._deferred_scheduled_update_check is True

    # Transitioning back to an unmetered connection triggers the deferred check.
    fake_info.set_state(metered=False)
    assert started_checks == [(True, True, False)]
    assert window._deferred_scheduled_update_check is False

    # Tray balloon suppression on metered connections for background completions.
    tray_messages: list[str] = []
    window.tray_icon = SimpleNamespace(
        isVisible=lambda: True,
        setToolTip=lambda _tip: None,
        showMessage=lambda title, body, *_args: tray_messages.append(
            f"{title}: {body}"
        ),
    )
    fake_info.set_state(metered=True)
    worker = object()
    window.current_updates_worker = worker
    window._update_request_serial = 1
    updates = {
        "bash.x86_64": AvailableUpdateInfo(
            name="bash",
            arch="x86_64",
            new_version="5.3.0",
            new_release="1.fc45",
            repository="updates",
        )
    }
    window._on_updates_loaded(worker, 1, updates, True, user_initiated=False)
    assert tray_messages == []

    # Rescheduling to 0 stops the background timer cleanly.
    window._on_update_schedule_changed(0)
    assert not window._background_update_timer.isActive()
    window._on_update_schedule_changed(12)
    assert window._background_update_timer.isActive()
    assert window._background_update_timer.interval() == 12 * 3_600_000
    assert window._close_to_tray_enabled is False
    assert window.close()
