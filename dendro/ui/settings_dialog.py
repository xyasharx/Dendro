# dendro/ui/settings_dialog.py
"""
Preferences and About dialog for Dendro.
Allows configuring appearance and RPM epoch display, and viewing legal metadata.
Zero font emoji glyphs to prevent Fontconfig crashes.
"""

from __future__ import annotations

import html
import sys
from typing import Any

from PyQt6.QtCore import (
    QCoreApplication,
    QEvent,
    QSettings,
    QSignalBlocker,
    Qt,
    QTimer,
    pyqtSignal,
)
from PyQt6.QtGui import QCloseEvent, QFont, QIcon
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)
from PyQt6.sip import isdeleted as _sip_isdeleted

from dendro.core.dnf5daemon import AUTOMATIC_KEY_IMPORT_PREFERENCE
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.i18n import (
    LOCALE_ENDONYMS,
    SYSTEM_LOCALE,
    iter_shipped_locales,
    tr,
)
from dendro.core.models import _read_bool_setting
from dendro.core.network_updates import (
    BACKGROUND_CHECK_INTERVAL_OPTIONS,
    BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE,
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
    SKIP_METERED_UPDATES_PREFERENCE,
    UPDATE_CHECK_INTERVAL_PREFERENCE,
    ensure_network_information_backend,
    format_network_status_hint,
    normalize_check_interval_hours,
    read_network_check_state,
)
from dendro.core.settings import CLOSE_TO_TRAY_PREFERENCE, get_app_settings
from dendro.ui.design_tokens import CARD_MARGINS, DIALOG_MARGINS, SPACE_MD
from dendro.ui.external_links import open_external_web_url
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import resolve_application_icon, theme_icon
from dendro.ui.segmented_tabs import SegmentedTabWidget
from dendro.ui.styles import THEME_DISPLAY_OPTIONS, get_resolved_theme_key
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.window_placement import fit_size_to_available_geometry

__all__ = (
    "THEME_DISPLAY_OPTIONS",
    "DendroSettingsDialog",
)


def _read_string_setting(settings: Any, key: str, default: str) -> str:
    """Read a non-empty string preference safely from ``QSettings`` or a stub."""
    try:
        raw = settings.value(key, default, type=str)
    except (TypeError, ValueError):
        return default
    if isinstance(raw, str):
        return raw.strip() or default
    return default


def _set_optional_icon(button: QPushButton, icon: QIcon) -> None:
    """Attach a theme icon only when resolved to avoid blank icon slots."""
    if not icon.isNull():
        button.setIcon(icon)


#: Message ids for the Preferences page captions.
#:
#: The captions are registered through ``_translatable_text``, which takes the
#: id as an argument, so the extraction tool cannot see them at the call site.
#: Declaring them here gives it one place to read. ``retranslate`` walks the
#: widgets, not this tuple; the two are kept in step by construction because
#: every registration below names one of these entries.
#: Message ids for the About page captions, registered through
#: ``_about_caption`` and therefore invisible at the call site.
_ABOUT_MESSAGES: tuple[str, ...] = (
    "License:",
    "Runtime:",
    "Backend Bindings:",
    "Native librpm (C) & DNF5 D-Bus daemon",
    "Host Environment:",
    "Author:",
    "Visual Package Manager & Dependency Hierarchy Explorer for Fedora Linux",
    "GitHub Repository",
    "Issue Tracker",
)


_PREFERENCES_MESSAGES: tuple[str, ...] = (
    "Application appearance",
    "Follow System keeps Dendro aligned with your desktop appearance. "
    "Choose Light or Dark only when you want Dendro to stay in that mode.",
    "Application language",
    "Follow System uses your desktop's language when Dendro supports it, "
    "otherwise English. Changes apply immediately.",
    "Display RPM Epoch tag in package versions (%{epoch}:%{evr})",
    "When enabled, versions display with their epoch prefix "
    "(e.g. <code>0:1.10.3-1.fc45</code>). Essential for RPM power users "
    "comparing version upgrades where epoch overrides standard semantic "
    "ordering.",
    "Import repository signing keys without asking",
    "A repository's signing key is what makes every package it ships trusted. "
    "When this is off, Dendro shows the key's fingerprint and asks before "
    "trusting it, so you can accept one repository without trusting every "
    "future one. Turning this on skips that question for all repositories.",
    "Scheduled background update checks",
    "Pause automatic update checks on metered networks",
    "Notify in system tray when scheduled updates are available",
    "System tray behavior",
    "Keep Dendro running in the system tray when the window is closed",
    "Closing the main window hides it instead of exiting. Choose Quit from the "
    "tray menu to exit Dendro.",
    "Dendro inspects desktop network status to defer automatic checks on "
    "metered or tethered links and keeps tray alerts quiet when paused.",
    "System backup and reproducible manifest",
    "System Manifest…",
    "Manage Versionlocks…",
    "Scan Config Drift (.rpmnew / .rpmsave)…",
    "Export explicitly installed RPMs, active third-party and COPR URLs, "
    "Atomic layered packages, and Flatpak apps + remotes as JSON, TOML, "
    "or Kickstart (.ks), or import a manifest to compare it with this system.",
)


class DendroSettingsDialog(QDialog):
    """
    Dedicated Preferences & About dialog for Dendro.
    """

    epoch_display_toggled = pyqtSignal(bool)
    theme_changed = pyqtSignal(str)
    language_changed = pyqtSignal(str)
    update_check_schedule_changed = pyqtSignal(int)
    metered_network_policy_changed = pyqtSignal(bool)
    tray_notifications_toggled = pyqtSignal(bool)
    close_to_tray_toggled = pyqtSignal(bool)
    export_manifest_requested = pyqtSignal()
    manage_versionlocks_requested = pyqtSignal()
    scan_config_drift_requested = pyqtSignal()

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        host_environment: HostEnvironment | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("DendroSettingsDialog")
        self.setModal(True)
        self.setWindowTitle(tr("Preferences & About Dendro"))
        self.settings = get_app_settings(QSettings)
        self._host_environment = host_environment or detect_host_environment()
        self._followup_requested = False
        #: (widget, setter name, message id) for every translatable widget built
        #: in ``_init_ui``. Retranslation rewrites text in place from this list
        #: rather than rebuilding the page tree, which is both cheaper and much
        #: harder to get wrong: destroying a live widget tree while a signal is
        #: being delivered is the kind of thing that crashes only on some Qt
        #: builds.
        self._translatable: list[tuple[QWidget, str, str]] = []
        #: (combobox, item data, message id) for combo entries whose text is
        #: translated. Endonyms are not listed: they stay in their own language.
        self._combo_messages: list[tuple[QComboBox, object, str]] = []

        #: Owned timer, not ``QTimer.singleShot``: a static single-shot timer is
        #: parented to the event dispatcher, so it can outlive this dialog and
        #: then call a bound method on a wrapper whose C++ object is gone. That
        #: is a race, which means it passes for months and then faults on one
        #: distribution's Qt build. A timer owned by the dialog dies with it.
        self._refit_timer = QTimer(self)
        self._refit_timer.setSingleShot(True)
        self._refit_timer.setInterval(0)
        self._refit_timer.timeout.connect(self._resize_if_alive)

        self._init_ui()
        apply_labelled_fonts(self)
        self._size_to_content()

    def _init_ui(self) -> None:
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(*DIALOG_MARGINS)
        main_layout.setSpacing(SPACE_MD)

        self.tabs = SegmentedTabWidget(fill_tabs=False)
        # Named so it shares the inspector dock's segmented-pill tab styling
        # rather than falling back to Qt's native frame.
        self.tabs.setObjectName("SettingsTabs")
        self.tabs.setAccessibleName(tr("Settings sections"))

        # Tab 1: Preferences
        tab_prefs = QWidget()
        self._prefs_content = tab_prefs
        prefs_layout = QVBoxLayout(tab_prefs)
        prefs_layout.setContentsMargins(14, 14, 14, 14)
        prefs_layout.setSpacing(14)

        # Appearance Setting
        theme_group = QFrame()
        theme_group.setObjectName("StatsFrame")
        theme_layout = QVBoxLayout(theme_group)
        theme_layout.setContentsMargins(*CARD_MARGINS)
        theme_layout.setSpacing(6)

        self._theme_title = QLabel()
        self._theme_title.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(self._theme_title, "setText", "Application appearance")
        self._theme_title.setObjectName("SectionHeadingLabel")
        self.theme_selector = QComboBox()
        self.theme_selector.setObjectName("ThemeSelector")
        self.theme_selector.setAccessibleName(tr("Application appearance"))
        self._theme_title.setBuddy(self.theme_selector)
        for theme_key, theme_label in THEME_DISPLAY_OPTIONS:
            # Table holds the English id; translate at display time.
            self.theme_selector.addItem(tr(theme_label), theme_key)
            self._combo_messages.append((self.theme_selector, theme_key, theme_label))

        raw_theme = _read_theme_setting(self.settings)
        saved_theme = (
            raw_theme.strip()
            if isinstance(raw_theme, str) and raw_theme.strip()
            else "auto"
        )
        selected_index = self.theme_selector.findData(saved_theme)
        if selected_index < 0:
            # Show the effective choice for a legacy palette key without
            # overwriting the user's existing preference until they select one.
            selected_index = self.theme_selector.findData(
                get_resolved_theme_key(saved_theme)
            )
        self.theme_selector.setCurrentIndex(max(selected_index, 0))
        self.theme_selector.currentIndexChanged.connect(self._on_theme_changed)

        theme_desc = QLabel()
        theme_desc.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            theme_desc,
            "setText",
            "Follow System keeps Dendro aligned with your desktop appearance. "
            "Choose Light or Dark only when you want Dendro to stay in that mode.",
        )
        theme_desc.setWordWrap(True)
        theme_desc.setObjectName("SubtleHelpLabel")

        theme_layout.addWidget(self._theme_title)
        theme_layout.addWidget(self.theme_selector)
        theme_layout.addWidget(theme_desc)
        prefs_layout.addWidget(theme_group)

        # Language Setting
        language_group = QFrame()
        language_group.setObjectName("StatsFrame")
        language_layout = QVBoxLayout(language_group)
        language_layout.setContentsMargins(*CARD_MARGINS)
        language_layout.setSpacing(6)

        self._language_title = QLabel()
        self._language_title.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(self._language_title, "setText", "Application language")
        self._language_title.setObjectName("SectionHeadingLabel")
        self.language_selector = QComboBox()
        self.language_selector.setObjectName("LanguageSelector")
        self.language_selector.setAccessibleName(tr("Application language"))
        self._language_title.setBuddy(self.language_selector)
        self.language_selector.addItem(tr("Follow System"), SYSTEM_LOCALE)
        self._combo_messages.append(
            (self.language_selector, SYSTEM_LOCALE, "Follow System")
        )
        # Endonyms are never translated: a reader looking for their own
        # language should recognise it written in that language.
        for locale in iter_shipped_locales():
            if locale == "en":
                continue
            self.language_selector.addItem(LOCALE_ENDONYMS.get(locale, locale), locale)
        self.language_selector.addItem(tr("English"), "en")
        self._combo_messages.append((self.language_selector, "en", "English"))

        saved_language = _read_string_setting(self.settings, "language", SYSTEM_LOCALE)
        language_index = self.language_selector.findData(saved_language)
        self.language_selector.setCurrentIndex(max(language_index, 0))
        self.language_selector.currentIndexChanged.connect(self._on_language_changed)

        self.language_desc = QLabel()
        self.language_desc.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            self.language_desc,
            "setText",
            "Follow System uses your desktop's language when Dendro supports it, "
            "otherwise English. Changes apply immediately.",
        )
        self.language_desc.setWordWrap(True)
        self.language_desc.setObjectName("SubtleHelpLabel")

        language_layout.addWidget(self._language_title)
        language_layout.addWidget(self.language_selector)
        language_layout.addWidget(self.language_desc)
        prefs_layout.addWidget(language_group)

        # Epoch Display Setting
        epoch_group = QFrame()
        epoch_group.setObjectName("StatsFrame")
        epoch_layout = QVBoxLayout(epoch_group)
        epoch_layout.setContentsMargins(*CARD_MARGINS)
        epoch_layout.setSpacing(6)

        self.chk_show_epoch = QCheckBox()
        self._translatable_text(
            self.chk_show_epoch,
            "setText",
            "Display RPM Epoch tag in package versions (%{epoch}:%{evr})",
        )
        self.chk_show_epoch.setObjectName("SettingsCardCheckbox")
        self.chk_show_epoch.setChecked(
            _read_bool_setting(self.settings, "show_epoch", False)
        )
        self.chk_show_epoch.toggled.connect(self._on_epoch_toggled)

        epoch_desc = QLabel()
        epoch_desc.setTextFormat(Qt.TextFormat.RichText)
        epoch_desc.setOpenExternalLinks(False)
        self._translatable_text(
            epoch_desc,
            "setText",
            "When enabled, versions display with their epoch prefix (e.g. <code>0:1.10.3-1.fc45</code>). "
            "Essential for RPM power users comparing version upgrades where epoch overrides standard semantic ordering.",
        )
        epoch_desc.setWordWrap(True)
        epoch_desc.setObjectName("SubtleHelpLabel")

        epoch_layout.addWidget(self.chk_show_epoch)
        epoch_layout.addWidget(epoch_desc)
        prefs_layout.addWidget(epoch_group)

        # Repository signing key trust
        key_group = QFrame()
        key_group.setObjectName("StatsFrame")
        key_layout = QVBoxLayout(key_group)
        key_layout.setContentsMargins(*CARD_MARGINS)
        key_layout.setSpacing(6)

        self.chk_auto_import_keys = QCheckBox()
        self._translatable_text(
            self.chk_auto_import_keys,
            "setText",
            "Import repository signing keys without asking",
        )
        self.chk_auto_import_keys.setObjectName("SettingsCardCheckbox")
        self.chk_auto_import_keys.setChecked(
            _read_bool_setting(self.settings, AUTOMATIC_KEY_IMPORT_PREFERENCE, False)
        )
        self.chk_auto_import_keys.toggled.connect(self._on_auto_import_keys_toggled)

        key_desc = QLabel()
        key_desc.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            key_desc,
            "setText",
            "A repository's signing key is what makes every package it ships "
            "trusted. When this is off, Dendro shows the key's fingerprint and "
            "asks before trusting it, so you can accept one repository without "
            "trusting every future one. Turning this on skips that question for "
            "all repositories.",
        )
        key_desc.setWordWrap(True)
        key_desc.setObjectName("SubtleHelpLabel")

        key_layout.addWidget(self.chk_auto_import_keys)
        key_layout.addWidget(key_desc)
        prefs_layout.addWidget(key_group)

        # Scheduled Background Updates & Metered Network Awareness
        updates_group = QFrame()
        updates_group.setObjectName("StatsFrame")
        updates_layout = QVBoxLayout(updates_group)
        updates_layout.setContentsMargins(12, 12, 12, 12)
        updates_layout.setSpacing(6)

        self._updates_title = QLabel()
        self._updates_title.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            self._updates_title, "setText", "Scheduled background update checks"
        )
        self._updates_title.setObjectName("SectionHeadingLabel")
        self.update_interval_selector = QComboBox()
        self.update_interval_selector.setObjectName("UpdateIntervalSelector")
        self.update_interval_selector.setAccessibleName(
            tr("Scheduled background update checks")
        )
        self._updates_title.setBuddy(self.update_interval_selector)
        for hours, label in BACKGROUND_CHECK_INTERVAL_OPTIONS:
            self.update_interval_selector.addItem(tr(label), hours)
            self._combo_messages.append((self.update_interval_selector, hours, label))

        saved_interval = normalize_check_interval_hours(
            self.settings.value(
                UPDATE_CHECK_INTERVAL_PREFERENCE,
                DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            )
        )
        interval_index = self.update_interval_selector.findData(saved_interval)
        self.update_interval_selector.setCurrentIndex(max(interval_index, 0))
        self.update_interval_selector.currentIndexChanged.connect(
            self._on_update_interval_changed
        )

        self.chk_skip_metered = QCheckBox()
        self._translatable_text(
            self.chk_skip_metered,
            "setText",
            "Pause automatic update checks on metered networks",
        )
        self.chk_skip_metered.setObjectName("SettingsCardCheckbox")
        self.chk_skip_metered.setChecked(
            _read_bool_setting(self.settings, SKIP_METERED_UPDATES_PREFERENCE, True)
        )
        self.chk_skip_metered.toggled.connect(self._on_skip_metered_toggled)

        self.chk_tray_notifications = QCheckBox()
        self._translatable_text(
            self.chk_tray_notifications,
            "setText",
            "Notify in system tray when scheduled updates are available",
        )
        self.chk_tray_notifications.setObjectName("SettingsCardCheckbox")
        self.chk_tray_notifications.setChecked(
            _read_bool_setting(
                self.settings, BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE, True
            )
        )
        self.chk_tray_notifications.toggled.connect(self._on_tray_notifications_toggled)

        self._updates_network_status_label = QLabel()
        self._updates_network_status_label.setObjectName("SubtleHelpLabel")
        self._updates_network_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self._updates_network_status_label.setWordWrap(True)
        self._refresh_network_status_hint()

        updates_desc = QLabel()
        updates_desc.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            updates_desc,
            "setText",
            "Dendro inspects desktop network status to defer automatic checks on "
            "metered or tethered links and keeps tray alerts quiet when paused.",
        )
        updates_desc.setWordWrap(True)
        updates_desc.setObjectName("SubtleHelpLabel")

        supports_updates = self._host_environment.supports_dnf5_daemon_queries
        self.update_interval_selector.setEnabled(supports_updates)
        self.chk_skip_metered.setEnabled(supports_updates)
        self.chk_tray_notifications.setEnabled(supports_updates)

        updates_layout.addWidget(self._updates_title)
        updates_layout.addWidget(self.update_interval_selector)
        updates_layout.addWidget(self.chk_skip_metered)
        updates_layout.addWidget(self.chk_tray_notifications)
        updates_layout.addWidget(self._updates_network_status_label)
        updates_layout.addWidget(updates_desc)
        prefs_layout.addWidget(updates_group)

        # System Tray Behavior
        tray_group = QFrame()
        tray_group.setObjectName("StatsFrame")
        tray_layout = QVBoxLayout(tray_group)
        tray_layout.setContentsMargins(12, 12, 12, 12)
        tray_layout.setSpacing(6)

        self._tray_behavior_title = QLabel()
        self._tray_behavior_title.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            self._tray_behavior_title, "setText", "System tray behavior"
        )
        self._tray_behavior_title.setObjectName("SectionHeadingLabel")

        self.chk_close_to_tray = QCheckBox()
        self._translatable_text(
            self.chk_close_to_tray,
            "setText",
            "Keep Dendro running in the system tray when the window is closed",
        )
        self.chk_close_to_tray.setObjectName("SettingsCardCheckbox")
        self.chk_close_to_tray.setChecked(
            _read_bool_setting(self.settings, CLOSE_TO_TRAY_PREFERENCE, False)
        )
        self.chk_close_to_tray.toggled.connect(self._on_close_to_tray_toggled)

        close_to_tray_desc = QLabel()
        close_to_tray_desc.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            close_to_tray_desc,
            "setText",
            "Closing the main window hides it instead of exiting. Choose Quit "
            "from the tray menu to exit Dendro.",
        )
        close_to_tray_desc.setWordWrap(True)
        close_to_tray_desc.setObjectName("SubtleHelpLabel")

        tray_layout.addWidget(self._tray_behavior_title)
        tray_layout.addWidget(self.chk_close_to_tray)
        tray_layout.addWidget(close_to_tray_desc)
        prefs_layout.addWidget(tray_group)

        # System Backup & Reproducible Manifest Export
        manifest_group = QFrame()
        manifest_group.setObjectName("StatsFrame")
        manifest_layout = QVBoxLayout(manifest_group)
        manifest_layout.setContentsMargins(12, 12, 12, 12)
        manifest_layout.setSpacing(6)

        self._manifest_title = QLabel()
        self._manifest_title.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            self._manifest_title, "setText", "System backup and reproducible manifest"
        )
        self._manifest_title.setObjectName("SectionHeadingLabel")

        self.btn_export_manifest = QPushButton()
        self._translatable_text(self.btn_export_manifest, "setText", "System Manifest…")
        self.btn_export_manifest.setObjectName("HeaderToolBtn")
        _set_optional_icon(
            self.btn_export_manifest, theme_icon("document-save-as", "document-export")
        )
        self.btn_export_manifest.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_export_manifest.clicked.connect(self._on_export_manifest_clicked)

        self.btn_manage_versionlocks = QPushButton()
        self._translatable_text(
            self.btn_manage_versionlocks, "setText", "Manage Versionlocks…"
        )
        self.btn_manage_versionlocks.setObjectName("HeaderToolBtn")
        _set_optional_icon(
            self.btn_manage_versionlocks,
            theme_icon("changes-prevent", "system-lock-screen"),
        )
        self.btn_manage_versionlocks.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_manage_versionlocks.clicked.connect(
            self._on_manage_versionlocks_clicked
        )

        self.btn_scan_config_drift = QPushButton()
        self._translatable_text(
            self.btn_scan_config_drift,
            "setText",
            "Scan Config Drift (.rpmnew / .rpmsave)…",
        )
        self.btn_scan_config_drift.setObjectName("HeaderToolBtn")
        _set_optional_icon(
            self.btn_scan_config_drift, theme_icon("document-properties", "edit-find")
        )
        self.btn_scan_config_drift.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_scan_config_drift.clicked.connect(self._on_scan_config_drift_clicked)

        manifest_desc = QLabel()
        manifest_desc.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            manifest_desc,
            "setText",
            "Export explicitly installed RPMs, active third-party and COPR URLs, "
            "Atomic layered packages, and Flatpak apps + remotes as JSON, TOML, "
            "or Kickstart (.ks), or import a manifest to compare it with this system.",
        )
        manifest_desc.setWordWrap(True)
        manifest_desc.setObjectName("SubtleHelpLabel")

        manifest_layout.addWidget(self._manifest_title)
        manifest_layout.addWidget(self.btn_export_manifest)
        manifest_layout.addWidget(self.btn_manage_versionlocks)
        manifest_layout.addWidget(self.btn_scan_config_drift)
        manifest_layout.addWidget(manifest_desc)
        prefs_layout.addWidget(manifest_group)

        prefs_layout.addStretch(1)

        prefs_scroll = QScrollArea()
        prefs_scroll.setObjectName("SettingsPageScroll")
        prefs_scroll.setFrameShape(QFrame.Shape.NoFrame)
        prefs_scroll.setWidgetResizable(True)
        prefs_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        if (vp := prefs_scroll.viewport()) is not None:
            vp.setAutoFillBackground(False)
        prefs_scroll.setWidget(tab_prefs)
        tab_prefs.setAutoFillBackground(False)
        self._prefs_page = prefs_scroll
        self.tabs.addTab(prefs_scroll, tr("Preferences"))

        # Tab 2: About & Legal
        tab_about = QWidget()
        self._about_content = tab_about
        about_layout = QVBoxLayout(tab_about)
        about_layout.setContentsMargins(14, 14, 14, 14)
        about_layout.setSpacing(10)

        # Header with Logo & Version
        header_card = QFrame()
        header_card.setObjectName("AICard")
        h_layout = QHBoxLayout(header_card)
        h_layout.setContentsMargins(*CARD_MARGINS)
        h_layout.setSpacing(SPACE_MD)

        # dendro/main.py has already resolved Dendro's icon from the installed theme
        # or from its bundled fallback. Reuse it here so this header also works
        # when the desktop theme does not register Dendro's icon name.
        app_icon = QApplication.windowIcon()
        if app_icon.isNull():
            app_icon = resolve_application_icon()

        logo_pixmap = app_icon.pixmap(48, 48)
        if not logo_pixmap.isNull():
            icon_lbl = QLabel()
            icon_lbl.setObjectName("AboutApplicationIcon")
            icon_lbl.setPixmap(logo_pixmap)
            h_layout.addWidget(icon_lbl)

        title_vbox = QVBoxLayout()
        # Nothing here is invented: a launcher that never set an application
        # version shows the name alone rather than "Dendro unknown".
        application_version = html.escape(
            QCoreApplication.applicationVersion().strip(), quote=True
        )
        title_lbl = QLabel(
            f"<b>Dendro</b> {application_version}"
            if application_version
            else "<b>Dendro</b>"
        )
        title_lbl.setObjectName("SettingsAboutTitle")
        title_lbl.setTextFormat(Qt.TextFormat.RichText)
        title_lbl.setOpenExternalLinks(False)
        subtitle_lbl = QLabel()
        subtitle_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            subtitle_lbl,
            "setText",
            "Visual Package Manager & Dependency Hierarchy Explorer for Fedora Linux",
        )
        subtitle_lbl.setObjectName("SubtleHelpLabel")
        title_vbox.addWidget(title_lbl)
        title_vbox.addWidget(subtitle_lbl)
        h_layout.addLayout(title_vbox, stretch=1)
        about_layout.addWidget(header_card)

        # Metadata Grid
        about_card = QFrame()
        about_card.setObjectName("StatsFrame")
        grid = QGridLayout(about_card)
        grid.setContentsMargins(12, 10, 12, 10)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)

        def about_caption(
            message: str, grid: QGridLayout, row: int, column: int
        ) -> None:
            """One bold metadata caption, registered for retranslation."""

            caption = QLabel()
            caption.setObjectName("AboutFieldName")
            caption.setTextFormat(Qt.TextFormat.PlainText)
            self._translatable_text(caption, "setText", message)
            grid.addWidget(caption, row, column)

        about_caption("License:", grid, 0, 0)
        license_lbl = QLabel(
            "GNU General Public License v3.0 or later (GPL-3.0-or-later)"
        )
        license_lbl.setTextFormat(Qt.TextFormat.PlainText)
        grid.addWidget(license_lbl, 0, 1)

        about_caption("Runtime:", grid, 1, 0)
        runtime_lbl = QLabel(f"Python {sys.version.split()[0]} | PyQt6")
        runtime_lbl.setTextFormat(Qt.TextFormat.PlainText)
        grid.addWidget(runtime_lbl, 1, 1)

        about_caption("Backend Bindings:", grid, 2, 0)
        bindings_lbl = QLabel()
        bindings_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._translatable_text(
            bindings_lbl, "setText", "Native librpm (C) & DNF5 D-Bus daemon"
        )
        grid.addWidget(bindings_lbl, 2, 1)

        # Kept on self: the text comes from the detected host, not from a
        # message id, so retranslate() has to re-ask the environment rather than
        # look the string up in a registry.
        self._host_mode_label = QLabel(self._host_environment.display_label())
        host_mode_label = self._host_mode_label
        host_mode_label.setObjectName("AboutHostEnvironmentLabel")
        host_mode_label.setTextFormat(Qt.TextFormat.PlainText)
        host_mode_label.setWordWrap(True)
        about_caption("Host Environment:", grid, 3, 0)
        grid.addWidget(host_mode_label, 3, 1)

        about_caption("Author:", grid, 4, 0)
        author_lbl = QLabel("Yashar &lt;yashar@duck.com&gt;")
        author_lbl.setTextFormat(Qt.TextFormat.RichText)
        author_lbl.setOpenExternalLinks(False)
        grid.addWidget(author_lbl, 4, 1)

        about_layout.addWidget(about_card)

        # Link Buttons
        links_box = QHBoxLayout()
        self._btn_github = QPushButton()
        self._translatable_text(self._btn_github, "setText", "GitHub Repository")
        _set_optional_icon(
            self._btn_github, theme_icon("applications-internet", "web-browser")
        )
        self._btn_github.clicked.connect(self._open_github_repository)

        self._btn_issues = QPushButton()
        self._translatable_text(self._btn_issues, "setText", "Issue Tracker")
        _set_optional_icon(self._btn_issues, theme_icon("help-browser", "system-help"))
        self._btn_issues.clicked.connect(self._open_issue_tracker)

        links_box.addWidget(self._btn_github)
        links_box.addWidget(self._btn_issues)
        links_box.addStretch(1)
        about_layout.addLayout(links_box)
        about_layout.addStretch(1)

        about_scroll = QScrollArea()
        about_scroll.setObjectName("SettingsPageScroll")
        about_scroll.setFrameShape(QFrame.Shape.NoFrame)
        about_scroll.setWidgetResizable(True)
        about_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        if (vp := about_scroll.viewport()) is not None:
            vp.setAutoFillBackground(False)
        about_scroll.setWidget(tab_about)
        tab_about.setAutoFillBackground(False)
        self._about_page = about_scroll

        # A single "&" is a mnemonic marker inside a tab label and renders as
        # a bare underscore ("ABOUT _LEGAL"), so it must be doubled.
        self.tabs.addTab(about_scroll, tr("About && Legal"))

        self._apply_tab_font()
        self.tabs.sync_tab_bar_geometry(relayout=True)
        self._sync_tab_minimum_width()

        main_layout.addWidget(self.tabs, stretch=1)

        # Bottom Close Button
        btn_bar = QHBoxLayout()
        btn_bar.addStretch(1)
        self._btn_close = QPushButton()
        self._translatable_text(self._btn_close, "setText", "Close")
        self._btn_close.clicked.connect(self.accept)
        btn_bar.addWidget(self._btn_close)
        main_layout.addLayout(btn_bar)

        self.setTabOrder(self.tabs, self.theme_selector)
        self.setTabOrder(self.theme_selector, self.language_selector)
        self.setTabOrder(self.language_selector, self.chk_show_epoch)
        self.setTabOrder(self.chk_show_epoch, self.chk_auto_import_keys)
        self.setTabOrder(self.chk_auto_import_keys, self.update_interval_selector)
        self.setTabOrder(self.update_interval_selector, self.chk_skip_metered)
        self.setTabOrder(self.chk_skip_metered, self.chk_tray_notifications)
        self.setTabOrder(self.chk_tray_notifications, self.chk_close_to_tray)
        self.setTabOrder(self.chk_close_to_tray, self.btn_export_manifest)
        self.setTabOrder(self.btn_export_manifest, self.btn_manage_versionlocks)
        self.setTabOrder(self.btn_manage_versionlocks, self.btn_scan_config_drift)
        self.setTabOrder(self.btn_scan_config_drift, self._btn_github)
        self.setTabOrder(self._btn_github, self._btn_issues)
        self.setTabOrder(self._btn_issues, self._btn_close)

    def _apply_tab_font(self) -> None:
        tab_font = QFont(self.font())
        tab_font.setWeight(QFont.Weight.DemiBold)
        if (bar := self.tabs.tabBar()) is not None:
            bar.setFont(tab_font)

    def _sync_tab_minimum_width(self) -> None:
        bar = self.tabs.tabBar()
        bar_width = bar.sizeHint().width() if bar is not None else 0
        content_width = max(
            self._prefs_content.sizeHint().width(),
            self._about_content.sizeHint().width(),
        )
        self.tabs.setMinimumWidth(max(bar_width + 24, min(content_width, 520)))

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() in (
            QEvent.Type.FontChange,
            QEvent.Type.StyleChange,
        ) and hasattr(self, "tabs"):
            if a0.type() == QEvent.Type.FontChange:
                apply_labelled_fonts(self)
            self._apply_tab_font()
            self.tabs.sync_tab_bar_geometry(relayout=True)
            self._sync_tab_minimum_width()
            self._refit_timer.start()

    def done(self, r: int) -> None:
        self._refit_timer.stop()
        super().done(r)

    def closeEvent(self, a0: QCloseEvent | None) -> None:
        self._refit_timer.stop()
        if a0 is not None:
            super().closeEvent(a0)

    def _resize_if_alive(self) -> None:
        """Re-fit the dialog, unless it has been closed in the meantime."""

        if _sip_isdeleted(self):
            return
        self._size_to_content()

    def _size_to_content(self) -> None:
        """Open at a size that fits the help text, capped to the screen.

        A fixed initial size made the layout over-constrained as soon as the
        appearance description wrapped to two lines: the combo kept its 32px
        height while the label below it was squeezed to a single line and drawn
        on top of it. Sizing from the layout's own hint keeps every control at
        its natural height, and the cap stops the dialog opening taller than a
        short screen can show.
        """
        hint = self.sizeHint()
        content_w = max(
            self._prefs_content.sizeHint().width(),
            self._about_content.sizeHint().width(),
        )
        content_h = max(
            self._prefs_content.sizeHint().height(),
            self._about_content.sizeHint().height(),
        )
        chrome_h = max(120, hint.height() - 140)
        width = max(hint.width(), content_w + 48, 560)
        height = max(hint.height(), content_h + chrome_h, 400)

        fit_size_to_available_geometry(self, width, height)
        self.setMinimumSize(min(520, self.width()), min(360, self.height()))

    def _open_github_repository(self) -> None:
        """Open Dendro's repository through the shared feedback gateway."""
        open_external_web_url(
            self,
            "https://github.com/xyasharx/Dendro",
            link_label=tr("Dendro repository"),
        )

    def _open_issue_tracker(self) -> None:
        """Open Dendro's issue tracker through the shared feedback gateway."""
        open_external_web_url(
            self,
            "https://github.com/xyasharx/Dendro/issues",
            link_label=tr("Dendro issue tracker"),
        )

    def _on_theme_changed(self, index: int) -> None:
        """Persist and apply a deliberate system/light/dark appearance choice."""
        if index < 0:
            return
        theme_key = self.theme_selector.itemData(index)
        if theme_key not in {"auto", "dark", "light"}:
            return
        self.settings.setValue("theme", theme_key)
        self.theme_changed.emit(theme_key)

    def _translatable_text(self, widget: QWidget, setter: str, message: str) -> None:
        """Set ``widget``'s text from ``message`` and remember it for later.

        Recording at construction time keeps retranslation independent of
        layout: the same call both writes the initial text and registers the
        widget, so the two cannot drift apart as the page grows.
        """

        getattr(widget, setter)(tr(message))
        self._translatable.append((widget, setter, message))

    def retranslate(self) -> None:
        """Repaint the dialog in the newly active language.

        Text is rewritten in place. Rebuilding the tab pages instead would mean
        destroying the widgets that are, at this moment, in the middle of
        delivering the signal that triggered the language change -- an easy way
        to crash intermittently for no user-visible benefit.

        Endonyms in the language selector are deliberately left alone: a reader
        looking for their own language should see it written in that language.
        """

        for widget, setter, message in self._translatable:
            if _sip_isdeleted(widget):
                continue
            try:
                getattr(widget, setter)(tr(message))
            except RuntimeError:
                # A widget destroyed since registration; the C++ object is gone
                # and there is nothing left to restyle.
                continue

        for combo, item_data, message in self._combo_messages:
            if _sip_isdeleted(combo):
                continue
            index = combo.findData(item_data)
            if index >= 0:
                with QSignalBlocker(combo):
                    combo.setItemText(index, tr(message))

        host_label = getattr(self, "_host_mode_label", None)
        if host_label is not None and not _sip_isdeleted(host_label):
            host_label.setText(self._host_environment.display_label())

        self._refresh_network_status_hint()
        self.tabs.setAccessibleName(tr("Settings sections"))
        self.theme_selector.setAccessibleName(tr("Application appearance"))
        self.language_selector.setAccessibleName(tr("Application language"))
        self.update_interval_selector.setAccessibleName(
            tr("Scheduled background update checks")
        )
        prefs_index = self.tabs.indexOf(self._prefs_page)
        if prefs_index >= 0:
            self.tabs.setTabText(prefs_index, tr("Preferences"))
        about_index = self.tabs.indexOf(self._about_page)
        if about_index >= 0:
            self.tabs.setTabText(about_index, tr("About && Legal"))
        self.setWindowTitle(tr("Preferences & About Dendro"))
        self.tabs.sync_tab_bar_geometry(relayout=True)
        self._sync_tab_minimum_width()
        # Resize only once the text has settled, and never from inside the
        # signal that started the change: resizing a window while its own
        # combo box is delivering ``currentIndexChanged`` is a re-entrant
        # layout change. Deferring is also what the user wants - a translated
        # string can be longer, so the dialog re-fits after the repaint.
        # Restarting an owned timer also collapses a burst of language changes
        # into one re-fit instead of queueing one per change.
        self._refit_timer.start()

    def _on_language_changed(self, index: int) -> None:
        """Persist the language choice and apply it without a restart.

        The stored value is the raw preference (``system`` or a locale tag), not
        the resolved locale, so a user following the system keeps following it if
        they later change their desktop language.
        """
        if index < 0:
            return
        language_key = self.language_selector.itemData(index)
        if not isinstance(language_key, str) or not language_key:
            return
        self.settings.setValue("language", language_key)
        self.language_changed.emit(language_key)
        # This dialog is already open, so nothing else will repaint it: the
        # window behind it redraws its own chrome, but the Preferences copy has
        # to be rebuilt here or the user watches the app change language around
        # an English dialog.
        self.retranslate()

    def _on_epoch_toggled(self, checked: bool) -> None:
        enabled = bool(checked)
        self.settings.setValue("show_epoch", enabled)
        self.epoch_display_toggled.emit(enabled)

    def _on_auto_import_keys_toggled(self, checked: bool) -> None:
        self.settings.setValue(AUTOMATIC_KEY_IMPORT_PREFERENCE, bool(checked))

    def _refresh_network_status_hint(self) -> None:
        if getattr(self, "_updates_network_status_label", None) is None:
            return
        info = ensure_network_information_backend()
        state = read_network_check_state(info)
        self._updates_network_status_label.setText(
            format_network_status_hint(
                skip_on_metered=self.chk_skip_metered.isChecked(),
                network_state=state,
            )
        )

    def _on_update_interval_changed(self, index: int) -> None:
        if index < 0:
            return
        hours = self.update_interval_selector.itemData(index)
        if isinstance(hours, bool) or hours is None:
            return
        normalized = normalize_check_interval_hours(hours)
        self.settings.setValue(UPDATE_CHECK_INTERVAL_PREFERENCE, normalized)
        self.update_check_schedule_changed.emit(normalized)

    def _on_skip_metered_toggled(self, checked: bool) -> None:
        enabled = bool(checked)
        self.settings.setValue(SKIP_METERED_UPDATES_PREFERENCE, enabled)
        self._refresh_network_status_hint()
        self.metered_network_policy_changed.emit(enabled)

    def _on_tray_notifications_toggled(self, checked: bool) -> None:
        enabled = bool(checked)
        self.settings.setValue(BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE, enabled)
        self.tray_notifications_toggled.emit(enabled)

    def _on_close_to_tray_toggled(self, checked: bool) -> None:
        enabled = bool(checked)
        self.settings.setValue(CLOSE_TO_TRAY_PREFERENCE, enabled)
        self.close_to_tray_toggled.emit(enabled)

    def _on_export_manifest_clicked(self) -> None:
        if self._followup_requested:
            return
        self._followup_requested = True
        self.accept()
        self.export_manifest_requested.emit()

    def _on_manage_versionlocks_clicked(self) -> None:
        if self._followup_requested:
            return
        self._followup_requested = True
        self.accept()
        self.manage_versionlocks_requested.emit()

    def _on_scan_config_drift_clicked(self) -> None:
        if self._followup_requested:
            return
        self._followup_requested = True
        self.accept()
        self.scan_config_drift_requested.emit()
