# dendro/ui/inspector_panel.py
"""
Side inspector panel displaying comprehensive package details:
Features dynamic theme-aware styling, two-tier hierarchical taxonomy display,
native system removal risk analysis, metadata grids, user-installed provenance,
file manifests with rpm -V verification, clickable CVE changelogs,
and reverse dependency inspection.
Exclusively utilizes native FreeDesktop vector icons with zero font emoji glyphs.
"""

from __future__ import annotations

import contextlib
from typing import Any, cast

from PyQt6.QtCore import (
    QEvent,
    QPoint,
    QSignalBlocker,
    QSize,
    Qt,
    QTimer,
    QUrl,
    pyqtSignal,
    pyqtSlot,
)
from PyQt6.QtGui import QFont, QFontMetrics, QGuiApplication, QIcon, QResizeEvent
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QStyle,
    QVBoxLayout,
    QWidget,
)

from dendro.core.backend import (
    DependencyNode,
    FileVerificationResult,
    PackageCapabilities,
    PackageChangelogEntry,
    PackageFileInfo,
    PackageInfo,
    PackageState,
    ProductionTaxonomyEngine,
    RemovalRiskLevel,
    RemovalSafetyAssessment,
)
from dendro.core.host_environment import HostEnvironment
from dendro.core.i18n import format_number, tr
from dendro.core.mark_runner import is_mark_helper_installed
from dendro.core.package_subcategories import classification_rationale_text
from dendro.core.rpmostree_status import RpmOstreeOriginKind
from dendro.core.taxonomy import (
    category_label,
    classification_evidence_label,
    pillar_label,
    taxonomy_input_scope_label,
)
from dendro.core.versionlock import VersionlockSnapshot
from dendro.core.worker_lifecycle import is_qobject_alive
from dendro.ui.design_tokens import ICON_SIZE_HERO
from dendro.ui.external_links import open_external_web_url
from dendro.ui.fonts import (
    DETAIL_PT_DELTA,
    OVERLINE_PT_DELTA,
    apply_labelled_fonts,
    apply_scaled_font,
    scaled_fixed_font,
    scaled_font,
    style_text,
)
from dendro.ui.icons import app_icon, theme_icon
from dendro.ui.inspector_manifest import (
    COLUMN_HEADERS,
    ManifestHeaderView,
    PackageManifestMixin,
)
from dendro.ui.inspector_renderers import (
    CHANGELOG_BUGZILLA_PATTERN,
    CHANGELOG_CVE_PATTERN,
)
from dendro.ui.inspector_tabs import _InspectorTabsMixin
from dendro.ui.inspector_widgets import (
    _INSTALLED_INSPECTION_STATES,
    _CollapsibleSectionButton,
    _disclosure_chevron_icon,
    _InspectorTabWidget,
    _PanelScrollArea,
    _WrappingButtonRowLayout,
    build_stats_card,
    install_event_filter,
)
from dendro.ui.package_icons import PackageIconProvider, apply_icon_to_label
from dendro.ui.segmented_tabs import SegmentedTabWidget
from dendro.ui.styles import get_delegate_palette, get_resolved_theme_key


class PackageInspectorPanel(_InspectorTabsMixin, PackageManifestMixin, QWidget):
    """Side panel displaying package metadata, taxonomy paths, and inspection tabs."""

    package_action_requested = pyqtSignal(object)
    install_version_requested = pyqtSignal(object)
    reinstall_requested = pyqtSignal(object)
    history_requested = pyqtSignal(str)
    package_navigate_requested = pyqtSignal(str)
    capabilities_requested = pyqtSignal(object)
    filter_query_requested = pyqtSignal(str)
    reverse_deps_requested = pyqtSignal(str)
    file_inspection_requested = pyqtSignal(str)
    versionlock_add_requested = pyqtSignal(object)
    versionlock_exclude_requested = pyqtSignal(object)
    versionlock_delete_requested = pyqtSignal(object)
    manage_versionlocks_requested = pyqtSignal()
    install_reason_change_requested = pyqtSignal(object, str)
    config_drift_requested = pyqtSignal(str)
    file_verification_requested = pyqtSignal(str)
    changelog_requested = pyqtSignal(str)
    scriptlets_requested = pyqtSignal(str)
    text_copied = pyqtSignal(str)
    metadata_expanded_changed = pyqtSignal(bool)
    closed = pyqtSignal()

    _QUERY_DEBOUNCE_MS = 140
    _COPY_FEEDBACK_MS = 1800
    tabs: SegmentedTabWidget
    _stat_name_labels: tuple[str, ...]

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(cast(Any, parent))
        self.setObjectName("InspectorPanel")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._dock_compact_floor: bool = False
        self._metadata_expanded: bool = True
        self.setMinimumWidth(360)
        self._current_package: PackageInfo | None = None
        self._all_files: list[PackageFileInfo] = []
        self._files_loaded: bool = False
        self._files_requested: bool = False
        self._capabilities_requested: bool = False
        self._current_capabilities: PackageCapabilities | None = None
        self._reverse_deps_requested: bool = False
        self._changelog_requested: bool = False
        self._scriptlets_requested: bool = False
        self._current_theme: str = "auto"
        self._current_changelog_entries: list[PackageChangelogEntry] = []
        self._current_scriptlets: Any = None
        self._last_verification: tuple[list[FileVerificationResult], bool] | None = None
        self._current_reverse_deps: list[DependencyNode] | None = None
        self._files_error: str | None = None
        self._capabilities_error: str | None = None
        self._reverse_deps_error: str | None = None
        self._changelog_error: str | None = None
        self._scriptlets_error: str | None = None
        self._verification_error: str | None = None
        self._host_environment: HostEnvironment = HostEnvironment.traditional()
        self._versionlock_snapshot: VersionlockSnapshot | None = None
        self._versionlock_helper_installed: bool = True
        self._mark_helper_installed: bool = is_mark_helper_installed()
        self._icon_provider: PackageIconProvider | None = None

        self._query_debounce_timer = QTimer(self)
        self._query_debounce_timer.setSingleShot(True)
        self._query_debounce_timer.setInterval(self._QUERY_DEBOUNCE_MS)
        self._query_debounce_timer.timeout.connect(self._dispatch_active_tab_query)

        self._copy_feedback_timer = QTimer(self)
        self._copy_feedback_timer.setSingleShot(True)
        self._copy_feedback_timer.setInterval(self._COPY_FEEDBACK_MS)
        self._copy_feedback_timer.timeout.connect(self._reset_copy_button)

        self._init_ui()
        apply_labelled_fonts(self)
        self._refresh_stat_name_gutter()
        self._sync_metadata_toggle_ui()
        self._sync_header_scroll_alignment()

    def _apply_host_environment_verify_button(self) -> None:
        if self._host_environment.normalizes_rpm_mtimes:
            self.btn_verify.setText(tr("Verify Integrity (rpm -V --nomtime)"))
            self.btn_verify.setToolTip(
                tr(
                    "Run 'rpm -V --nomtime' to verify digests, permissions, ownership, "
                    "sizes, links, and configuration changes while ignoring OSTree's "
                    "normalized epoch-0 '/usr' timestamps."
                )
            )
        else:
            self.btn_verify.setText(tr("Verify Integrity (rpm -V)"))
            self.btn_verify.setToolTip(
                tr(
                    "Verify installed file digests, permissions, sizes, and timestamps with 'rpm -V'."
                )
            )

    def set_host_environment(self, environment: HostEnvironment) -> None:
        """Synchronize inspector labels and mutation affordances with host mode."""
        self._host_environment = environment
        self._apply_host_environment_verify_button()
        if self._current_package is not None:
            self._populate_package_overview(self._current_package)

    def set_versionlock_snapshot(
        self,
        snapshot: VersionlockSnapshot,
        *,
        helper_installed: bool = True,
    ) -> None:
        """Update the cached ``/etc/dnf/versionlock.toml`` snapshot and refresh the card."""
        self._versionlock_snapshot = snapshot
        self._versionlock_helper_installed = helper_installed
        if self._current_package is not None:
            self._render_versionlock_card(self._current_package)

    def set_mark_helper_installed(self, helper_installed: bool) -> None:
        """Update cached availability of ``/usr/libexec/dendro-mark-helper``."""
        self._mark_helper_installed = bool(helper_installed)
        if self._current_package is not None:
            self._render_install_reason_card(self._current_package)

    STAT_NAME_TRACKING_PX = 0.3
    _STAT_NAME_GUTTER_PADDING = 4

    def eventFilter(self, a0: Any, a1: QEvent | None) -> bool:
        """Re-fit the manifest and keep header margins aligned with scroll viewport."""
        super_filter: Any = super()
        if a1 is None:
            return False
        event_type = a1.type()
        if a0 is getattr(self, "_panel_scroll_viewport", None):
            if event_type in (QEvent.Type.Resize, QEvent.Type.Show):
                self._sync_header_scroll_alignment()
            return bool(super_filter.eventFilter(a0, a1))
        if a0 is getattr(self, "_panel_scroll_vbar", None):
            if event_type in (QEvent.Type.Show, QEvent.Type.Hide, QEvent.Type.Resize):
                self._sync_header_scroll_alignment()
            return bool(super_filter.eventFilter(a0, a1))
        if event_type not in (QEvent.Type.Resize, QEvent.Type.Show):
            return bool(super_filter.eventFilter(a0, a1))
        if a0 is getattr(self, "_files_card", None):
            self._snap_manifest_rows()
            self._fit_files_columns()
        elif a0 is getattr(self, "_files_viewport", None):
            self._fit_files_columns()
        return bool(super_filter.eventFilter(a0, a1))

    def changeEvent(self, a0: QEvent | None) -> None:
        """Re-measure the name gutter and tab floor when font or style changes."""
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() in (
            QEvent.Type.FontChange,
            QEvent.Type.StyleChange,
        ):
            if a0.type() == QEvent.Type.FontChange:
                apply_labelled_fonts(self)
                self._sync_close_button_size()
                if hasattr(self, "scriptlets_browser"):
                    self.scriptlets_browser.setFont(scaled_fixed_font())
                self._apply_manifest_font()
                self._snap_manifest_rows()
            self._refresh_stat_name_gutter()
            if hasattr(self, "tabs"):
                self._apply_tab_font()
            if hasattr(self, "tabs") and hasattr(self, "_panel_scroll"):
                self._sync_tab_bar_minimum_width()
                self.tabs.sync_tab_bar_geometry(relayout=True)
            if hasattr(self, "metadata_toggle_btn"):
                self._sync_metadata_toggle_ui()
            if hasattr(self, "_panel_scroll"):
                self._sync_header_scroll_alignment()
        elif a0.type() == QEvent.Type.DevicePixelRatioChange:
            self._refresh_pkg_icon()

    def set_icon_provider(self, provider: PackageIconProvider | None) -> None:
        """Attach or replace the shared async package icon provider."""
        previous = self._icon_provider
        if previous is provider:
            return
        if previous is not None and is_qobject_alive(previous):
            with contextlib.suppress(TypeError, RuntimeError):
                previous.icons_ready.disconnect(self._on_icons_ready)
        self._icon_provider = provider
        if provider is not None and is_qobject_alive(provider):
            provider.icons_ready.connect(self._on_icons_ready)
        self._refresh_pkg_icon()

    def _refresh_pkg_icon(self) -> None:
        if not hasattr(self, "pkg_icon_label"):
            return
        pkg = self._current_package
        provider = self._icon_provider
        if (
            pkg is None
            or provider is None
            or not is_qobject_alive(provider)
            or provider.is_shut_down
        ):
            self.pkg_icon_label.clear()
            self.pkg_icon_label.setVisible(False)
            return
        dpr = max(1.0, float(self.devicePixelRatioF()))
        icon = provider.package_icon(pkg, size_px=ICON_SIZE_HERO, dpr=dpr)
        apply_icon_to_label(self.pkg_icon_label, icon, ICON_SIZE_HERO)

    @pyqtSlot(object)
    def _on_icons_ready(self, ready_keys: object) -> None:
        if not is_qobject_alive(self):
            return
        pkg = self._current_package
        provider = self._icon_provider
        if (
            pkg is None
            or provider is None
            or not is_qobject_alive(provider)
            or not isinstance(ready_keys, frozenset)
        ):
            return
        dpr = max(1.0, float(self.devicePixelRatioF()))
        req = provider.package_request(
            pkg, preferred_px=max(64, round(ICON_SIZE_HERO * dpr))
        )
        if req.cache_key in ready_keys:
            self._refresh_pkg_icon()

    def _refresh_stat_name_gutter(self) -> None:
        if not hasattr(self, "_stat_name_labels"):
            return
        self._stat_name_width = self._measure_stat_name_width()
        for label in getattr(self, "_stat_names", {}).values():
            label.setFixedWidth(self._stat_name_width)

    def _measure_stat_name_width(self) -> int:
        """Width the fixed field-name gutter needs at the current font."""
        font = scaled_font(OVERLINE_PT_DELTA, weight=QFont.Weight.DemiBold)
        font.setLetterSpacing(
            QFont.SpacingType.AbsoluteSpacing, self.STAT_NAME_TRACKING_PX
        )
        metrics = QFontMetrics(font)
        painted = [
            label.text()
            for label in getattr(self, "_stat_names", {}).values()
            if label.text()
        ]
        candidates = painted or self._stat_name_labels
        widths = [metrics.horizontalAdvance(name) for name in candidates]
        for label in getattr(self, "_stat_names", {}).values():
            text = label.text()
            if not text:
                continue
            label_font = QFont(label.font())
            label_font.setLetterSpacing(
                QFont.SpacingType.AbsoluteSpacing, self.STAT_NAME_TRACKING_PX
            )
            widths.append(QFontMetrics(label_font).horizontalAdvance(text))
            widths.append(label.fontMetrics().horizontalAdvance(text))
        return max(widths, default=0) + self._STAT_NAME_GUTTER_PADDING

    def _init_ui(self) -> None:
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        outer_layout.setSpacing(0)

        self._pinned_header = QWidget(self)
        self._pinned_header.setObjectName("InspectorPinnedHeader")
        self._pinned_layout = QVBoxLayout(self._pinned_header)
        self._pinned_layout.setContentsMargins(14, 6, 14, 4)
        self._pinned_layout.setSpacing(5)

        header_layout = QHBoxLayout()
        header_layout.setSpacing(8)

        self.pkg_icon_label = QLabel()
        self.pkg_icon_label.setObjectName("InspectorPkgIcon")
        self.pkg_icon_label.setFixedSize(ICON_SIZE_HERO, ICON_SIZE_HERO)
        self.pkg_icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.pkg_icon_label.setVisible(False)

        self.pkg_name_label = QLabel(tr("Package Details"))
        self.pkg_name_label.setProperty("messageId", "Package Details")
        self.pkg_name_label.setObjectName("InspectorPkgTitle")
        self.pkg_name_label.setTextFormat(Qt.TextFormat.PlainText)
        self.pkg_name_label.setWordWrap(True)
        self.pkg_name_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        self.pkg_name_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        self.history_btn = QPushButton()
        self.history_btn.setObjectName("InspectorHistoryBtn")
        history_icon = app_icon(
            "header-history", "document-open-recent", "view-history"
        )
        if not history_icon.isNull():
            self.history_btn.setIcon(history_icon)
        else:
            self.history_btn.setText("H")
        self.history_btn.setAccessibleName(tr("History"))
        self.history_btn.setToolTip(
            tr("View DNF transaction history affecting this package")
        )
        self.history_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.history_btn.setEnabled(False)
        self.history_btn.clicked.connect(self._on_history_clicked)

        self.close_btn = QPushButton()
        self.close_btn.setObjectName("InspectorCloseBtn")
        close_icon = theme_icon("window-close", "dialog-close")
        if not close_icon.isNull():
            self.close_btn.setIcon(close_icon)
        else:
            self.close_btn.setText("x")
        self.close_btn.setAccessibleName(tr("Close package details"))
        self.close_btn.setToolTip(tr("Close panel"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.closed.emit)
        self._sync_close_button_size()

        header_layout.addWidget(
            self.pkg_icon_label, alignment=Qt.AlignmentFlag.AlignTop
        )
        header_layout.addWidget(self.pkg_name_label, stretch=1)
        header_layout.addWidget(self.history_btn, alignment=Qt.AlignmentFlag.AlignTop)
        header_layout.addWidget(self.close_btn, alignment=Qt.AlignmentFlag.AlignTop)
        self._pinned_layout.addLayout(header_layout)

        action_layout = _WrappingButtonRowLayout(h_spacing=6, v_spacing=6)

        self.queue_btn = QPushButton(tr("Queue Action"))
        self.queue_btn.setObjectName("InspectorQueueBtn")
        self.queue_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.queue_btn.clicked.connect(self._on_queue_btn_clicked)

        self.versions_btn = QPushButton(tr("Versions…"))
        self.versions_btn.setObjectName("InspectorVersionsBtn")
        self.versions_btn.setToolTip(tr("Choose a specific version and repository"))
        self.versions_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.versions_btn.clicked.connect(self._on_versions_btn_clicked)
        self.versions_btn.hide()

        self.copy_btn = QPushButton(tr("Copy"))
        self.copy_btn.setObjectName("InspectorCopyBtn")
        self.copy_btn.setIcon(QIcon.fromTheme("edit-copy"))
        self.copy_btn.setToolTip(tr("Copy package name to clipboard"))
        self.copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_btn.clicked.connect(self._copy_package_name)

        self.url_btn = QPushButton(tr("Homepage"))
        self.url_btn.setObjectName("InspectorHomepageBtn")
        self.url_btn.setIcon(theme_icon("applications-internet", "browser"))
        self.url_btn.setToolTip(tr("Open official project website"))
        self.url_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.url_btn.clicked.connect(self._open_project_url)

        action_layout.addWeightedWidget(self.queue_btn, 2)
        action_layout.addWeightedWidget(self.versions_btn, 1)
        action_layout.addWeightedWidget(self.copy_btn, 1)
        action_layout.addWeightedWidget(self.url_btn, 1)
        self._pinned_layout.addLayout(action_layout)

        outer_layout.addWidget(self._pinned_header)

        self._panel_scroll = _PanelScrollArea(self)
        self._panel_scroll.setObjectName("InspectorPanelScroll")
        self._panel_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._panel_scroll.setWidgetResizable(True)
        self._panel_scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )
        self._panel_scroll.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )
        self._panel_scroll_viewport = self._panel_scroll.viewport()
        if self._panel_scroll_viewport is not None:
            self._panel_scroll_viewport.setAutoFillBackground(False)
            install_event_filter(self._panel_scroll_viewport, self)
        self._panel_scroll_vbar = self._panel_scroll.verticalScrollBar()
        if self._panel_scroll_vbar is not None:
            install_event_filter(self._panel_scroll_vbar, self)

        self._panel_body = QWidget()
        main_layout = QVBoxLayout(self._panel_body)
        main_layout.setContentsMargins(14, 0, 14, 6)
        main_layout.setSpacing(6)

        metadata_section_layout = QVBoxLayout()
        metadata_section_layout.setContentsMargins(0, 0, 0, 0)
        metadata_section_layout.setSpacing(4)

        self.metadata_toggle_btn = _CollapsibleSectionButton(tr("Package summary"))
        self.metadata_toggle_btn.setObjectName("InspectorMetadataToggle")
        self.metadata_toggle_btn.setProperty("messageId", "Package summary")
        self.metadata_toggle_btn.setCheckable(True)
        self.metadata_toggle_btn.setChecked(self._metadata_expanded)
        self.metadata_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.metadata_toggle_btn.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed
        )
        self.metadata_toggle_btn.toggled.connect(self._on_metadata_toggled)
        metadata_section_layout.addWidget(self.metadata_toggle_btn)

        self._metadata_content = QWidget()
        self._metadata_content.setObjectName("InspectorMetadataBody")
        metadata_layout = QVBoxLayout(self._metadata_content)
        metadata_layout.setContentsMargins(0, 0, 0, 0)
        metadata_layout.setSpacing(6)
        metadata_section_layout.addWidget(self._metadata_content)
        main_layout.addLayout(metadata_section_layout)

        self.summary_label = QLabel(tr("Select a package to inspect full metadata."))
        self.summary_label.setProperty(
            "messageId", "Select a package to inspect full metadata."
        )
        self.summary_label.setObjectName("InspectorSummary")
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.summary_label.setWordWrap(True)
        metadata_layout.addWidget(self.summary_label)

        self.lbl_size = QLabel(tr("Size: -"), self)
        self.lbl_arch = QLabel(tr("Arch: -"), self)
        self.lbl_license = QLabel(tr("License: -"), self)
        self.lbl_repo = QLabel(tr("Repo: -"), self)
        self.lbl_install_type = QLabel(tr("Type: -"), self)
        self.lbl_upgrade_status = QLabel(tr("Update: None"), self)
        self.lbl_installed_on = QLabel(tr("Installed: -"), self)

        for stat_label in (
            self.lbl_size,
            self.lbl_arch,
            self.lbl_license,
            self.lbl_repo,
            self.lbl_install_type,
            self.lbl_upgrade_status,
            self.lbl_installed_on,
        ):
            stat_label.setTextFormat(Qt.TextFormat.PlainText)
            stat_label.setVisible(False)

        self._stat_values: dict[str, QLabel] = {}
        self._stat_names: dict[str, QLabel] = {}
        self._stat_chips: dict[str, QFrame] = {}
        self._stat_name_labels = (
            "Size",
            "Architecture",
            "License",
            "Repository",
            "Type",
            "Installed",
            "Status",
        )
        self._stat_name_width = self._measure_stat_name_width()

        stats_frame = build_stats_card(
            self._stat_names,
            self._stat_values,
            self._stat_chips,
            self._stat_name_width,
        )
        self._stats_card = stats_frame
        self._stat_name_width = self._measure_stat_name_width()
        for name_label in self._stat_names.values():
            name_label.setFixedWidth(self._stat_name_width)
        metadata_layout.addWidget(stats_frame)
        self._metadata_content.setVisible(self._metadata_expanded)

        self.tabs = _InspectorTabWidget()
        self.tabs.setObjectName("InspectorTabs")
        self.tabs.setAccessibleName(tr("Package inspector sections"))
        self._tab_titles: list[str] = []
        self.tabs.setUsesScrollButtons(False)
        self.tabs.setDocumentMode(True)
        tab_bar = self.tabs.tabBar()
        if tab_bar is not None:
            tab_bar.setDrawBase(False)
            tab_bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            tab_bar.setElideMode(Qt.TextElideMode.ElideRight)
            tab_bar.setExpanding(False)
        self._apply_tab_font()

        self.tab_overview = QWidget()
        self._init_overview_tab()
        self._tab_titles.append("Overview")
        self.tabs.addTab(self.tab_overview, tr("Overview"))

        self.tab_capabilities = QWidget()
        self._init_capabilities_tab()
        self._tab_titles.append("Capabilities")
        self.tabs.addTab(self.tab_capabilities, tr("Capabilities"))

        self.tab_files = QWidget()
        self._init_files_tab()
        self._tab_titles.append("Files")
        self.tabs.addTab(self.tab_files, tr("Files"))

        self.tab_reverse = QWidget()
        self._init_reverse_tab()
        self._tab_titles.append("Required By")
        self.tabs.addTab(self.tab_reverse, tr("Required By"))

        self.tab_changelog = QWidget()
        self._init_changelog_tab()
        self._tab_titles.append("Changelog")
        self.tabs.addTab(self.tab_changelog, tr("Changelog"))

        self.tab_scriptlets = QWidget()
        self._init_scriptlets_tab()
        self._tab_titles.append("Scripts")
        self.tabs.addTab(self.tab_scriptlets, tr("Scripts"))

        main_layout.addWidget(self.tabs, stretch=1)
        self.tabs.currentChanged.connect(self._on_tab_changed)

        self._panel_scroll.setWidget(self._panel_body)
        self._panel_body.setAutoFillBackground(False)
        outer_layout.addWidget(self._panel_scroll, stretch=1)
        self._sync_tab_bar_minimum_width()

        self._sync_empty_states()
        self._show_text_empty_states()

    def is_metadata_expanded(self) -> bool:
        """Return whether the upper summary and metadata section is expanded."""
        return self._metadata_expanded

    def set_metadata_expanded(self, expanded: bool) -> None:
        """Expand or collapse the upper summary and metadata section programmatically."""
        self._apply_metadata_expanded(bool(expanded), emit_signal=False)

    @pyqtSlot(bool)
    def _on_metadata_toggled(self, checked: bool) -> None:
        self._apply_metadata_expanded(bool(checked), emit_signal=True)

    def _apply_metadata_expanded(self, expanded: bool, *, emit_signal: bool) -> None:
        expanded = bool(expanded)
        changed = expanded != self._metadata_expanded
        self._metadata_expanded = expanded
        btn = getattr(self, "metadata_toggle_btn", None)
        if btn is not None and btn.isChecked() != expanded:
            with QSignalBlocker(btn):
                btn.setChecked(expanded)
        content = getattr(self, "_metadata_content", None)
        if content is not None:
            content.setVisible(expanded)
            content.updateGeometry()
        self._sync_metadata_toggle_ui()
        body = getattr(self, "_panel_body", None)
        if body is not None:
            body_layout = body.layout()
            if body_layout is not None:
                body_layout.invalidate()
                body_layout.activate()
            body.updateGeometry()
        if hasattr(self, "tabs"):
            self.tabs.updateGeometry()
        if hasattr(self, "files_model"):
            self._snap_manifest_rows()
            self._fit_files_columns()
        if hasattr(self, "desc_text"):
            self._sync_description_height()
        if hasattr(self, "_panel_scroll"):
            self._panel_scroll.updateGeometry()
        self._sync_header_scroll_alignment()
        if emit_signal and changed:
            self.metadata_expanded_changed.emit(expanded)

    def _compact_metadata_preview(self) -> str:
        """Build a concise single-line summary shown while the metadata card is collapsed."""
        pkg = self._current_package
        if pkg is None:
            return ""
        status_label = self._stat_values.get("lbl_upgrade_status")
        status_text = status_label.text().strip() if status_label is not None else ""
        parts = [
            part.strip()
            for part in (pkg.human_size or "", pkg.arch or "", status_text)
            if part and part.strip() and part.strip() != "-"
        ]
        return " · ".join(parts)

    def _sync_metadata_toggle_ui(self) -> None:
        """Sync chevron icon, font, accessible state, and compact preview."""
        btn = getattr(self, "metadata_toggle_btn", None)
        if btn is None:
            return
        apply_scaled_font(btn, DETAIL_PT_DELTA, weight=QFont.Weight.DemiBold)
        side = max(12, QFontMetrics(btn.font()).height() - 2)
        btn.setIconSize(QSize(side, side))

        pal = get_delegate_palette(self._current_theme)
        is_hc = get_resolved_theme_key(self._current_theme).endswith("_hc")
        chevron_color = pal["text_main"] if is_hc else pal["text_secondary"]
        preview_color = pal["text_secondary"] if is_hc else pal["text_dim"]
        btn.setIcon(
            _disclosure_chevron_icon(
                chevron_color, expanded=self._metadata_expanded, size=side
            )
        )
        btn.set_preview_color(preview_color)
        btn.set_compact_summary(self._compact_metadata_preview())
        btn.setAccessibleName(tr("Package summary"))
        if self._metadata_expanded:
            action_hint = tr("Collapse package summary and metadata")
        else:
            action_hint = tr("Expand package summary and metadata")
        btn.setToolTip(action_hint)
        btn.setAccessibleDescription(action_hint)

    def set_dock_compact_floor(self, enabled: bool) -> None:
        """Allow narrow split-pane tiling without shrinking readable tab bodies."""
        self._dock_compact_floor = bool(enabled)
        self._apply_tab_font()
        self._sync_tab_bar_minimum_width()

    def _body_min_width(self) -> int:
        """Minimum width needed inside ``_panel_body`` for readable tabs."""
        bar = self.tabs.tabBar()
        bar_w = bar.sizeHint().width() if bar is not None else 0
        body_layout = self._panel_body.layout()
        if body_layout is not None:
            margins = body_layout.contentsMargins()
            margin_w = margins.left() + margins.right()
        else:
            margin_w = 0
        return max(360, bar_w + margin_w + 8)

    def _scroll_vbar_extent(self) -> int:
        vbar = self._panel_scroll.verticalScrollBar()
        style = self._panel_scroll.style()
        pm_extent = (
            style.pixelMetric(
                QStyle.PixelMetric.PM_ScrollBarExtent,
                None,
                self._panel_scroll,
            )
            if style is not None
            else 0
        )
        vbar_w = (
            max(vbar.sizeHint().width(), vbar.width() if vbar.isVisible() else 0)
            if vbar is not None
            else 0
        )
        return max(0, vbar_w, pm_extent)

    def _chrome_width_overhead(self) -> int:
        margins = self.contentsMargins()
        return max(4, margins.left() + margins.right() + 4)

    def preferred_dock_width(self) -> int:
        """Minimum width the dock needs so neither axis scrolls."""
        return (
            self._body_min_width()
            + self._scroll_vbar_extent()
            + self._chrome_width_overhead()
        )

    def _reset_outer_scroll(self) -> None:
        vbar = self._panel_scroll.verticalScrollBar()
        hbar = self._panel_scroll.horizontalScrollBar()
        if vbar is not None:
            vbar.setValue(0)
        if hbar is not None:
            hbar.setValue(0)

    def _apply_tab_font(self) -> None:
        """Keep the tab bar's measurement weight synced with the panel font."""
        tab_font = QFont(self.font())
        if tab_font.pixelSize() > 0:
            tab_font.setPixelSize(max(tab_font.pixelSize(), 12))
        else:
            tab_font.setPointSizeF(max(tab_font.pointSizeF(), 9.0))
        tab_font.setWeight(QFont.Weight.DemiBold)
        bar = self.tabs.tabBar()
        if bar is not None:
            bar.setFont(tab_font)

    def _sync_header_scroll_alignment(self) -> None:
        """Align ``_pinned_header`` horizontal edges with ``_panel_scroll``'s viewport."""
        pinned_layout = getattr(self, "_pinned_layout", None)
        scroll = getattr(self, "_panel_scroll", None)
        if pinned_layout is None or scroll is None:
            return
        vp = scroll.viewport()
        scroll_w = scroll.width()
        left_inset = 0
        right_inset = 0
        if scroll_w > 0 and vp is not None and vp.width() > 0:
            vp_x = vp.mapTo(scroll, QPoint(0, 0)).x()
            left_inset = max(0, vp_x)
            right_inset = max(0, scroll_w - (vp_x + vp.width()))
        target = (14 + left_inset, 6, 14 + right_inset, 4)
        margins = pinned_layout.contentsMargins()
        current = (margins.left(), margins.top(), margins.right(), margins.bottom())
        if current != target:
            pinned_layout.setContentsMargins(*target)
            pinned_layout.activate()
            self._pinned_header.updateGeometry()

    def _sync_tab_bar_minimum_width(self) -> None:
        """Keep ``_panel_body`` wide enough for all five tab labels."""
        body_min_w = self._body_min_width()
        self._panel_body.setMinimumWidth(body_min_w)
        if self._dock_compact_floor:
            self.setMinimumWidth(240)
        else:
            self.setMinimumWidth(
                body_min_w + self._scroll_vbar_extent() + self._chrome_width_overhead()
            )
        self.tabs.sync_tab_bar_geometry(relayout=True)

    def resizeEvent(self, a0: QResizeEvent | None) -> None:
        if a0 is None:
            return
        super().resizeEvent(a0)
        if hasattr(self, "desc_text"):
            self._sync_description_height()
        if hasattr(self, "_panel_scroll"):
            self._sync_header_scroll_alignment()

    def retranslate(self) -> None:
        """Repaint the panel in the newly active language."""
        for label in (
            self.classification_title_label,
            self.rationale_title_label,
            self.versionlock_title_label,
            self.install_reason_title_label,
            self.description_title_label,
            self.files_empty_label,
            self.reverse_empty_label,
        ):
            message = label.property("messageId")
            if message:
                label.setText(tr(message))

        if self._current_package is None:
            for label in (
                self.pkg_name_label,
                self.summary_label,
                self.taxonomy_badge,
                self.provenance_label,
                self.safety_status_badge,
                self.rationale_label,
                self.versionlock_status_badge,
                self.versionlock_rules_label,
                self.install_reason_badge,
                self.install_reason_detail_label,
                self.packager_label,
            ):
                message = label.property("messageId")
                if message:
                    label.setText(tr(message))

        for label in self._stat_names.values():
            message = label.property("fieldName")
            if message:
                label.setText(tr(message))

        for heading in self._stats_card.findChildren(QLabel, "StatGroupTitle"):
            message = heading.property("fieldName")
            if message:
                heading.setText(tr(message))

        self.close_btn.setAccessibleName(tr("Close package details"))
        self.close_btn.setToolTip(tr("Close panel"))
        self.metadata_toggle_btn.setText(tr("Package summary"))
        self.versions_btn.setText(tr("Versions…"))
        self.versions_btn.setToolTip(tr("Choose a specific version and repository"))
        self._reset_copy_button()
        self.url_btn.setText(tr("Homepage"))
        self.url_btn.setToolTip(tr("Open official project website"))
        self.history_btn.setAccessibleName(tr("History"))
        self.history_btn.setToolTip(
            tr("View DNF transaction history affecting this package")
        )
        self.tabs.setAccessibleName(tr("Package inspector sections"))
        self.capabilities_search_input.setAccessibleName(tr("Filter capabilities"))
        self.capabilities_search_input.setPlaceholderText(
            tr("Filter capabilities (libssl, python3, /usr/bin/...)")
        )
        self.capabilities_tree.setAccessibleName(tr("RPM capabilities"))
        self.file_search_input.setAccessibleName(tr("Filter installed files"))
        self.file_search_input.setPlaceholderText(
            tr("Filter installed files (/bin, /etc, ...)")
        )
        self.files_table.setAccessibleName(tr("Installed package files"))
        self.reverse_list.setAccessibleName(tr("Packages requiring this package"))
        self.changelog_browser.setAccessibleName(tr("Package changelog"))
        self.scriptlets_browser.setAccessibleName(tr("RPM maintainer scripts"))
        self.btn_refresh_rev.setText(tr("Re-Scan"))
        self.btn_lock_version.setText(tr("Lock Version"))
        self.btn_exclude_version.setText(tr("Exclude Version"))
        self.btn_unlock_version.setText(tr("Remove Lock"))
        self.btn_manage_versionlocks.setText(tr("Manage Locks…"))
        self.btn_mark_user.setText(tr("Mark User"))
        self.btn_mark_dependency.setText(tr("Mark Dependency"))
        self.btn_mark_weak.setText(tr("Mark Weak"))
        self.btn_config_drift.setText(tr("Config Drift…"))
        self.btn_config_drift.setToolTip(
            tr("Scan %config files for unmerged .rpmnew and .rpmsave files")
        )
        self._apply_host_environment_verify_button()
        self.files_model.set_headers([tr(header) for header in COLUMN_HEADERS])

        self._refresh_stat_name_gutter()

        for index, title in enumerate(self._tab_titles):
            self.tabs.setTabText(index, tr(title))
        if hasattr(self, "_panel_scroll"):
            self._sync_tab_bar_minimum_width()

        if self._current_package is not None:
            self._populate_package_overview(self._current_package)
            installed_for_inspection = (
                self._current_package.state in _INSTALLED_INSPECTION_STATES
            )
            if not installed_for_inspection:
                self._apply_unavailable_inspection_state()
            else:
                if self._files_error is not None:
                    self.set_package_files_error(
                        self._current_package.name, self._files_error
                    )
                elif self._all_files:
                    self.files_status_label.setText(
                        tr("Loaded {count} installed files.").format(
                            count=format_number(len(self._all_files))
                        )
                    )
                    self._fit_files_columns()
                elif self._files_loaded:
                    self.files_status_label.setText(
                        tr("No installed files are recorded in this RPM manifest.")
                    )
                if self._last_verification is not None:
                    results, ignored_mtime = self._last_verification
                    self._render_verification_status(
                        results, ignored_mtime=ignored_mtime
                    )
                elif self._verification_error is not None:
                    self.set_package_verification_error(
                        self._current_package.name, self._verification_error
                    )
                else:
                    self.lbl_verify_status.setText(tr("Audit: Not run"))
                if self._current_reverse_deps is not None:
                    self._render_reverse_dependencies_status(self._current_reverse_deps)
                elif self._reverse_deps_error is not None:
                    self.set_reverse_dependencies_error(
                        self._current_package.name, self._reverse_deps_error
                    )
                elif self._reverse_deps_requested:
                    self.rev_status_label.setText(
                        tr("Querying reverse dependencies...")
                    )
                else:
                    self.rev_status_label.setText(
                        tr("Click 'Re-Scan' to query dependents.")
                    )
                if self._changelog_error is not None:
                    self.set_package_changelog_error(
                        self._current_package.name, self._changelog_error
                    )
                elif self._current_changelog_entries:
                    self._render_changelog()
                if self._scriptlets_error is not None:
                    self.set_package_scriptlets_error(
                        self._current_package.name, self._scriptlets_error
                    )
                elif self._current_scriptlets is not None:
                    self._render_scriptlets(self._current_scriptlets)
            if self._capabilities_error is not None:
                self.set_package_capabilities_error(
                    self._current_package.name, self._capabilities_error
                )
            elif self._current_capabilities is not None:
                self._populate_capabilities_tree(self._current_capabilities)
            elif self._capabilities_requested:
                self.capabilities_status_label.setText(
                    tr("Loading package capabilities…")
                )
            else:
                self.capabilities_status_label.setText(
                    tr("Provides, requires & weak dependencies")
                )
        else:
            self.clear()
        self._sync_metadata_toggle_ui()
        self._sync_header_scroll_alignment()

    def clear(self) -> None:
        """Resets the inspector panel to its default empty state."""
        self._query_debounce_timer.stop()
        self._reset_copy_button()
        self._current_package = None
        if hasattr(self, "pkg_icon_label"):
            self.pkg_icon_label.clear()
            self.pkg_icon_label.setVisible(False)
        self._all_files = []
        self._files_loaded = False
        self._files_requested = False
        self._capabilities_requested = False
        self._current_capabilities = None
        self._reverse_deps_requested = False
        self._changelog_requested = False
        self._scriptlets_requested = False
        self._current_changelog_entries = []
        self._current_scriptlets = None
        self._last_verification = None
        self._current_reverse_deps = None
        self._files_error = None
        self._capabilities_error = None
        self._reverse_deps_error = None
        self._changelog_error = None
        self._scriptlets_error = None
        self._verification_error = None

        self.capabilities_tree.clear()
        with QSignalBlocker(self.capabilities_search_input):
            self.capabilities_search_input.clear()
        self.capabilities_search_input.setEnabled(False)
        self.capabilities_status_label.setText(
            tr("Provides, requires & weak dependencies")
        )
        self.capabilities_status_label.setStyleSheet("")
        self.capabilities_status_label.setToolTip("")
        self.capabilities_empty_label.setText(
            tr("Select a package to inspect capabilities.")
        )

        self.pkg_name_label.setText(tr("Package Details"))
        self.summary_label.setText(tr("Select a package to inspect full metadata."))

        self.taxonomy_badge.setText(tr("Category: None"))
        self.provenance_label.setText(tr("Evidence: Unknown"))
        self.safety_status_badge.setText(tr("Removal Risk: Assessment Pending"))
        style_text(
            self.safety_status_badge,
            delta=DETAIL_PT_DELTA,
            bold=True,
            padding="2px 0px",
        )
        self.rationale_label.setText(tr("Classification rationale will appear here."))
        self.desc_text.clear()
        self.description_card.setVisible(False)
        self.install_reason_card.setVisible(False)
        self.install_reason_badge.setText(tr("Unknown"))
        self.install_reason_detail_label.setText(
            tr(
                "Select an installed package to inspect or change its DNF5 install reason."
            )
        )
        self.btn_mark_user.setEnabled(False)
        self.btn_mark_dependency.setEnabled(False)
        self.btn_mark_weak.setEnabled(False)

        self.versionlock_status_badge.setText(tr("Unlocked"))
        self.versionlock_rules_label.setText(
            tr("No active versionlock rules match this package.")
        )
        style_text(
            self.versionlock_status_badge,
            delta=DETAIL_PT_DELTA,
            bold=True,
            color=get_delegate_palette(self._current_theme)["text_dim"].name(),
            padding="2px 0px",
        )
        self.btn_lock_version.setEnabled(False)
        self.btn_lock_version.setToolTip("")
        self.btn_exclude_version.setEnabled(False)
        self.btn_exclude_version.setToolTip("")
        self.btn_unlock_version.setEnabled(False)
        self.btn_unlock_version.setToolTip("")
        self.btn_unlock_version.setVisible(False)

        self._set_stat("lbl_size", "Size", "")
        self._set_stat("lbl_arch", "Arch", "")
        self._set_stat("lbl_license", "License", "")
        self._set_stat("lbl_repo", "Repo", "")
        self._set_stat("lbl_install_type", "Type", "")
        self._set_stat("lbl_upgrade_status", "Update", "None")
        self._set_stat("lbl_installed_on", "Installed", "")
        self.packager_label.setText(tr("Packager: -"))

        self.queue_btn.setText(tr("Queue Action"))
        self.queue_btn.setToolTip("")
        self.queue_btn.setEnabled(False)
        self.versions_btn.setEnabled(False)
        self.versions_btn.hide()
        self.copy_btn.setEnabled(False)
        self.url_btn.setEnabled(False)
        self.history_btn.setEnabled(False)

        self.files_model.clear()
        self._sync_empty_states()
        self.files_status_label.setText(
            tr("Select an installed package to inspect its files.")
        )
        self.files_status_label.setStyleSheet("")
        self.files_status_label.setToolTip("")
        with QSignalBlocker(self.file_search_input):
            self.file_search_input.clear()
        self.file_search_input.setEnabled(False)
        self.btn_verify.setEnabled(False)
        self.reverse_list.clear()
        self.reverse_empty_label.setText(
            tr("Select an installed package to inspect dependents.")
        )
        self._sync_empty_states()
        self.rev_status_label.setText(
            tr("Select an installed package to inspect dependents.")
        )
        self.rev_status_label.setStyleSheet("")
        self.rev_status_label.setToolTip("")
        self.btn_refresh_rev.setEnabled(False)
        self._show_text_empty_states()
        self.lbl_verify_status.setText(tr("Audit: Not run"))
        self.lbl_verify_status.setStyleSheet("")
        self.lbl_verify_status.setToolTip("")
        self._sync_verify_reinstall_button()
        self._reset_outer_scroll()
        self._sync_metadata_toggle_ui()

    def _sync_close_button_size(self) -> None:
        side = max(26, self.fontMetrics().height() + 8)
        btn = getattr(self, "close_btn", None)
        if btn is not None:
            btn.setFixedSize(side, side)
        history_btn = getattr(self, "history_btn", None)
        if history_btn is not None:
            history_btn.setFixedSize(side, side)
            icon_side = max(14, side - 10)
            history_btn.setIconSize(QSize(icon_side, icon_side))

    def _set_stat(self, attribute: str, prefix: str, value: str) -> None:
        """Update one metadata field, keeping its attribute and cell in step."""
        display = (value or "").strip()
        label = getattr(self, attribute, None)
        if label is not None:
            label.setText(f"{prefix}: {display}" if display else f"{prefix}: -")
        cell = getattr(self, "_stat_values", {}).get(attribute)
        if cell is not None:
            is_muted = not display or display == "-"
            placeholder = "-" if is_muted else display
            cell.setText(placeholder)
            if cell.property("muted") != is_muted:
                cell.setProperty("muted", is_muted)
                style = cell.style()
                if style is not None:
                    style.unpolish(cell)
                    style.polish(cell)

    def _set_status_tone(self, tone: str) -> None:
        """Tag the update cell with a status tone so it can be styled as a pill."""
        target = getattr(self, "_stat_chips", {}).get("lbl_upgrade_status")
        if target is None or target.property("tone") == tone:
            return
        target.setProperty("tone", tone)
        style = target.style()
        if style is not None:
            style.unpolish(target)
            style.polish(target)

    def set_theme(self, theme_choice: str) -> None:
        """Updates internal theme palette and re-renders active package views."""
        self._current_theme = theme_choice
        pal = get_delegate_palette(theme_choice)
        if hasattr(self, "capabilities_tree"):
            self.capabilities_tree.set_chevron_color(pal["accent"])
        if hasattr(self, "files_model"):
            self.files_model.set_theme(theme_choice)
        pkg = self._current_package
        self._refresh_pkg_icon()
        if pkg is not None:
            self.refresh_package_status(pkg)
            if pkg.state not in _INSTALLED_INSPECTION_STATES:
                self._apply_unavailable_inspection_state()
            else:
                if self._files_error is not None:
                    self.set_package_files_error(pkg.name, self._files_error)
                if self._last_verification is not None:
                    results, ignored_mtime = self._last_verification
                    self._render_verification_status(
                        results, ignored_mtime=ignored_mtime
                    )
                elif self._verification_error is not None:
                    self.set_package_verification_error(
                        pkg.name, self._verification_error
                    )
                if self._reverse_deps_error is not None:
                    self.set_reverse_dependencies_error(
                        pkg.name, self._reverse_deps_error
                    )
                if self._changelog_error is not None:
                    self.set_package_changelog_error(pkg.name, self._changelog_error)
                elif self._current_changelog_entries:
                    self._render_changelog()
                if self._scriptlets_error is not None:
                    self.set_package_scriptlets_error(pkg.name, self._scriptlets_error)
                elif self._current_scriptlets is not None:
                    self._render_scriptlets(self._current_scriptlets)
            if self._capabilities_error is not None:
                self.set_package_capabilities_error(pkg.name, self._capabilities_error)
            elif self._current_capabilities is not None:
                self._populate_capabilities_tree(self._current_capabilities)
        else:
            self._sync_metadata_toggle_ui()
            self._show_text_empty_states()

    def refresh_package_status(self, pkg: PackageInfo) -> None:
        """Refresh dynamic status, safety, provenance, and queue controls in place."""
        self._current_package = pkg
        pal = get_delegate_palette(self._current_theme)
        safety: RemovalSafetyAssessment = (
            ProductionTaxonomyEngine.assess_removal_safety(pkg)
        )
        self.safety_status_badge.setText(safety.title)
        self.safety_status_badge.setToolTip(safety.description)

        if safety.level == RemovalRiskLevel.CRITICAL:
            badge_color = pal["badge_fg_missing"].name()
        elif safety.level == RemovalRiskLevel.HIGH:
            badge_color = pal["badge_fg_queued_in"].name()
        elif safety.level in (RemovalRiskLevel.MEDIUM, RemovalRiskLevel.REVIEW):
            badge_color = pal["badge_fg_tag"].name()
        elif safety.level == RemovalRiskLevel.SAFE:
            badge_color = pal["badge_fg_installed"].name()
        else:
            badge_color = pal["accent"].name()

        style_text(
            self.safety_status_badge,
            delta=DETAIL_PT_DELTA,
            bold=True,
            color=badge_color,
            padding="2px 0px",
        )

        if pkg.state == PackageState.INSTALLED:
            if pkg.ostree_origin == RpmOstreeOriginKind.OVERRIDE:
                install_type = tr("Base Override (OSTree)")
            elif pkg.ostree_origin == RpmOstreeOriginKind.LOCAL:
                install_type = tr("Local RPM (OSTree)")
            elif pkg.ostree_origin == RpmOstreeOriginKind.LAYERED:
                install_type = tr("Layered (OSTree)")
            elif pkg.ostree_origin == RpmOstreeOriginKind.BASE:
                install_type = tr("Base Image (OSTree)")
            elif self._host_environment.is_immutable_host:
                install_type = tr("Installed (Immutable)")
            elif pkg.install_reason == "user":
                install_type = tr("Explicit (User)")
            elif pkg.install_reason == "group":
                install_type = tr("Group Member")
            elif pkg.install_reason == "external":
                install_type = tr("External")
            elif pkg.install_reason == "weak":
                install_type = (
                    tr("Orphan (Leaf)")
                    if pkg.is_orphan
                    else tr("Weak Dependency (Auto)")
                )
            elif pkg.install_reason == "dependency":
                install_type = (
                    tr("Orphan (Leaf)") if pkg.is_orphan else tr("Dependency (Auto)")
                )
            elif pkg.is_user_installed:
                install_type = tr("Explicit (User)")
            elif pkg.is_orphan:
                install_type = tr("Orphan (Leaf)")
            else:
                install_type = tr("Dependency (Auto)")
        elif pkg.state == PackageState.AVAILABLE:
            install_type = tr("Remote Package")
        elif pkg.state == PackageState.QUEUED_INSTALL:
            install_type = tr("Queued (Install)")
        elif pkg.state == PackageState.QUEUED_REMOVE:
            install_type = tr("Queued (Remove)")
        elif pkg.state == PackageState.QUEUED_UPGRADE:
            install_type = tr("Queued (Upgrade)")
        elif pkg.state == PackageState.QUEUED_REINSTALL:
            install_type = tr("Queued (Reinstall)")
        elif pkg.state == PackageState.QUEUED_DOWNGRADE:
            install_type = tr("Queued (Downgrade)")
        elif pkg.state == PackageState.QUEUED_DISTRO_SYNC:
            install_type = tr("Queued (Distro-Sync)")
        else:
            install_type = tr("Dependency (Auto)")
        self._set_stat("lbl_install_type", "Type", install_type)

        if pkg.state == PackageState.QUEUED_INSTALL:
            self._set_stat("lbl_repo", "Repo", pkg.queued_target_repo or pkg.repository)
        elif pkg.state == PackageState.AVAILABLE:
            self._set_stat("lbl_repo", "Repo", pkg.repository)

        if pkg.state == PackageState.QUEUED_INSTALL and pkg.queued_target_version:
            self._set_stat(
                "lbl_upgrade_status", "Update", f"-> {pkg.queued_target_version}"
            )
            self._stat_values["lbl_upgrade_status"].setText(
                tr("Install → {version}").format(version=pkg.queued_target_version)
            )
            self._set_status_tone("update")
        elif pkg.state == PackageState.QUEUED_DOWNGRADE and pkg.queued_target_version:
            self._set_stat(
                "lbl_upgrade_status", "Update", f"-> {pkg.queued_target_version}"
            )
            self._stat_values["lbl_upgrade_status"].setText(
                tr("Downgrade → {version}").format(version=pkg.queued_target_version)
            )
            self._set_status_tone("update")
        elif pkg.state == PackageState.QUEUED_DISTRO_SYNC and pkg.queued_target_version:
            self._set_stat(
                "lbl_upgrade_status", "Update", f"-> {pkg.queued_target_version}"
            )
            self._stat_values["lbl_upgrade_status"].setText(
                tr("Sync → {version}").format(version=pkg.queued_target_version)
            )
            self._set_status_tone("update")
        elif pkg.has_update and pkg.available_update_version:
            self._set_stat(
                "lbl_upgrade_status", "Update", f"-> {pkg.available_update_version}"
            )
            self._stat_values["lbl_upgrade_status"].setText(
                tr("{version} available").format(version=pkg.available_update_version)
            )
            self._set_status_tone("update")
        elif self._host_environment.is_immutable_host:
            self._set_stat("lbl_upgrade_status", "Update", tr("Managed by OS Image"))
            self._set_status_tone("unknown")
        elif not self._host_environment.supports_dnf5_daemon_queries:
            self._set_stat("lbl_upgrade_status", "Update", tr("Not Checked"))
            self._set_status_tone("unknown")
        else:
            self._set_stat("lbl_upgrade_status", "Update", tr("Up to Date"))
            self._set_status_tone("current")

        prev_queue_state = self.queue_btn.property("queueState")
        if not self._host_environment.supports_dnf5_daemon_mutations:
            _title, reason = self._host_environment.dnf5_daemon_unavailable(
                tr("modify packages")
            )
            self.queue_btn.setText(tr("Read-Only Mode"))
            self.queue_btn.setProperty("queueState", "installed")
            self.queue_btn.setToolTip(reason)
            self.queue_btn.setEnabled(False)
        else:
            self.queue_btn.setToolTip("")
            if (
                pkg.has_update
                and pkg.available_update_version
                and pkg.state == PackageState.INSTALLED
            ):
                self.queue_btn.setText(
                    tr("Queue Upgrade (→ {version})").format(
                        version=pkg.available_update_version
                    )
                )
                self.queue_btn.setProperty("queueState", "available")
            elif pkg.state == PackageState.QUEUED_UPGRADE:
                self.queue_btn.setText(tr("Cancel Upgrade"))
                self.queue_btn.setProperty("queueState", "queued_remove")
            elif pkg.state == PackageState.QUEUED_REINSTALL:
                self.queue_btn.setText(tr("Cancel Reinstall"))
                self.queue_btn.setProperty("queueState", "queued_reinstall")
            elif pkg.state == PackageState.QUEUED_DOWNGRADE:
                self.queue_btn.setText(tr("Cancel Downgrade"))
                self.queue_btn.setProperty("queueState", "queued_downgrade")
            elif pkg.state == PackageState.QUEUED_DISTRO_SYNC:
                self.queue_btn.setText(tr("Cancel Sync"))
                self.queue_btn.setProperty("queueState", "queued_sync")
            elif pkg.state == PackageState.INSTALLED:
                self.queue_btn.setText(tr("Queue Removal"))
                self.queue_btn.setProperty("queueState", "installed")
            elif pkg.state == PackageState.QUEUED_REMOVE:
                self.queue_btn.setText(tr("Cancel Removal"))
                self.queue_btn.setProperty("queueState", "queued_remove")
            elif pkg.state == PackageState.AVAILABLE:
                self.queue_btn.setText(tr("Queue Install"))
                self.queue_btn.setProperty("queueState", "available")
            elif pkg.state == PackageState.QUEUED_INSTALL:
                self.queue_btn.setText(tr("Cancel Install"))
                self.queue_btn.setProperty("queueState", "queued_install")
            self.queue_btn.setEnabled(True)

        if self.queue_btn.property("queueState") != prev_queue_state:
            queue_style = self.queue_btn.style()
            if queue_style is not None:
                queue_style.unpolish(self.queue_btn)
                queue_style.polish(self.queue_btn)
        show_versions_btn = (
            pkg.state in (PackageState.AVAILABLE, PackageState.QUEUED_INSTALL)
            and self._host_environment.supports_dnf5_daemon_mutations
            and self._host_environment.supports_dnf5_daemon_queries
        )
        self.versions_btn.setVisible(show_versions_btn)
        self.versions_btn.setEnabled(show_versions_btn)
        self._sync_verify_reinstall_button()
        self._render_versionlock_card(pkg)
        self._render_install_reason_card(pkg)
        self._sync_metadata_toggle_ui()

    def _render_install_reason_card(self, pkg: PackageInfo) -> None:
        pal = get_delegate_palette(self._current_theme)
        is_installed = pkg.state in _INSTALLED_INSPECTION_STATES
        self.install_reason_card.setVisible(is_installed)
        if not is_installed:
            return

        reason = pkg.install_reason or (
            "user" if pkg.is_user_installed else "dependency"
        )
        if self._host_environment.is_immutable_host:
            badge_text = tr("Managed by OS Image")
            badge_color = pal["text_dim"].name()
            detail_text = tr(
                "Install reasons are managed by your OSTree/bootc image deployment."
            )
        elif reason == "user":
            badge_text = tr("User-Installed")
            badge_color = pal["badge_fg_installed"].name()
            detail_text = tr(
                "Explicitly requested by user — kept when running 'dnf autoremove'."
            )
        elif reason == "group":
            badge_text = tr("Group")
            badge_color = pal["accent"].name()
            detail_text = tr(
                "Installed as part of a DNF software group — kept while the group is installed."
            )
        elif reason == "external":
            badge_text = tr("External")
            badge_color = pal["text_dim"].name()
            detail_text = tr(
                "Installed outside DNF (for example via local rpm) — kept by autoremove."
            )
        elif reason == "weak":
            badge_text = tr("Weak Dependency")
            badge_color = pal["badge_fg_tag"].name()
            detail_text = tr(
                "Installed automatically as a weak dependency (Recommends/Supplements)."
            )
        else:
            badge_text = tr("Dependency")
            badge_color = pal["badge_fg_queued_in"].name()
            detail_text = tr(
                "Installed automatically as a dependency — eligible for 'dnf autoremove' if unused."
            )

        self.install_reason_badge.setText(badge_text)
        self.install_reason_detail_label.setText(detail_text)
        style_text(
            self.install_reason_badge,
            delta=DETAIL_PT_DELTA,
            bold=True,
            color=badge_color,
            padding="2px 0px",
        )

        can_mutate = (
            self._host_environment.supports_mark_helper and self._mark_helper_installed
        )
        if not self._host_environment.supports_mark_helper:
            _title, tip = self._host_environment.mark_helper_unavailable()
        elif not self._mark_helper_installed:
            tip = tr(
                "Changing DNF5 install reasons requires Dendro's RPM-installed Polkit helper (/usr/libexec/dendro-mark-helper)."
            )
        else:
            tip = ""

        self.btn_mark_user.setEnabled(can_mutate and reason != "user")
        self.btn_mark_dependency.setEnabled(can_mutate and reason != "dependency")
        self.btn_mark_weak.setEnabled(can_mutate and reason != "weak")
        self.btn_mark_user.setToolTip(tip)
        self.btn_mark_dependency.setToolTip(tip)
        self.btn_mark_weak.setToolTip(tip)

    def _render_versionlock_card(self, pkg: PackageInfo) -> None:
        pal = get_delegate_palette(self._current_theme)
        snap = self._versionlock_snapshot
        matching = snap.matching_rules(pkg.name) if snap is not None else []
        is_locked = pkg.is_versionlocked or bool(matching)

        if snap is not None and snap.unreadable:
            self.versionlock_status_badge.setText(tr("[UNREADABLE]"))
            badge_color = pal["badge_fg_missing"].name()
            self.versionlock_rules_label.setText(
                snap.unreadable_reason
                or tr("Could not read '/etc/dnf/versionlock.toml'.")
            )
        elif snap is not None and snap.parse_error:
            self.versionlock_status_badge.setText(tr("Parse Error"))
            badge_color = pal["badge_fg_missing"].name()
            self.versionlock_rules_label.setText(snap.parse_error)
        elif matching:
            self.versionlock_status_badge.setText(tr("Versionlocked"))
            badge_color = pal["badge_fg_queued_in"].name()
            lines = []
            for rule in matching:
                kind_lbl = (
                    tr("Exclude")
                    if rule.rule_kind == "exclude"
                    else (tr("Lock") if rule.rule_kind == "lock" else tr("Rule"))
                )
                line = f"• [{kind_lbl}] {rule.name}: {rule.summary_text()}"
                if rule.comment:
                    line += f" — {rule.comment}"
                if not rule.is_valid:
                    line += f" ({'; '.join(rule.errors)})"
                lines.append(line)
            self.versionlock_rules_label.setText("\n".join(lines))
        elif pkg.is_versionlocked and pkg.versionlock_summary:
            self.versionlock_status_badge.setText(tr("Versionlocked"))
            badge_color = pal["badge_fg_queued_in"].name()
            self.versionlock_rules_label.setText(pkg.versionlock_summary)
        else:
            self.versionlock_status_badge.setText(tr("Unlocked"))
            badge_color = pal["text_dim"].name()
            self.versionlock_rules_label.setText(
                tr("No active versionlock rules match this package.")
            )

        style_text(
            self.versionlock_status_badge,
            delta=DETAIL_PT_DELTA,
            bold=True,
            color=badge_color,
            padding="2px 0px",
        )

        can_mutate = (
            self._host_environment.supports_versionlock_helper
            and self._versionlock_helper_installed
        )
        has_version = bool((pkg.version or "").strip())
        self.btn_lock_version.setEnabled(can_mutate and has_version)
        self.btn_exclude_version.setEnabled(can_mutate and has_version)
        self.btn_unlock_version.setEnabled(can_mutate and is_locked)
        self.btn_unlock_version.setVisible(is_locked)
        if not self._host_environment.supports_versionlock_helper:
            _title, tip = self._host_environment.versionlock_helper_unavailable()
        elif not self._versionlock_helper_installed:
            tip = tr(
                "Editing '/etc/dnf/versionlock.toml' requires Dendro's RPM-installed Polkit helper (/usr/libexec/dendro-versionlock-helper)."
            )
        else:
            tip = ""
        self.btn_lock_version.setToolTip(tip)
        self.btn_exclude_version.setToolTip(tip)
        self.btn_unlock_version.setToolTip(tip)
        self.btn_manage_versionlocks.setEnabled(
            self._host_environment.supports_local_rpm_inspection
        )

    def _populate_package_overview(self, pkg: PackageInfo) -> None:
        """Render package identity, classification, metadata card, and action state."""
        self._current_package = pkg
        self._refresh_pkg_icon()
        self.pkg_name_label.setText(f"{pkg.name} {pkg.version}")
        self.summary_label.setText(pkg.summary or tr("No summary provided."))

        pillar_title = pillar_label(pkg.parent_pillar)
        sub_title = category_label(
            pkg.sub_category, category_label(pkg.primary_category)
        )
        hierarchy_path = f"{pillar_title} -> {sub_title}"
        if pkg.secondary_tags:
            hierarchy_path += f" [{', '.join(pkg.secondary_tags)}]"
        self.taxonomy_badge.setText(hierarchy_path)
        self.provenance_label.setText(
            tr("Evidence: {evidence} · Input: {scope}").format(
                evidence=classification_evidence_label(pkg.classification_evidence),
                scope=taxonomy_input_scope_label(pkg.classification_input_scope),
            )
        )

        if pkg.classification_rationale:
            lines = [
                f"- {classification_rationale_text(reason)}"
                for reason in pkg.classification_rationale
            ]
            if pkg.classification_leaf_rationale:
                lines.append(
                    tr("Functional leaf: {reason}").format(
                        reason=classification_rationale_text(
                            pkg.classification_leaf_rationale
                        )
                    )
                )
            if pkg.functional_categories:
                lines.append(
                    tr("XDG categories (metadata sources): {categories}").format(
                        categories=", ".join(
                            f"{category} ({', '.join(sources)})"
                            for category, sources in pkg.functional_categories.items()
                        )
                    )
                )
            if len(pkg.classification_role_candidates) > 1:
                lines.append(
                    tr(
                        "Other evaluated role candidates (not an exhaustive rule audit): {candidates}"
                    ).format(
                        candidates="; ".join(
                            f"{c['primary_category']} [{c['evidence']}]: {c['rationale']}"
                            for c in pkg.classification_role_candidates[1:]
                        )
                    )
                )
            self.rationale_label.setText("\n".join(lines))
        else:
            self.rationale_label.setText(
                tr("Classified via FHS structural manifest and FreeDesktop standards.")
            )

        raw_desc = (
            (pkg.description or pkg.summary or tr("No detailed description available."))
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .strip()
        )
        reflowed_paragraphs = []
        for paragraph in raw_desc.split("\n\n"):
            lines = [line.strip() for line in paragraph.splitlines() if line.strip()]
            if lines and any(
                lines[0].startswith(bullet) for bullet in ("-", "*", "•", "1.", "2.")
            ):
                reflowed_paragraphs.append("\n".join(lines))
            else:
                reflowed_paragraphs.append(" ".join(lines))
        description = "\n\n".join(reflowed_paragraphs)
        self.desc_text.setPlainText(description)
        self.description_card.setVisible(bool(description.strip()))

        self._set_stat("lbl_size", "Size", pkg.human_size)
        self._set_stat("lbl_arch", "Arch", pkg.arch)
        self._set_stat("lbl_license", "License", pkg.license or tr("Unknown"))
        self._set_stat("lbl_repo", "Repo", pkg.repository)

        self.packager_label.setText(
            tr("Packager: {packager}").format(
                packager=pkg.packager or pkg.vendor or tr("Unknown")
            )
            + "\n"
            + tr("Built: {built}").format(built=pkg.build_time or tr("Unknown"))
        )

        install_time = (pkg.install_time or "").strip()
        self._set_stat("lbl_installed_on", "Installed", install_time)

        self.copy_btn.setEnabled(True)
        self.url_btn.setEnabled(bool(pkg.url))
        self.history_btn.setEnabled(True)
        self.refresh_package_status(pkg)

    def _apply_unavailable_inspection_state(self) -> None:
        pal = get_delegate_palette(self._current_theme)
        self.files_status_label.setText(
            tr("File manifest: Available after this package is installed.")
        )
        self.files_status_label.setStyleSheet("")
        self.file_search_input.setEnabled(False)
        self.btn_verify.setEnabled(False)
        self.lbl_verify_status.setText(
            tr("Audit: Available after this package is installed.")
        )
        self.lbl_verify_status.setStyleSheet("")
        self._sync_verify_reinstall_button()
        self.rev_status_label.setText(
            tr("Reverse dependencies: Available after this package is installed.")
        )
        self.btn_refresh_rev.setEnabled(False)
        self.changelog_browser.setHtml(
            self._placeholder_document(
                tr(
                    "Changelog inspection is available after this package is installed."
                ),
                pal["text_dim"],
            )
        )
        self.scriptlets_browser.setHtml(
            self._placeholder_document(
                tr(
                    "Scriptlet inspection is available after this package is installed."
                ),
                pal["text_dim"],
            )
        )

    def set_package_info(self, pkg: PackageInfo) -> None:
        """Populates the panel with metadata and native system safety verification."""
        self._query_debounce_timer.stop()
        self._last_verification = None
        self._reset_copy_button()
        self._reset_outer_scroll()
        self._populate_package_overview(pkg)
        pal = get_delegate_palette(self._current_theme)

        installed_for_inspection = pkg.state in _INSTALLED_INSPECTION_STATES
        self._all_files = []
        self._files_loaded = False
        self._files_requested = False
        self._capabilities_requested = False
        self._current_capabilities = None
        self._reverse_deps_requested = False
        self._changelog_requested = False
        self._scriptlets_requested = False
        self.files_model.clear()
        with QSignalBlocker(self.file_search_input):
            self.file_search_input.clear()
        self.files_status_label.setToolTip("")
        self.capabilities_tree.clear()
        with QSignalBlocker(self.capabilities_search_input):
            self.capabilities_search_input.clear()
        self.capabilities_search_input.setEnabled(False)
        self.capabilities_status_label.setStyleSheet("")
        self.capabilities_status_label.setToolTip("")
        self.capabilities_empty_label.setText(tr("Loading package capabilities…"))
        self.reverse_list.clear()
        self.reverse_empty_label.setText(tr("No reverse dependencies reported yet."))
        self.rev_status_label.setStyleSheet("")
        self.rev_status_label.setToolTip("")
        self.lbl_verify_status.setToolTip("")
        self._current_changelog_entries = []
        self._current_scriptlets = None
        self._current_reverse_deps = None
        self._files_error = None
        self._capabilities_error = None
        self._reverse_deps_error = None
        self._changelog_error = None
        self._scriptlets_error = None
        self._verification_error = None

        cached_caps = PackageCapabilities(
            provides=tuple(pkg.provides),
            requires=tuple(pkg.requires),
            requires_pre=tuple(pkg.requires_pre),
            recommends=tuple(pkg.recommends),
            suggests=tuple(pkg.suggests),
            supplements=tuple(pkg.supplements),
            enhances=tuple(pkg.enhances),
            conflicts=tuple(pkg.conflicts),
            obsoletes=tuple(pkg.obsoletes),
        )
        if not cached_caps.is_empty:
            self._current_capabilities = cached_caps
            self._populate_capabilities_tree(cached_caps)
        else:
            self.capabilities_status_label.setText(
                tr("Provides, requires & weak dependencies")
            )
            self._sync_empty_states()

        if not installed_for_inspection:
            self._apply_unavailable_inspection_state()
            if self.tabs.currentWidget() is self.tab_capabilities:
                self._query_debounce_timer.start()
            return

        if cached_caps.is_empty:
            self.capabilities_status_label.setText(tr("Loading package capabilities…"))

        self.files_status_label.setText(tr("Loading installed file manifest…"))
        self.files_status_label.setStyleSheet("")
        self.file_search_input.setEnabled(True)
        self.btn_verify.setEnabled(True)
        self.lbl_verify_status.setText(tr("Audit: Not run"))
        self.lbl_verify_status.setStyleSheet("")
        self._sync_verify_reinstall_button()
        self.rev_status_label.setText(tr("Click 'Re-Scan' to query dependents."))
        self.btn_refresh_rev.setEnabled(True)

        self.changelog_browser.setHtml(
            self._placeholder_document(
                tr("Extracting changelog from RPM header..."), pal["text_dim"]
            )
        )

        self.scriptlets_browser.setHtml(
            self._placeholder_document(
                tr("Loading maintainer install scriptlets..."), pal["text_dim"]
            )
        )
        self._query_debounce_timer.start()

    def _on_tab_changed(self, _index: int) -> None:
        """Lazy-load the newly selected inspector tab without waiting on debounce."""
        self._query_debounce_timer.stop()
        self._dispatch_active_tab_query()

    def _dispatch_active_tab_query(self) -> None:
        """Emit only the RPM/DB worker needed by the currently visible tab."""
        pkg = self._current_package
        if pkg is None:
            return

        current_tab = self.tabs.currentWidget()
        if current_tab is self.tab_capabilities and not self._capabilities_requested:
            has_extended = any(
                (
                    pkg.requires_pre,
                    pkg.recommends,
                    pkg.suggests,
                    pkg.supplements,
                    pkg.enhances,
                    pkg.conflicts,
                    pkg.obsoletes,
                )
            )
            if pkg.state in _INSTALLED_INSPECTION_STATES or (
                not has_extended and (not pkg.provides and not pkg.requires)
            ):
                self._capabilities_requested = True
                if self.capabilities_tree.topLevelItemCount() == 0:
                    self.capabilities_status_label.setText(
                        tr("Loading package capabilities…")
                    )
                    self.capabilities_status_label.setStyleSheet("")
                self.capabilities_requested.emit(pkg)
            return

        if pkg.state not in _INSTALLED_INSPECTION_STATES:
            return

        if current_tab is self.tab_files and not self._files_requested:
            self._files_requested = True
            self.files_status_label.setText(tr("Loading installed file manifest…"))
            self.files_status_label.setStyleSheet("")
            self.file_inspection_requested.emit(pkg.name)
        elif current_tab is self.tab_reverse and not self._reverse_deps_requested:
            self._request_reverse_deps()
        elif current_tab is self.tab_changelog and not self._changelog_requested:
            self._changelog_requested = True
            self.changelog_requested.emit(pkg.name)
        elif current_tab is self.tab_scriptlets and not self._scriptlets_requested:
            self._scriptlets_requested = True
            self.scriptlets_requested.emit(pkg.name)

    def _on_queue_btn_clicked(self) -> None:
        if self._current_package and self.queue_btn.isEnabled():
            self.package_action_requested.emit(self._current_package)

    def _on_versions_btn_clicked(self) -> None:
        if self._current_package and self.versions_btn.isEnabled():
            self.install_version_requested.emit(self._current_package)

    def _reset_copy_button(self) -> None:
        self._copy_feedback_timer.stop()
        self.copy_btn.setText(tr("Copy"))
        self.copy_btn.setIcon(QIcon.fromTheme("edit-copy"))
        self.copy_btn.setToolTip(tr("Copy package name to clipboard"))
        if self.copy_btn.property("copied"):
            self.copy_btn.setProperty("copied", False)
            style = self.copy_btn.style()
            if style is not None:
                style.unpolish(self.copy_btn)
                style.polish(self.copy_btn)

    def _copy_package_name(self) -> None:
        if not self._current_package:
            return
        clipboard = QGuiApplication.clipboard()
        if clipboard is None:
            return
        pkg_name = self._current_package.name
        clipboard.setText(pkg_name)
        self.copy_btn.setText(tr("Copied"))
        ok_icon = theme_icon("emblem-ok-symbolic", "dialog-ok-apply")
        if not ok_icon.isNull():
            self.copy_btn.setIcon(ok_icon)
        self.copy_btn.setToolTip(
            tr("Copied '{text}' to clipboard.").format(text=pkg_name)
        )
        self.copy_btn.setProperty("copied", True)
        style = self.copy_btn.style()
        if style is not None:
            style.unpolish(self.copy_btn)
            style.polish(self.copy_btn)
        self._copy_feedback_timer.start()
        self.text_copied.emit(pkg_name)

    def _open_project_url(self) -> None:
        if self._current_package and self._current_package.url:
            open_external_web_url(
                self,
                self._current_package.url,
                link_label=tr("package homepage"),
            )

    def _on_history_clicked(self) -> None:
        if self._current_package and self._current_package.name:
            self.history_requested.emit(self._current_package.name)

    @pyqtSlot(QUrl)
    def _open_changelog_url(self, url: QUrl) -> None:
        """Open an auto-linked CVE or Bugzilla page with visible failure feedback."""
        open_external_web_url(self, url, link_label=tr("changelog link"))

    def _on_verify_clicked(self) -> None:
        if self._current_package and self.btn_verify.isEnabled():
            self._verification_error = None
            self.lbl_verify_status.setText(tr("Auditing checksums & permissions..."))
            self.lbl_verify_status.setStyleSheet("")
            self.lbl_verify_status.setToolTip("")
            self.file_verification_requested.emit(self._current_package.name)


__all__ = (
    "CHANGELOG_BUGZILLA_PATTERN",
    "CHANGELOG_CVE_PATTERN",
    "COLUMN_HEADERS",
    "ManifestHeaderView",
    "PackageInspectorPanel",
    "_disclosure_chevron_icon",
    "open_external_web_url",
)
