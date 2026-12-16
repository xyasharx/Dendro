# dendro/ui/groups_dialog.py
"""Browsable Fedora Comps groups and software collections dialog."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final

from PyQt6.QtCore import QEvent, QObject, QSignalBlocker, Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QKeyEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.backend import PackageInfo, PackageState, format_byte_size
from dendro.core.dnf5daemon_types import DnfCompsGroup, DnfCompsPackage
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.settings import get_app_settings
from dendro.ui.design_tokens import DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import app_icon, theme_icon
from dendro.ui.styles import get_delegate_palette
from dendro.ui.table_rows import WholeRowFitter
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.window_placement import fit_size_to_available_geometry

COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Package",
    "Tier",
    "Status",
    "Summary",
)


def _current_theme_choice() -> str:
    raw = _read_theme_setting(get_app_settings())
    return raw.strip() if isinstance(raw, str) and raw.strip() else "auto"


def _coerce_non_negative_int(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, str):
        try:
            return max(0, int(value.strip()))
        except ValueError:
            return 0
    return 0


def _set_dynamic_property(widget: QWidget, name: str, value: str) -> None:
    if widget.property(name) == value:
        return
    widget.setProperty(name, value)
    if (style := widget.style()) is not None:
        style.unpolish(widget)
        style.polish(widget)


_INSTALLED_GROUP_STATES: Final[frozenset[PackageState]] = frozenset(
    {
        PackageState.INSTALLED,
        PackageState.QUEUED_UPGRADE,
        PackageState.QUEUED_REINSTALL,
        PackageState.QUEUED_DOWNGRADE,
        PackageState.QUEUED_DISTRO_SYNC,
    }
)

_TIER_ORDER: Final[dict[str, int]] = {
    "mandatory": 0,
    "default": 1,
    "optional": 2,
    "conditional": 3,
}


def _tier_label(tier: str) -> str:
    return {
        "mandatory": tr("Mandatory"),
        "default": tr("Default"),
        "optional": tr("Optional"),
        "conditional": tr("Conditional"),
    }.get(tier, tr("Default"))


def _state_label(state: PackageState | None) -> str:
    if state is None or state == PackageState.AVAILABLE:
        return tr("Available")
    if state == PackageState.INSTALLED:
        return tr("Installed")
    if state == PackageState.QUEUED_INSTALL:
        return tr("To Install")
    if state == PackageState.QUEUED_REMOVE:
        return tr("To Remove")
    if state == PackageState.QUEUED_UPGRADE:
        return tr("To Upgrade")
    if state == PackageState.QUEUED_REINSTALL:
        return tr("To Reinstall")
    if state == PackageState.QUEUED_DOWNGRADE:
        return tr("To Downgrade")
    if state == PackageState.QUEUED_DISTRO_SYNC:
        return tr("To Sync")
    if state == PackageState.MISSING:
        return tr("Missing Dep")
    return tr("Available")


class CompsGroupsDialog(QDialog):
    """Browse Fedora Comps groups and stage checked packages into Dendro's queue."""

    refresh_requested = pyqtSignal()
    group_selected = pyqtSignal(object)
    stage_install_requested = pyqtSignal(object, tuple)
    stage_remove_requested = pyqtSignal(object, tuple)

    def __init__(
        self,
        *,
        package_index: Mapping[str, PackageInfo] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Fedora Comps Groups & Collections"))
        fit_size_to_available_geometry(self, 1040, 680)
        self.setMinimumSize(min(820, self.width()), min(540, self.height()))

        self._groups: tuple[DnfCompsGroup, ...] = ()
        self._filtered_groups: list[DnfCompsGroup] = []
        self._package_index: dict[str, PackageInfo] = dict(package_index or {})
        self._enriched_metadata: dict[str, dict[str, dict[str, Any]]] = {}
        self._group_check_states: dict[str, dict[str, bool]] = {}
        self._active_group: DnfCompsGroup | None = None
        self._loading = False
        self._mutations_supported = True
        self._mutations_reason = ""
        self._notice_tone = "info"
        self._notice_text = ""

        self._init_ui()
        apply_labelled_fonts(self)
        self._sync_scaled_chrome()
        self.set_loading(True)

    # -------------------------------------------------------------------------
    # UI Construction
    # -------------------------------------------------------------------------
    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        # Top Title + Refresh Row
        header_row = QHBoxLayout()
        header_row.setSpacing(SPACE_SM)
        title_col = QVBoxLayout()
        title_col.setSpacing(2)

        self.title_label = QLabel(tr("Fedora Comps Groups & Collections"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        title_col.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            tr(
                "Browse software stacks via DNF5 Comps metadata and stage "
                "mandatory, default, or optional packages into your transaction queue."
            )
        )
        self.subtitle_label.setObjectName("SubtleHelpLabel")
        self.subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subtitle_label.setWordWrap(True)
        title_col.addWidget(self.subtitle_label)
        header_row.addLayout(title_col, stretch=1)

        self.refresh_btn = QPushButton(tr("Refresh"))
        self.refresh_btn.setIcon(app_icon("header-refresh", "view-refresh"))
        self.refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_btn.clicked.connect(self._on_refresh_clicked)
        header_row.addWidget(self.refresh_btn, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header_row)

        # Inline Notice Card (loading, read-only, fallback, or error details)
        self.notice_card = QFrame()
        self.notice_card.setObjectName("CompsGroupsNoticeCard")
        self.notice_card.setProperty("noticeTone", "info")
        notice_layout = QHBoxLayout(self.notice_card)
        notice_layout.setContentsMargins(12, 8, 12, 8)
        notice_layout.setSpacing(8)
        self.notice_label = QLabel()
        self.notice_label.setObjectName("CompsGroupsNoticeText")
        self.notice_label.setTextFormat(Qt.TextFormat.PlainText)
        self.notice_label.setWordWrap(True)
        notice_layout.addWidget(self.notice_label, stretch=1)
        self.notice_card.hide()
        layout.addWidget(self.notice_card)

        # Filter Toolbar
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self.search_input = QLineEdit()
        self.search_input.setObjectName("SearchBar")
        self.search_input.setAccessibleName(tr("Filter Comps groups"))
        self.search_input.setPlaceholderText(
            tr("Filter groups by name, ID, description, or package…")
        )
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._apply_group_filters)
        filter_row.addWidget(self.search_input, stretch=1)

        self.scope_combo = QComboBox()
        self.scope_combo.setAccessibleName(tr("Group installation scope"))
        self.scope_combo.addItem(tr("All Groups"), "all")
        self.scope_combo.addItem(tr("Installed"), "installed")
        self.scope_combo.addItem(tr("Available"), "available")
        self.scope_combo.currentIndexChanged.connect(self._apply_group_filters)
        filter_row.addWidget(self.scope_combo)

        self.show_hidden_checkbox = QCheckBox(tr("Show hidden groups"))
        self.show_hidden_checkbox.setToolTip(
            tr("Include internal or non-uservisible Fedora Comps groups")
        )
        self.show_hidden_checkbox.toggled.connect(self._apply_group_filters)
        filter_row.addWidget(self.show_hidden_checkbox)

        self.group_count_label = QLabel()
        self.group_count_label.setObjectName("SubtleHelpLabel")
        self.group_count_label.setTextFormat(Qt.TextFormat.PlainText)
        filter_row.addWidget(self.group_count_label)
        layout.addLayout(filter_row)

        # Master-Detail Splitter
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setChildrenCollapsible(False)
        layout.addWidget(self.splitter, stretch=1)

        # Left Pane: Group List
        left_pane = QWidget()
        left_layout = QVBoxLayout(left_pane)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(6)

        self.group_list = QListWidget()
        self.group_list.setAccessibleName(tr("Fedora Comps groups"))
        self.group_list.currentItemChanged.connect(self._on_group_list_selection)
        left_layout.addWidget(self.group_list, stretch=1)
        self.splitter.addWidget(left_pane)

        # Right Pane: Selected Group Card + Package Table
        right_pane = QWidget()
        right_layout = QVBoxLayout(right_pane)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(10)

        self.detail_card = QFrame()
        self.detail_card.setObjectName("CompsGroupDetailCard")
        detail_layout = QVBoxLayout(self.detail_card)
        detail_layout.setContentsMargins(14, 12, 14, 12)
        detail_layout.setSpacing(6)

        badge_row = QHBoxLayout()
        badge_row.setSpacing(8)
        self.group_title_label = QLabel(tr("Select a group"))
        self.group_title_label.setObjectName("CompsGroupTitle")
        self.group_title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.group_title_label.setWordWrap(True)
        badge_row.addWidget(self.group_title_label, stretch=1)

        self.group_id_badge = QLabel()
        self.group_id_badge.setObjectName("CompsGroupIdBadge")
        self.group_id_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.group_id_badge.hide()
        badge_row.addWidget(self.group_id_badge)

        self.group_status_badge = QLabel()
        self.group_status_badge.setObjectName("CompsGroupStatusBadge")
        self.group_status_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.group_status_badge.setProperty("statusTone", "available")
        self.group_status_badge.hide()
        badge_row.addWidget(self.group_status_badge)

        self.group_hidden_badge = QLabel()
        self.group_hidden_badge.setObjectName("CompsGroupStatusBadge")
        self.group_hidden_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.group_hidden_badge.setProperty("statusTone", "hidden")
        self.group_hidden_badge.hide()
        badge_row.addWidget(self.group_hidden_badge)
        detail_layout.addLayout(badge_row)

        self.group_meta_label = QLabel()
        self.group_meta_label.setObjectName("CompsGroupMetaLabel")
        self.group_meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self.group_meta_label.setWordWrap(True)
        self.group_meta_label.hide()
        detail_layout.addWidget(self.group_meta_label)

        self.group_description_label = QLabel(
            tr("Select a Fedora Comps group on the left to inspect its packages.")
        )
        self.group_description_label.setObjectName("SubtleHelpLabel")
        self.group_description_label.setTextFormat(Qt.TextFormat.PlainText)
        self.group_description_label.setWordWrap(True)
        detail_layout.addWidget(self.group_description_label)
        right_layout.addWidget(self.detail_card)

        # Tier Filter + Quick Selection Toolbar
        tier_row = QHBoxLayout()
        tier_row.setSpacing(6)

        self.tier_combo = QComboBox()
        self.tier_combo.setAccessibleName(tr("Filter group packages by tier"))
        self.tier_combo.addItem(tr("All Tiers"), "all")
        self.tier_combo.addItem(tr("Mandatory"), "mandatory")
        self.tier_combo.addItem(tr("Default"), "default")
        self.tier_combo.addItem(tr("Optional"), "optional")
        self.tier_combo.addItem(tr("Conditional"), "conditional")
        self.tier_combo.currentIndexChanged.connect(self._populate_packages_table)
        tier_row.addWidget(self.tier_combo)

        tier_row.addStretch(1)

        self.btn_select_recommended = QPushButton(tr("Mandatory & Default"))
        self.btn_select_recommended.setToolTip(
            tr("Check uninstalled mandatory and default packages in this group")
        )
        self.btn_select_recommended.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_select_recommended.clicked.connect(self._select_mandatory_and_default)
        tier_row.addWidget(self.btn_select_recommended)

        self.btn_select_optional = QPushButton(tr("Include Optional"))
        self.btn_select_optional.setToolTip(
            tr("Also check uninstalled optional packages in this group")
        )
        self.btn_select_optional.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_select_optional.clicked.connect(self._select_with_optional)
        tier_row.addWidget(self.btn_select_optional)

        self.btn_select_installed = QPushButton(tr("Select Installed"))
        self.btn_select_installed.setToolTip(
            tr("Check currently installed packages in this group for removal")
        )
        self.btn_select_installed.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_select_installed.clicked.connect(self._select_installed_only)
        tier_row.addWidget(self.btn_select_installed)

        self.btn_clear_selection = QPushButton(tr("Clear"))
        self.btn_clear_selection.setToolTip(tr("Uncheck all packages in this group"))
        self.btn_clear_selection.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_selection.clicked.connect(self._clear_group_selection)
        tier_row.addWidget(self.btn_clear_selection)

        right_layout.addLayout(tier_row)

        # Group Members Table
        self.packages_table = QTableWidget(0, len(COLUMN_HEADERS))
        self.packages_table.setObjectName("CompsPackagesTable")
        self.packages_table.setAccessibleName(tr("Group packages"))
        self.packages_table.setHorizontalHeaderLabels(
            [tr(label) for label in COLUMN_HEADERS]
        )
        self.packages_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.packages_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.packages_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.packages_table.setAlternatingRowColors(True)
        self.packages_table.setShowGrid(False)
        self.packages_table.setWordWrap(False)
        if (vh := self.packages_table.verticalHeader()) is not None:
            vh.setVisible(False)
        pkg_header = self.packages_table.horizontalHeader()
        if pkg_header is not None:
            pkg_header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
            pkg_header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            pkg_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            pkg_header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.packages_table.setColumnWidth(0, 220)
        self.packages_table.itemChanged.connect(self._on_package_item_changed)
        self._row_fitter = WholeRowFitter(self.packages_table)
        QObject.installEventFilter(self.packages_table, self)
        right_layout.addWidget(self.packages_table, stretch=1)

        self.splitter.addWidget(right_pane)
        self.splitter.setSizes([320, 680])
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)

        # Bottom Staging Action Bar
        bottom_bar = QHBoxLayout()
        bottom_bar.setSpacing(8)
        self.selection_summary_label = QLabel()
        self.selection_summary_label.setObjectName("SubtleHelpLabel")
        self.selection_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        bottom_bar.addWidget(self.selection_summary_label, stretch=1)

        self.stage_remove_btn = QPushButton(
            tr("Stage Remove ({count})").format(count=0)
        )
        self.stage_remove_btn.setObjectName("DangerButton")
        self.stage_remove_btn.setIcon(theme_icon("list-remove", "user-trash"))
        self.stage_remove_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stage_remove_btn.clicked.connect(self._on_stage_remove_clicked)
        bottom_bar.addWidget(self.stage_remove_btn)

        self.stage_install_btn = QPushButton(
            tr("Stage Install ({count})").format(count=0)
        )
        self.stage_install_btn.setObjectName("ApplyButton")
        self.stage_install_btn.setIcon(
            app_icon("header-apply", "emblem-default", "list-add")
        )
        self.stage_install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stage_install_btn.clicked.connect(self._on_stage_install_clicked)
        bottom_bar.addWidget(self.stage_install_btn)

        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)
        bottom_bar.addWidget(self.close_btn)
        layout.addLayout(bottom_bar)

        self.setTabOrder(self.refresh_btn, self.search_input)
        self.setTabOrder(self.search_input, self.scope_combo)
        self.setTabOrder(self.scope_combo, self.show_hidden_checkbox)
        self.setTabOrder(self.show_hidden_checkbox, self.group_list)
        self.setTabOrder(self.group_list, self.tier_combo)
        self.setTabOrder(self.tier_combo, self.btn_select_recommended)
        self.setTabOrder(self.btn_select_recommended, self.btn_select_optional)
        self.setTabOrder(self.btn_select_optional, self.btn_select_installed)
        self.setTabOrder(self.btn_select_installed, self.btn_clear_selection)
        self.setTabOrder(self.btn_clear_selection, self.packages_table)
        self.setTabOrder(self.packages_table, self.stage_remove_btn)
        self.setTabOrder(self.stage_remove_btn, self.stage_install_btn)
        self.setTabOrder(self.stage_install_btn, self.close_btn)

        self._update_action_buttons()

    def _sync_scaled_chrome(self) -> None:
        self.group_id_badge.setFont(scaled_fixed_font(-1, weight=600))
        self.group_list.setMinimumWidth(
            max(240, self.fontMetrics().averageCharWidth() * 30)
        )

    def _on_refresh_clicked(self) -> None:
        if not self._loading:
            self.refresh_requested.emit()

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self._sync_scaled_chrome()
            if self._active_group is not None:
                self._populate_packages_table()
        elif event.type() == QEvent.Type.LanguageChange and hasattr(self, "group_list"):
            self.retranslate()

    def eventFilter(self, watched: QObject | None, event: QEvent | None) -> bool:
        if (
            event is not None
            and not self._loading
            and watched is getattr(self, "packages_table", None)
            and event.type() == QEvent.Type.KeyPress
            and isinstance(event, QKeyEvent)
            and event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Select)
        ):
            row = self.packages_table.currentRow()
            if row >= 0:
                check_item = self.packages_table.item(row, 0)
                if check_item is not None and (
                    check_item.flags() & Qt.ItemFlag.ItemIsUserCheckable
                ):
                    next_state = (
                        Qt.CheckState.Unchecked
                        if check_item.checkState() == Qt.CheckState.Checked
                        else Qt.CheckState.Checked
                    )
                    check_item.setCheckState(next_state)
                    return True
        return super().eventFilter(watched, event)

    # -------------------------------------------------------------------------
    # State & Data Updates
    # -------------------------------------------------------------------------
    def _set_notice(self, text: str, *, tone: str = "info") -> None:
        self._notice_text = text.strip()
        self._notice_tone = tone
        if not self._notice_text:
            self.notice_card.hide()
            return
        self.notice_label.setText(self._notice_text)
        _set_dynamic_property(self.notice_card, "noticeTone", tone)
        self.notice_card.show()

    def set_mutations_supported(self, supported: bool, reason: str = "") -> None:
        """Disable package staging on read-only hosts while preserving browsing."""
        previous_reason = self._mutations_reason
        self._mutations_supported = bool(supported)
        self._mutations_reason = reason.strip()
        if (
            not self._mutations_supported
            and self._mutations_reason
            and (not self._notice_text or self._notice_text == previous_reason)
        ):
            self._set_notice(self._mutations_reason, tone="warn")
        elif (
            self._mutations_supported
            and previous_reason
            and self._notice_text == previous_reason
        ):
            self._set_notice("")
        self._update_action_buttons()

    def set_loading(self, loading: bool, message: str = "") -> None:
        """Show inline loading feedback while querying ``comps.Group.list``."""
        self._loading = bool(loading)
        self.refresh_btn.setEnabled(not self._loading)
        if self._loading:
            self._set_notice(
                message or tr("Loading Fedora Comps groups from DNF5…"),
                tone="info",
            )
        elif self._notice_tone == "info":
            if not self._mutations_supported and self._mutations_reason:
                self._set_notice(self._mutations_reason, tone="warn")
            else:
                self._set_notice("")
        self._update_action_buttons()

    def set_error(self, title: str, detail: str) -> None:
        """Display an inline query failure notice inside the dialog."""
        self._loading = False
        self.refresh_btn.setEnabled(True)
        message = f"{title}: {detail}" if title and detail else (title or detail)
        self._set_notice(message, tone="error")
        self._update_action_buttons()

    def set_groups(self, groups: Iterable[DnfCompsGroup], notice: str = "") -> None:
        """Populate the browser with Comps groups and apply active filters."""
        self._loading = False
        self.refresh_btn.setEnabled(True)
        self._groups = tuple(groups)
        valid_ids = {group.groupid for group in self._groups}
        self._group_check_states = {
            gid: states
            for gid, states in self._group_check_states.items()
            if gid in valid_ids
        }
        self._enriched_metadata = {
            gid: meta
            for gid, meta in self._enriched_metadata.items()
            if gid in valid_ids
        }
        if notice.strip():
            self._set_notice(notice, tone="warn")
        elif not self._mutations_supported and self._mutations_reason:
            self._set_notice(self._mutations_reason, tone="warn")
        else:
            self._set_notice("")
        self._apply_group_filters()

    def set_package_index(self, package_index: Mapping[str, PackageInfo]) -> None:
        """Sync live installed/queued RPM state from ``MainWindow``."""
        self._package_index = dict(package_index)
        if self._active_group is not None:
            # Clear checks on packages that just became queued in the requested direction
            checks = self._group_check_states.get(self._active_group.groupid)
            if checks is not None:
                for pkg in self._active_group.packages:
                    state = self._package_state(pkg.name)
                    if state in (
                        PackageState.QUEUED_INSTALL,
                        PackageState.QUEUED_REMOVE,
                    ):
                        checks[pkg.name] = False
            self._populate_packages_table()
        else:
            self._update_action_buttons()

    def set_enriched_package_metadata(
        self, groupid: str, metadata: Mapping[str, Mapping[str, Any]]
    ) -> None:
        """Apply asynchronously loaded repository package summaries/versions."""
        clean_id = groupid.strip()
        if not clean_id:
            return
        self._enriched_metadata[clean_id] = {
            str(name): dict(values) for name, values in metadata.items()
        }
        if self._active_group is not None and self._active_group.groupid == clean_id:
            self._populate_packages_table()

    def enriched_package_metadata(
        self, groupid: str
    ) -> Mapping[str, Mapping[str, Any]]:
        """Return cached repository package metadata for ``groupid`` if loaded."""
        return self._enriched_metadata.get(groupid.strip(), {})

    # -------------------------------------------------------------------------
    # Filtering & Group Selection
    # -------------------------------------------------------------------------
    def _package_state(self, pkg_name: str) -> PackageState | None:
        info = self._package_index.get(pkg_name)
        return info.state if info is not None else None

    def _is_installed_package(self, pkg_name: str) -> bool:
        state = self._package_state(pkg_name)
        return state in _INSTALLED_GROUP_STATES or state == PackageState.QUEUED_REMOVE

    def _ensure_group_checks(self, group: DnfCompsGroup) -> dict[str, bool]:
        existing = self._group_check_states.get(group.groupid)
        if existing is not None:
            return existing
        initial: dict[str, bool] = {}
        for pkg in group.packages:
            state = self._package_state(pkg.name)
            is_installed = self._is_installed_package(pkg.name)
            already_queued = state in (
                PackageState.QUEUED_INSTALL,
                PackageState.QUEUED_REMOVE,
            )
            initial[pkg.name] = (
                not is_installed
                and not already_queued
                and pkg.type_tier in ("mandatory", "default")
            )
        self._group_check_states[group.groupid] = initial
        return initial

    def _apply_group_filters(self, *_args: object, emit_signal: bool = True) -> None:
        query = self.search_input.text().strip().casefold()
        scope = str(self.scope_combo.currentData() or "all")
        show_hidden = self.show_hidden_checkbox.isChecked()
        selected_id = (
            self._active_group.groupid if self._active_group is not None else ""
        )

        filtered: list[DnfCompsGroup] = []
        for group in self._groups:
            if scope == "installed" and not group.installed:
                continue
            if scope == "available" and group.installed:
                continue
            if not show_hidden and not group.uservisible:
                continue
            if query:
                haystack_parts = [
                    group.groupid,
                    group.name,
                    group.translated_name,
                    group.description,
                    group.translated_description,
                    *(pkg.name for pkg in group.packages),
                ]
                if not any(query in part.casefold() for part in haystack_parts if part):
                    continue
            filtered.append(group)

        self._filtered_groups = filtered
        total = len(self._groups)
        shown = len(filtered)
        self.group_count_label.setText(
            tr("{shown} of {total}").format(
                shown=format_number(shown), total=format_number(total)
            )
            if total > 0
            else ""
        )

        installed_icon = app_icon("header-apply", "emblem-default")
        group_icon = app_icon("header-groups", "applications-other")

        target_row = -1
        with QSignalBlocker(self.group_list):
            self.group_list.clear()
            for idx, group in enumerate(filtered):
                pkg_count = format_number(len(group.packages))
                label = f"{group.display_name} ({pkg_count})"
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, group)
                item.setIcon(installed_icon if group.installed else group_icon)
                tip = f"{group.display_name} [{group.groupid}]"
                if group.display_description:
                    tip = f"{tip}\n{group.display_description}"
                item.setToolTip(tip)
                self.group_list.addItem(item)
                if selected_id and group.groupid == selected_id:
                    target_row = idx

            if target_row < 0 and filtered:
                target_row = 0
            if target_row >= 0:
                self.group_list.setCurrentRow(target_row)

        if target_row >= 0:
            self._select_group(filtered[target_row], emit_signal=emit_signal)
        else:
            self._select_group(None, emit_signal=emit_signal)

    def _on_group_list_selection(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            self._select_group(None)
            return
        group = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(group, DnfCompsGroup):
            self._select_group(group)

    def _select_group(
        self, group: DnfCompsGroup | None, *, emit_signal: bool = True
    ) -> None:
        self._active_group = group
        if group is None:
            self.group_title_label.setText(
                tr("No matching groups") if self._groups else tr("No groups loaded")
            )
            self.group_id_badge.hide()
            self.group_status_badge.hide()
            self.group_hidden_badge.hide()
            self.group_meta_label.hide()
            if self._groups and not self.show_hidden_checkbox.isChecked():
                self.group_description_label.setText(
                    tr(
                        "No user-visible groups match the current filter. Enable "
                        "'Show hidden groups' or clear the search filter."
                    )
                )
            elif self._groups:
                self.group_description_label.setText(
                    tr("No groups match the current filter.")
                )
            else:
                self.group_description_label.setText(
                    tr("Fedora Comps groups will appear here once loaded.")
                )
            self._refresh_tier_combo(None)
            with QSignalBlocker(self.packages_table):
                self.packages_table.setRowCount(0)
            self._update_action_buttons()
            return

        self._ensure_group_checks(group)
        self.group_title_label.setText(group.display_name)
        self.group_id_badge.setText(group.groupid)
        self.group_id_badge.show()

        self.group_status_badge.setText(
            tr("Installed") if group.installed else tr("Available")
        )
        _set_dynamic_property(
            self.group_status_badge,
            "statusTone",
            "installed" if group.installed else "available",
        )
        self.group_status_badge.show()

        if not group.uservisible:
            self.group_hidden_badge.setText(tr("Hidden"))
            self.group_hidden_badge.show()
        else:
            self.group_hidden_badge.hide()

        meta_parts: list[str] = []
        if group.repos:
            meta_parts.append(
                tr("Repositories: {repos}").format(repos=", ".join(group.repos))
            )
        if group.langonly:
            meta_parts.append(tr("Language: {lang}").format(lang=group.langonly))
        tier_counts = self._tier_counts(group)
        counts_summary = tr(
            "{mandatory} mandatory · {default} default · {optional} optional"
        ).format(
            mandatory=format_number(tier_counts["mandatory"]),
            default=format_number(tier_counts["default"]),
            optional=format_number(tier_counts["optional"]),
        )
        if tier_counts["conditional"] > 0:
            counts_summary += " · " + tr("{conditional} conditional").format(
                conditional=format_number(tier_counts["conditional"])
            )
        meta_parts.append(counts_summary)
        self.group_meta_label.setText("   |   ".join(meta_parts))
        self.group_meta_label.show()

        self.group_description_label.setText(
            group.display_description or tr("No group description provided.")
        )

        self._refresh_tier_combo(group)
        self._populate_packages_table()
        if emit_signal:
            self.group_selected.emit(group)

    @staticmethod
    def _tier_counts(group: DnfCompsGroup) -> dict[str, int]:
        counts = {"mandatory": 0, "default": 0, "optional": 0, "conditional": 0}
        for pkg in group.packages:
            counts[pkg.type_tier] = counts.get(pkg.type_tier, 0) + 1
        return counts

    def _refresh_tier_combo(self, group: DnfCompsGroup | None) -> None:
        current_tier = str(self.tier_combo.currentData() or "all")
        counts = (
            self._tier_counts(group)
            if group is not None
            else {"mandatory": 0, "default": 0, "optional": 0, "conditional": 0}
        )
        total = len(group.packages) if group is not None else 0
        entries = (
            ("all", tr("All Tiers ({count})").format(count=format_number(total))),
            (
                "mandatory",
                tr("Mandatory ({count})").format(
                    count=format_number(counts["mandatory"])
                ),
            ),
            (
                "default",
                tr("Default ({count})").format(count=format_number(counts["default"])),
            ),
            (
                "optional",
                tr("Optional ({count})").format(
                    count=format_number(counts["optional"])
                ),
            ),
            (
                "conditional",
                tr("Conditional ({count})").format(
                    count=format_number(counts["conditional"])
                ),
            ),
        )
        with QSignalBlocker(self.tier_combo):
            self.tier_combo.clear()
            selected_idx = 0
            for idx, (tier_key, label) in enumerate(entries):
                self.tier_combo.addItem(label, tier_key)
                if tier_key == current_tier:
                    selected_idx = idx
            self.tier_combo.setCurrentIndex(selected_idx)

    # -------------------------------------------------------------------------
    # Packages Table & Checkboxes
    # -------------------------------------------------------------------------
    def _visible_group_packages(self, group: DnfCompsGroup) -> list[DnfCompsPackage]:
        tier_filter = str(self.tier_combo.currentData() or "all")
        filtered = [
            pkg
            for pkg in group.packages
            if tier_filter == "all" or pkg.type_tier == tier_filter
        ]
        filtered.sort(
            key=lambda pkg: (
                _TIER_ORDER.get(pkg.type_tier, 99),
                pkg.name.casefold(),
            )
        )
        return filtered

    def _populate_packages_table(self) -> None:
        group = self._active_group
        if group is None:
            with QSignalBlocker(self.packages_table):
                self.packages_table.setRowCount(0)
            self._update_action_buttons()
            return

        checks = self._ensure_group_checks(group)
        rows = self._visible_group_packages(group)
        enriched = self._enriched_metadata.get(group.groupid, {})

        pal = get_delegate_palette(_current_theme_choice())
        sorting_enabled = self.packages_table.isSortingEnabled()

        with QSignalBlocker(self.packages_table):
            self.packages_table.setSortingEnabled(False)
            try:
                self.packages_table.clearSelection()
                self.packages_table.setRowCount(len(rows))
                for row_idx, pkg in enumerate(rows):
                    local_info = self._package_index.get(pkg.name)
                    remote_info = enriched.get(pkg.name, {})
                    state = local_info.state if local_info is not None else None

                    # Column 0: Checkable Package Name
                    name_item = QTableWidgetItem(pkg.name)
                    name_item.setData(Qt.ItemDataRole.UserRole, pkg.name)
                    name_item.setFlags(
                        Qt.ItemFlag.ItemIsEnabled
                        | Qt.ItemFlag.ItemIsSelectable
                        | Qt.ItemFlag.ItemIsUserCheckable
                    )
                    name_item.setCheckState(
                        Qt.CheckState.Checked
                        if checks.get(pkg.name, False)
                        else Qt.CheckState.Unchecked
                    )
                    if pkg.condition:
                        name_item.setToolTip(
                            tr("Conditional on package '{condition}'").format(
                                condition=pkg.condition
                            )
                        )
                    self.packages_table.setItem(row_idx, 0, name_item)

                    # Column 1: Comps Membership Tier
                    tier_text = _tier_label(pkg.type_tier)
                    tier_item = QTableWidgetItem(tier_text)
                    tier_item.setFlags(
                        Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                    )
                    if pkg.type_tier == "mandatory":
                        tier_item.setForeground(QBrush(QColor(pal["accent"])))
                    elif pkg.type_tier == "optional":
                        tier_item.setForeground(QBrush(QColor(pal["text_dim"])))
                    else:
                        tier_item.setForeground(QBrush(QColor(pal["text_main"])))
                    if pkg.condition:
                        tier_item.setToolTip(
                            tr("Condition: {condition}").format(condition=pkg.condition)
                        )
                    self.packages_table.setItem(row_idx, 1, tier_item)

                    # Column 2: Current Installed / Queued Status
                    status_text = _state_label(state)
                    status_item = QTableWidgetItem(status_text)
                    status_item.setFlags(
                        Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                    )
                    if state == PackageState.INSTALLED:
                        status_item.setForeground(
                            QBrush(QColor(pal["badge_fg_installed"]))
                        )
                    elif state == PackageState.QUEUED_INSTALL:
                        status_item.setForeground(
                            QBrush(QColor(pal["badge_fg_queued_in"]))
                        )
                    elif state == PackageState.QUEUED_REMOVE:
                        status_item.setForeground(
                            QBrush(QColor(pal["badge_fg_queued_rm"]))
                        )
                    elif state in _INSTALLED_GROUP_STATES:
                        status_item.setForeground(
                            QBrush(QColor(pal["badge_fg_update"]))
                        )
                    else:
                        status_item.setForeground(QBrush(QColor(pal["text_secondary"])))
                    self.packages_table.setItem(row_idx, 2, status_item)

                    # Column 3: Summary / Version / Condition
                    summary_parts: list[str] = []
                    if local_info is not None:
                        if local_info.full_version:
                            summary_parts.append(local_info.full_version)
                        if local_info.summary:
                            summary_parts.append(local_info.summary)
                    elif remote_info:
                        ver = str(remote_info.get("version", "") or "").strip()
                        rel = str(remote_info.get("release", "") or "").strip()
                        full_ver = f"{ver}-{rel}" if ver and rel else ver
                        arch = str(remote_info.get("arch", "") or "").strip()
                        size_bytes = _coerce_non_negative_int(
                            remote_info.get("install_size", 0)
                        )
                        if full_ver and arch:
                            summary_parts.append(f"{full_ver}.{arch}")
                        elif full_ver:
                            summary_parts.append(full_ver)
                        if size_bytes > 0:
                            summary_parts.append(format_byte_size(size_bytes))
                        summary = str(remote_info.get("summary", "") or "").strip()
                        if summary:
                            summary_parts.append(summary)
                    if pkg.condition:
                        summary_parts.append(
                            tr("Condition: {condition}").format(condition=pkg.condition)
                        )
                    summary_text = " — ".join(summary_parts) if summary_parts else ""
                    summary_item = QTableWidgetItem(summary_text)
                    summary_item.setFlags(
                        Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                    )
                    summary_item.setToolTip(summary_text)
                    self.packages_table.setItem(row_idx, 3, summary_item)
            finally:
                self.packages_table.setSortingEnabled(sorting_enabled)

        self._row_fitter.fit()
        self._update_action_buttons()

    def _on_package_item_changed(self, item: QTableWidgetItem | None) -> None:
        if item is None or item.column() != 0 or self._active_group is None:
            return
        pkg_name = str(item.data(Qt.ItemDataRole.UserRole) or "").strip()
        if not pkg_name:
            return
        checks = self._ensure_group_checks(self._active_group)
        checks[pkg_name] = item.checkState() == Qt.CheckState.Checked
        self._update_action_buttons()

    # -------------------------------------------------------------------------
    # Quick Selection Presets & Staging Calculations
    # -------------------------------------------------------------------------
    def _select_mandatory_and_default(self) -> None:
        if self._loading or self._active_group is None:
            return
        checks = self._ensure_group_checks(self._active_group)
        for pkg in self._active_group.packages:
            state = self._package_state(pkg.name)
            checks[pkg.name] = (
                not self._is_installed_package(pkg.name)
                and state != PackageState.QUEUED_INSTALL
                and pkg.type_tier in ("mandatory", "default")
            )
        self._populate_packages_table()

    def _select_with_optional(self) -> None:
        if self._loading or self._active_group is None:
            return
        checks = self._ensure_group_checks(self._active_group)
        for pkg in self._active_group.packages:
            state = self._package_state(pkg.name)
            checks[pkg.name] = (
                not self._is_installed_package(pkg.name)
                and state != PackageState.QUEUED_INSTALL
                and pkg.type_tier in ("mandatory", "default", "optional")
            )
        self._populate_packages_table()

    def _select_installed_only(self) -> None:
        if self._loading or self._active_group is None:
            return
        checks = self._ensure_group_checks(self._active_group)
        for pkg in self._active_group.packages:
            state = self._package_state(pkg.name)
            checks[pkg.name] = (
                self._is_installed_package(pkg.name)
                and state != PackageState.QUEUED_REMOVE
            )
        self._populate_packages_table()

    def _clear_group_selection(self) -> None:
        if self._loading or self._active_group is None:
            return
        checks = self._ensure_group_checks(self._active_group)
        for pkg in self._active_group.packages:
            checks[pkg.name] = False
        self._populate_packages_table()

    def checked_install_packages(self) -> tuple[str, ...]:
        """Return checked package names in the active group ready for ``Rpm.install``."""
        group = self._active_group
        if group is None:
            return ()
        checks = self._group_check_states.get(group.groupid, {})
        targets: list[str] = []
        seen: set[str] = set()
        for pkg in group.packages:
            if pkg.name in seen or not checks.get(pkg.name, False):
                continue
            state = self._package_state(pkg.name)
            if (
                self._is_installed_package(pkg.name)
                or state == PackageState.QUEUED_INSTALL
            ):
                continue
            seen.add(pkg.name)
            targets.append(pkg.name)
        return tuple(targets)

    def checked_remove_packages(self) -> tuple[str, ...]:
        """Return checked installed package names ready for ``Rpm.remove``."""
        group = self._active_group
        if group is None:
            return ()
        checks = self._group_check_states.get(group.groupid, {})
        targets: list[str] = []
        seen: set[str] = set()
        for pkg in group.packages:
            if pkg.name in seen or not checks.get(pkg.name, False):
                continue
            state = self._package_state(pkg.name)
            if (
                not self._is_installed_package(pkg.name)
                or state == PackageState.QUEUED_REMOVE
            ):
                continue
            seen.add(pkg.name)
            targets.append(pkg.name)
        return tuple(targets)

    def _update_action_buttons(self) -> None:
        has_group = self._active_group is not None and not self._loading
        for btn in (
            self.btn_select_recommended,
            self.btn_select_optional,
            self.btn_select_installed,
            self.btn_clear_selection,
        ):
            btn.setEnabled(has_group)

        install_targets = self.checked_install_packages()
        remove_targets = self.checked_remove_packages()
        install_count = len(install_targets)
        remove_count = len(remove_targets)

        self.stage_install_btn.setText(
            tr("Stage Install ({count})").format(count=format_number(install_count))
        )
        self.stage_remove_btn.setText(
            tr("Stage Remove ({count})").format(count=format_number(remove_count))
        )

        if self._active_group is None:
            self.selection_summary_label.setText("")
        else:
            install_label = tr_plural(
                "{count} package checked to install",
                "{count} packages checked to install",
                install_count,
            ).format(count=format_number(install_count))
            remove_label = tr_plural(
                "{count} package checked to remove",
                "{count} packages checked to remove",
                remove_count,
            ).format(count=format_number(remove_count))
            self.selection_summary_label.setText(f"{install_label} · {remove_label}")

        if not self._mutations_supported:
            self.stage_install_btn.setEnabled(False)
            self.stage_remove_btn.setEnabled(False)
            self.stage_install_btn.setToolTip(self._mutations_reason)
            self.stage_remove_btn.setToolTip(self._mutations_reason)
        else:
            self.stage_install_btn.setEnabled(has_group and install_count > 0)
            self.stage_remove_btn.setEnabled(has_group and remove_count > 0)
            self.stage_install_btn.setToolTip(
                tr(
                    "Add checked uninstalled packages to Dendro's Rpm.install transaction queue"
                )
            )
            self.stage_remove_btn.setToolTip(
                tr(
                    "Add checked installed packages to Dendro's Rpm.remove transaction queue"
                )
            )

    def _on_stage_install_clicked(self) -> None:
        if self._loading or not self._mutations_supported or self._active_group is None:
            return
        targets = self.checked_install_packages()
        if targets:
            self.stage_install_requested.emit(self._active_group, targets)

    def _on_stage_remove_clicked(self) -> None:
        if self._loading or not self._mutations_supported or self._active_group is None:
            return
        targets = self.checked_remove_packages()
        if targets:
            self.stage_remove_requested.emit(self._active_group, targets)

    # -------------------------------------------------------------------------
    # Retranslation
    # -------------------------------------------------------------------------
    def retranslate(self) -> None:
        self.setWindowTitle(tr("Fedora Comps Groups & Collections"))
        self.title_label.setText(tr("Fedora Comps Groups & Collections"))
        self.subtitle_label.setText(
            tr(
                "Browse software stacks via DNF5 Comps metadata and stage "
                "mandatory, default, or optional packages into your transaction queue."
            )
        )
        self.refresh_btn.setText(tr("Refresh"))
        self.search_input.setAccessibleName(tr("Filter Comps groups"))
        self.search_input.setPlaceholderText(
            tr("Filter groups by name, ID, description, or package…")
        )
        self.scope_combo.setAccessibleName(tr("Group installation scope"))
        with QSignalBlocker(self.scope_combo):
            current_scope = self.scope_combo.currentData()
            self.scope_combo.setItemText(0, tr("All Groups"))
            self.scope_combo.setItemText(1, tr("Installed"))
            self.scope_combo.setItemText(2, tr("Available"))
            if current_scope is not None:
                idx = self.scope_combo.findData(current_scope)
                if idx >= 0:
                    self.scope_combo.setCurrentIndex(idx)
        self.show_hidden_checkbox.setText(tr("Show hidden groups"))
        self.show_hidden_checkbox.setToolTip(
            tr("Include internal or non-uservisible Fedora Comps groups")
        )
        self.group_list.setAccessibleName(tr("Fedora Comps groups"))
        self.tier_combo.setAccessibleName(tr("Filter group packages by tier"))
        self.btn_select_recommended.setText(tr("Mandatory & Default"))
        self.btn_select_recommended.setToolTip(
            tr("Check uninstalled mandatory and default packages in this group")
        )
        self.btn_select_optional.setText(tr("Include Optional"))
        self.btn_select_optional.setToolTip(
            tr("Also check uninstalled optional packages in this group")
        )
        self.btn_select_installed.setText(tr("Select Installed"))
        self.btn_select_installed.setToolTip(
            tr("Check currently installed packages in this group for removal")
        )
        self.btn_clear_selection.setText(tr("Clear"))
        self.btn_clear_selection.setToolTip(tr("Uncheck all packages in this group"))
        self.packages_table.setAccessibleName(tr("Group packages"))
        self.packages_table.setHorizontalHeaderLabels(
            [tr(label) for label in COLUMN_HEADERS]
        )
        self.close_btn.setText(tr("Close"))
        if self._loading and self._notice_tone == "info":
            self._set_notice(tr("Loading Fedora Comps groups from DNF5…"), tone="info")
        self._apply_group_filters(emit_signal=False)


__all__ = (
    "COLUMN_HEADERS",
    "CompsGroupsDialog",
)
