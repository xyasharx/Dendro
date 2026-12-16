"""Running-kernel-safe dialog for inspecting and removing old Linux kernels."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Final

from PyQt6.QtCore import (
    QAbstractItemModel,
    QEvent,
    QModelIndex,
    QRectF,
    QSize,
    Qt,
    pyqtSignal,
)
from PyQt6.QtGui import QMouseEvent, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.dnf5daemon import InstalledKernelsInventory, KernelReleaseGroup
from dendro.core.i18n import format_byte_size, format_number, tr, tr_plural
from dendro.core.settings import get_app_settings
from dendro.ui.design_tokens import (
    CARD_MARGINS,
    DIALOG_MARGINS,
    SPACE_MD,
    SPACE_SM,
    SPACE_XS,
)
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import theme_icon
from dendro.ui.styles import get_delegate_palette
from dendro.ui.table_rows import WholeRowFitter, configure_eliding_table
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.window_placement import fit_size_to_available_geometry

COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Select",
    "Kernel Release",
    "Status",
    "Packages",
    "Installed",
    "Size",
)


def _current_theme_choice() -> str:
    raw = _read_theme_setting(get_app_settings())
    return raw.strip() if isinstance(raw, str) and raw.strip() else "auto"


def _format_install_timestamp(epoch_seconds: int | float) -> str:
    if (
        isinstance(epoch_seconds, bool)
        or not math.isfinite(epoch_seconds)
        or epoch_seconds <= 0
    ):
        return tr("Unknown")
    try:
        return (
            datetime.fromtimestamp(epoch_seconds, tz=UTC)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M")
        )
    except (OSError, OverflowError, ValueError):
        return tr("Unknown")


def _coerce_check_state(raw_value: object) -> Qt.CheckState | None:
    """Normalize ``CheckStateRole`` values (Qt returns ``int`` under PyQt6)."""
    if raw_value is None:
        return None
    if isinstance(raw_value, Qt.CheckState):
        return raw_value
    if isinstance(raw_value, int) and not isinstance(raw_value, bool):
        try:
            return Qt.CheckState(raw_value)
        except ValueError:
            return None
    return None


class _KernelSelectDelegate(QStyledItemDelegate):
    """Paint high-contrast centered checkboxes (and a protected dash) in column 0."""

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        hint = super().sizeHint(option, index)
        return QSize(max(36, hint.width()), max(28, hint.height()))

    def paint(
        self,
        painter: QPainter | None,
        option: QStyleOptionViewItem,
        index: QModelIndex,
    ) -> None:
        if painter is None or not index.isValid():
            return
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        opt.features &= ~QStyleOptionViewItem.ViewItemFeature.HasCheckIndicator
        opt.text = ""
        widget = opt.widget
        style = widget.style() if widget is not None else QApplication.style()
        if style is not None:
            style.drawControl(
                QStyle.ControlElement.CE_ItemViewItem, opt, painter, widget
            )

        palette = get_delegate_palette(_current_theme_choice())
        check_state = _coerce_check_state(index.data(Qt.ItemDataRole.CheckStateRole))

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        try:
            if check_state is None:
                painter.setPen(palette["text_dim"])
                painter.drawText(
                    opt.rect,
                    Qt.AlignmentFlag.AlignCenter,
                    "—",
                )
                return

            checked = check_state == Qt.CheckState.Checked
            enabled = bool(index.flags() & Qt.ItemFlag.ItemIsUserCheckable)
            hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)

            cx = opt.rect.center().x() + 0.5
            cy = opt.rect.center().y() + 0.5
            box_rect = QRectF(cx - 8.0, cy - 8.0, 16.0, 16.0)

            if not enabled:
                fill_color = palette["bg_hover"] if checked else palette["bg_base"]
                border_color = palette["border_subtle"]
                border_width = 1.0
                check_color = palette["text_dim"]
            elif checked:
                fill_color = palette["accent"]
                border_color = palette["accent"]
                border_width = 1.5
                check_color = palette["accent_text"]
            else:
                fill_color = palette["bg_hover"] if hovered else palette["bg_input"]
                border_color = (
                    palette["accent"] if hovered else palette["border_strong"]
                )
                border_width = 1.5
                check_color = palette["accent_text"]

            painter.setBrush(fill_color)
            painter.setPen(QPen(border_color, border_width))
            painter.drawRoundedRect(box_rect, 4.0, 4.0)

            if checked:
                path = QPainterPath()
                path.moveTo(box_rect.left() + 3.5, box_rect.top() + 8.4)
                path.lineTo(box_rect.left() + 6.4, box_rect.top() + 11.2)
                path.lineTo(box_rect.left() + 12.5, box_rect.top() + 4.9)
                check_pen = QPen(
                    check_color,
                    2.1,
                    Qt.PenStyle.SolidLine,
                    Qt.PenCapStyle.RoundCap,
                    Qt.PenJoinStyle.RoundJoin,
                )
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.setPen(check_pen)
                painter.drawPath(path)
        finally:
            painter.restore()

    def editorEvent(
        self,
        event: QEvent | None,
        model: QAbstractItemModel | None,
        option: QStyleOptionViewItem,
        index: QModelIndex,
    ) -> bool:
        if (
            event is not None
            and model is not None
            and index.isValid()
            and event.type() == QEvent.Type.MouseButtonRelease
            and isinstance(event, QMouseEvent)
            and event.button() == Qt.MouseButton.LeftButton
            and option.rect.contains(event.position().toPoint())
            and bool(index.flags() & Qt.ItemFlag.ItemIsUserCheckable)
        ):
            current = _coerce_check_state(index.data(Qt.ItemDataRole.CheckStateRole))
            next_state = (
                Qt.CheckState.Unchecked
                if current == Qt.CheckState.Checked
                else Qt.CheckState.Checked
            )
            return bool(
                model.setData(index, next_state.value, Qt.ItemDataRole.CheckStateRole)
            )
        return super().editorEvent(event, model, option, index)


class KernelCleanupDialog(QDialog):
    """Inspect installed installonly kernel releases and queue older ones for removal."""

    refresh_requested = pyqtSignal()
    remove_kernels_requested = pyqtSignal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("KernelCleanupDialog")
        self.setWindowTitle(tr("Installed Linux Kernels"))
        self.setModal(True)
        fit_size_to_available_geometry(self, 860, 560)
        self.setMinimumSize(min(640, self.width()), min(420, self.height()))

        self._inventory: InstalledKernelsInventory | None = None
        self._loading = False
        self._read_only = False
        self._read_only_note = ""
        self._error_text = ""
        self._populating = False
        self._row_groups: list[KernelReleaseGroup] = []

        self._init_ui()
        apply_labelled_fonts(self)

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        self.title_label = QLabel(tr("Installed Linux Kernels"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            tr(
                "Inspect installed multi-version kernel releases and queue older unused "
                "kernels for removal through DNF5. The currently running kernel is always protected."
            )
        )
        self.subtitle_label.setObjectName("SubtleHelpLabel")
        self.subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subtitle_label.setWordWrap(True)
        layout.addWidget(self.subtitle_label)

        self.stats_frame = QFrame()
        self.stats_frame.setObjectName("StatsFrame")
        stats_layout = QVBoxLayout(self.stats_frame)
        stats_layout.setContentsMargins(*CARD_MARGINS)
        stats_layout.setSpacing(SPACE_XS)

        self.running_kernel_label = QLabel("")
        self.running_kernel_label.setObjectName("StatFieldValue")
        self.running_kernel_label.setTextFormat(Qt.TextFormat.PlainText)
        self.running_kernel_label.setWordWrap(True)
        stats_layout.addWidget(self.running_kernel_label)

        self.summary_label = QLabel("")
        self.summary_label.setObjectName("SubtleHelpLabel")
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.summary_label.setWordWrap(True)
        stats_layout.addWidget(self.summary_label)
        layout.addWidget(self.stats_frame)

        self.warning_label = QLabel("")
        self.warning_label.setObjectName("PlanWarningTitle")
        self.warning_label.setTextFormat(Qt.TextFormat.PlainText)
        self.warning_label.setWordWrap(True)
        self.warning_label.hide()
        layout.addWidget(self.warning_label)

        controls_row = QHBoxLayout()
        controls_row.setSpacing(SPACE_SM)

        self.keep_label = QLabel(tr("Keep newest:"))
        self.keep_label.setTextFormat(Qt.TextFormat.PlainText)
        controls_row.addWidget(self.keep_label)

        self.keep_spinbox = QSpinBox()
        self.keep_spinbox.setRange(1, 5)
        self.keep_spinbox.setValue(2)
        self.keep_spinbox.setAccessibleName(tr("Number of newest kernels to keep"))
        self.keep_spinbox.setToolTip(
            tr(
                "How many newest kernel releases to preserve when auto-selecting older kernels."
            )
        )
        self.keep_label.setBuddy(self.keep_spinbox)
        controls_row.addWidget(self.keep_spinbox)

        self.btn_select_older = QPushButton(tr("Select Older Kernels"))
        self.btn_select_older.setIcon(
            theme_icon("edit-select-all", "view-list-details")
        )
        self.btn_select_older.setToolTip(
            tr(
                "Check older non-running kernel releases beyond the newest versions to keep."
            )
        )
        self.btn_select_older.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_select_older.clicked.connect(self._on_select_older_clicked)
        controls_row.addWidget(self.btn_select_older)

        self.btn_clear_selection = QPushButton(tr("Clear Selection"))
        self.btn_clear_selection.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_selection.clicked.connect(self._on_clear_selection_clicked)
        controls_row.addWidget(self.btn_clear_selection)

        controls_row.addStretch(1)

        self.btn_refresh = QPushButton(tr("Refresh"))
        self.btn_refresh.setIcon(theme_icon("view-refresh"))
        self.btn_refresh.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_refresh.clicked.connect(self._on_refresh_clicked)
        controls_row.addWidget(self.btn_refresh)
        layout.addLayout(controls_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(8)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setAccessibleName(tr("Installed kernels loading progress"))
        layout.addWidget(self.progress_bar)

        self.table = QTableWidget(0, len(COLUMN_HEADERS))
        self.table.setObjectName("KernelCleanupTable")
        self.table.setAccessibleName(tr("Installed kernel releases table"))
        self.table.setHorizontalHeaderLabels([tr(text) for text in COLUMN_HEADERS])
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        configure_eliding_table(self.table)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        if (hh := self.table.horizontalHeader()) is not None:
            hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            hh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        if (vh := self.table.verticalHeader()) is not None:
            vh.setVisible(False)
        self.table.itemChanged.connect(self._on_table_item_changed)
        self._select_delegate = _KernelSelectDelegate(self.table)
        self.table.setItemDelegateForColumn(0, self._select_delegate)
        self._row_fitter = WholeRowFitter(self.table)
        layout.addWidget(self.table, stretch=1)

        bottom_bar = QHBoxLayout()
        bottom_bar.setSpacing(8)
        self.btn_close = QPushButton(tr("Close"))
        self.btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_close.setDefault(True)
        self.btn_close.clicked.connect(self.reject)
        bottom_bar.addStretch(1)
        bottom_bar.addWidget(self.btn_close)

        self.btn_remove = QPushButton(tr("Queue Kernel Removal…"))
        self.btn_remove.setObjectName("DangerButton")
        self.btn_remove.setAutoDefault(False)
        self.btn_remove.setDefault(False)
        self.btn_remove.setIcon(theme_icon("user-trash", "edit-delete"))
        self.btn_remove.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_remove.setEnabled(False)
        self.btn_remove.clicked.connect(self._on_remove_clicked)
        bottom_bar.addWidget(self.btn_remove)
        layout.addLayout(bottom_bar)

        self.setTabOrder(self.keep_spinbox, self.btn_select_older)
        self.setTabOrder(self.btn_select_older, self.btn_clear_selection)
        self.setTabOrder(self.btn_clear_selection, self.btn_refresh)
        self.setTabOrder(self.btn_refresh, self.table)
        self.setTabOrder(self.table, self.btn_close)
        self.setTabOrder(self.btn_close, self.btn_remove)

    def _group_at_row(self, row: int) -> KernelReleaseGroup | None:
        if row < 0 or row >= self.table.rowCount():
            return None
        item = self.table.item(row, 0)
        if item is not None:
            stored = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(stored, KernelReleaseGroup):
                return stored
        return None

    def _on_refresh_clicked(self) -> None:
        if not self._loading:
            self.refresh_requested.emit()

    def _repopulate_preserving_selection(self, *, allow_selection: bool = True) -> None:
        if self._inventory is None:
            return
        checked_ids = (
            {group.release_id for group in self.selected_groups()}
            if allow_selection
            else set()
        )
        self._populate_table(self._inventory)
        if checked_ids:
            self._populating = True
            try:
                for row in range(self.table.rowCount()):
                    group = self._group_at_row(row)
                    if (
                        group is not None
                        and group.release_id in checked_ids
                        and not group.is_running
                        and not self._read_only
                    ):
                        item = self.table.item(row, 0)
                        if item is not None:
                            item.setCheckState(Qt.CheckState.Checked)
            finally:
                self._populating = False

    def set_read_only_mode(self, read_only: bool, note: str = "") -> None:
        self._read_only = bool(read_only)
        self._read_only_note = note.strip()
        self._repopulate_preserving_selection(allow_selection=not self._read_only)
        self._sync_warnings()
        if not self._error_text and not self._loading:
            self._update_summary()
        self._update_controls()

    def set_loading(self, loading: bool) -> None:
        self._loading = bool(loading)
        self.progress_bar.setVisible(self._loading)
        if self._loading:
            self._error_text = ""
            self.running_kernel_label.setText(
                tr("Querying installed Linux kernels from the DNF5 daemon…")
            )
            self.summary_label.setText("")
        elif not self._error_text:
            if self._inventory is not None:
                self._update_summary()
            else:
                self.running_kernel_label.setText("")
                self.summary_label.setText("")
        self._update_controls()

    def set_load_error(self, title: str, detail: str) -> None:
        self._loading = False
        self._inventory = None
        self._row_groups = []
        self._populating = True
        try:
            self.table.clearSelection()
            self.table.setRowCount(0)
        finally:
            self._populating = False
        self.progress_bar.hide()
        self._error_text = (
            f"{title}: {detail}" if title and detail else (title or detail)
        )
        self.running_kernel_label.setText(title)
        self.summary_label.setText(detail)
        self._sync_warnings()
        self._update_controls()

    def set_inventory(self, inventory: InstalledKernelsInventory) -> None:
        self._loading = False
        self._error_text = ""
        self.progress_bar.hide()
        self._inventory = inventory
        self._populate_table(inventory)
        self._sync_warnings()
        self._update_summary()
        self._update_controls()

    def selected_groups(self) -> tuple[KernelReleaseGroup, ...]:
        selected: list[KernelReleaseGroup] = []
        for row in range(self.table.rowCount()):
            group = self._group_at_row(row)
            item = self.table.item(row, 0)
            if (
                group is not None
                and item is not None
                and not group.is_running
                and item.data(Qt.ItemDataRole.CheckStateRole) is not None
                and item.checkState() == Qt.CheckState.Checked
            ):
                selected.append(group)
        return tuple(selected)

    def selected_nevras(self) -> tuple[str, ...]:
        nevras: list[str] = []
        for group in self.selected_groups():
            nevras.extend(group.removal_specs)
        return tuple(nevras)

    def _populate_table(self, inventory: InstalledKernelsInventory) -> None:
        palette = get_delegate_palette(_current_theme_choice())
        sorting_enabled = self.table.isSortingEnabled()
        self._populating = True
        self.table.setSortingEnabled(False)
        try:
            self._row_groups = list(inventory.groups)
            self.table.clearSelection()
            self.table.clearContents()
            self.table.setRowCount(len(inventory.groups))
            for row, group in enumerate(inventory.groups):
                check_item = QTableWidgetItem()
                check_item.setData(Qt.ItemDataRole.UserRole, group)
                check_item.setTextAlignment(int(Qt.AlignmentFlag.AlignCenter))
                if group.is_running:
                    check_item.setFlags(Qt.ItemFlag.ItemIsSelectable)
                    check_item.setToolTip(
                        tr("The running kernel is protected and cannot be removed.")
                    )
                elif self._read_only:
                    check_item.setFlags(Qt.ItemFlag.ItemIsSelectable)
                    check_item.setCheckState(Qt.CheckState.Unchecked)
                    check_item.setToolTip(self._read_only_note)
                else:
                    check_item.setFlags(
                        Qt.ItemFlag.ItemIsEnabled
                        | Qt.ItemFlag.ItemIsSelectable
                        | Qt.ItemFlag.ItemIsUserCheckable
                    )
                    check_item.setCheckState(Qt.CheckState.Unchecked)

                release_item = QTableWidgetItem(group.release_id)
                if group.is_running:
                    status_text = tr("Running (Protected)")
                    status_color = palette["badge_fg_installed"]
                elif group.is_latest:
                    status_text = tr("Latest Installed")
                    status_color = palette["accent"]
                else:
                    status_text = tr("Older Release")
                    status_color = palette["text_dim"]
                status_item = QTableWidgetItem(status_text)
                status_item.setForeground(status_color)

                pkg_count = len(group.packages)
                names_preview = ", ".join(group.package_names)
                pkg_summary = tr_plural(
                    "{count} package ({names})",
                    "{count} packages ({names})",
                    pkg_count,
                ).format(count=format_number(pkg_count), names=names_preview)
                pkg_item = QTableWidgetItem(pkg_summary)
                pkg_item.setToolTip("\n".join(group.removal_specs))

                installed_item = QTableWidgetItem(
                    _format_install_timestamp(group.install_time)
                )
                size_item = QTableWidgetItem(format_byte_size(group.total_size_bytes))
                size_item.setTextAlignment(
                    int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                )

                self.table.setItem(row, 0, check_item)
                self.table.setItem(row, 1, release_item)
                self.table.setItem(row, 2, status_item)
                self.table.setItem(row, 3, pkg_item)
                self.table.setItem(row, 4, installed_item)
                self.table.setItem(row, 5, size_item)
        finally:
            self.table.setSortingEnabled(sorting_enabled)
            self._populating = False
        self._row_fitter.fit()

    def _on_table_item_changed(self, item: QTableWidgetItem | None) -> None:
        if self._populating or item is None or item.column() != 0:
            return
        group = self._group_at_row(item.row())
        if group is not None and group.is_running:
            self._populating = True
            try:
                item.setData(Qt.ItemDataRole.CheckStateRole, None)
            finally:
                self._populating = False
        elif self._read_only:
            self._populating = True
            try:
                item.setCheckState(Qt.CheckState.Unchecked)
            finally:
                self._populating = False
        self._update_summary()
        self._update_controls()

    def _on_select_older_clicked(self) -> None:
        if self._inventory is None or self._read_only or self._loading:
            return
        older_ids = {
            group.release_id
            for group in self._inventory.older_removable_groups(
                keep_latest=self.keep_spinbox.value()
            )
        }
        self._populating = True
        try:
            for row in range(self.table.rowCount()):
                group = self._group_at_row(row)
                item = self.table.item(row, 0)
                if item is None or group is None or group.is_running:
                    continue
                item.setCheckState(
                    Qt.CheckState.Checked
                    if group.release_id in older_ids
                    else Qt.CheckState.Unchecked
                )
        finally:
            self._populating = False
        self._update_summary()
        self._update_controls()

    def _on_clear_selection_clicked(self) -> None:
        if self._loading:
            return
        self._populating = True
        try:
            for row in range(self.table.rowCount()):
                group = self._group_at_row(row)
                if group is None or group.is_running:
                    continue
                item = self.table.item(row, 0)
                if item is not None:
                    item.setCheckState(Qt.CheckState.Unchecked)
        finally:
            self._populating = False
        self._update_summary()
        self._update_controls()

    def _on_remove_clicked(self) -> None:
        if self._loading or self._read_only:
            return
        nevras = self.selected_nevras()
        if not nevras:
            return
        self.btn_remove.setEnabled(False)
        self.remove_kernels_requested.emit(nevras)
        self.accept()

    def _sync_warnings(self) -> None:
        warnings: list[str] = []
        if self._read_only and self._read_only_note:
            warnings.append(self._read_only_note)
        if (
            self._inventory is not None
            and self._inventory.groups
            and not self._inventory.running_kernel_matched
        ):
            warnings.append(
                tr(
                    "Running kernel '{release}' did not match an installed RPM package. "
                    "Review selections carefully before removing any kernel."
                ).format(release=self._inventory.running_kernel or tr("unknown"))
            )
        if warnings:
            self.warning_label.setText("\n".join(warnings))
            self.warning_label.show()
        else:
            self.warning_label.hide()

    def _update_summary(self) -> None:
        inv = self._inventory
        if inv is None:
            return
        running_display = inv.running_kernel or tr("unknown")
        self.running_kernel_label.setText(
            tr("Running kernel: {release}").format(release=running_display)
        )
        selected = self.selected_groups()
        selected_pkg_count = sum(len(group.packages) for group in selected)
        selected_bytes = sum(group.total_size_bytes for group in selected)
        base_summary = tr_plural(
            "{count} installed kernel release ({size} total)",
            "{count} installed kernel releases ({size} total)",
            len(inv.groups),
        ).format(
            count=format_number(len(inv.groups)),
            size=format_byte_size(inv.total_size_bytes),
        )
        if selected:
            sel_summary = tr_plural(
                "Selected for removal: {count} release ({packages} packages, {size} freed)",
                "Selected for removal: {count} releases ({packages} packages, {size} freed)",
                len(selected),
            ).format(
                count=format_number(len(selected)),
                packages=format_number(selected_pkg_count),
                size=format_byte_size(selected_bytes),
            )
            self.summary_label.setText(f"{base_summary}  |  {sel_summary}")
        else:
            self.summary_label.setText(base_summary)

    def _update_controls(self) -> None:
        interactive = (
            not self._loading and not self._read_only and self._inventory is not None
        )
        has_removable = bool(
            self._inventory is not None
            and any(group.is_removable for group in self._inventory.groups)
        )
        self.keep_spinbox.setEnabled(interactive and has_removable)
        self.btn_select_older.setEnabled(interactive and has_removable)
        self.btn_clear_selection.setEnabled(
            interactive and bool(self.selected_groups())
        )
        self.btn_refresh.setEnabled(not self._loading)
        self.table.setEnabled(not self._loading)
        self.btn_remove.setEnabled(interactive and bool(self.selected_groups()))

    def retranslate(self) -> None:
        self.setWindowTitle(tr("Installed Linux Kernels"))
        self.title_label.setText(tr("Installed Linux Kernels"))
        self.subtitle_label.setText(
            tr(
                "Inspect installed multi-version kernel releases and queue older unused "
                "kernels for removal through DNF5. The currently running kernel is always protected."
            )
        )
        self.keep_label.setText(tr("Keep newest:"))
        self.keep_spinbox.setAccessibleName(tr("Number of newest kernels to keep"))
        self.keep_spinbox.setToolTip(
            tr(
                "How many newest kernel releases to preserve when auto-selecting older kernels."
            )
        )
        self.btn_select_older.setText(tr("Select Older Kernels"))
        self.btn_select_older.setToolTip(
            tr(
                "Check older non-running kernel releases beyond the newest versions to keep."
            )
        )
        self.btn_clear_selection.setText(tr("Clear Selection"))
        self.btn_refresh.setText(tr("Refresh"))
        self.progress_bar.setAccessibleName(tr("Installed kernels loading progress"))
        self.table.setAccessibleName(tr("Installed kernel releases table"))
        self.table.setHorizontalHeaderLabels([tr(text) for text in COLUMN_HEADERS])
        self.btn_close.setText(tr("Close"))
        self.btn_remove.setText(tr("Queue Kernel Removal…"))
        if self._loading:
            self.running_kernel_label.setText(
                tr("Querying installed Linux kernels from the DNF5 daemon…")
            )
        elif self._inventory is not None and not self._error_text:
            self._repopulate_preserving_selection(allow_selection=not self._read_only)
            self._update_summary()
            self._sync_warnings()
        else:
            self._sync_warnings()
        self._update_controls()

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            if hasattr(self, "table"):
                self._row_fitter.fit()
        elif event.type() == QEvent.Type.LanguageChange:
            self.retranslate()


__all__ = (
    "COLUMN_HEADERS",
    "KernelCleanupDialog",
)
