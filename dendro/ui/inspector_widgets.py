# dendro/ui/inspector_widgets.py
"""Reusable layout containers, chevron disclosure widgets, and stats-grid builders."""

from __future__ import annotations

from typing import Any, Final

from PyQt6.QtCore import QEvent, QModelIndex, QObject, QPointF, QRect, QSize, Qt
from PyQt6.QtGui import (
    QColor,
    QIcon,
    QKeyEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPen,
    QPixmap,
)
from PyQt6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLayoutItem,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStyle,
    QStyleOptionTabWidgetFrame,
    QTreeWidget,
    QVBoxLayout,
    QWidget,
    QWidgetItem,
)

from dendro.core.backend import PackageState
from dendro.core.i18n import tr
from dendro.core.worker_lifecycle import is_qobject_alive
from dendro.ui.segmented_tabs import SegmentedTabWidget
from dendro.ui.styles import get_delegate_palette

#: Message ids for the metadata card. Declared once so the extraction tool can
#: see them; the card itself looks them up rather than repeating the literals
#: in three separate grids.
_STATS_CARD_MESSAGES: Final[tuple[str, ...]] = (
    # Group headings
    "Package",
    "Installation",
    "Update status",
    # Field names
    "Size",
    "Architecture",
    "License",
    "Repository",
    "Type",
    "Installed",
    "Status",
)

_CAPABILITY_SECTIONS: Final[tuple[tuple[str, str, str], ...]] = (
    ("provides", "Provides", "whatrequires"),
    ("requires", "Requires", "provides"),
    ("requires_pre", "Pre-Requires", "provides"),
    ("recommends", "Recommends", "provides"),
    ("suggests", "Suggests", "provides"),
    ("supplements", "Supplements", "provides"),
    ("enhances", "Enhances", "provides"),
    ("conflicts", "Conflicts", "provides"),
    ("obsoletes", "Obsoletes", "provides"),
)

_INSTALLED_INSPECTION_STATES: Final[frozenset[PackageState]] = frozenset(
    {
        PackageState.INSTALLED,
        PackageState.QUEUED_REMOVE,
        PackageState.QUEUED_UPGRADE,
        PackageState.QUEUED_REINSTALL,
        PackageState.QUEUED_DOWNGRADE,
        PackageState.QUEUED_DISTRO_SYNC,
    }
)


def install_event_filter(target: QObject, watcher: QObject) -> None:
    """Attach an event filter across PyQt6 stub typing variants."""
    target_any: Any = target
    target_any.installEventFilter(watcher)


def _box_layout_min_height_for_width(layout: QVBoxLayout, width: int) -> int:
    """Wrapped minimum height of a tab page without inflating stretch items."""
    margins = layout.contentsMargins()
    inner_w = max(1, width - margins.left() - margins.right())
    spacing = max(0, layout.spacing())
    total = margins.top() + margins.bottom()
    visible = 0
    for index in range(layout.count()):
        item = layout.itemAt(index)
        if item is None or item.isEmpty():
            continue
        if visible:
            total += spacing
        visible += 1
        if layout.stretch(index) > 0:
            total += max(0, item.minimumSize().height())
        elif item.hasHeightForWidth():
            total += max(0, item.heightForWidth(inner_w))
        else:
            total += max(0, item.sizeHint().height())
    return total


class _InspectorTabWidget(SegmentedTabWidget):
    """Tab widget whose size hint tracks only the active tab page."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, fill_tabs=True)
        self.currentChanged.connect(self._on_current_tab_changed)

    def _on_current_tab_changed(self, _index: int) -> None:
        self.updateGeometry()
        parent = self.parentWidget()
        if parent is not None:
            layout = parent.layout()
            if layout is not None:
                layout.invalidate()
            parent.updateGeometry()
        self.sync_tab_bar_geometry()

    def _pane_size_for_page(self, content_size: QSize) -> QSize:
        opt = QStyleOptionTabWidgetFrame()
        self.initStyleOption(opt)
        style = self.style()
        styled = (
            style.sizeFromContents(
                QStyle.ContentsType.CT_TabWidget,
                opt,
                content_size,
                self,
            )
            if style is not None
            else content_size
        )
        bar = self.tabBar()
        bar_hint = bar.sizeHint() if bar is not None else QSize(0, 0)
        return QSize(
            max(styled.width(), bar_hint.width()),
            max(styled.height(), bar_hint.height() + content_size.height()),
        )

    def minimumSizeHint(self) -> QSize:
        page = self.currentWidget()
        if page is None:
            return super().minimumSizeHint()
        return self._pane_size_for_page(page.minimumSizeHint())

    def sizeHint(self) -> QSize:
        return self.minimumSizeHint()

    def hasHeightForWidth(self) -> bool:
        page = self.currentWidget()
        layout = page.layout() if page is not None else None
        return bool(isinstance(layout, QVBoxLayout) and layout.hasHeightForWidth())

    def heightForWidth(self, width: int) -> int:
        min_hint = self.minimumSizeHint().height()
        page = self.currentWidget()
        layout = page.layout() if page is not None else None
        if not isinstance(layout, QVBoxLayout) or not layout.hasHeightForWidth():
            return min_hint
        page_w = max(1, width - 4)
        page_h = _box_layout_min_height_for_width(layout, page_w)
        return max(min_hint, self._pane_size_for_page(QSize(page_w, page_h)).height())


class _WrappingButtonRowLayout(QLayout):
    """Responsive button bar that stays single-row when wide and wraps when narrow."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        h_spacing: int = 8,
        v_spacing: int = 6,
    ) -> None:
        super().__init__(parent)
        self._items: list[tuple[QLayoutItem, int]] = []
        self._h_spacing = h_spacing
        self._v_spacing = v_spacing

    def addItem(self, a0: QLayoutItem | None) -> None:
        if a0 is not None:
            self._items.append((a0, 1))

    def addWeightedWidget(self, widget: QWidget, weight: int = 1) -> None:
        self.addChildWidget(widget)
        self._items.append((QWidgetItem(widget), max(1, weight)))
        self.invalidate()

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int) -> QLayoutItem | None:
        if 0 <= index < len(self._items):
            return self._items[index][0]
        return None

    def takeAt(self, index: int) -> QLayoutItem | None:
        if 0 <= index < len(self._items):
            item, _weight = self._items.pop(index)
            return item
        return None

    def expandingDirections(self) -> Qt.Orientation:
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, a0: int) -> int:
        return self._do_layout(QRect(0, 0, max(1, a0), 0), test_only=True)

    def setGeometry(self, a0: QRect) -> None:
        super().setGeometry(a0)
        self._do_layout(a0, test_only=False)

    def _visible_entries(self) -> list[tuple[QLayoutItem, int]]:
        visible: list[tuple[QLayoutItem, int]] = []
        for item, weight in self._items:
            widget = item.widget()
            if widget is not None:
                if is_qobject_alive(widget) and not widget.isHidden():
                    visible.append((item, weight))
            elif not item.isEmpty():
                visible.append((item, weight))
        return visible

    def _resolved_margins(self) -> tuple[int, int, int, int]:
        m0, m1, m2, m3 = self.getContentsMargins()
        return m0 or 0, m1 or 0, m2 or 0, m3 or 0

    def sizeHint(self) -> QSize:
        left, top, right, bottom = self._resolved_margins()
        visible = self._visible_entries()
        width = 0
        height = 0
        for index, (item, _weight) in enumerate(visible):
            hint = item.sizeHint()
            width += hint.width()
            if index > 0:
                width += self._h_spacing
            height = max(height, hint.height())
        return QSize(width + left + right, height + top + bottom)

    def minimumSize(self) -> QSize:
        left, top, right, bottom = self._resolved_margins()
        max_w = 0
        max_h = 0
        for item, _weight in self._visible_entries():
            hint = item.sizeHint()
            max_w = max(max_w, min(hint.width(), 160))
            max_h = max(max_h, hint.height())
        return QSize(max_w + left + right, max_h + top + bottom)

    def _do_layout(self, rect: QRect, *, test_only: bool) -> int:
        left, top, right, bottom = self._resolved_margins()
        effective = rect.adjusted(left, top, -right, -bottom)
        avail_w = max(1, effective.width())

        rows: list[list[tuple[QLayoutItem, int, int, int]]] = []
        current_row: list[tuple[QLayoutItem, int, int, int]] = []
        current_w = 0

        for item, weight in self._visible_entries():
            hint = item.sizeHint()
            item_w = min(hint.width(), avail_w)
            item_h = hint.height()
            needed = item_w if not current_row else self._h_spacing + item_w
            if current_row and current_w + needed > avail_w:
                rows.append(current_row)
                current_row = [(item, item_w, item_h, weight)]
                current_w = item_w
            else:
                current_row.append((item, item_w, item_h, weight))
                current_w += needed
        if current_row:
            rows.append(current_row)

        y = effective.y()
        for row_index, row in enumerate(rows):
            if row_index > 0:
                y += self._v_spacing
            row_h = max(ih for _item, _iw, ih, _w in row)
            used_w = sum(iw for _item, iw, _ih, _w in row) + self._h_spacing * max(
                0, len(row) - 1
            )
            leftover = max(0, avail_w - used_w)
            total_weight = sum(weight for _item, _iw, _ih, weight in row)
            x = effective.x()
            distributed = 0
            for idx, (item, iw, _ih, weight) in enumerate(row):
                if idx == len(row) - 1:
                    extra = leftover - distributed
                else:
                    extra = (leftover * weight) // max(1, total_weight)
                    distributed += extra
                alloc_w = iw + extra
                if not test_only:
                    item.setGeometry(QRect(x, y, alloc_w, row_h))
                x += alloc_w + self._h_spacing
            y += row_h

        return (y - effective.y()) + top + bottom


def _disclosure_chevron_icon(color: QColor, *, expanded: bool, size: int = 14) -> QIcon:
    """Paint a crisp HiDPI disclosure chevron matching the tree view strokes."""
    scale = 2
    side = max(12, int(size))
    pixmap = QPixmap(side * scale, side * scale)
    pixmap.setDevicePixelRatio(scale)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    if painter.isActive():
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            pen = QPen(color)
            pen.setWidthF(1.7)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)

            cx = side / 2.0
            cy = side / 2.0
            path = QPainterPath()
            if expanded:
                path.moveTo(cx - 3.8, cy + 1.9)
                path.lineTo(cx, cy - 1.9)
                path.lineTo(cx + 3.8, cy + 1.9)
            else:
                path.moveTo(cx - 3.8, cy - 1.9)
                path.lineTo(cx, cy + 1.9)
                path.lineTo(cx + 3.8, cy - 1.9)
            painter.drawPath(path)
        finally:
            painter.end()
    return QIcon(pixmap)


class _CollapsibleSectionButton(QPushButton):
    """Checkable section toggle with a muted right-aligned summary when collapsed."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self._compact_summary: str = ""
        self._preview_color: QColor = QColor("#888ea8")

    def set_compact_summary(self, summary: str) -> None:
        normalized = (summary or "").strip()
        if normalized != self._compact_summary:
            self._compact_summary = normalized
            self.update()

    def set_preview_color(self, color: QColor) -> None:
        if color != self._preview_color:
            self._preview_color = QColor(color)
            self.update()

    def keyPressEvent(self, e: QKeyEvent | None) -> None:
        if e is None:
            return
        if self.isEnabled() and e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
            e.accept()
            return
        super().keyPressEvent(e)

    def paintEvent(self, a0: QPaintEvent | None) -> None:
        if a0 is None:
            return
        super().paintEvent(a0)
        if self.isChecked() or not self._compact_summary:
            return
        fm = self.fontMetrics()
        pad = 10
        icon_gap = (self.iconSize().width() + 8) if not self.icon().isNull() else 0
        title_width = fm.horizontalAdvance(self.text())
        if self.layoutDirection() == Qt.LayoutDirection.RightToLeft:
            left = pad
            right = self.width() - (pad + icon_gap + title_width + 14)
            align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        else:
            left = pad + icon_gap + title_width + 14
            right = self.width() - pad
            align = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        avail = right - left
        if avail < 48:
            return
        elided = fm.elidedText(
            self._compact_summary, Qt.TextElideMode.ElideRight, avail
        )
        painter = QPainter(self)
        if not painter.isActive():
            return
        try:
            painter.setPen(self._preview_color)
            painter.setFont(self.font())
            painter.drawText(QRect(left, 0, avail, self.height()), align, elided)
        finally:
            painter.end()


class _PanelScrollArea(QScrollArea):
    """Single outer scroll area whose minimum height stays compact."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setSizeAdjustPolicy(QScrollArea.SizeAdjustPolicy.AdjustIgnored)

    def minimumSizeHint(self) -> QSize:
        hint = super().minimumSizeHint()
        return QSize(min(180, hint.width()), min(16, hint.height()))


def build_stats_card(
    stat_names: dict[str, QLabel],
    stat_values: dict[str, QLabel],
    stat_chips: dict[str, QFrame],
    stat_name_width: int,
) -> QFrame:
    """Build the three-group package metadata card and populate lookup dictionaries."""
    stat_name_width = max(1, int(stat_name_width))
    stats_frame = QFrame()
    stats_frame.setObjectName("StatGridCard")
    stats_outer = QVBoxLayout(stats_frame)
    stats_outer.setContentsMargins(12, 6, 12, 6)
    stats_outer.setSpacing(0)

    def field_cell(
        attribute: str,
        field_name: str,
        grid: QGridLayout,
        row: int,
        *,
        pill: bool = False,
    ) -> None:
        name = QLabel(tr(field_name))
        name.setProperty("fieldName", field_name)
        name.setObjectName("StatFieldName")
        name.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        name.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Preferred)
        name.setFixedWidth(stat_name_width)
        grid.addWidget(name, row, 0)
        stat_names[attribute] = name

        value = QLabel("-")
        value.setObjectName("StatFieldValue")
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setProperty("muted", True)
        value.setWordWrap(True)
        value.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        stat_values[attribute] = value

        if pill:
            value.setWordWrap(False)
            value.setAlignment(
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
            )
            chip = QFrame()
            chip.setObjectName("StatStatusChip")
            chip_row = QHBoxLayout(chip)
            chip_row.setContentsMargins(10, 3, 10, 3)
            chip_row.setSpacing(0)
            chip_row.addWidget(value)
            chip.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
            holder = QWidget()
            holder_row = QHBoxLayout(holder)
            holder_row.setContentsMargins(0, 0, 0, 0)
            holder_row.setSpacing(0)
            holder_row.addWidget(chip)
            holder_row.addStretch(1)
            grid.addWidget(holder, row, 1)
            stat_chips[attribute] = chip
            return
        grid.addWidget(value, row, 1)

    def field_group(
        title: str, fields: list[tuple[str, str]], *, pill_first: bool = False
    ) -> QVBoxLayout:
        group = QVBoxLayout()
        group.setContentsMargins(0, 0, 0, 0)
        group.setSpacing(2)

        heading = QLabel(tr(title))
        heading.setProperty("fieldName", title)
        heading.setObjectName("StatGroupTitle")
        group.addWidget(heading)

        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(3)
        grid.setColumnStretch(0, 0)
        grid.setColumnStretch(1, 1)
        grid.setColumnMinimumWidth(0, stat_name_width)
        for row, (attribute, field_name) in enumerate(fields):
            field_cell(
                attribute,
                field_name,
                grid,
                row,
                pill=pill_first and row == 0,
            )
        group.addLayout(grid)
        return group

    def add_group(group: QVBoxLayout) -> QWidget:
        container = QWidget()
        container.setLayout(group)
        stats_outer.addWidget(container)
        return container

    def add_separator() -> None:
        rule = QFrame()
        rule.setObjectName("StatSeparator")
        rule.setFixedHeight(1)
        stats_outer.addSpacing(5)
        stats_outer.addWidget(rule)
        stats_outer.addSpacing(5)

    add_group(
        field_group(
            "Package",
            [
                ("lbl_size", "Size"),
                ("lbl_arch", "Architecture"),
                ("lbl_license", "License"),
                ("lbl_repo", "Repository"),
            ],
        )
    )
    add_separator()
    add_group(
        field_group(
            "Installation",
            [
                ("lbl_install_type", "Type"),
                ("lbl_installed_on", "Installed"),
            ],
        )
    )
    add_separator()
    add_group(
        field_group(
            "Update status",
            [("lbl_upgrade_status", "Status")],
            pill_first=True,
        )
    )
    return stats_frame


class ChevronTreeWidget(QTreeWidget):
    """QTreeWidget that paints crisp HiDPI vector disclosure chevrons directly.

    QSS ``QTreeView::branch`` rules suppress Qt's native ``PE_IndicatorBranch``
    arrow unless an SVG marker URL is attached; painting the vector chevron in
    ``drawBranches()`` guarantees crisp, theme-matched disclosures even when
    disk marker caches or SVG plugins are unavailable.
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._explicit_chevron_color = False
        self._chevron_color = QColor(get_delegate_palette("auto")["accent"])

    def set_chevron_color(self, color: QColor) -> None:
        self._explicit_chevron_color = True
        resolved = QColor(color)
        if resolved != self._chevron_color:
            self._chevron_color = resolved
            if (vp := self.viewport()) is not None:
                vp.update()

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if not self._explicit_chevron_color and event.type() in (
            QEvent.Type.PaletteChange,
            QEvent.Type.StyleChange,
        ):
            resolved = QColor(get_delegate_palette("auto")["accent"])
            if resolved != self._chevron_color:
                self._chevron_color = resolved
                if (vp := self.viewport()) is not None:
                    vp.update()

    def drawBranches(
        self, painter: QPainter | None, rect: QRect, index: QModelIndex
    ) -> None:
        if (
            painter is None
            or not rect.isValid()
            or rect.width() <= 0
            or rect.height() <= 0
        ):
            return
        model = self.model()
        if model is None or not model.hasChildren(index):
            return

        painter.save()
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)

            pen = QPen(self._chevron_color)
            pen.setWidthF(1.8)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)

            cx = rect.center().x()
            cy = rect.center().y()

            path = QPainterPath()
            if self.isExpanded(index):
                path.moveTo(QPointF(cx - 4.0, cy - 1.8))
                path.lineTo(QPointF(cx, cy + 2.2))
                path.lineTo(QPointF(cx + 4.0, cy - 1.8))
            else:
                path.moveTo(QPointF(cx - 2.2, cy - 4.0))
                path.lineTo(QPointF(cx + 1.8, cy))
                path.lineTo(QPointF(cx - 2.2, cy + 4.0))

            painter.drawPath(path)
        finally:
            painter.restore()


__all__ = (
    "_CAPABILITY_SECTIONS",
    "_INSTALLED_INSPECTION_STATES",
    "_STATS_CARD_MESSAGES",
    "ChevronTreeWidget",
    "_CollapsibleSectionButton",
    "_InspectorTabWidget",
    "_PanelScrollArea",
    "_WrappingButtonRowLayout",
    "_disclosure_chevron_icon",
    "build_stats_card",
    "install_event_filter",
)
