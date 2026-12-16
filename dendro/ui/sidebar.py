# dendro/ui/sidebar.py
"""
Navigation sidebar for two-tier hierarchical package categories.
Organizes installed packages across five role/ecosystem sections (each headed by an
umbrella row with indented subcategories) followed by flat peer sections for
session maintenance/queue and package sources/catalog.
Features custom delegate rendering with right-aligned counter pill badges,
typographic section headers with hairline dividers, and full-color FreeDesktop vector icons.
Zero emoji glyphs to prevent Fontconfig shaping and layout crashes.
"""

from __future__ import annotations

from typing import Final

from PyQt6.QtCore import QEvent, QModelIndex, QRect, QRectF, QSize, Qt, pyqtSignal
from PyQt6.QtGui import (
    QBrush,
    QFont,
    QFontMetrics,
    QIcon,
    QPainter,
    QPen,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QListWidget,
    QListWidgetItem,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QWidget,
)

from dendro.core.host_environment import HostEnvironment
from dendro.core.i18n import format_number, tr
from dendro.core.taxonomy import SIDEBAR_SECTIONS, category_spec, sidebar_rows
from dendro.ui.fonts import DETAIL_PT_DELTA, scaled_font
from dendro.ui.icons import app_icon
from dendro.ui.styles import get_delegate_palette, get_resolved_theme_key


# Custom Item Data Roles
class SidebarRoles:
    TagRole: Final[int] = Qt.ItemDataRole.UserRole
    CountRole: Final[int] = Qt.ItemDataRole.UserRole + 1
    IsHeaderRole: Final[int] = Qt.ItemDataRole.UserRole + 2
    IsSubcategoryRole: Final[int] = Qt.ItemDataRole.UserRole + 3
    ParentTagRole: Final[int] = Qt.ItemDataRole.UserRole + 4


# =============================================================================
# Custom Item Delegate for Elevated Sidebar Aesthetics
# =============================================================================


class SidebarItemDelegate(QStyledItemDelegate):
    """
    Renders sidebar items with:
    - Typographic section headers with subtle hairline dividers
    - True hierarchical indentation for subcategories
    - Right-aligned rounded counter pill badges
    - Left-edge accent indicator for selected items
    """

    # Row heights at the default font. They grow with the text; see
    # ``refresh_fonts``.
    MINIMUM_ITEM_HEIGHT = 34
    MINIMUM_HEADER_HEIGHT = 38

    def refresh_fonts(self) -> None:
        """Rebuild every font, metric, icon size, and row height from the app font.

        The delegate caches fonts and metrics for the paint path, so both go
        stale when the user changes their desktop font: rows would keep
        painting at the old size inside old fixed-height slots, and text larger
        than the slot would be clipped.
        """
        self.item_font = scaled_font(weight=QFont.Weight.Medium)
        self.selected_font = scaled_font(bold=True)
        self.header_font = scaled_font(DETAIL_PT_DELTA, bold=True, letter_spacing=0.6)
        self.badge_font = scaled_font(DETAIL_PT_DELTA, bold=True)

        self.fm_item = QFontMetrics(self.item_font)
        self.fm_selected = QFontMetrics(self.selected_font)
        self.fm_header = QFontMetrics(self.header_font)
        self.fm_badge = QFontMetrics(self.badge_font)

        self.icon_size = max(16, self.fm_item.height())

        # Grow each row with its own font and icon instead of pinning pixels.
        self.item_height = max(
            self.MINIMUM_ITEM_HEIGHT,
            self.fm_item.height() + 14,
            self.fm_badge.height() + 10,
            self.icon_size + 12,
        )
        self.header_height = max(
            self.MINIMUM_HEADER_HEIGHT, self.fm_header.height() + 18
        )

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)

        self.refresh_fonts()
        self.current_theme = "auto"
        self._is_high_contrast = get_resolved_theme_key(self.current_theme).endswith(
            "_hc"
        )
        # Precompute palette once to avoid subprocess calls inside the paint loop
        self.pal = get_delegate_palette(self.current_theme)

    def set_theme(self, theme_choice: str):
        self.current_theme = theme_choice
        self._is_high_contrast = get_resolved_theme_key(theme_choice).endswith("_hc")
        self.pal = get_delegate_palette(theme_choice)

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:
        is_header = bool(index.data(SidebarRoles.IsHeaderRole))
        height = self.header_height if is_header else self.item_height
        return QSize(option.rect.width(), height)

    def paint(
        self, painter: QPainter | None, option: QStyleOptionViewItem, index: QModelIndex
    ):
        if painter is None or not index.isValid() or option.rect.isEmpty():
            return
        painter.save()
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)

            # Use precomputed palette (zero disk/subprocess overhead during scrolling)
            pal = self.pal
            rect = option.rect
            is_header = bool(index.data(SidebarRoles.IsHeaderRole))

            # -----------------------------------------------------------------
            # 1. Render Typographic Section Header
            # -----------------------------------------------------------------
            if is_header:
                # Hairline divider above header (skip for the very first item)
                if index.row() > 0:
                    painter.setPen(QPen(pal["border_subtle"], 1))
                    painter.drawLine(
                        rect.left() + 8,
                        rect.top() + 4,
                        rect.right() - 8,
                        rect.top() + 4,
                    )

                header_text = str(index.data(Qt.ItemDataRole.DisplayRole) or "").upper()
                painter.setFont(self.header_font)
                painter.setPen(pal["text_dim"])

                text_rect = QRect(
                    rect.left() + 10,
                    rect.top() + 8,
                    max(0, rect.width() - 20),
                    max(0, rect.height() - 8),
                )
                elided_header = self.fm_header.elidedText(
                    header_text, Qt.TextElideMode.ElideRight, text_rect.width()
                )
                painter.drawText(
                    text_rect,
                    Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                    elided_header,
                )
                return

            # -----------------------------------------------------------------
            # 2. Render Interactive Category Item
            # -----------------------------------------------------------------
            is_selected = bool(option.state & QStyle.StateFlag.State_Selected)
            is_focused = bool(option.state & QStyle.StateFlag.State_HasFocus)
            is_hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
            is_active = bool(option.state & QStyle.StateFlag.State_Active)
            widget_has_focus = (
                option.widget.hasFocus() if option.widget is not None else is_active
            )
            is_active_selection = is_selected and is_active and widget_has_focus
            is_sub = bool(index.data(SidebarRoles.IsSubcategoryRole))

            item_rect = QRectF(
                rect.left() + 4,
                rect.top() + 1,
                max(0.0, rect.width() - 8),
                max(0.0, rect.height() - 2),
            )

            # Background Pill Highlight (Active Focus vs Inactive Window/Focus vs Hover)
            if is_active_selection:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QBrush(pal["bg_selected"]))
                painter.drawRoundedRect(item_rect, 6.0, 6.0)

                # Left Accent Bar
                accent_h = max(0.0, rect.height() - 12)
                if accent_h > 0.0:
                    accent_bar = QRectF(rect.left() + 4, rect.top() + 6, 3.5, accent_h)
                    painter.setBrush(QBrush(pal["accent"]))
                    painter.drawRoundedRect(accent_bar, 1.5, 1.5)
            elif is_selected:
                painter.setPen(
                    QPen(pal["border_strong"], 1.0)
                    if self._is_high_contrast
                    else Qt.PenStyle.NoPen
                )
                painter.setBrush(QBrush(pal["bg_hover"]))
                painter.drawRoundedRect(item_rect, 6.0, 6.0)

                # Subdued Left Indicator Bar for Inactive Selection
                accent_h = max(0.0, rect.height() - 14)
                if accent_h > 0.0:
                    accent_bar = QRectF(rect.left() + 4, rect.top() + 7, 3.0, accent_h)
                    painter.setPen(Qt.PenStyle.NoPen)
                    painter.setBrush(QBrush(pal["text_dim"]))
                    painter.drawRoundedRect(accent_bar, 1.5, 1.5)
            elif is_hover:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QBrush(pal["bg_hover"]))
                painter.drawRoundedRect(item_rect, 6.0, 6.0)

            # Indentation for Subcategories (scales proportionally with icon size)
            icon_size = self.icon_size
            left_offset = rect.left() + (max(26, icon_size + 10) if is_sub else 12)

            # Draw Category Vector Icon
            icon = index.data(Qt.ItemDataRole.DecorationRole)
            icon_y = int(rect.top() + (rect.height() - icon_size) / 2)
            if isinstance(icon, QIcon) and not icon.isNull():
                icon_rect = QRect(left_offset, icon_y, icon_size, icon_size)
                icon.paint(painter, icon_rect, Qt.AlignmentFlag.AlignCenter)
                text_x = left_offset + icon_size + 8
            else:
                text_x = left_offset

            # -----------------------------------------------------------------
            # 3. Draw Right-Aligned Counter Pill Badge
            # -----------------------------------------------------------------
            raw_count = index.data(SidebarRoles.CountRole)
            count = (
                raw_count
                if isinstance(raw_count, int) and not isinstance(raw_count, bool)
                else 0
            )
            pill_width = 0

            if count > 0:
                count_str = format_number(count)
                badge_text_w = self.fm_badge.horizontalAdvance(count_str)
                pill_width = badge_text_w + 12
                pill_height = min(
                    max(1, rect.height() - 4), max(18, self.fm_badge.height() + 4)
                )
                pill_x = max(rect.left() + 4, rect.right() - pill_width - 10)
                pill_y = rect.top() + (rect.height() - pill_height) // 2

                pill_rect = QRectF(pill_x, pill_y, pill_width, pill_height)

                # Subtle rounded badge background
                if is_active_selection:
                    badge_bg = pal["accent"]
                    badge_fg = pal["accent_text"]
                else:
                    badge_bg = pal["bg_card"]
                    badge_fg = pal["text_secondary"]

                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QBrush(badge_bg))
                radius = pill_height / 2.0
                painter.drawRoundedRect(pill_rect, radius, radius)

                # Draw Counter Text
                painter.setFont(self.badge_font)
                painter.setPen(badge_fg)
                painter.drawText(
                    QRect(int(pill_x), int(pill_y), int(pill_width), int(pill_height)),
                    Qt.AlignmentFlag.AlignCenter,
                    count_str,
                )

            # -----------------------------------------------------------------
            # 4. Draw Category Title (Guaranteed Zero Overlap with Badge)
            # -----------------------------------------------------------------
            label_text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
            painter.setFont(self.selected_font if is_selected else self.item_font)

            if is_active_selection:
                painter.setPen(pal["text_selected"])
            elif is_selected or is_hover:
                painter.setPen(pal["text_main"])
            else:
                painter.setPen(pal["text_secondary"])

            # Truncate text cleanly before the pill badge using the active font metrics
            active_fm = self.fm_selected if is_selected else self.fm_item
            avail_width = max(0, (rect.right() - pill_width - 18) - text_x)
            text_rect = QRect(text_x, rect.top(), avail_width, rect.height())
            painter.drawText(
                text_rect,
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                active_fm.elidedText(
                    label_text, Qt.TextElideMode.ElideRight, avail_width
                ),
            )

            # -----------------------------------------------------------------
            # 5. Crisp Focus Ring for Keyboard Navigation
            # -----------------------------------------------------------------
            if is_focused and item_rect.width() > 2.0 and item_rect.height() > 2.0:
                focus_pen = QPen(pal["accent"], 2.0)
                focus_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
                painter.setPen(focus_pen)
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawRoundedRect(
                    item_rect.adjusted(1.0, 1.0, -1.0, -1.0), 5.0, 5.0
                )
        finally:
            painter.restore()


# =============================================================================
# Category Sidebar Container
# =============================================================================


def _build_category_icons() -> dict[str, list[str]]:
    icons: dict[str, list[str]] = {}
    for row in sidebar_rows():
        if row.is_header:
            continue
        spec = category_spec(row.tag)
        if spec is not None:
            icons[row.tag] = list(spec.icon_names)
    return icons


def _build_category_tooltips() -> dict[str, str]:
    tooltips: dict[str, str] = {}
    for row in sidebar_rows():
        if row.is_header:
            continue
        spec = category_spec(row.tag)
        if spec is not None:
            tooltips[row.tag] = spec.tooltip
    return tooltips


class CategorySidebar(QListWidget):
    """Registry-driven, two-tier package taxonomy navigation sidebar."""

    category_selected = pyqtSignal(str)

    # Compatibility views for existing callers.  They are calculated from the
    # central registry rather than independently maintained UI constants.
    # These keep the English message id, not the rendered text: they describe
    # registry structure, and tests compare them against catalog keys.
    CATEGORIES_CONFIG: Final[list[tuple[str, str, bool]]] = [
        (
            ("  " if row.is_subcategory else "") + row.label,
            row.tag,
            row.is_header,
        )
        for row in sidebar_rows()
    ]
    CATEGORY_ICONS: Final[dict[str, list[str]]] = _build_category_icons()
    # Like CATEGORIES_CONFIG, this holds English message ids for structural
    # inspection. Rendered text comes from ``CategorySpec.tooltip_text``.
    CATEGORY_TOOLTIPS: Final[dict[str, str]] = _build_category_tooltips()

    def changeEvent(self, event) -> None:
        """Rebuild the row delegate when the application font changes.

        ``SidebarItemDelegate`` caches fonts, metrics, and row heights, so it
        has to be told when the type scale moves. Without this the sidebar keeps
        painting rows at the font it was built with and the text clips.
        """
        if event is None:
            return
        super().changeEvent(event)
        if event.type() != QEvent.Type.FontChange:
            return
        delegate = getattr(self, "sidebar_delegate", None)
        refresh = getattr(delegate, "refresh_fonts", None)
        if callable(refresh):
            refresh()
            self.scheduleDelayedItemsLayout()
            vp = self.viewport()
            if vp is not None:
                vp.update()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("SidebarList")
        self.setAccessibleName(tr("Package Categories"))
        self.setMinimumWidth(180)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        vbar = self.verticalScrollBar()
        if vbar is not None:
            vbar.setSingleStep(20)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)

        self.sidebar_delegate = SidebarItemDelegate(self)
        self.setItemDelegate(self.sidebar_delegate)
        self._category_items: dict[str, QListWidgetItem] = {}
        self._counts: dict[str, int] = {}
        self._host_environment: HostEnvironment | None = None
        self._last_emitted_tag: str | None = None
        self._init_items()
        initial_item = self.currentItem()
        if initial_item is not None:
            initial_tag = initial_item.data(SidebarRoles.TagRole)
            if isinstance(initial_tag, str) and initial_tag:
                self._last_emitted_tag = initial_tag
        self.currentItemChanged.connect(self._on_current_item_changed)
        self.itemClicked.connect(self._on_item_clicked)

    def set_theme(self, theme_choice: str):
        """Notify the delegate when the active theme changes."""
        self.sidebar_delegate.set_theme(theme_choice)
        vp = self.viewport()
        if vp is not None:
            vp.update()

    @staticmethod
    def _get_category_icon(tag: str) -> QIcon:
        spec = category_spec(tag)
        names = spec.icon_names if spec is not None else ("package-x-generic",)
        return app_icon(f"category-{tag}", *names, "package-x-generic")

    def _init_items(self):
        first_selectable_item: QListWidgetItem | None = None
        for row in sidebar_rows():
            item = QListWidgetItem(row.label_text)
            item.setData(SidebarRoles.TagRole, row.tag)
            item.setData(SidebarRoles.IsHeaderRole, row.is_header)
            item.setData(SidebarRoles.IsSubcategoryRole, row.is_subcategory)
            item.setData(SidebarRoles.ParentTagRole, row.parent_tag)
            item.setData(SidebarRoles.CountRole, 0)
            if row.is_header:
                item.setFlags(Qt.ItemFlag.NoItemFlags)
            else:
                spec = category_spec(row.tag)
                item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                item.setIcon(self._get_category_icon(row.tag))
                if spec is not None:
                    self._apply_item_description(
                        item, spec.tooltip_text, row.parent_tag
                    )
                self._category_items[row.tag] = item
                if first_selectable_item is None:
                    first_selectable_item = item
            self.addItem(item)

        if first_selectable_item is not None:
            self.setCurrentItem(first_selectable_item)

    @staticmethod
    def _apply_item_description(
        item: QListWidgetItem, tooltip: str, parent_tag: str
    ) -> None:
        item.setToolTip(tooltip)
        parent_spec = category_spec(parent_tag) if parent_tag else None
        if parent_spec is not None:
            item.setData(
                Qt.ItemDataRole.AccessibleDescriptionRole,
                tr("Subcategory of {parent}. {tooltip}").format(
                    parent=parent_spec.label_text, tooltip=tooltip
                ),
            )
        else:
            item.setData(Qt.ItemDataRole.AccessibleDescriptionRole, tooltip)

    def retranslate(self) -> None:
        """Rebuild sidebar labels and tooltips in the active language.

        The rows are derived entirely from the taxonomy registry, so refreshing
        means re-reading that registry rather than storing translated text. Row
        identity, selection, and counts are preserved because only the text is
        rewritten, keyed by the stable category tag.
        """
        self.setAccessibleName(tr("Package Categories"))

        for row in sidebar_rows():
            item = self._category_items.get(row.tag)
            if item is None:
                # Section headers carry an empty tag; find them by position
                # among the non-selectable rows instead of recreating the list.
                continue
            item.setText(row.label_text)
            spec = category_spec(row.tag)
            if spec is not None:
                self._apply_item_description(item, spec.tooltip_text, row.parent_tag)

        # Section headers are tagged explicitly with IsHeaderRole. Match them
        # in registry order so disabled category rows are never misclassified.
        headers = [
            item
            for index in range(self.count())
            if (item := self.item(index)) is not None
            and bool(item.data(SidebarRoles.IsHeaderRole))
        ]
        for item, section in zip(headers, SIDEBAR_SECTIONS, strict=False):
            item.setText(section.label_text)

        if self._host_environment is not None:
            self.configure_host_environment(self._host_environment)
        vp = self.viewport()
        if vp is not None:
            vp.update()

    def configure_host_environment(self, environment: HostEnvironment) -> None:
        """Tailor maintenance tooltips to the active host capability policy."""
        self._host_environment = environment
        overrides: dict[str, str] = {}
        if not environment.supports_dnf5_daemon_mutations:
            _title, queue_reason = environment.dnf5_daemon_unavailable(
                tr("queue package changes")
            )
            overrides["queued"] = queue_reason
        if not environment.supports_dnf5_daemon_queries:
            _title, update_reason = environment.dnf5_daemon_unavailable(
                tr("check DNF5 package updates")
            )
            overrides["updates_available"] = update_reason
        if not environment.supports_orphan_detection:
            overrides["orphans"] = environment.feature_unavailable(
                "Orphan package detection"
            )
        if environment.is_atomic_ostree:
            overrides["user_installed"] = tr(
                "Packages added on top of the OSTree base image (layered, local, "
                "or base-override RPMs reported by 'rpm-ostree')."
            )

        for tag, item in self._category_items.items():
            spec = category_spec(tag)
            if spec is None:
                continue
            tooltip = overrides.get(tag, spec.tooltip_text)
            parent_tag = str(item.data(SidebarRoles.ParentTagRole) or "")
            self._apply_item_description(item, tooltip, parent_tag)

    def update_category_counts(self, counts: dict[str, int]):
        """Update right-aligned badges using registry category IDs."""
        for tag, value in counts.items():
            self._counts[tag] = max(0, int(value))
        for tag, item in self._category_items.items():
            item.setData(SidebarRoles.CountRole, self._counts.get(tag, 0))
        vp = self.viewport()
        if vp is not None:
            vp.update()

    def select_category(self, tag: str, *, emit: bool = False) -> bool:
        """Select ``tag`` programmatically without duplicate signal emission."""
        item = self._category_items.get(tag)
        if item is None:
            return False
        self._last_emitted_tag = tag
        previous_blocked = self.blockSignals(not emit)
        try:
            self.setCurrentItem(item)
        finally:
            self.blockSignals(previous_blocked)
        if emit:
            self.category_selected.emit(tag)
        return True

    def _emit_item_tag(self, item: QListWidgetItem | None) -> None:
        if item is None or bool(item.data(SidebarRoles.IsHeaderRole)):
            return
        tag = item.data(SidebarRoles.TagRole)
        if isinstance(tag, str) and tag and tag != self._last_emitted_tag:
            self._last_emitted_tag = tag
            self.category_selected.emit(tag)

    def _on_current_item_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        self._emit_item_tag(current)

    def _on_item_clicked(self, item: QListWidgetItem | None) -> None:
        self._emit_item_tag(item)


__all__ = ("CategorySidebar", "SidebarItemDelegate", "SidebarRoles")
