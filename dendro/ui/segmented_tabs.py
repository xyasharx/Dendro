"""Shared segmented-pill tab widgets that keep consistent widths across Qt styles."""

from __future__ import annotations

from PyQt6.QtCore import QCoreApplication, QEvent, QSize, Qt
from PyQt6.QtWidgets import QTabBar, QTabWidget, QWidget


class SegmentedTabBar(QTabBar):
    """Tab bar for segmented-pill tabs with optional proportional full-width fill.

    Standard ``QTabBar.setExpanding(True)`` forces every tab to equal width,
    which elides longer labels (such as ``Capabilities`` or ``Required By``)
    while giving short labels (such as ``Files``) excessive whitespace. When
    ``fill_tabs=True``, this subclass preserves ``expanding() == False`` and
    keeps every tab at least as wide as its intrinsic text width, distributing
    any leftover bar width evenly across all tabs so the pills span the full
    track cleanly without elision.
    """

    def __init__(
        self, parent: QWidget | None = None, *, fill_tabs: bool = False
    ) -> None:
        super().__init__(parent)
        self._fill_tabs = bool(fill_tabs)
        self.setDrawBase(False)
        self.setExpanding(False)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

    def intrinsic_width(self) -> int:
        """Return total width required by all tab labels at their natural size."""
        total = 0
        for index in range(self.count()):
            total += super().tabSizeHint(index).width()
        return total

    def minimumSizeHint(self) -> QSize:
        base = super().minimumSizeHint()
        if self.count() <= 0:
            return base
        return QSize(self.intrinsic_width(), base.height())

    def sizeHint(self) -> QSize:
        base = super().sizeHint()
        if self.count() <= 0:
            return base
        return QSize(self.intrinsic_width(), base.height())

    def tabSizeHint(self, index: int) -> QSize:
        base = super().tabSizeHint(index)
        count = self.count()
        if not self._fill_tabs or count <= 0 or index < 0 or index >= count:
            return base
        total_intrinsic = self.intrinsic_width()
        target_w = self.width()
        parent = self.parentWidget()
        if parent is not None and parent.width() > target_w:
            target_w = parent.width()
        if target_w <= total_intrinsic:
            return base
        extra = target_w - total_intrinsic
        add = extra // count + (1 if index < (extra % count) else 0)
        return QSize(base.width() + add, base.height())

    def relayout_tabs(self) -> None:
        """Force QTabBar to recompute tab rects after width/font/label changes."""
        if self.count() <= 0 or self.width() <= 0:
            return
        QCoreApplication.sendEvent(self, QEvent(QEvent.Type.LayoutRequest))


class SegmentedTabWidget(QTabWidget):
    """QTabWidget whose segmented pill track always spans the full widget width.

    Qt styles such as KDE Breeze and Windows size a ``QTabBar`` to its
    intrinsic ``sizeHint()`` width whenever ``documentMode(True)`` and
    ``expanding(False)`` are set, leaving the pill bar noticeably narrower than
    the pane below it. Stretching the tab bar geometry to ``self.width()``
    ensures visual parity across Fusion, Breeze, Adwaita, and Windows.
    """

    def __init__(
        self, parent: QWidget | None = None, *, fill_tabs: bool = False
    ) -> None:
        super().__init__(parent)
        self._syncing_tab_bar = False
        self.setTabBar(SegmentedTabBar(self, fill_tabs=fill_tabs))
        self.setDocumentMode(True)
        bar = self.tabBar()
        if bar is not None:
            bar.setDrawBase(False)
            bar.setExpanding(False)
            bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

    def sync_tab_bar_geometry(self, *, relayout: bool = False) -> None:
        """Keep the segmented pill bar spanning the full width of the tab widget."""
        if self._syncing_tab_bar or self.width() <= 0:
            return
        bar = self.tabBar()
        if bar is None:
            return
        self._syncing_tab_bar = True
        try:
            target_h = bar.sizeHint().height() or bar.height()
            if target_h <= 0:
                return
            if bar.x() != 0 or bar.width() != self.width() or bar.height() != target_h:
                bar.setGeometry(0, bar.y(), self.width(), target_h)
            if relayout and isinstance(bar, SegmentedTabBar):
                bar.relayout_tabs()
        finally:
            self._syncing_tab_bar = False

    def setTabText(self, index: int, label: str | None) -> None:
        super().setTabText(index, label)
        self.sync_tab_bar_geometry(relayout=True)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.sync_tab_bar_geometry()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.sync_tab_bar_geometry(relayout=True)

    def changeEvent(self, event) -> None:
        super().changeEvent(event)
        if event.type() in (
            QEvent.Type.FontChange,
            QEvent.Type.StyleChange,
            QEvent.Type.LayoutDirectionChange,
        ):
            self.sync_tab_bar_geometry(relayout=True)

    def tabInserted(self, index: int) -> None:
        super().tabInserted(index)
        self.sync_tab_bar_geometry(relayout=True)

    def tabRemoved(self, index: int) -> None:
        super().tabRemoved(index)
        self.sync_tab_bar_geometry(relayout=True)
