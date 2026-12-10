"""Keep a table's visible area a whole number of rows.

A table's height comes from its layout -- a splitter, a dialog, a resize -- while
its rows are a fixed height. Those two rarely agree, so the view paints the next
row's top sliver at its bottom edge and clips whatever the row draws there. In
the repository list that clipped the bottom of a status checkbox; in a manifest
of text it clips the glyphs and reads as a strikethrough.

Pixel-scrolled views cannot avoid this by themselves: ``QAbstractItemView``
sizes its viewport to whatever rectangle it is given, and
``setViewportMargins`` is overwritten by ``QTableView::updateGeometries`` on the
next pass, so the partial row is not reachable that way.

Shrinking the view to the largest whole multiple of the row height leaves the
remainder to the layout that owns it. The guard makes the pass idempotent: the
height is only written when it differs from the snapped value, and a snapped
view reports a zero remainder, so the next pass does nothing.

Inventory-style tables have a second, independent layout failure: Qt's default
column width is 100px and ``QTableView.wordWrap`` is true, so a companion
window whose inventory arrives before the first layout paints every heading
wrapped into a scrunched strip. Fitting is deferred until a later reload that
happens to see a real viewport. :func:`fit_table_columns` sizes each section
to its heading and widest cell, then hands leftover (or missing) width to the
descriptive columns instead of dumping it into Size.
"""

from __future__ import annotations

import weakref
from collections.abc import Sequence
from typing import Any, Final, cast

from PyQt6.QtCore import QEvent, QObject, Qt
from PyQt6.QtGui import QFont, QFontMetrics
from PyQt6.QtWidgets import QAbstractItemView, QTableWidget

from dendro.core.worker_lifecycle import is_qobject_alive

# Header/cell padding (7px each side) plus a small safety margin.
CELL_PADDING: Final[int] = 22
# Letter spacing the stylesheet applies to ``QHeaderView::section``.
HEADER_LETTER_SPACING: Final[float] = 0.3
# A sorted heading draws its arrow at the trailing edge, over the label.
SORT_INDICATOR_WIDTH: Final[int] = 14


class WholeRowFitter(QObject):
    """Resize ``view`` so its viewport holds only complete rows.

    Installs itself on the view, its viewport, and its parent. Callers may
    still ``view.installEventFilter(fitter)``; a second install is harmless
    because :meth:`fit` is idempotent. The fitter re-runs on every resize and
    exposes :meth:`fit` for the caller to run once after populating, since the
    row height is only known once rows exist.
    """

    def __init__(self, view: QAbstractItemView) -> None:
        super().__init__(cast(Any, view))
        self._view_ref = weakref.ref(view)
        self._fitting = False
        self._pending_refit = False
        self._floor = 0
        self._default_min_height = view.minimumHeight()
        self._default_max_height = view.maximumHeight()
        self._capped = False
        self._floor_applied = False
        parent = view.parentWidget()
        self._parent_ref: weakref.ref[object] | None = (
            weakref.ref(parent) if parent is not None else None
        )
        if parent is not None:
            cast(Any, parent).installEventFilter(self)
        viewport = view.viewport()
        self._viewport_ref: weakref.ref[object] | None = (
            weakref.ref(viewport) if viewport is not None else None
        )
        if viewport is not None:
            cast(Any, viewport).installEventFilter(self)
        # Show / ParentChange are delivered to the view itself. Without this
        # install those events never reach eventFilter, which is how a table
        # that created a fitter but forgot ``installEventFilter`` stayed
        # clipped until a later reload happened to call :meth:`fit`.
        cast(Any, view).installEventFilter(self)

    def _view(self) -> QAbstractItemView | None:
        view = self._view_ref()
        return view if is_qobject_alive(view) else None

    def _parent(self) -> QObject | None:
        ref = self._parent_ref
        if ref is None:
            return None
        parent = ref()
        return cast(QObject, parent) if is_qobject_alive(parent) else None

    def _viewport(self) -> QObject | None:
        ref = self._viewport_ref
        if ref is None:
            return None
        viewport = ref()
        return cast(QObject, viewport) if is_qobject_alive(viewport) else None

    def _release_height_cap(self) -> None:
        view = self._view()
        if view is None:
            return
        if self._capped:
            self._capped = False
            view.setMaximumHeight(self._default_max_height)

    def release_cap(self) -> None:
        """Allow the view to reclaim vertical space when sibling widgets hide."""
        self._release_height_cap()

    def _release_height_floor(self) -> None:
        view = self._view()
        if view is None:
            return
        if self._floor_applied:
            self._floor_applied = False
            self._floor = self._default_min_height
            view.setMinimumHeight(self._default_min_height)

    def eventFilter(self, watched: QObject | None, event: QEvent | None) -> bool:
        if event is None:
            return False
        event_type = event.type()
        view = self._view()
        if view is None:
            return False
        parent = self._parent()
        if watched is parent and event_type == QEvent.Type.Resize:
            self._release_height_cap()
            return False
        viewport = self._viewport()
        if watched is viewport and event_type == QEvent.Type.Resize:
            # Run after QAbstractScrollArea::resizeEvent lays out the viewport,
            # otherwise view.height() reflects the new size while viewport().height()
            # still holds the previous one and chrome absorbs the delta.
            if self._fitting:
                self._pending_refit = True
            else:
                self.fit()
            return False
        if watched is view and view is not None:
            if event_type == QEvent.Type.ParentAboutToChange:
                if parent is not None:
                    parent.removeEventFilter(cast(Any, self))
                self._parent_ref = None
            elif event_type == QEvent.Type.ParentChange:
                new_parent = view.parentWidget()
                if new_parent is not parent:
                    if parent is not None:
                        parent.removeEventFilter(cast(Any, self))
                    self._parent_ref = (
                        weakref.ref(new_parent) if new_parent is not None else None
                    )
                    if new_parent is not None:
                        cast(Any, new_parent).installEventFilter(self)
            elif event_type == QEvent.Type.Show:
                current_viewport = view.viewport()
                if current_viewport is not viewport:
                    if viewport is not None:
                        viewport.removeEventFilter(cast(Any, self))
                    self._viewport_ref = (
                        weakref.ref(current_viewport)
                        if current_viewport is not None
                        else None
                    )
                    if current_viewport is not None:
                        cast(Any, current_viewport).installEventFilter(self)
                self.fit()
        return False

    def fit(self) -> None:
        """Shrink the view to a whole number of rows without locking min height."""
        view: Any = self._view()
        if view is None or self._fitting:
            return
        # An empty table has no partial row to fix, and shrinking it would only
        # open a gap below its frame.
        model = view.model()
        if model is None or model.rowCount() == 0:
            self._release_height_cap()
            self._release_height_floor()
            return
        # ``sizeHintForRow`` is the delegate's preferred content height, not the
        # height the row is actually laid out at -- for these tables it reports
        # 27 against a real 30. Dividing by it leaves a remainder that no amount
        # of resizing removes, so take the laid-out height first.
        row_height = view.rowHeight(0)
        if row_height <= 0:
            header = view.verticalHeader()
            row_height = header.defaultSectionSize() if header is not None else 0
        if row_height <= 0:
            return

        # Shrinking the view can hide the horizontal scrollbar, which is part of
        # the chrome, so re-measure only after the viewport itself receives a
        # resize event (never loop on a stale viewport height after
        # setMaximumHeight changes view.height() synchronously).
        self._fitting = True
        try:
            for _ in range(4):
                self._pending_refit = False
                viewport = view.viewport()
                if viewport is None:
                    break
                viewport_height = viewport.height()
                chrome = view.height() - viewport_height
                in_layout = (
                    view.parentWidget() is not None
                    and view.isVisible()
                    and view.height() > 0
                )
                if in_layout:
                    floor = max(self._default_min_height, chrome + row_height)
                    if view.maximumHeight() < floor:
                        view.setMaximumHeight(self._default_max_height)
                        self._capped = False
                    if view.minimumHeight() != floor:
                        view.setMinimumHeight(floor)
                        self._floor = floor
                        self._floor_applied = True
                if viewport_height % row_height == 0:
                    if not self._pending_refit:
                        return
                    continue
                target = viewport_height // row_height * row_height + chrome
                if target <= chrome:
                    if not in_layout:
                        # Not even one row fits; leave a standalone view alone
                        # rather than collapsing it to nothing.
                        return
                    target = chrome + row_height
                if target == view.height():
                    if not self._pending_refit:
                        return
                    continue
                if view.parentWidget() is not None:
                    view.setMaximumHeight(target)
                    self._capped = True
                else:
                    view.resize(view.width(), target)
                if not self._pending_refit:
                    return
        finally:
            self._pending_refit = False
            self._fitting = False


def configure_eliding_table(table: QTableWidget) -> None:
    """Stop cells wrapping so columns size to content instead of scrunching.

    ``QTableView.wordWrap`` defaults to true. Combined with Qt's 100px default
    section width, every inventory heading wraps onto extra lines until a later
    fit pass (an update, a refresh) happens to see a real viewport.
    """
    table.setWordWrap(False)
    table.setTextElideMode(Qt.TextElideMode.ElideRight)


def fit_table_columns(
    table: QTableWidget,
    *,
    expand_columns: Sequence[int] = (),
    expand_weights: Sequence[int] | None = None,
    row_fitter: WholeRowFitter | None = None,
    cell_padding: int = CELL_PADDING,
    header_letter_spacing: float = HEADER_LETTER_SPACING,
    sort_indicator_width: int = SORT_INDICATOR_WIDTH,
    min_expand_width: int = 0,
) -> None:
    """Size ``table`` columns to their heading and widest cell.

    Extra viewport width is shared across ``expand_columns`` (weighted when
    ``expand_weights`` is given) instead of stretching the last section — that
    is what used to dump leftover space into Size. Content widths are applied
    even when the viewport is still 0px, so an inventory that arrives before
    ``show`` does not stay on Qt's 100px default until a later reload.
    """
    header = table.horizontalHeader()
    if header is None:
        return
    if row_fitter is not None:
        row_fitter.release_cap()

    metrics = QFontMetrics(table.font())
    heading_font = QFont(header.font())
    heading_font.setWeight(QFont.Weight.Bold)
    header_metrics = QFontMetrics(heading_font)
    icon_size = table.iconSize()
    icon_extra = icon_size.width() + 8 if icon_size.width() > 0 else 22

    needed: list[int] = []
    for column in range(table.columnCount()):
        width = 0
        for row in range(table.rowCount()):
            item = table.item(row, column)
            if item is None:
                continue
            text_width = metrics.horizontalAdvance(item.text())
            if not item.icon().isNull():
                text_width += icon_extra
            width = max(width, text_width)
        heading = table.horizontalHeaderItem(column)
        if heading is not None:
            label = heading.text().upper()
            width = max(
                width,
                header_metrics.horizontalAdvance(label)
                + int(header_letter_spacing * len(label)),
            )
        needed.append(width + cell_padding)

    sorted_column = header.sortIndicatorSection()
    if 0 <= sorted_column < len(needed):
        needed[sorted_column] += sort_indicator_width

    viewport = table.viewport()
    available = viewport.width() if viewport is not None else 0
    expand = [column for column in expand_columns if 0 <= column < len(needed)]
    if available > 0 and expand:
        weights = (
            list(expand_weights) if expand_weights is not None else [1] * len(expand)
        )
        if len(weights) != len(expand):
            weights = [1] * len(expand)
        total = sum(needed)
        if total < available:
            surplus = available - total
            weight_sum = sum(weights) or 1
            allocated = 0
            for index, column in enumerate(expand):
                extra = (
                    surplus - allocated
                    if index == len(expand) - 1
                    else (surplus * weights[index]) // weight_sum
                )
                needed[column] += extra
                allocated += extra
        elif total > available:
            excess = total - available
            for column in expand:
                if excess <= 0:
                    break
                floor = max(min_expand_width, needed[column] // 2)
                give = min(excess, max(0, needed[column] - floor))
                needed[column] -= give
                excess -= give

    for column, width in enumerate(needed):
        header.resizeSection(column, width)
    if row_fitter is not None:
        row_fitter.fit()
