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
"""

import weakref
from typing import Any, cast

from PyQt6.QtCore import QEvent, QObject
from PyQt6.QtWidgets import QAbstractItemView

from dendro.core.worker_lifecycle import is_qobject_alive


class WholeRowFitter(QObject):
    """Resize ``view`` so its viewport holds only complete rows.

    Install on the view with ``view.installEventFilter(fitter)`` after the rows
    exist. The fitter re-runs on every resize and exposes :meth:`fit` for the
    caller to run once after populating, since the row height is only known once
    rows exist.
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
