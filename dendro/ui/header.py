# dendro/ui/header.py
"""
Top toolbar header container:
Houses a compact search bar with inline remote-search and filter-reference actions,
contextual update/orphan chips, grouped Packages & System dropdown menus,
inspector toggle, Preferences button, and primary transaction CTA controls.
Uses Dendro-bundled SVG icons, falling back to FreeDesktop theme icons; no font emoji glyphs.
"""

from __future__ import annotations

import html
import itertools
import os
from typing import Any, cast

from PyQt6.QtCore import (
    QEvent,
    QObject,
    QPoint,
    QPointF,
    QRect,
    QSignalBlocker,
    QSize,
    Qt,
    QTimer,
    pyqtSignal,
)
from PyQt6.QtGui import QAction, QKeyEvent, QMouseEvent
from PyQt6.QtWidgets import (
    QApplication,
    QCompleter,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLayoutItem,
    QLineEdit,
    QMenu,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from dendro.core.host_environment import HostEnvironment
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.models import SIZE_CONSTRAINT_PATTERN
from dendro.core.taxonomy import category_label, sidebar_category_ids
from dendro.core.worker_lifecycle import is_qobject_alive
from dendro.ui.design_tokens import DIALOG_MARGINS, SPACE_MD
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import app_icon, theme_icon
from dendro.ui.styles import _debug_log
from dendro.ui.window_placement import fit_size_to_available_geometry

# Valid search filter keys and canonical options for validation and autocompletion
VALID_FILTER_KEYS = {
    "status",
    "type",
    "interface",
    "arch",
    "cat",
    "category",
    "sub",
    "subcategory",
    "pillar",
    "parent",
    "tag",
    "size",
    "repo",
    "license",
    "evidence",
    "source",
    "scope",
    "metadata",
    "security",
    "severity",
    "provides",
    "whatprovides",
    "whatrequires",
}

VALID_FILTER_VALUES = {
    "status": {
        "update",
        "upgradable",
        "upgrade",
        "orphan",
        "user",
        "userinstalled",
        "manual",
        "dep",
        "dependency",
        "weak",
        "group",
        "queued",
        "installed",
        "available",
        "remote",
        "layered",
        "override",
        "base",
        "locked",
        "versionlocked",
    },
    "type": {
        "gui",
        "desktop",
        "app",
        "cli",
        "terminal",
        "tool",
        "service",
        "daemon",
        "systemd",
        "lib",
        "library",
        "c_lib",
    },
    "interface": {
        "gui",
        "desktop",
        "app",
        "cli",
        "terminal",
        "tool",
        "service",
        "daemon",
        "systemd",
        "lib",
        "library",
        "c_lib",
    },
    "pillar": {
        "apps",
        "cli",
        "hardware",
        "system",
        "libs",
        "maintenance",
        "pillar_apps",
        "pillar_cli",
        "pillar_hardware",
        "pillar_system",
        "pillar_libs",
        "pillar_maintenance",
    },
    "parent": {
        "apps",
        "cli",
        "hardware",
        "system",
        "libs",
        "maintenance",
        "pillar_apps",
        "pillar_cli",
        "pillar_hardware",
        "pillar_system",
        "pillar_libs",
        "pillar_maintenance",
    },
    "evidence": {
        "manual_override",
        "appstream",
        "desktop_entry",
        "rpm_manifest",
        "fedora_comps",
        "name_heuristic",
        "insufficient_metadata",
    },
    "source": {
        "manual_override",
        "appstream",
        "desktop_entry",
        "rpm_manifest",
        "fedora_comps",
        "name_heuristic",
        "insufficient_metadata",
    },
    "scope": {"installed_manifest", "local_rpm_manifest", "remote_metadata", "unknown"},
    "metadata": {
        "installed_manifest",
        "local_rpm_manifest",
        "remote_metadata",
        "unknown",
    },
    "security": {"yes", "no", "true", "false", "1", "0", "only"},
    "severity": {
        "critical",
        "important",
        "high",
        "moderate",
        "medium",
        "low",
        "none",
    },
}

FILTER_AUTOCOMPLETE_ITEMS = [
    "status:available",
    "status:installed",
    "status:update",
    "status:upgradable",
    "status:user",
    "status:manual",
    "status:dep",
    "status:dependency",
    "status:weak",
    "status:group",
    "status:layered",
    "status:override",
    "status:base",
    "status:orphan",
    "status:queued",
    "status:locked",
    "status:remote",
    "security:yes",
    "security:no",
    "severity:critical",
    "severity:important",
    "severity:moderate",
    "severity:low",
    "type:gui",
    "type:cli",
    "type:service",
    "type:lib",
    "interface:gui",
    "interface:cli",
    "interface:service",
    "interface:lib",
    # Common examples only; arch: accepts any exact RPM architecture.
    "arch:x86_64",
    "arch:noarch",
    "arch:aarch64",
    "pillar:apps",
    "pillar:cli",
    "pillar:hardware",
    "pillar:system",
    "pillar:libs",
    "pillar:maintenance",
    *(f"cat:{identifier}" for identifier in sidebar_category_ids()),
    "evidence:appstream",
    "evidence:rpm_manifest",
    "evidence:insufficient_metadata",
    "scope:remote_metadata",
    "scope:installed_manifest",
    "size:>100M",
    "size:<50K",
    "repo:copr",
    "repo:fusion",
    "license:gpl",
    "license:mit",
    "provides:libssl.so.3",
    "whatprovides:/usr/bin/",
    "whatrequires:openssl-libs",
]

#: Search-filter reference, as rows rather than one block of markup. The rules
#: forbid translating markup, and one message id holding `<b>`/`<code>` could not
#: be translated accurately anyway: splitting it lets a locale choose its own
#: word order inside a row instead of being handed English order with tokens
#: dropped in. Each row is ``(message, shell, has_values)``; ``{}`` in the shell
#: is replaced by the translated text, and rows with values also substitute the
#: literal tokens from ``SEARCH_FILTER_VALUES``, which are what the user types
#: and therefore the same in every language.
SEARCH_FILTER_ROWS: tuple[tuple[str, str, bool], ...] = (
    ("Search filter reference", "<b>{}</b>", False),
    ("Use ordinary words to search package names and details.", "{}", False),
    ("Use filters as {grammar}.", "{}", True),
    (
        "Example: {example} uses {name} as the filter name and {value} as its value.",
        "{}",
        True,
    ),
    (
        "Separate filters with whitespace; every supplied filter must match.",
        "{}",
        False,
    ),
    ("Filter names and accepted values", "<b>{}</b>", False),
    (
        "status: accepts {update_aliases}; {user_aliases}; {atomic_aliases}; "
        "{locked_aliases}; orphan, queued (Transaction Queue); installed; {remote_aliases}.",
        "<code>status:</code> {}",
        True,
    ),
    (
        "security: and severity: match pending security updates ({security_yes}) "
        "or a specific severity level ({severities}).",
        "<code>security:</code> / <code>severity:</code> {}",
        True,
    ),
    (
        "type: and interface: accept {gui_aliases}; {cli_aliases}; "
        "{service_aliases}; or {library_aliases}.",
        "<code>type:</code> / <code>interface:</code> {}",
        True,
    ),
    (
        "arch: accepts an exact RPM architecture, for example {x86_64}, {noarch}, "
        "or {aarch64}; other valid RPM architectures are accepted too.",
        "<code>arch:</code> {}",
        True,
    ),
    (
        "pillar: and parent: accept {pillars}.",
        "<code>pillar:</code> / <code>parent:</code> {}",
        True,
    ),
    (
        "cat: and category: accept a sidebar category ID such as {general} or "
        "{unclassified} and use the same matching rule as the sidebar; sub: and "
        "subcategory:, tag:, repo:, and license: accept matching text.",
        "<code>cat:</code> / <code>category:</code> {}",
        True,
    ),
    (
        "evidence: and source: accept {evidence} or {insufficient}; scope: and "
        "metadata: accept values such as {remote_metadata} or {installed_manifest}.",
        "<code>evidence:</code> / <code>source:</code> {}",
        True,
    ),
    (
        "size: accepts comparisons such as {gt}, {lt}, or {eq}.",
        "<code>size:</code> {}",
        True,
    ),
    (
        "provides:, whatprovides:, and whatrequires: match capabilities locally and query enabled repositories on Enter ({provides_ex}, {whatprovides_ex}, {whatrequires_ex}).",
        "<code>provides:</code> / <code>whatprovides:</code> / <code>whatrequires:</code> {}",
        True,
    ),
    ("Special file lookup", "<b>{}</b>", False),
    (
        "Use {file_token} by itself to select the package that owns that file.",
        "{}",
        True,
    ),
    ("Start typing a filter name or value to see supported completions.", "{}", False),
)

#: Literal tokens substituted into the reference above.
SEARCH_FILTER_VALUES: dict[str, str] = {
    "grammar": "<code>filter:value [filter:value ...]</code>",
    "example": "<code>status:update</code>",
    "name": "<code>status</code>",
    "value": "<code>update</code>",
    "update_aliases": "<code>update</code>/<code>upgradable</code>/<code>upgrade</code>",
    "user_aliases": (
        "<code>user</code>/<code>userinstalled</code>/<code>manual</code>, "
        "<code>dep</code>/<code>dependency</code>/<code>weak</code>/<code>group</code>"
    ),
    "atomic_aliases": (
        "<code>layered</code>/<code>override</code>/<code>base</code> (Fedora Atomic)"
    ),
    "locked_aliases": "<code>locked</code>/<code>versionlocked</code>",
    "remote_aliases": "<code>available</code>/<code>remote</code>",
    "security_yes": "<code>security:yes</code> / <code>security:no</code>",
    "severities": (
        "<code>critical</code>, <code>important</code>, <code>moderate</code>, "
        "<code>low</code>, <code>none</code>"
    ),
    "gui_aliases": "<code>gui</code>/<code>desktop</code>/<code>app</code>",
    "cli_aliases": "<code>cli</code>/<code>terminal</code>/<code>tool</code>",
    "service_aliases": "<code>service</code>/<code>daemon</code>/<code>systemd</code>",
    "library_aliases": "<code>lib</code>/<code>library</code>/<code>c_lib</code>",
    "x86_64": "<code>x86_64</code>",
    "noarch": "<code>noarch</code>",
    "aarch64": "<code>aarch64</code>",
    "pillars": (
        "<code>apps</code>, <code>cli</code>, <code>hardware</code>, "
        "<code>system</code>, <code>libs</code>, or <code>maintenance</code>"
    ),
    "general": "<code>cli_general</code>",
    "unclassified": "<code>unclassified</code>",
    "evidence": (
        "<code>appstream</code>, <code>desktop_entry</code>, "
        "<code>rpm_manifest</code>, <code>fedora_comps</code>, "
        "<code>name_heuristic</code>"
    ),
    "insufficient": "<code>insufficient_metadata</code>",
    "remote_metadata": "<code>remote_metadata</code>",
    "installed_manifest": "<code>installed_manifest</code>",
    "gt": "<code>size:&gt;100M</code>",
    "lt": "<code>size:&lt;50K</code>",
    "eq": "<code>size:=1G</code>",
    "provides_ex": "<code>provides:libssl.so.3</code>",
    "whatprovides_ex": "<code>whatprovides:/usr/bin/jq</code>",
    "whatrequires_ex": "<code>whatrequires:openssl-libs</code>",
    "file_token": "<code>file:/path/to/file</code>",
}


def search_filter_tooltip() -> str:
    """Build the search-filter reference in the active language.

    Rows are translated on read, never at import: a module-level constant would
    freeze the tooltip in whatever language was active at import, which is the
    exact failure a live language switch is supposed to avoid.

    A catalog that mistypes a placeholder falls back to the English row rather
    than raising inside a tooltip setter, where the exception would surface as a
    crash during a language change. ``tests/test_i18n.py`` asserts no catalog
    actually needs that fallback.
    """

    rows = []
    for message, shell, has_values in SEARCH_FILTER_ROWS:
        # Escape translated prose before substituting trusted ``<code>`` markup
        # tokens so stray angle brackets in a catalog entry stay literal text.
        text = html.escape(tr(message), quote=False)
        if has_values:
            try:
                text = text.format(**SEARCH_FILTER_VALUES)
            except (KeyError, IndexError, ValueError):
                text = html.escape(message, quote=False).format(**SEARCH_FILTER_VALUES)
        rows.append(shell.format(text))
    return "<br>".join(rows)


def _active_token_bounds(text: str, cursor_position: int) -> tuple[int, int]:
    """Return the whitespace-delimited token surrounding the edit cursor."""
    cursor = max(0, min(cursor_position, len(text)))
    start = cursor
    end = cursor
    while start > 0 and not text[start - 1].isspace():
        start -= 1
    while end < len(text) and not text[end].isspace():
        end += 1
    return start, end


class FilterCompleter(QCompleter):
    """Complete only the active filter token while preserving earlier filters."""

    def splitPath(self, path: str | None) -> list[str]:
        safe_path = path or ""
        line_edit = self.widget()
        if isinstance(line_edit, QLineEdit):
            start, end = _active_token_bounds(safe_path, line_edit.cursorPosition())
            return [safe_path[start:end]]
        return [safe_path.rsplit(maxsplit=1)[-1]] if safe_path else [""]

    def pathFromIndex(self, index) -> str:
        completion = super().pathFromIndex(index)
        line_edit = self.widget()
        if not isinstance(line_edit, QLineEdit):
            return completion

        text = line_edit.text()
        start, end = _active_token_bounds(text, line_edit.cursorPosition())
        return f"{text[:start]}{completion}{text[end:]}"


class _HeaderFlowLayout(QLayout):
    """Responsive wrapping toolbar layout that keeps the search bar stretchy.

    At standard desktop widths all visible controls sit in a single horizontal
    row. When the window is tiled to half-screen or resized narrower, controls
    wrap cleanly onto additional rows without truncating labels or pushing
    ``MainWindow.minimumWidth()`` past half-screen tile bounds.
    """

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        h_spacing: int = 8,
        v_spacing: int = 6,
    ) -> None:
        super().__init__(parent)
        self._items: list[QLayoutItem] = []
        self._h_spacing = h_spacing
        self._v_spacing = v_spacing
        self._stretch_widget: QWidget | None = None
        self._separator_widget: QWidget | None = None
        self._trailing_widgets: set[QWidget] = set()

    def set_stretch_widget(self, widget: QWidget) -> None:
        self._stretch_widget = widget

    def set_separator_widget(self, widget: QWidget) -> None:
        self._separator_widget = widget

    def set_trailing_widgets(self, *widgets: QWidget) -> None:
        self._trailing_widgets = set(widgets)

    def addItem(self, a0: QLayoutItem | None) -> None:
        if a0 is not None:
            self._items.append(a0)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int) -> QLayoutItem | None:
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def takeAt(self, index: int) -> QLayoutItem | None:
        if 0 <= index < len(self._items):
            return self._items.pop(index)
        return None

    def expandingDirections(self) -> Qt.Orientation:
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        return self._do_layout(QRect(0, 0, max(1, width), 0), test_only=True)

    def setGeometry(self, rect: QRect) -> None:
        super().setGeometry(rect)
        self._do_layout(rect, test_only=False)

    def _visible_items(self) -> list[QLayoutItem]:
        visible: list[QLayoutItem] = []
        for item in self._items:
            widget = item.widget()
            if widget is not None:
                if is_qobject_alive(widget) and not widget.isHidden():
                    visible.append(item)
            elif not item.isEmpty():
                visible.append(item)
        return visible

    def _preferred_item_size(self, item: QLayoutItem) -> QSize:
        widget = item.widget()
        hint = item.sizeHint()
        if widget is not None and widget is self._stretch_widget:
            minimum = item.minimumSize()
            return QSize(
                max(minimum.width(), min(168, hint.width())),
                max(minimum.height(), hint.height()),
            )
        if widget is not None and widget is self._separator_widget:
            return QSize(1, 24)
        return hint

    def _resolved_margins(self) -> tuple[int, int, int, int]:
        m0, m1, m2, m3 = self.getContentsMargins()
        return m0 or 0, m1 or 0, m2 or 0, m3 or 0

    def sizeHint(self) -> QSize:
        left, top, right, bottom = self._resolved_margins()
        visible = self._visible_items()
        width = 0
        height = 0
        for index, item in enumerate(visible):
            size = self._preferred_item_size(item)
            width += size.width()
            if index > 0:
                width += self._h_spacing
            height = max(height, size.height())
        return QSize(width + left + right, height + top + bottom)

    def minimumSize(self) -> QSize:
        left, top, right, bottom = self._resolved_margins()
        max_width = 0
        max_height = 0
        for item in self._visible_items():
            widget = item.widget()
            if widget is self._separator_widget:
                continue
            item_min = (
                item.minimumSize()
                if widget is self._stretch_widget
                else item.sizeHint()
            )
            max_width = max(max_width, item_min.width())
            max_height = max(max_height, item_min.height())
        return QSize(max_width + left + right, max_height + top + bottom)

    def _do_layout(self, rect: QRect, *, test_only: bool) -> int:
        left, top, right, bottom = self._resolved_margins()
        effective = rect.adjusted(left, top, -right, -bottom)
        avail_w = max(1, effective.width())

        rows: list[list[tuple[QLayoutItem, int, int, bool]]] = []
        current_row: list[tuple[QLayoutItem, int, int, bool]] = []
        current_w = 0

        for item in self._visible_items():
            widget = item.widget()
            pref = self._preferred_item_size(item)
            item_w = min(pref.width(), avail_w)
            item_h = pref.height()
            if widget is self._separator_widget:
                if not current_row or current_w + self._h_spacing + item_w > avail_w:
                    if not test_only:
                        item.setGeometry(QRect(0, 0, 0, 0))
                    continue
                current_row.append((item, item_w, item_h, True))
                current_w += self._h_spacing + item_w
                continue

            needed = item_w if not current_row else self._h_spacing + item_w
            if current_row and current_w + needed > avail_w:
                if current_row[-1][3]:
                    sep_item, *_ = current_row.pop()
                    if not test_only:
                        sep_item.setGeometry(QRect(0, 0, 0, 0))
                rows.append(current_row)
                current_row = [(item, item_w, item_h, False)]
                current_w = item_w
            else:
                current_row.append((item, item_w, item_h, False))
                current_w += needed

        if current_row:
            if current_row[-1][3]:
                sep_item, *_ = current_row.pop()
                if not test_only:
                    sep_item.setGeometry(QRect(0, 0, 0, 0))
            if current_row:
                rows.append(current_row)

        y = effective.y()
        for row_index, row in enumerate(rows):
            if row_index > 0:
                y += self._v_spacing
            row_h = max(item_h for _item, _iw, item_h, _is_sep in row)
            used_w = sum(iw for _item, iw, _ih, _is_sep in row) + self._h_spacing * max(
                0, len(row) - 1
            )
            leftover = max(0, avail_w - used_w)
            has_stretch = any(item.widget() is self._stretch_widget for item, *_ in row)
            trailing_start = None
            if not has_stretch and row_index == len(rows) - 1 and leftover > 0:
                for idx, (item, _iw, _ih, is_sep) in enumerate(row):
                    widget = item.widget()
                    if (is_sep or widget in self._trailing_widgets) and all(
                        tail_item.widget() in self._trailing_widgets or tail_sep
                        for tail_item, _tw, _th, tail_sep in row[idx:]
                    ):
                        trailing_start = idx
                        break

            x = effective.x()
            for idx, (item, iw, ih, _is_sep) in enumerate(row):
                if trailing_start is not None and idx == trailing_start:
                    x += leftover
                alloc_w = (
                    iw + leftover
                    if (has_stretch and item.widget() is self._stretch_widget)
                    else iw
                )
                if not test_only:
                    item_y = y + (row_h - ih) // 2
                    item.setGeometry(QRect(x, item_y, alloc_w, ih))
                x += alloc_w + self._h_spacing
            y += row_h

        return (y - effective.y()) + top + bottom


def is_file_lookup_query(query: str) -> bool:
    """Return True when ``query`` looks like a local file/path RPM lookup."""
    clean = (query or "").strip()
    if not clean:
        return False
    if clean.startswith("/"):
        return True
    for token in clean.split():
        if token.lower().startswith("file:") or token.startswith("/"):
            return True
    return False


def is_structured_filter_query(query: str) -> bool:
    """Return True when ``query`` uses local filter syntax (e.g. status:update)."""
    clean = (query or "").strip()
    if not clean:
        return False
    tokens = clean.split()
    has_known_filter = False
    all_colon_tokens = True
    for token in tokens:
        if ":" not in token or "::" in token or token.startswith("/"):
            all_colon_tokens = False
            continue
        key, _value = token.split(":", 1)
        key_lower = key.lower()
        if key_lower in VALID_FILTER_KEYS or key_lower == "file":
            has_known_filter = True
        else:
            all_colon_tokens = False
    return has_known_filter or all_colon_tokens


def should_trigger_remote_search_on_enter(query: str) -> bool:
    """Return True when Enter should dispatch a remote repository search."""
    clean = (query or "").strip()
    if not clean:
        return False
    if is_file_lookup_query(clean):
        return False
    tokens = clean.split()
    if any(
        token.lower().startswith(("provides:", "whatprovides:", "whatrequires:"))
        and token.split(":", 1)[1].strip()
        for token in tokens
    ):
        return True
    return not is_structured_filter_query(clean)


class SearchFilterHelpDialog(QDialog):
    """Scrollable search filter reference with clickable example chips."""

    filter_selected = pyqtSignal(str)

    QUICK_FILTER_CHIPS: tuple[str, ...] = (
        "status:update",
        "security:yes",
        "severity:critical",
        "severity:important",
        "status:user",
        "status:dep",
        "status:weak",
        "status:orphan",
        "status:layered",
        "status:queued",
        "status:available",
        "type:gui",
        "type:cli",
        "type:service",
        "arch:x86_64",
        "arch:noarch",
        "size:>100M",
        "size:<50K",
        "pillar:apps",
        "cat:cli_general",
        "repo:copr",
        "license:gpl",
        "provides:libssl.so.3",
        "whatprovides:/usr/bin/jq",
        "whatrequires:openssl-libs",
        "file:/usr/bin/git",
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("SearchFilterHelpDialog")
        self.setWindowTitle(tr("Search filter reference"))
        fit_size_to_available_geometry(self, 580, 500)
        self.setMinimumSize(380, 320)
        self.example_chips: list[QPushButton] = []
        self._init_ui()
        apply_labelled_fonts(self)

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        self.title_label = QLabel(tr("Search filter reference"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            tr("Click a filter chip to insert it into the search bar:")
        )
        self.subtitle_label.setObjectName("SubtleHelpLabel")
        self.subtitle_label.setWordWrap(True)
        layout.addWidget(self.subtitle_label)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setObjectName("SearchFilterHelpScroll")
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.scroll_area.setVerticalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAsNeeded
        )
        if (vp := self.scroll_area.viewport()) is not None:
            vp.setAutoFillBackground(False)

        content = QWidget()
        content.setAutoFillBackground(False)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(2, 4, 8, 4)
        content_layout.setSpacing(10)

        self.chips_heading = QLabel(tr("Quick filter examples"))
        self.chips_heading.setObjectName("InspectorSectionTitle")
        content_layout.addWidget(self.chips_heading)

        chips_container = QWidget(content)
        chips_layout = _HeaderFlowLayout(chips_container, h_spacing=6, v_spacing=6)
        chips_layout.setContentsMargins(0, 0, 0, 0)
        for token in self.QUICK_FILTER_CHIPS:
            chip = QPushButton(token, chips_container)
            chip.setObjectName("FilterExampleChip")
            chip.setProperty("filterToken", token)
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.setToolTip(
                tr("Insert filter '{token}' into search bar").format(token=token)
            )
            chip.clicked.connect(self._on_filter_chip_clicked)
            chips_layout.addWidget(chip)
            self.example_chips.append(chip)
        content_layout.addWidget(chips_container)

        self.syntax_heading = QLabel(tr("Detailed syntax"))
        self.syntax_heading.setObjectName("InspectorSectionTitle")
        content_layout.addWidget(self.syntax_heading)

        self.reference_label = QLabel(search_filter_tooltip(), content)
        self.reference_label.setObjectName("SearchFilterReferenceLabel")
        self.reference_label.setTextFormat(Qt.TextFormat.RichText)
        self.reference_label.setWordWrap(True)
        self.reference_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        content_layout.addWidget(self.reference_label)
        content_layout.addStretch(1)

        self.scroll_area.setWidget(content)
        layout.addWidget(self.scroll_area, stretch=1)

        button_row = QHBoxLayout()
        button_row.addStretch(1)
        self.close_btn = QPushButton(tr("Close"), self)
        self.close_btn.setObjectName("ApplyButton")
        self.close_btn.clicked.connect(self.close)
        button_row.addWidget(self.close_btn)
        layout.addLayout(button_row)

    def _on_filter_chip_clicked(self) -> None:
        chip = self.sender()
        if isinstance(chip, QPushButton):
            value = chip.property("filterToken")
            if isinstance(value, str) and value:
                self.filter_selected.emit(value)

    def retranslate(self) -> None:
        self.setWindowTitle(tr("Search filter reference"))
        self.title_label.setText(tr("Search filter reference"))
        self.subtitle_label.setText(
            tr("Click a filter chip to insert it into the search bar:")
        )
        self.chips_heading.setText(tr("Quick filter examples"))
        self.syntax_heading.setText(tr("Detailed syntax"))
        self.reference_label.setText(search_filter_tooltip())
        for chip in self.example_chips:
            prop_token = chip.property("filterToken")
            token = (
                prop_token
                if isinstance(prop_token, str) and prop_token
                else chip.text()
            )
            chip.setToolTip(
                tr("Insert filter '{token}' into search bar").format(token=token)
            )
        self.close_btn.setText(tr("Close"))

    def changeEvent(self, event) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange and hasattr(self, "title_label"):
            apply_labelled_fonts(self)


class HeaderBar(QWidget):
    """
    Top toolbar control hub for Dendro:
    Houses search, repository management, update review, direct upgrade action,
    Preferences access, inspector toggling, and transaction execution controls.
    """

    search_changed = pyqtSignal(str)
    search_scope_toggled = pyqtSignal(bool)
    apply_clicked = pyqtSignal()
    toggle_inspector_clicked = pyqtSignal()
    history_clicked = pyqtSignal()
    advisories_clicked = pyqtSignal()
    groups_clicked = pyqtSignal()
    flatpak_clicked = pyqtSignal()
    appimage_clicked = pyqtSignal()
    open_rpm_clicked = pyqtSignal()
    reload_clicked = pyqtSignal()
    repos_clicked = pyqtSignal()
    kernels_clicked = pyqtSignal()
    settings_clicked = pyqtSignal()
    updates_clicked = pyqtSignal()
    upgrade_system_clicked = pyqtSignal()
    system_upgrade_requested = pyqtSignal()
    queue_security_updates_clicked = pyqtSignal()
    clean_orphans_clicked = pyqtSignal()
    refresh_updates_clicked = pyqtSignal()
    toggle_sidebar_clicked = pyqtSignal()
    clear_filter_clicked = pyqtSignal()
    remote_search_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(cast(Any, parent))
        self.setObjectName("HeaderContainer")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._host_environment: HostEnvironment = HostEnvironment.traditional()
        self._drag_press_pos: QPointF | None = None
        self._suppress_completer_return = False
        self._search_scope_category_id = "all"
        self._filter_help_dialog: SearchFilterHelpDialog | None = None
        self._completer_return_reset_timer = QTimer(self)
        self._completer_return_reset_timer.setSingleShot(True)
        self._completer_return_reset_timer.setInterval(0)
        self._completer_return_reset_timer.timeout.connect(
            self._clear_completer_return_guard
        )
        self._init_ui()
        #: Latest counts shown in the labels. Kept so a language change can
        #: recompute the label rather than leave the old language in place.
        self._queued_count = 0
        self._available_count = 0
        self._security_updates_count = 0
        self._orphan_count = 0
        self._updates_view_active = False

        self._setup_debounce()

    def _is_draggable_background(self, pos: QPoint) -> bool:
        child = self.childAt(pos)
        return child is None or child is self._search_group

    def mousePressEvent(self, event: QMouseEvent | None) -> None:
        if event is None:
            return
        if (
            event.button() == Qt.MouseButton.LeftButton
            and self._is_draggable_background(event.position().toPoint())
        ):
            self._drag_press_pos = event.globalPosition()
        else:
            self._drag_press_pos = None
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:
        if event is None:
            return
        if (
            self._drag_press_pos is not None
            and (event.buttons() & Qt.MouseButton.LeftButton)
            and (event.globalPosition() - self._drag_press_pos).manhattanLength()
            >= QApplication.startDragDistance()
        ):
            self._drag_press_pos = None
            top_window = self.window()
            handle = (
                top_window.windowHandle()
                if top_window is not None and top_window.isWindow()
                else None
            )
            if handle is not None and handle.startSystemMove():
                if os.environ.get("DENDRO_DEBUG"):
                    _debug_log("Header empty-area drag: startSystemMove()")
                event.accept()
                return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent | None) -> None:
        self._drag_press_pos = None
        if event is None:
            return
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event: QMouseEvent | None) -> None:
        if event is None:
            return
        if (
            event.button() == Qt.MouseButton.LeftButton
            and self._is_draggable_background(event.position().toPoint())
        ):
            top_window = self.window()
            if (
                top_window is not None
                and top_window.isWindow()
                and not top_window.isFullScreen()
            ):
                if top_window.isMaximized():
                    if os.environ.get("DENDRO_DEBUG"):
                        _debug_log("Header double-click: showNormal()")
                    top_window.showNormal()
                else:
                    if os.environ.get("DENDRO_DEBUG"):
                        _debug_log("Header double-click: showMaximized()")
                    top_window.showMaximized()
                event.accept()
                return
        super().mouseDoubleClickEvent(event)

    def changeEvent(self, event) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() in (
            QEvent.Type.FontChange,
            QEvent.Type.StyleChange,
            QEvent.Type.LocaleChange,
            QEvent.Type.LayoutDirectionChange,
        ):
            self._sync_icon_button_widths()
            layout = self.layout()
            if layout is not None:
                layout.invalidate()
                self.updateGeometry()

    def _sync_icon_button_widths(self) -> None:
        """Keep square icon-only header buttons proportional to active font height."""
        if not hasattr(self, "sidebar_toggle_btn"):
            return
        icon_btn_w = max(28, self.fontMetrics().height() + 12)
        for btn_name in ("sidebar_toggle_btn", "settings_btn"):
            btn = getattr(self, btn_name, None)
            if btn is not None:
                btn.setMinimumWidth(icon_btn_w)
                btn.setMaximumWidth(icon_btn_w + 8)

    @staticmethod
    def _default_search_tooltip() -> str:
        """Return concise guidance for the search bar without duplicating the dialog wall."""
        return tr(
            "Search by name, file path (/usr/bin/git), or filter:value "
            "(such as status:update). Click the filter reference icon inside "
            "the search bar or press F1 for syntax and clickable examples."
        )

    def _init_ui(self):
        main_layout = _HeaderFlowLayout(self, h_spacing=6, v_spacing=8)
        main_layout.setContentsMargins(14, 10, 14, 10)

        self._search_group = QWidget(self)
        search_layout = QHBoxLayout(self._search_group)
        search_layout.setContentsMargins(0, 0, 0, 0)
        search_layout.setSpacing(8)

        # Sidebar Toggle Button (Left of Search Bar)
        self.sidebar_toggle_btn = QPushButton()
        self.sidebar_toggle_btn.setObjectName("HeaderIconBtn")
        sidebar_icon = app_icon(
            "header-sidebar", "view-left-pane", "sidebar-show", "format-indent-more"
        )
        if not sidebar_icon.isNull():
            self.sidebar_toggle_btn.setIcon(sidebar_icon)
        else:
            self.sidebar_toggle_btn.setText("||")
        self.sidebar_toggle_btn.setAccessibleName(tr("Toggle category sidebar"))
        self.sidebar_toggle_btn.setToolTip(tr("Toggle category sidebar (Ctrl+B)"))
        self.sidebar_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sidebar_toggle_btn.clicked.connect(self.toggle_sidebar_clicked.emit)
        search_layout.addWidget(self.sidebar_toggle_btn)

        # ---------------------------------------------------------------------
        # 1. Search Bar with Native Actions
        # ---------------------------------------------------------------------
        self.search_input = QLineEdit()
        self.search_input.setObjectName("SearchBar")
        self.search_input.setMinimumWidth(120)
        self.search_input.setAccessibleName(tr("Filter packages"))
        self.search_input.setPlaceholderText(
            tr("Search packages, filters, or file paths (/usr/bin/git)... (Ctrl+F)")
        )
        self.search_input.setClearButtonEnabled(True)

        # Autocompletion operates on the token at the caret, not the whole query.
        # This keeps suggestions useful after a completed filter such as
        # "arch:noarch status:".
        self.filter_completer = FilterCompleter(
            FILTER_AUTOCOMPLETE_ITEMS, self.search_input
        )
        self.filter_completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.filter_completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self.search_input.setCompleter(self.filter_completer)
        # Install our event filter after setCompleter() so we observe Return
        # while the popup is still open before QCompleter hides it.
        cast(Any, self.search_input).installEventFilter(self)
        completer_popup = self.filter_completer.popup()
        if completer_popup is not None:
            cast(Any, completer_popup).installEventFilter(self)

        # Hook live syntax validation
        self.search_input.textChanged.connect(self._validate_search_syntax)

        search_icon = app_icon("header-search", "system-search", "edit-find")
        if not search_icon.isNull():
            self.search_input.addAction(
                search_icon, QLineEdit.ActionPosition.LeadingPosition
            )

        # Trailing action: Click to search remote repositories on demand;
        # pressing Enter also triggers it for plain package queries.
        repo_search_icon = theme_icon("system-software-install", "system-search")
        self.remote_search_action = QAction(
            repo_search_icon, tr("Search remote repositories (Enter)"), self
        )
        self.remote_search_action.setToolTip(
            tr(
                "Search remote Fedora repositories to install new packages (Press Enter)"
            )
        )
        self.remote_search_action.triggered.connect(self._on_remote_search_triggered)
        self.search_input.addAction(
            self.remote_search_action, QLineEdit.ActionPosition.TrailingPosition
        )
        self.search_input.returnPressed.connect(self._on_search_return_pressed)

        # Inline trailing action inside the search bar so the scrollable filter
        # reference and clickable chips remain reachable even while live syntax
        # validation replaces the search bar's own tooltip, without adding a
        # standalone "?" button to the header toolbar.
        filter_help_icon = app_icon(
            "header-filter_help", "help-contextual", "help-about"
        )
        self.search_help_action = QAction(
            filter_help_icon, tr("Search filter reference"), self
        )
        self.search_help_action.setToolTip(
            tr("Open search filter reference and clickable examples (F1)")
        )
        self.search_help_action.triggered.connect(self._show_search_filter_help)
        self.search_input.addAction(
            self.search_help_action, QLineEdit.ActionPosition.TrailingPosition
        )

        self.search_input.setToolTip(self._default_search_tooltip())

        # Explicit scope chip shown when searching while a regular sidebar category is selected
        self.search_scope_btn = QPushButton(tr("All packages"))
        self.search_scope_btn.setObjectName("SearchScopeBtn")
        self.search_scope_btn.setCheckable(True)
        self.search_scope_btn.setChecked(True)
        self.search_scope_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.search_scope_btn.setVisible(False)
        self.search_scope_btn.toggled.connect(self._on_search_scope_button_toggled)
        self._sync_search_scope_button_copy(True, self._search_scope_category_id)

        search_layout.addWidget(self.search_input, stretch=1)
        search_layout.addWidget(self.search_scope_btn)
        self._sync_icon_button_widths()
        self._search_group.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )

        # ---------------------------------------------------------------------
        # 2. Update Controls (Separate Review vs. Action)
        # ---------------------------------------------------------------------
        # Elegant Updates Indicator (Clicking toggles between Updates and All Packages)
        self.updates_btn = QPushButton(tr("Updates ({count})").format(count=0))
        self.updates_btn.setIcon(
            app_icon("header-updates", "software-update-available")
        )
        self.updates_btn.setObjectName("UpdatesIndicatorBtn")
        self.updates_btn.setToolTip(tr("View list of available package updates"))
        self.updates_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.updates_btn.setVisible(False)
        self.updates_btn.clicked.connect(self.updates_clicked.emit)

        # Contextual Action: "Upgrade System" (Only visible when viewing Available Updates)
        self.upgrade_context_btn = QPushButton(
            tr("Upgrade All ({count})").format(count=0)
        )
        upgrade_icon = app_icon(
            "header-upgrade", "system-software-update", "emblem-default"
        )
        if not upgrade_icon.isNull():
            self.upgrade_context_btn.setIcon(upgrade_icon)
        self.upgrade_context_btn.setObjectName("ApplyButton")
        self.upgrade_context_btn.setToolTip(
            tr("Perform a complete system upgrade (dnf upgrade)")
        )
        self.upgrade_context_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.upgrade_context_btn.setVisible(False)
        self.upgrade_context_btn.clicked.connect(self.upgrade_system_clicked.emit)

        # Contextual Action: "Queue Security Updates Only" (Only visible in Updates view)
        self.queue_security_updates_btn = QPushButton(tr("Queue Security Updates Only"))
        security_update_icon = app_icon(
            "header-advisories", "security-high", "dialog-warning"
        )
        if not security_update_icon.isNull():
            self.queue_security_updates_btn.setIcon(security_update_icon)
        self.queue_security_updates_btn.setObjectName("UpdatesIndicatorBtn")
        self.queue_security_updates_btn.setToolTip(
            tr("Queue only pending updates that fix published security advisories")
        )
        self.queue_security_updates_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.queue_security_updates_btn.setVisible(False)
        self.queue_security_updates_btn.clicked.connect(
            self.queue_security_updates_clicked.emit
        )

        # Contextual Action: "Clean Orphans" (Only visible when viewing Orphan Packages)
        self.clean_orphans_btn = QPushButton(tr("Clean Leaf Orphans"))
        orphans_icon = app_icon("header-clean_orphans", "edit-clear", "user-trash")
        if not orphans_icon.isNull():
            self.clean_orphans_btn.setIcon(orphans_icon)
        self.clean_orphans_btn.setObjectName("UpdatesIndicatorBtn")
        self.clean_orphans_btn.setToolTip(
            tr("Remove all unneeded leaf dependencies (dnf autoremove)")
        )
        self.clean_orphans_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clean_orphans_btn.setVisible(False)
        self.clean_orphans_btn.clicked.connect(self.clean_orphans_clicked.emit)

        # Contextual Action: "Live Refresh" (Expires metadata via DNF5 daemon)
        self.refresh_live_btn = QPushButton(tr("Check Mirrors"))
        refresh_icon = app_icon("header-refresh", "view-refresh")
        if not refresh_icon.isNull():
            self.refresh_live_btn.setIcon(refresh_icon)
        self.refresh_live_btn.setObjectName("HeaderToolBtn")
        self.refresh_live_btn.setToolTip(
            tr(
                "Expire cached repository metadata and query mirrors for the latest updates"
            )
        )
        self.refresh_live_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_live_btn.setVisible(False)
        self.refresh_live_btn.clicked.connect(self.refresh_updates_clicked.emit)

        # ---------------------------------------------------------------------
        # 3. Grouped Dropdown Menus & Workbench Controls
        # ---------------------------------------------------------------------
        self.packages_btn = QToolButton(self)
        self.packages_btn.setObjectName("HeaderMenuBtn")
        self.packages_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.packages_btn.setToolButtonStyle(
            Qt.ToolButtonStyle.ToolButtonTextBesideIcon
        )
        self.packages_btn.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.packages_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.packages_btn.setText(tr("Packages"))
        self.packages_btn.setToolTip(
            tr("Software groups, repositories, local .rpm files, Flatpak, and AppImage")
        )
        packages_icon = app_icon(
            "header-groups", "applications-other", "system-software-install"
        )
        if not packages_icon.isNull():
            self.packages_btn.setIcon(packages_icon)

        self.packages_menu = QMenu(tr("Packages"), self.packages_btn)
        self.packages_menu.setToolTipsVisible(True)

        self.groups_action = QAction(packages_icon, tr("Groups…"), self.packages_menu)
        self.groups_action.setToolTip(
            tr(
                "Browse Fedora Comps groups and software collections to install or remove package stacks (Ctrl+G)"
            )
        )
        self.groups_action.triggered.connect(self.groups_clicked.emit)
        self.packages_menu.addAction(self.groups_action)

        self.repos_action = QAction(
            app_icon("header-repos", "system-software-install", "software-properties"),
            tr("Repositories…"),
            self.packages_menu,
        )
        self.repos_action.setToolTip(
            tr("Manage software repositories, RPM Fusion & COPR channels")
        )
        self.repos_action.triggered.connect(self.repos_clicked.emit)
        self.packages_menu.addAction(self.repos_action)

        self.open_rpm_action = QAction(
            app_icon("header-open_rpm", "document-open", "application-x-rpm"),
            tr("Open Local .rpm…"),
            self.packages_menu,
        )
        self.open_rpm_action.setToolTip(tr("Open local .rpm package file (Ctrl+O)"))
        self.open_rpm_action.triggered.connect(self.open_rpm_clicked.emit)
        self.packages_menu.addAction(self.open_rpm_action)

        self.packages_menu.addSeparator()

        self.flatpak_action = QAction(
            app_icon(
                "header-flatpak", "application-x-flatpak", "system-software-install"
            ),
            tr("Flatpak Apps…"),
            self.packages_menu,
        )
        self.flatpak_action.setToolTip(
            tr(
                "View Flatpak apps and runtimes (separate from RPM packages; update or uninstall user and system apps)"
            )
        )
        self.flatpak_action.triggered.connect(self.flatpak_clicked.emit)
        self.packages_menu.addAction(self.flatpak_action)

        self.appimage_action = QAction(
            app_icon("header-appimage", "application-x-executable"),
            tr("AppImage Manager…"),
            self.packages_menu,
        )
        self.appimage_action.setToolTip(
            tr(
                "Manage user-space AppImages (separate from RPM packages; inspect, integrate, and update)"
            )
        )
        self.appimage_action.triggered.connect(self.appimage_clicked.emit)
        self.packages_menu.addAction(self.appimage_action)

        self.packages_btn.setMenu(self.packages_menu)

        self.system_btn = QToolButton(self)
        self.system_btn.setObjectName("HeaderMenuBtn")
        self.system_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.system_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.system_btn.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.system_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.system_btn.setText(tr("System"))
        self.system_btn.setToolTip(
            tr(
                "Security advisories, transaction history, installed kernels, database reload, and OS upgrade"
            )
        )
        system_icon = app_icon("header-kernels", "computer", "applications-system")
        if not system_icon.isNull():
            self.system_btn.setIcon(system_icon)

        self.system_menu = QMenu(tr("System"), self.system_btn)
        self.system_menu.setToolTipsVisible(True)

        self.advisories_action = QAction(
            app_icon("header-advisories", "security-high", "dialog-warning"),
            tr("Security Advisories…"),
            self.system_menu,
        )
        self.advisories_action.setToolTip(
            tr("Show security advisories that affect installed packages")
        )
        self.advisories_action.triggered.connect(self.advisories_clicked.emit)
        self.system_menu.addAction(self.advisories_action)

        self.history_action = QAction(
            app_icon("header-history", "document-open-recent", "view-history"),
            tr("Transaction History…"),
            self.system_menu,
        )
        self.history_action.setToolTip(
            tr("View past DNF package transactions (Ctrl+H)")
        )
        self.history_action.triggered.connect(self.history_clicked.emit)
        self.system_menu.addAction(self.history_action)

        self.kernels_action = QAction(
            system_icon,
            tr("Installed Kernels…"),
            self.system_menu,
        )
        self.kernels_action.setToolTip(
            tr(
                "Inspect installed Linux kernels and safely remove older unused releases"
            )
        )
        self.kernels_action.triggered.connect(self.kernels_clicked.emit)
        self.system_menu.addAction(self.kernels_action)

        self.system_menu.addSeparator()

        self.reload_action = QAction(
            app_icon("header-reload", "view-refresh"),
            tr("Reload Database"),
            self.system_menu,
        )
        self.reload_action.setToolTip(
            tr("Reload and re-index system RPM database (Ctrl+R)")
        )
        self.reload_action.triggered.connect(self.reload_clicked.emit)
        self.system_menu.addAction(self.reload_action)

        self.system_upgrade_action = QAction(
            app_icon(
                "header-upgrade", "system-software-update", "software-update-available"
            ),
            tr("OS Upgrade…"),
            self.system_menu,
        )
        self.system_upgrade_action.setToolTip(
            tr("Upgrade to a newer Fedora system release via DNF5 (Ctrl+Shift+U)")
        )
        self.system_upgrade_action.triggered.connect(self.system_upgrade_requested.emit)
        self.system_menu.addAction(self.system_upgrade_action)

        self.system_btn.setMenu(self.system_menu)

        self.settings_btn = QPushButton()
        settings_icon = app_icon(
            "header-settings", "preferences-system", "emblem-system"
        )
        if not settings_icon.isNull():
            self.settings_btn.setIcon(settings_icon)
        else:
            self.settings_btn.setText("S")
        self.settings_btn.setObjectName("HeaderIconBtn")
        self.settings_btn.setAccessibleName(tr("Settings"))
        self.settings_btn.setToolTip(tr("Preferences and About Dendro (Ctrl+,)"))
        self.settings_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.settings_btn.clicked.connect(self.settings_clicked.emit)

        self.inspector_btn = QPushButton(tr("Details"))
        inspector_icon = app_icon(
            "header-inspector", "document-properties", "dialog-information"
        )
        if not inspector_icon.isNull():
            self.inspector_btn.setIcon(inspector_icon)
        self.inspector_btn.setObjectName("HeaderToolBtn")
        self.inspector_btn.setToolTip(
            tr("Toggle package detail inspector panel (Ctrl+I)")
        )
        self.inspector_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.inspector_btn.clicked.connect(self.toggle_inspector_clicked.emit)

        # Hairline vertical separator (0x0 minimum so flow layout can collapse it
        # cleanly at row breaks without leaving a 1x24 artifact at (0, 0))
        sep = QFrame()
        sep.setObjectName("HeaderSeparator")
        sep.setFrameShape(QFrame.Shape.VLine)
        sep.setMinimumSize(0, 0)
        sep.setMaximumSize(1, 24)

        # ---------------------------------------------------------------------
        # 4. Transaction Actions (Discard & Apply)
        # ---------------------------------------------------------------------
        # 1-Click Discard Queue Button (Only appears when changes are staged)
        self.discard_btn = QPushButton(tr("Discard"))
        discard_icon = app_icon("header-discard", "edit-undo", "dialog-cancel")
        if not discard_icon.isNull():
            self.discard_btn.setIcon(discard_icon)
        self.discard_btn.setObjectName("HeaderDangerBtn")
        self.discard_btn.setToolTip(tr("Clear all packages from the transaction queue"))
        self.discard_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.discard_btn.setVisible(False)

        # Primary Apply Transaction Button
        self.apply_btn = QPushButton(tr("Apply Changes ({count})").format(count=0))
        apply_icon = app_icon("header-apply", "emblem-default", "dialog-ok-apply")
        if not apply_icon.isNull():
            self.apply_btn.setIcon(apply_icon)
        self.apply_btn.setObjectName("ApplyButton")
        self.apply_btn.setEnabled(False)
        self.apply_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.apply_btn.clicked.connect(self.apply_clicked.emit)

        # Compose Responsive Flow Layout
        main_layout.set_stretch_widget(self._search_group)
        main_layout.set_separator_widget(sep)
        main_layout.set_trailing_widgets(self.discard_btn, self.apply_btn)
        main_layout.addWidget(self._search_group)
        main_layout.addWidget(self.updates_btn)
        main_layout.addWidget(self.upgrade_context_btn)
        main_layout.addWidget(self.queue_security_updates_btn)
        main_layout.addWidget(self.refresh_live_btn)
        main_layout.addWidget(self.clean_orphans_btn)
        main_layout.addWidget(self.packages_btn)
        main_layout.addWidget(self.system_btn)
        main_layout.addWidget(self.inspector_btn)
        main_layout.addWidget(self.settings_btn)
        main_layout.addWidget(sep)
        main_layout.addWidget(self.discard_btn)
        main_layout.addWidget(self.apply_btn)

        tab_chain = [
            self.sidebar_toggle_btn,
            self.search_input,
            self.search_scope_btn,
            self.updates_btn,
            self.upgrade_context_btn,
            self.queue_security_updates_btn,
            self.refresh_live_btn,
            self.clean_orphans_btn,
            self.packages_btn,
            self.system_btn,
            self.inspector_btn,
            self.settings_btn,
            self.discard_btn,
            self.apply_btn,
        ]
        for first, second in itertools.pairwise(tab_chain):
            self.setTabOrder(first, second)

    def _setup_debounce(self):
        """250ms debounce timer preventing rapid database queries while typing."""
        self.debounce_timer = QTimer(self)
        self.debounce_timer.setSingleShot(True)
        self.debounce_timer.setInterval(250)
        self.debounce_timer.timeout.connect(self._emit_search)
        self.search_input.textChanged.connect(self.debounce_timer.start)

    def _insert_filter_example(self, token: str) -> None:
        """Insert a clicked filter chip into the search bar and apply immediately."""
        clean = self.search_input.text().strip()
        if token.lower().startswith("file:") or not clean:
            next_text = token
        else:
            existing_tokens = clean.split()
            next_text = clean if token in existing_tokens else f"{clean} {token}"
        self.search_input.setText(next_text)
        self.debounce_timer.stop()
        self._emit_search()
        self.search_input.setFocus(Qt.FocusReason.OtherFocusReason)

    def _on_remote_search_triggered(self) -> None:
        if not self._host_environment.supports_dnf_cli_queries:
            return
        self.remote_search_requested.emit(self.search_input.text())

    def _show_search_filter_help(self) -> None:
        """Display the scrollable filter reference dialog with clickable chips."""
        dialog = self._filter_help_dialog
        if dialog is None or not is_qobject_alive(dialog):
            parent = self.window() if self.window() is not None else self
            dialog = SearchFilterHelpDialog(parent)
            dialog.filter_selected.connect(self._insert_filter_example)
            self._filter_help_dialog = dialog
        dialog.retranslate()
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def _set_filter_state(self, state: str) -> None:
        if self.search_input.property("filterState") == state:
            return
        self.search_input.setProperty("filterState", state)
        if (style := self.search_input.style()) is not None:
            style.unpolish(self.search_input)
            style.polish(self.search_input)

    def _validate_search_syntax(self, text: str):
        """Validate every whitespace-delimited filter in a multi-filter search."""
        clean = text.strip()
        tokens = [
            t
            for t in clean.split()
            if ":" in t
            and "::" not in t
            and not t.startswith("/")
            and not t.lower().startswith("file:")
        ]

        if not tokens:
            self._set_filter_state("neutral")
            self.search_input.setToolTip(self._default_search_tooltip())
            return

        invalid_reasons = []
        incomplete_keys = []

        for token in tokens:
            key, val = token.split(":", 1)
            key_l = key.lower()
            val_l = val.lower()

            key_esc = html.escape(key, quote=True)
            val_esc = html.escape(val, quote=True)

            if key_l not in VALID_FILTER_KEYS:
                invalid_reasons.append(
                    tr("Unknown filter key '{key}'").format(key=key_esc)
                )
            elif not val_l:
                # A recognised prefix is not an error while the completer is
                # offering values, but it must not receive a green 'valid' state.
                incomplete_keys.append(key_l)
            elif key_l == "size" and SIZE_CONSTRAINT_PATTERN.fullmatch(val_l) is None:
                invalid_reasons.append(
                    tr("Invalid size comparison '{value}' for '{key}:'").format(
                        value=val_esc, key=key_esc
                    )
                )
            elif (
                key_l in VALID_FILTER_VALUES and val_l not in VALID_FILTER_VALUES[key_l]
            ):
                invalid_reasons.append(
                    tr("Invalid value '{value}' for '{key}:'").format(
                        value=val_esc, key=key_esc
                    )
                )

        if invalid_reasons:
            next_state = "invalid"
            self.search_input.setToolTip(
                f"<b>{tr('Invalid filter syntax:')}</b><br>- "
                + "<br>- ".join(invalid_reasons)
            )
        elif incomplete_keys:
            next_state = "neutral"
            prefixes = ", ".join(
                f"<code>{html.escape(key, quote=True)}:</code>"
                for key in incomplete_keys
            )
            guidance = []
            for incomplete_key in dict.fromkeys(incomplete_keys):
                esc_incomplete = html.escape(incomplete_key, quote=True)
                if incomplete_key == "arch":
                    guidance.append(
                        tr(
                            "{code} accepts an exact RPM architecture; "
                            "completion entries are examples, not a complete list."
                        ).format(code="<code>arch:</code>")
                    )
                elif incomplete_key in VALID_FILTER_VALUES:
                    guidance.append(
                        tr(
                            "Choose a supported value for {code} "
                            "from the completion list."
                        ).format(code=f"<code>{esc_incomplete}:</code>")
                    )
                else:
                    guidance.append(
                        tr(
                            "Enter a value for {code}; open the filter reference "
                            "icon in the search bar or press F1 for its format."
                        ).format(code=f"<code>{esc_incomplete}:</code>")
                    )
            self.search_input.setToolTip(
                f"<b>{tr('Continue typing {prefixes}').format(prefixes=prefixes)}</b><br>"
                + "<br>".join(guidance)
            )
        else:
            next_state = "valid"
            escaped_tokens = [html.escape(token, quote=True) for token in tokens]
            self.search_input.setToolTip(
                f"<b>{tr('Valid filters:')}</b><br>- " + "<br>- ".join(escaped_tokens)
            )

        self._set_filter_state(next_state)

    def _clear_completer_return_guard(self) -> None:
        self._suppress_completer_return = False
        if self._completer_return_reset_timer.isActive():
            self._completer_return_reset_timer.stop()

    def eventFilter(self, watched: QObject | None, event: QEvent | None) -> bool:
        if event is None:
            return False
        raw_popup = (
            self.filter_completer.popup() if hasattr(self, "filter_completer") else None
        )
        popup = raw_popup if is_qobject_alive(raw_popup) else None
        if watched in (getattr(self, "search_input", None), popup):
            event_type = event.type()
            if event_type == QEvent.Type.KeyPress and isinstance(event, QKeyEvent):
                if (
                    watched is getattr(self, "search_input", None)
                    and event.key() == Qt.Key.Key_F1
                    and event.modifiers() == Qt.KeyboardModifier.NoModifier
                ):
                    self._show_search_filter_help()
                    event.accept()
                    return True
                if (
                    event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                    and popup is not None
                    and popup.isVisible()
                ):
                    self._suppress_completer_return = True
                    self._completer_return_reset_timer.start()
            elif event_type == QEvent.Type.KeyRelease and isinstance(event, QKeyEvent):
                if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                    self._clear_completer_return_guard()
            elif event_type == QEvent.Type.FocusOut and watched is getattr(
                self, "search_input", None
            ):
                self._clear_completer_return_guard()
        return super().eventFilter(cast(Any, watched), event)

    def _commit_local_search_now(self) -> None:
        if self.debounce_timer.isActive():
            self.debounce_timer.stop()
        self._emit_search()

    def _on_search_return_pressed(self) -> None:
        raw_popup = self.filter_completer.popup()
        popup = raw_popup if is_qobject_alive(raw_popup) else None
        if self._suppress_completer_return or (popup is not None and popup.isVisible()):
            self._clear_completer_return_guard()
            return
        query = self.search_input.text()
        if not should_trigger_remote_search_on_enter(query):
            self._commit_local_search_now()
            return
        if self.debounce_timer.isActive():
            self._commit_local_search_now()
        self.remote_search_requested.emit(query)

    def _sync_search_scope_button_copy(
        self, search_all: bool, category_id: str
    ) -> None:
        cat_name = category_label(category_id, fallback=category_id)
        if search_all:
            self.search_scope_btn.setText(tr("All packages"))
            self.search_scope_btn.setAccessibleName(tr("Search scope: All packages"))
            if cat_name:
                desc = tr(
                    "Searching across all packages instead of only '{category}'. "
                    "Click to search only within '{category}'."
                ).format(category=cat_name)
            else:
                desc = tr(
                    "Searching across all packages. Click to limit search to the selected category."
                )
        else:
            self.search_scope_btn.setText(tr("In category"))
            self.search_scope_btn.setAccessibleName(
                tr("Search scope: Current category")
            )
            if cat_name:
                desc = tr(
                    "Searching only within '{category}'. Click to search all packages."
                ).format(category=cat_name)
            else:
                desc = tr(
                    "Searching only within the selected category. Click to search all packages."
                )
        self.search_scope_btn.setToolTip(desc)
        self.search_scope_btn.setAccessibleDescription(desc)

    def _on_search_scope_button_toggled(self, checked: bool) -> None:
        self._sync_search_scope_button_copy(checked, self._search_scope_category_id)
        self.search_scope_toggled.emit(checked)

    def set_search_scope_state(
        self,
        *,
        visible: bool,
        search_all_packages: bool,
        category_id: str,
    ) -> None:
        """Synchronize the search scope toggle chip without emitting a user toggle."""
        self._search_scope_category_id = category_id
        with QSignalBlocker(self.search_scope_btn):
            self.search_scope_btn.setChecked(bool(search_all_packages))
        self._sync_search_scope_button_copy(bool(search_all_packages), category_id)
        self.search_scope_btn.setVisible(bool(visible))

    def _emit_search(self):
        self.search_changed.emit(self.search_input.text())

    def retranslate(self) -> None:
        """Refresh toolbar tooltips and placeholders in the active language.

        Text that depends on host capability (read-only state, remote search) is
        reapplied by the same method that owns it, so this method only re-runs
        the static assignments rather than duplicating that logic.
        """

        # Labels. Anything carrying a count is recomputed from the stored value
        # so the number and the language cannot disagree.
        self._apply_button_text()
        self._refresh_update_labels()
        self.clean_orphans_btn.setText(
            tr("Clean Orphans ({count})").format(
                count=format_number(self._orphan_count)
            )
        )
        for button, message in (
            (self.queue_security_updates_btn, "Queue Security Updates Only"),
            (self.refresh_live_btn, "Check Mirrors"),
            (self.packages_btn, "Packages"),
            (self.system_btn, "System"),
            (self.inspector_btn, "Details"),
            (self.discard_btn, "Discard"),
        ):
            button.setText(tr(message))

        self.packages_menu.setTitle(tr("Packages"))
        self.system_menu.setTitle(tr("System"))

        for action, message in (
            (self.groups_action, "Groups…"),
            (self.repos_action, "Repositories…"),
            (self.open_rpm_action, "Open Local .rpm…"),
            (self.flatpak_action, "Flatpak Apps…"),
            (self.appimage_action, "AppImage Manager…"),
            (self.advisories_action, "Security Advisories…"),
            (self.history_action, "Transaction History…"),
            (self.kernels_action, "Installed Kernels…"),
            (self.reload_action, "Reload Database"),
            (self.system_upgrade_action, "OS Upgrade…"),
        ):
            action.setText(tr(message))

        # Tooltips, accessible names, and the search field's own text.
        self.sidebar_toggle_btn.setAccessibleName(tr("Toggle category sidebar"))
        self.sidebar_toggle_btn.setToolTip(tr("Toggle category sidebar (Ctrl+B)"))
        self.search_input.setAccessibleName(tr("Filter packages"))
        self.updates_btn.setToolTip(tr("View list of available package updates"))
        self.upgrade_context_btn.setToolTip(
            tr("Perform a complete system upgrade (dnf upgrade)")
        )
        self.clean_orphans_btn.setToolTip(
            tr("Remove all unneeded leaf dependencies (dnf autoremove)")
        )
        self.refresh_live_btn.setToolTip(
            tr(
                "Expire cached repository metadata and query mirrors for the latest updates"
            )
        )
        self.packages_btn.setToolTip(
            tr("Software groups, repositories, local .rpm files, Flatpak, and AppImage")
        )
        self.system_btn.setToolTip(
            tr(
                "Security advisories, transaction history, installed kernels, database reload, and OS upgrade"
            )
        )
        self.reload_action.setToolTip(
            tr("Reload and re-index system RPM database (Ctrl+R)")
        )
        self.history_action.setToolTip(
            tr("View past DNF package transactions (Ctrl+H)")
        )
        self.advisories_action.setToolTip(
            tr("Show security advisories that affect installed packages")
        )
        self.groups_action.setToolTip(
            tr(
                "Browse Fedora Comps groups and software collections to install or remove package stacks (Ctrl+G)"
            )
        )
        self.repos_action.setToolTip(
            tr("Manage software repositories, RPM Fusion & COPR channels")
        )
        self.kernels_action.setToolTip(
            tr(
                "Inspect installed Linux kernels and safely remove older unused releases"
            )
        )
        self.flatpak_action.setToolTip(
            tr(
                "View Flatpak apps and runtimes (separate from RPM packages; update or uninstall user and system apps)"
            )
        )
        if not self._host_environment.supports_appimage_management:
            self.appimage_action.setToolTip(
                tr("User-space AppImage management is unavailable inside Flatpak.")
            )
        else:
            self.appimage_action.setToolTip(
                tr(
                    "Manage user-space AppImages (separate from RPM packages; inspect, integrate, and update)"
                )
            )
        self.system_upgrade_action.setToolTip(
            tr("Upgrade to a newer Fedora system release via DNF5 (Ctrl+Shift+U)")
        )
        self.open_rpm_action.setToolTip(tr("Open local .rpm package file (Ctrl+O)"))
        self.settings_btn.setAccessibleName(tr("Settings"))
        self.settings_btn.setToolTip(tr("Preferences and About Dendro (Ctrl+,)"))
        self.inspector_btn.setToolTip(
            tr("Toggle package detail inspector panel (Ctrl+I)")
        )
        self.discard_btn.setToolTip(tr("Clear all packages from the transaction queue"))
        if self.search_input.text().strip():
            self._validate_search_syntax(self.search_input.text())
        else:
            self.search_input.setToolTip(self._default_search_tooltip())
        self._sync_search_scope_button_copy(
            self.search_scope_btn.isChecked(), self._search_scope_category_id
        )
        # The search field's trailing actions are QActions, not standalone widgets,
        # so the widget sweep cannot reach them and they are refreshed here.
        self.search_help_action.setText(tr("Search filter reference"))
        self.search_help_action.setToolTip(
            tr("Open search filter reference and clickable examples (F1)")
        )
        self.remote_search_action.setText(tr("Search remote repositories (Enter)"))
        self.remote_search_action.setToolTip(
            tr(
                "Search remote Fedora repositories to install new packages (Press Enter)"
            )
        )

        if self._host_environment is not None:
            # Re-applies capability-dependent tooltips and placeholders, which
            # include translated text that must follow the active language.
            self.configure_host_environment(self._host_environment)
        else:
            self.search_input.setPlaceholderText(
                tr("Search packages, filters, or file paths (/usr/bin/git)... (Ctrl+F)")
            )
        if self._updates_view_active:
            self.updates_btn.setToolTip(
                tr("Currently viewing updates. Click to return to all packages.")
            )
        dialog = self._filter_help_dialog
        if dialog is not None and is_qobject_alive(dialog):
            dialog.retranslate()

    def configure_host_environment(self, environment: HostEnvironment) -> None:
        """Adapt header actions and tooltips to the classified host runtime."""
        self._host_environment = environment

        supports_mutations = environment.supports_dnf5_daemon_mutations
        supports_remote_search = environment.supports_dnf_cli_queries

        self.remote_search_action.setVisible(supports_remote_search)
        self.remote_search_action.setEnabled(supports_remote_search)
        if supports_remote_search:
            self.search_input.setPlaceholderText(
                tr("Search packages, filters, or file paths (/usr/bin/git)... (Ctrl+F)")
            )
        else:
            self.search_input.setPlaceholderText(
                tr(
                    "Search installed RPMs, filters, or file paths (/usr/bin/git)... (Ctrl+F)"
                )
            )

        if not supports_mutations:
            _title, mutation_reason = environment.dnf5_daemon_unavailable(
                tr("apply package changes")
            )
            self.apply_btn.setText(tr("Read-Only"))
            self.apply_btn.setEnabled(False)
            self.apply_btn.setToolTip(mutation_reason)
            self.discard_btn.setVisible(False)
            self.updates_btn.setVisible(False)
            self.upgrade_context_btn.setVisible(False)
            self.queue_security_updates_btn.setVisible(False)
            self.refresh_live_btn.setVisible(False)
            self.clean_orphans_btn.setVisible(False)
            self.system_upgrade_action.setVisible(False)
        else:
            self._apply_button_text()
            self.apply_btn.setEnabled(self._queued_count > 0)
            self.discard_btn.setVisible(self._queued_count > 0)
            self.system_upgrade_action.setVisible(True)
            self.apply_btn.setToolTip(
                tr(
                    "Resolve, review, and apply queued package actions through the DNF5 daemon"
                )
            )

        if not environment.supports_dnf_cli_queries and not environment.is_flatpak:
            self.history_action.setToolTip(
                environment.feature_unavailable("DNF history")
            )
        else:
            self.history_action.setToolTip(
                tr("View past DNF package transactions (Ctrl+H)")
            )
        if environment.is_flatpak:
            self.open_rpm_action.setEnabled(False)
            self.open_rpm_action.setToolTip(
                tr("Opening local .rpm files is unavailable inside Flatpak.")
            )
            self.appimage_action.setEnabled(False)
            self.appimage_action.setToolTip(
                tr("User-space AppImage management is unavailable inside Flatpak.")
            )
        else:
            self.open_rpm_action.setEnabled(True)
            self.open_rpm_action.setToolTip(tr("Open local .rpm package file (Ctrl+O)"))
            self.appimage_action.setEnabled(True)
            self.appimage_action.setToolTip(
                tr(
                    "Manage user-space AppImages (separate from RPM packages; inspect, integrate, and update)"
                )
            )
        if not environment.supports_dnf5_daemon_queries:
            _title, repo_reason = environment.dnf5_daemon_unavailable(
                tr("manage DNF5 repositories")
            )
            self.repos_action.setToolTip(repo_reason)
            _title, kernels_reason = environment.dnf5_daemon_unavailable(
                tr("inspect installed Linux kernels")
            )
            self.kernels_action.setToolTip(kernels_reason)
            _title, advisory_reason = environment.dnf5_daemon_unavailable(
                tr("read security advisories")
            )
            self.advisories_action.setToolTip(advisory_reason)
            _title, groups_reason = environment.dnf5_daemon_unavailable(
                tr("browse Fedora Comps groups")
            )
            self.groups_action.setToolTip(groups_reason)
        else:
            self.repos_action.setToolTip(
                tr("Manage software repositories, RPM Fusion & COPR channels")
            )
            self.kernels_action.setToolTip(
                tr(
                    "Inspect installed Linux kernels and safely remove older unused releases"
                )
            )
            self.advisories_action.setToolTip(
                tr("Show security advisories that affect installed packages")
            )
            self.groups_action.setToolTip(
                tr(
                    "Browse Fedora Comps groups and software collections to install or remove package stacks (Ctrl+G)"
                )
            )

    def update_queue_badge(self, count: int):
        self._queued_count = max(0, int(count))
        self._apply_button_text()
        if not self._host_environment.supports_dnf5_daemon_mutations:
            self.apply_btn.setEnabled(False)
            self.discard_btn.setVisible(False)
            return
        self.apply_btn.setEnabled(self._queued_count > 0)
        self.discard_btn.setVisible(self._queued_count > 0)

    def _apply_button_text(self) -> None:
        """Write the apply button's label for the current counts and locale.

        The label carries a count, so it cannot be a plain ``tr()`` assignment
        made once in ``_init_ui``: the number and the language both change, and
        whichever moved last has to win. Keeping the count on the widget is what
        lets ``retranslate`` recompute it instead of restoring a stale string.
        """

        if not self._host_environment.supports_dnf5_daemon_mutations:
            self.apply_btn.setText(tr("Read-Only"))
            return
        self.apply_btn.setText(
            tr("Apply Changes ({count})").format(
                count=format_number(self._queued_count)
            )
        )

    def update_available_updates_badge(
        self, count: int, security_count: int | None = None
    ):
        """Shows or updates the subtle header updates indicator pill."""
        safe_count = max(0, int(count))
        if security_count is not None:
            self._security_updates_count = max(0, int(security_count))
        if not self._host_environment.supports_dnf5_daemon_queries:
            self.updates_btn.setVisible(False)
            self.upgrade_context_btn.setVisible(False)
            self.queue_security_updates_btn.setVisible(False)
            return
        self._available_count = safe_count
        self._refresh_update_labels()
        visible = safe_count > 0
        can_mutate = self._host_environment.supports_dnf5_daemon_mutations
        self.updates_btn.setVisible(visible)
        self.upgrade_context_btn.setVisible(visible and can_mutate)
        self.queue_security_updates_btn.setVisible(
            self._updates_view_active
            and can_mutate
            and safe_count > 0
            and self._security_updates_count > 0
        )

    def _refresh_update_labels(self) -> None:
        """Write the update pill labels for the current count and locale."""

        count_text = format_number(self._available_count)
        self.updates_btn.setText(tr("Updates ({count})").format(count=count_text))
        self.upgrade_context_btn.setText(
            tr("Upgrade All ({count})").format(count=count_text)
        )
        if self._security_updates_count > 0:
            self.queue_security_updates_btn.setToolTip(
                tr_plural(
                    "Queue {count} pending security update for review",
                    "Queue {count} pending security updates for review",
                    self._security_updates_count,
                ).format(count=format_number(self._security_updates_count))
            )
        else:
            self.queue_security_updates_btn.setToolTip(
                tr("Queue only pending updates that fix published security advisories")
            )

    def set_updates_view_active(
        self, active: bool, count: int = 0, security_count: int | None = None
    ):
        """Displays 'Upgrade All Packages', security-only queue action, and 'Check Mirrors' when viewing updates."""
        safe_count = max(0, int(count))
        self._updates_view_active = bool(active)
        if security_count is not None:
            self._security_updates_count = max(0, int(security_count))
        if not self._host_environment.supports_dnf5_daemon_queries:
            self.upgrade_context_btn.setVisible(False)
            self.queue_security_updates_btn.setVisible(False)
            self.refresh_live_btn.setVisible(False)
            return
        self._refresh_update_labels()
        can_mutate = self._host_environment.supports_dnf5_daemon_mutations
        self.upgrade_context_btn.setVisible(
            bool(active) and can_mutate and safe_count > 0
        )
        self.queue_security_updates_btn.setVisible(
            bool(active)
            and can_mutate
            and safe_count > 0
            and self._security_updates_count > 0
        )
        self.refresh_live_btn.setVisible(bool(active))
        if active:
            self.updates_btn.setToolTip(
                tr("Currently viewing updates. Click to return to all packages.")
            )
        else:
            self.updates_btn.setToolTip(tr("View list of available package updates"))

    def set_orphan_clean_visible(self, visible: bool, count: int = 0):
        """Displays the 'Clean Leaf Orphans' shortcut when viewing the orphans category."""
        if not self._host_environment.supports_dnf5_daemon_mutations:
            self.clean_orphans_btn.setVisible(False)
            return
        self._orphan_count = max(0, int(count))
        self.clean_orphans_btn.setText(
            tr("Clean Orphans ({count})").format(
                count=format_number(self._orphan_count)
            )
        )
        self.clean_orphans_btn.setVisible(bool(visible) and self._orphan_count > 0)


__all__ = (
    "SEARCH_FILTER_ROWS",
    "SEARCH_FILTER_VALUES",
    "VALID_FILTER_KEYS",
    "VALID_FILTER_VALUES",
    "FilterCompleter",
    "HeaderBar",
    "SearchFilterHelpDialog",
    "is_file_lookup_query",
    "is_structured_filter_query",
    "search_filter_tooltip",
    "should_trigger_remote_search_on_enter",
)
