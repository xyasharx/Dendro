# dendro/ui/config_drift_dialog.py
"""Read-only configuration drift scanner dialog for .rpmnew and .rpmsave files."""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Final

from PyQt6.QtCore import QEvent, QSignalBlocker, Qt, pyqtSignal
from PyQt6.QtGui import (
    QColor,
    QGuiApplication,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextDocument,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.config_drift import (
    ConfigDriftDiff,
    ConfigDriftItem,
    ConfigDriftKind,
    ConfigDriftScanReport,
    compute_config_drift_diff,
)
from dendro.core.i18n import format_byte_size, format_number, tr
from dendro.core.settings import get_app_settings
from dendro.ui.design_tokens import DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.styles import get_delegate_palette
from dendro.ui.table_rows import WholeRowFitter
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.window_placement import fit_size_to_available_geometry

COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Package",
    "Kind",
    "Artifact / Status",
    "Config Path",
    "Modified",
)


def _normalize_theme_choice(candidate: object) -> str:
    """Return a clean non-empty theme key, falling back to ``"auto"``."""
    return (
        candidate.strip()
        if isinstance(candidate, str) and candidate.strip()
        else "auto"
    )


def _item_key(item: ConfigDriftItem) -> tuple[str, str, ConfigDriftKind]:
    return (item.config_path, item.sibling_path, item.kind)


class _UnifiedDiffHighlighter(QSyntaxHighlighter):
    """Theme-aware read-only unified diff highlighter."""

    def __init__(self, document: QTextDocument | None, theme: str = "auto") -> None:
        super().__init__(document)
        self._theme = _normalize_theme_choice(theme)
        self._rebuild_formats()

    def set_theme(self, theme: str) -> None:
        self._theme = _normalize_theme_choice(theme)
        self._rebuild_formats()
        if self.document() is not None:
            self.rehighlight()

    def _rebuild_formats(self) -> None:
        pal = get_delegate_palette(self._theme)
        self._fmt_added = QTextCharFormat()
        self._fmt_added.setForeground(pal["badge_fg_installed"])
        self._fmt_added.setBackground(pal["badge_bg_installed"])

        self._fmt_removed = QTextCharFormat()
        self._fmt_removed.setForeground(pal["badge_fg_missing"])
        self._fmt_removed.setBackground(pal["badge_bg_missing"])

        self._fmt_hunk = QTextCharFormat()
        self._fmt_hunk.setForeground(pal["accent"])

        self._fmt_meta = QTextCharFormat()
        self._fmt_meta.setForeground(pal["text_dim"])

    def highlightBlock(self, text: str | None) -> None:
        if not text:
            return
        if text.startswith(("+++ ", "--- ")):
            self.setFormat(0, len(text), self._fmt_meta)
        elif text.startswith("@@"):
            self.setFormat(0, len(text), self._fmt_hunk)
        elif text.startswith("+"):
            self.setFormat(0, len(text), self._fmt_added)
        elif text.startswith("-"):
            self.setFormat(0, len(text), self._fmt_removed)


def _format_mtime(mtime: float | None) -> str:
    if mtime is None or not math.isfinite(mtime) or mtime <= 0:
        return "—"
    try:
        return (
            datetime.fromtimestamp(mtime, tz=UTC)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M")
        )
    except (OSError, OverflowError, ValueError):
        return "—"


class ConfigDriftDialog(QDialog):
    """Read-only inspector for unmerged RPM ``.rpmnew`` and ``.rpmsave`` files."""

    rescan_requested = pyqtSignal()
    inspect_package_requested = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ConfigDriftDialog")
        self.setModal(False)
        self._report: ConfigDriftScanReport | None = None
        self._filtered_items: list[ConfigDriftItem] = []
        self._current_diff: ConfigDriftDiff | None = None
        self._diff_error_active = False
        self._busy = False
        self._theme = _normalize_theme_choice(_read_theme_setting(get_app_settings()))
        self._init_ui()
        apply_labelled_fonts(self)
        fit_size_to_available_geometry(self, 960, 680)
        self.setMinimumSize(min(680, self.width()), min(480, self.height()))
        self.retranslate()
        self._sync_action_states()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        header_row = QHBoxLayout()
        header_row.setSpacing(SPACE_SM)
        self.title_label = QLabel()
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.btn_rescan = QPushButton()
        self.btn_rescan.setObjectName("HeaderToolBtn")
        refresh_icon = theme_icon("view-refresh")
        if not refresh_icon.isNull():
            self.btn_rescan.setIcon(refresh_icon)
        self.btn_rescan.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_rescan.clicked.connect(self._on_rescan_clicked)
        header_row.addWidget(self.title_label, stretch=1)
        header_row.addWidget(self.btn_rescan)
        layout.addLayout(header_row)

        self.summary_label = QLabel()
        self.summary_label.setObjectName("SubtleHelpLabel")
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(8)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        self.error_label = QLabel()
        self.error_label.setObjectName("RepoOperationStatus")
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        layout.addWidget(self.error_label)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(SPACE_SM)
        self.search_input = QLineEdit()
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._apply_filter)

        self.kind_combo = QComboBox()
        self.kind_combo.addItem("", "all")
        self.kind_combo.addItem("", ConfigDriftKind.RPMNEW.value)
        self.kind_combo.addItem("", ConfigDriftKind.RPMSAVE.value)
        self.kind_combo.addItem("", ConfigDriftKind.UNREADABLE.value)
        self.kind_combo.currentIndexChanged.connect(self._apply_filter)

        filter_row.addWidget(self.search_input, stretch=1)
        filter_row.addWidget(self.kind_combo)
        layout.addLayout(filter_row)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        self.table = QTableWidget(0, len(COLUMN_HEADERS))
        self.table.setObjectName("ConfigDriftTable")
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        if (vh := self.table.verticalHeader()) is not None:
            vh.setVisible(False)
        if (hh := self.table.horizontalHeader()) is not None:
            hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            hh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self._row_fitter = WholeRowFitter(self.table)
        splitter.addWidget(self.table)

        diff_frame = QFrame()
        diff_frame.setObjectName("InspectorSectionCard")
        diff_layout = QVBoxLayout(diff_frame)
        diff_layout.setContentsMargins(10, 10, 10, 10)
        diff_layout.setSpacing(6)

        self.diff_header_label = QLabel()
        self.diff_header_label.setObjectName("InspectorSectionTitle")
        self.diff_header_label.setTextFormat(Qt.TextFormat.PlainText)
        self.diff_header_label.setWordWrap(True)
        diff_layout.addWidget(self.diff_header_label)

        self.diff_meta_label = QLabel()
        self.diff_meta_label.setObjectName("SubtleHelpLabel")
        self.diff_meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self.diff_meta_label.setWordWrap(True)
        diff_layout.addWidget(self.diff_meta_label)

        self.diff_viewer = QPlainTextEdit()
        self.diff_viewer.setObjectName("ConfigDriftDiffViewer")
        self.diff_viewer.setReadOnly(True)
        self.diff_viewer.setFont(scaled_fixed_font())
        self.diff_viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._diff_highlighter = _UnifiedDiffHighlighter(
            self.diff_viewer.document(), self._theme
        )
        diff_layout.addWidget(self.diff_viewer, stretch=1)
        splitter.addWidget(diff_frame)
        splitter.setSizes([260, 320])
        layout.addWidget(splitter, stretch=1)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.btn_inspect_pkg = QPushButton()
        self.btn_inspect_pkg.setObjectName("HeaderToolBtn")
        self.btn_inspect_pkg.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_inspect_pkg.clicked.connect(self._on_inspect_selected)

        self.btn_copy_diff = QPushButton()
        self.btn_copy_diff.setObjectName("HeaderToolBtn")
        self.btn_copy_diff.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_copy_diff.clicked.connect(self._on_copy_diff)

        self.btn_close = QPushButton()
        self.btn_close.setObjectName("HeaderToolBtn")
        self.btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_close.clicked.connect(self.close)

        footer.addWidget(self.btn_inspect_pkg)
        footer.addWidget(self.btn_copy_diff)
        footer.addStretch(1)
        footer.addWidget(self.btn_close)
        layout.addLayout(footer)

    def retranslate(self) -> None:
        self.setWindowTitle(tr("Configuration Drift (.rpmnew / .rpmsave)"))
        self.title_label.setText(tr("Unmerged RPM Configuration Drift (Read-Only)"))
        self.btn_rescan.setText(tr("Rescan"))
        self.search_input.setPlaceholderText(
            tr("Filter by package or config path (/etc/...)")
        )
        self.search_input.setAccessibleName(tr("Filter configuration drift entries"))
        self.kind_combo.setItemText(0, tr("All Entries"))
        self.kind_combo.setItemText(1, tr(".rpmnew (Package Default)"))
        self.kind_combo.setItemText(2, tr(".rpmsave (Saved Backup)"))
        self.kind_combo.setItemText(3, f"[{tr('UNREADABLE')}]")
        self.table.setAccessibleName(
            tr("Discovered .rpmnew and .rpmsave configuration files")
        )
        self.table.setHorizontalHeaderLabels([tr(col) for col in COLUMN_HEADERS])
        self.diff_viewer.setAccessibleName(tr("Read-only unified configuration diff"))
        self.btn_inspect_pkg.setText(tr("Inspect Package"))
        self.btn_copy_diff.setText(tr("Copy Diff"))
        self.btn_close.setText(tr("Close"))
        self._refresh_summary()
        if self._filtered_items:
            self._populate_table(recompute_diff=False)
        if self._current_diff is None:
            self._render_empty_diff()
        else:
            self._render_diff(self._current_diff)

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self.diff_viewer.setFont(scaled_fixed_font())
        elif event.type() == QEvent.Type.LanguageChange:
            self.retranslate()

    def set_theme(self, theme_choice: str) -> None:
        self._theme = _normalize_theme_choice(theme_choice)
        self._diff_highlighter.set_theme(self._theme)
        self._populate_table(recompute_diff=False)

    def set_scanning(self, scanning: bool) -> None:
        self._busy = bool(scanning)
        self.progress_bar.setVisible(self._busy)
        self.btn_rescan.setEnabled(not self._busy)
        if self._busy:
            self.error_label.hide()
            self._refresh_summary()

    def set_error(self, message: str) -> None:
        self._diff_error_active = False
        self.set_scanning(False)
        self._refresh_summary()
        self.error_label.setText(message)
        self.error_label.setProperty("statusTone", "error")
        if (st := self.error_label.style()) is not None:
            st.unpolish(self.error_label)
            st.polish(self.error_label)
        self.error_label.show()

    def set_report(self, report: ConfigDriftScanReport) -> None:
        self._diff_error_active = False
        self.set_scanning(False)
        self.error_label.hide()
        self._report = report
        self._refresh_summary()
        self._apply_filter()

    def set_package_filter(self, package_name: str) -> None:
        """Pre-filter the drift table to a specific package name."""
        self.search_input.setText(package_name)

    def _on_rescan_clicked(self) -> None:
        if not self._busy:
            self.rescan_requested.emit()

    def _refresh_summary(self) -> None:
        if self._busy:
            self.summary_label.setToolTip("")
            self.summary_label.setText(
                tr(
                    "Scanning installed RPM %config headers for .rpmnew and .rpmsave files…"
                )
            )
            return
        report = self._report
        if report is None:
            self.summary_label.setToolTip("")
            self.summary_label.setText(
                tr(
                    "Read-only scan of RPM %config files for unmerged .rpmnew and .rpmsave siblings."
                )
            )
            return
        base = tr(
            "Scanned {pkgs} packages ({configs} %config paths): {rpmnew} .rpmnew, {rpmsave} .rpmsave, {unreadable} unreadable."
        ).format(
            pkgs=format_number(report.scanned_packages),
            configs=format_number(report.scanned_config_files),
            rpmnew=format_number(report.rpmnew_count),
            rpmsave=format_number(report.rpmsave_count),
            unreadable=format_number(report.unreadable_count),
        )
        if report.unreadable_count > 0:
            self.summary_label.setToolTip(
                tr(
                    "Some root-owned directories or configuration files could not be "
                    "read without elevated privileges and are marked [UNREADABLE]."
                )
            )
        else:
            self.summary_label.setToolTip("")
        self.summary_label.setText(base)

    def _apply_filter(self) -> None:
        if self._report is None:
            self._filtered_items = []
            self._populate_table()
            return
        query = self.search_input.text().strip().casefold()
        kind_filter = str(self.kind_combo.currentData() or "all")

        matched: list[ConfigDriftItem] = []
        for item in self._report.items:
            if kind_filter == ConfigDriftKind.UNREADABLE.value:
                if not item.is_unreadable:
                    continue
            elif kind_filter != "all" and item.kind.value != kind_filter:
                continue
            if query:
                haystack = (
                    f"{item.package_name} {item.config_path} {item.sibling_path}"
                ).casefold()
                if query not in haystack:
                    continue
            matched.append(item)

        self._filtered_items = matched
        self._populate_table()

    def _kind_label(self, item: ConfigDriftItem) -> str:
        if item.kind is ConfigDriftKind.UNREADABLE:
            return f"[{tr('UNREADABLE')}]"
        suffix = ".rpmnew" if item.kind is ConfigDriftKind.RPMNEW else ".rpmsave"
        if item.is_unreadable:
            return f"{suffix} [{tr('UNREADABLE')}]"
        return suffix

    def _populate_table(self, *, recompute_diff: bool = True) -> None:
        pal = get_delegate_palette(self._theme)
        previous_item = self._selected_item()
        previous_key = _item_key(previous_item) if previous_item is not None else None
        sorting_enabled = self.table.isSortingEnabled()

        with QSignalBlocker(self.table):
            self.table.setSortingEnabled(False)
            try:
                self.table.clearSelection()
                self.table.setRowCount(0)
                self.table.setRowCount(len(self._filtered_items))
                for row, item in enumerate(self._filtered_items):
                    pkg_item = QTableWidgetItem(item.package_name)
                    pkg_item.setData(Qt.ItemDataRole.UserRole, item)
                    pkg_item.setToolTip(item.package_nevra)

                    kind_item = QTableWidgetItem(self._kind_label(item))
                    artifact_item = QTableWidgetItem(item.display_path)
                    cfg_item = QTableWidgetItem(item.config_path)
                    mtime_item = QTableWidgetItem(_format_mtime(item.sibling_mtime))
                    if item.sibling_size_bytes is not None:
                        artifact_item.setToolTip(
                            f"{item.display_path} ({format_byte_size(item.sibling_size_bytes)})"
                        )

                    if item.is_unreadable:
                        fg: QColor = (
                            pal["badge_fg_queued_in"]
                            if item.kind is ConfigDriftKind.UNREADABLE
                            else pal["badge_fg_missing"]
                        )
                        kind_item.setForeground(fg)
                        artifact_item.setForeground(fg)
                    elif item.kind is ConfigDriftKind.RPMNEW:
                        kind_item.setForeground(pal["badge_fg_update"])
                    else:
                        kind_item.setForeground(pal["badge_fg_queued_in"])

                    self.table.setItem(row, 0, pkg_item)
                    self.table.setItem(row, 1, kind_item)
                    self.table.setItem(row, 2, artifact_item)
                    self.table.setItem(row, 3, cfg_item)
                    self.table.setItem(row, 4, mtime_item)
            finally:
                self.table.setSortingEnabled(sorting_enabled)

            if self._filtered_items:
                target_row = 0
                if previous_key is not None:
                    for row in range(self.table.rowCount()):
                        cell = self.table.item(row, 0)
                        val = (
                            cell.data(Qt.ItemDataRole.UserRole)
                            if cell is not None
                            else None
                        )
                        if (
                            isinstance(val, ConfigDriftItem)
                            and _item_key(val) == previous_key
                        ):
                            target_row = row
                            break
                self.table.selectRow(target_row)

        self._row_fitter.fit()
        current_item = self._selected_item()
        current_key = _item_key(current_item) if current_item is not None else None
        if not self._filtered_items:
            self._render_empty_diff()
            self._sync_action_states()
        elif (
            recompute_diff or current_key != previous_key or self._current_diff is None
        ):
            self._on_selection_changed()
        else:
            self._sync_action_states()

    def _selected_item(self) -> ConfigDriftItem | None:
        selection_model = self.table.selectionModel()
        if selection_model is not None:
            rows = selection_model.selectedRows()
            if not rows:
                return None
            row = rows[0].row()
        else:
            row = self.table.currentRow()
        if row < 0:
            return None
        cell = self.table.item(row, 0)
        if cell is None:
            return None
        val = cell.data(Qt.ItemDataRole.UserRole)
        return val if isinstance(val, ConfigDriftItem) else None

    def _render_empty_diff(self) -> None:
        self._current_diff = None
        self.diff_header_label.setText(tr("Read-Only Diff Preview"))
        if self._report is None:
            self.diff_meta_label.setText(
                tr(
                    "Select an entry above to compare the active configuration with its .rpmnew or .rpmsave file."
                )
            )
            self.diff_viewer.setPlainText("")
        elif not self._report.items:
            self.diff_meta_label.setText(
                tr("No unmerged .rpmnew or .rpmsave configuration files were found.")
            )
            self.diff_viewer.setPlainText("")
        else:
            self.diff_meta_label.setText(
                tr("Select an entry above to inspect its read-only unified diff.")
            )
            self.diff_viewer.setPlainText("")

    def _render_diff(self, diff: ConfigDriftDiff) -> None:
        self.diff_header_label.setText(f"{diff.left_label}  ↔  {diff.right_label}")
        if diff.left_unreadable or diff.right_unreadable:
            self.diff_meta_label.setText(
                tr(
                    "[{tag}] Root-owned or permission-restricted file cannot be diffed without elevated privileges."
                ).format(tag=tr("UNREADABLE"))
            )
            self.diff_viewer.setPlainText(diff.unreadable_detail)
        elif diff.is_binary:
            self.diff_meta_label.setText(
                tr("Binary file detected; inline text diff is unavailable.")
            )
            self.diff_viewer.setPlainText("")
        elif diff.is_identical:
            self.diff_meta_label.setText(
                tr("Files are identical (0 line differences).")
            )
            self.diff_viewer.setPlainText("")
        else:
            notes: list[str] = [
                tr("+{added} / -{removed} lines").format(
                    added=format_number(diff.added_lines),
                    removed=format_number(diff.removed_lines),
                )
            ]
            if diff.left_missing or diff.right_missing:
                notes.append(tr("one side is missing on disk"))
            if diff.is_truncated:
                notes.append(tr("truncated at 512 KiB"))
            self.diff_meta_label.setText(" · ".join(notes))
            self.diff_viewer.setPlainText(diff.diff_text)

    def _on_selection_changed(self) -> None:
        item = self._selected_item()
        if item is None:
            self._render_empty_diff()
            self._sync_action_states()
            return
        try:
            diff = compute_config_drift_diff(item)
        except (OSError, ValueError) as exc:
            self._render_empty_diff()
            self.set_error(str(exc))
            self._diff_error_active = True
            self._sync_action_states()
            return
        if self._diff_error_active:
            self._diff_error_active = False
            self.error_label.hide()
        self._current_diff = diff
        self._render_diff(diff)
        self._sync_action_states()

    def _sync_action_states(self) -> None:
        item = self._selected_item()
        self.btn_inspect_pkg.setEnabled(item is not None and bool(item.package_name))
        self.btn_copy_diff.setEnabled(
            self._current_diff is not None and bool(self._current_diff.diff_text)
        )

    def _on_inspect_selected(self) -> None:
        item = self._selected_item()
        if item is not None and item.package_name:
            self.inspect_package_requested.emit(item.package_name)

    def _on_copy_diff(self) -> None:
        if self._current_diff is None or not self._current_diff.diff_text:
            return
        clipboard = QGuiApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self._current_diff.diff_text)


__all__ = (
    "COLUMN_HEADERS",
    "ConfigDriftDialog",
)
