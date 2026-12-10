# dendro/ui/flatpak_maintenance_dialogs.py
"""
Focused sub-dialogs for advanced Flatpak maintenance on RPM/Atomic hosts:
- ``FlatpakMasksDialog``: pin / mask or unmask Flatpak refs (``flatpak mask``)
- ``FlatpakHistoryDialog``: inspect Flatpak transaction history (``flatpak history``)
- ``FlatpakRepairDialog``: verify OSTree state and repair user installations (``flatpak repair``)
"""

from __future__ import annotations

from typing import Final

from PyQt6.QtCore import QEvent, Qt, QThreadPool, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from dendro.core.flatpak_advanced import (
    FlatpakHistoryEntry,
    FlatpakHistoryWorker,
    FlatpakMaskActionWorker,
    FlatpakMaskEntry,
    FlatpakMasksWorker,
    FlatpakRepairReport,
    FlatpakRepairWorker,
    validate_mask_pattern,
)
from dendro.core.i18n import format_number, tr
from dendro.core.operation_gate import HostOperationGate
from dendro.core.worker_lifecycle import (
    WorkerScope,
    connect_scoped_signal,
    start_scoped_worker,
)
from dendro.ui.design_tokens import (
    CARD_MARGINS,
    COMPACT_CARD_MARGINS,
    DIALOG_MARGINS,
    SPACE_MD,
    SPACE_SM,
)
from dendro.ui.fonts import DETAIL_PT_DELTA, apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import app_icon, theme_icon
from dendro.ui.table_rows import WholeRowFitter, configure_eliding_table
from dendro.ui.window_placement import fit_size_to_available_geometry

_CHANGE_FILTER_OPTIONS: Final[tuple[tuple[str, str], ...]] = (
    ("all", "All Changes"),
    ("install", "Install"),
    ("update", "Update"),
    ("uninstall", "Uninstall"),
)


def _format_mask_scope(scope: str) -> str:
    return tr("User") if scope == "user" else tr("System")


class FlatpakMasksDialog(QDialog):
    """Manage Flatpak update pinning masks (``flatpak mask``)."""

    masks_changed = pyqtSignal()

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        operation_gate: HostOperationGate | None = None,
        thread_pool: QThreadPool | None = None,
        prefill_pattern: str = "",
        prefill_scope: str = "user",
    ) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakMasksDialog")
        self.setWindowTitle(tr("Flatpak Update Pinning (Masks)"))
        fit_size_to_available_geometry(self, 720, 480)
        self.setMinimumSize(560, 380)

        self._gate = operation_gate
        self._owns_thread_pool = thread_pool is None
        self._thread_pool = thread_pool or QThreadPool()
        self._worker_scope = WorkerScope(
            self,
            thread_pool=self._thread_pool if self._owns_thread_pool else None,
        )
        self._load_serial = 0
        self._action_serial = 0
        self._busy = False
        self._masks: tuple[FlatpakMaskEntry, ...] = ()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        intro = QLabel(
            tr(
                "Pinned (masked) refs are skipped during 'flatpak update'. "
                "Masks can match an exact app ID, a full ref, or use '*' globs."
            )
        )
        intro.setObjectName("SubtleHelpLabel")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        add_row = QHBoxLayout()
        add_row.setSpacing(SPACE_SM)

        self.pattern_input = QLineEdit()
        self.pattern_input.setObjectName("FlatpakMaskPatternInput")
        self.pattern_input.setPlaceholderText(
            tr("Pattern (e.g. org.mozilla.firefox or org.gnome.Platform//47)")
        )
        if prefill_pattern:
            self.pattern_input.setText(prefill_pattern)
        add_row.addWidget(self.pattern_input, 1)

        self.scope_combo = QComboBox()
        self.scope_combo.addItem(tr("User"), "user")
        self.scope_combo.addItem(tr("System (Admin)"), "system")
        if prefill_scope == "system":
            self.scope_combo.setCurrentIndex(1)
        add_row.addWidget(self.scope_combo)

        self.add_mask_btn = QPushButton(tr("Pin / Mask"))
        self.add_mask_btn.setObjectName("ApplyButton")
        self.add_mask_btn.setIcon(
            app_icon("category-versionlocked", "changes-prevent", "list-add")
        )
        self.add_mask_btn.clicked.connect(self._on_add_mask_clicked)
        add_row.addWidget(self.add_mask_btn)
        layout.addLayout(add_row)

        self.table = QTableWidget(0, 2)
        self.table.setObjectName("FlatpakMasksTable")
        self.table.setHorizontalHeaderLabels([tr("Mask Pattern"), tr("Installation")])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        configure_eliding_table(self.table)
        vertical_hdr = self.table.verticalHeader()
        if vertical_hdr is not None:
            vertical_hdr.setVisible(False)
        header = self.table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._sync_controls)
        self._row_fitter = WholeRowFitter(self.table)
        layout.addWidget(self.table, 1)

        self.status_label = QLabel(tr("Loading active Flatpak masks…"))
        self.status_label.setObjectName("SubtleHelpLabel")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        footer = QHBoxLayout()
        footer.setSpacing(SPACE_SM)
        self.remove_mask_btn = QPushButton(tr("Unmask Selected"))
        self.remove_mask_btn.setObjectName("HeaderToolBtn")
        self.remove_mask_btn.setIcon(theme_icon("changes-allow", "list-remove"))
        self.remove_mask_btn.setEnabled(False)
        self.remove_mask_btn.clicked.connect(self._on_remove_mask_clicked)
        footer.addWidget(self.remove_mask_btn)

        self.refresh_btn = QPushButton(tr("Refresh"))
        self.refresh_btn.setObjectName("HeaderToolBtn")
        self.refresh_btn.setIcon(theme_icon("view-refresh"))
        self.refresh_btn.clicked.connect(self.refresh_masks)
        footer.addWidget(self.refresh_btn)

        footer.addStretch()

        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.clicked.connect(self.accept)
        footer.addWidget(self.close_btn)
        layout.addLayout(footer)

        apply_labelled_fonts(self)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._load_serial == 0:
            self.refresh_masks()

    def _shutdown_workers(self) -> None:
        self._worker_scope.shutdown(wait=self._owns_thread_pool, timeout_ms=2000)

    def done(self, r: int) -> None:
        self._shutdown_workers()
        super().done(r)

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self._shutdown_workers()
        super().closeEvent(event)

    def changeEvent(self, a0: QEvent | None) -> None:
        super().changeEvent(a0)
        if a0 is not None and a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)

    def _sync_controls(self) -> None:
        has_sel = self.selected_mask() is not None
        self.add_mask_btn.setEnabled(not self._busy)
        self.remove_mask_btn.setEnabled((not self._busy) and has_sel)
        self.refresh_btn.setEnabled(not self._busy)

    def selected_mask(self) -> FlatpakMaskEntry | None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._masks):
            return None
        return self._masks[row]

    def set_masks(self, masks: tuple[FlatpakMaskEntry, ...]) -> None:
        self._masks = tuple(masks)
        self.table.setRowCount(len(self._masks))
        for row, entry in enumerate(self._masks):
            pat_item = QTableWidgetItem(entry.pattern)
            pat_item.setIcon(
                app_icon("category-versionlocked", "changes-prevent", "emblem-readonly")
            )
            pat_item.setToolTip(entry.pattern)
            scope_item = QTableWidgetItem(_format_mask_scope(entry.scope))
            self.table.setItem(row, 0, pat_item)
            self.table.setItem(row, 1, scope_item)
        self._row_fitter.fit()
        if not self._masks:
            self.status_label.setText(
                tr("No Flatpak update masks are currently active.")
            )
        else:
            self.status_label.setText(
                tr("Active Flatpak masks: {count}").format(
                    count=format_number(len(self._masks))
                )
            )
        self._sync_controls()

    @pyqtSlot()
    def refresh_masks(self) -> None:
        self._load_serial += 1
        serial = self._load_serial
        self.status_label.setText(tr("Loading active Flatpak masks…"))
        worker = FlatpakMasksWorker(serial)
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.loaded,
            self._on_masks_loaded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_masks_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self.status_label.setText(
                tr("Could not start Flatpak masks load: {error_type}: {error}").format(
                    error_type=type(error).__name__,
                    error=error,
                )
            )

    @pyqtSlot(int, object)
    def _on_masks_loaded(self, serial: int, masks: object) -> None:
        if serial != self._load_serial:
            return
        self.set_masks(tuple(masks) if isinstance(masks, (list, tuple)) else ())

    @pyqtSlot(int, str)
    def _on_masks_failed(self, serial: int, detail: str) -> None:
        if serial != self._load_serial:
            return
        self.status_label.setText(
            tr("Failed to load masks: {detail}").format(detail=detail)
        )

    @pyqtSlot()
    def _on_add_mask_clicked(self) -> None:
        raw = self.pattern_input.text().strip()
        try:
            pattern = validate_mask_pattern(raw)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        scope = str(self.scope_combo.currentData() or "user")
        self._start_mask_mutation(pattern, scope, remove=False)

    @pyqtSlot()
    def _on_remove_mask_clicked(self) -> None:
        entry = self.selected_mask()
        if entry is None:
            return
        self._start_mask_mutation(entry.pattern, entry.scope, remove=True)

    def _start_mask_mutation(self, pattern: str, scope: str, *, remove: bool) -> None:
        self._action_serial += 1
        serial = self._action_serial
        self._busy = True
        self._sync_controls()
        self.status_label.setText(
            tr("Removing mask '{pattern}'…").format(pattern=pattern)
            if remove
            else tr("Pinning '{pattern}'…").format(pattern=pattern)
        )
        worker = FlatpakMaskActionWorker(
            serial,
            pattern,
            scope,
            remove=remove,
            gate=self._gate,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.succeeded,
            self._on_mask_action_succeeded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_mask_action_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._busy = False
            self.status_label.setText(
                tr("Could not start Flatpak mask action: {error_type}: {error}").format(
                    error_type=type(error).__name__,
                    error=error,
                )
            )
            self._sync_controls()

    @pyqtSlot(int, str)
    def _on_mask_action_succeeded(self, serial: int, summary: str) -> None:
        if serial != self._action_serial:
            return
        self._busy = False
        self.status_label.setText(summary)
        self.masks_changed.emit()
        self.refresh_masks()

    @pyqtSlot(int, str)
    def _on_mask_action_failed(self, serial: int, detail: str) -> None:
        if serial != self._action_serial:
            return
        self._busy = False
        self.status_label.setText(detail)
        self._sync_controls()


class FlatpakHistoryDialog(QDialog):
    """Browse Flatpak transaction history from systemd journal (``flatpak history``)."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        thread_pool: QThreadPool | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakHistoryDialog")
        self.setWindowTitle(tr("Flatpak Transaction History"))
        fit_size_to_available_geometry(self, 940, 620)
        self.setMinimumSize(700, 460)

        self._owns_thread_pool = thread_pool is None
        self._thread_pool = thread_pool or QThreadPool()
        self._worker_scope = WorkerScope(
            self,
            thread_pool=self._thread_pool if self._owns_thread_pool else None,
        )
        self._serial = 0
        self._all_entries: tuple[FlatpakHistoryEntry, ...] = ()
        self._visible_entries: list[FlatpakHistoryEntry] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(SPACE_SM)

        self.search_input = QLineEdit()
        self.search_input.setObjectName("FlatpakHistorySearchInput")
        self.search_input.setPlaceholderText(
            tr("Filter by application ID, ref, remote, or commit…")
        )
        self.search_input.textChanged.connect(self._apply_filters)
        filter_row.addWidget(self.search_input, 1)

        self.scope_combo = QComboBox()
        self.scope_combo.addItem(tr("All Installations"), "")
        self.scope_combo.addItem(tr("User"), "user")
        self.scope_combo.addItem(tr("System"), "system")
        self.scope_combo.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self.scope_combo)

        self.change_combo = QComboBox()
        for value, label in _CHANGE_FILTER_OPTIONS:
            self.change_combo.addItem(tr(label), value)
        self.change_combo.currentIndexChanged.connect(self._apply_filters)
        filter_row.addWidget(self.change_combo)

        self.refresh_btn = QPushButton(tr("Refresh"))
        self.refresh_btn.setObjectName("HeaderToolBtn")
        self.refresh_btn.setIcon(theme_icon("view-refresh"))
        self.refresh_btn.clicked.connect(self.refresh_history)
        filter_row.addWidget(self.refresh_btn)

        layout.addLayout(filter_row)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        self.table = QTableWidget(0, 7)
        self.table.setObjectName("FlatpakHistoryTable")
        self.table.setHorizontalHeaderLabels(
            [
                tr("Time"),
                tr("Change"),
                tr("Application / Ref"),
                tr("Branch"),
                tr("Installation"),
                tr("Remote"),
                tr("Commit Transition"),
            ]
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        configure_eliding_table(self.table)
        vertical_hdr = self.table.verticalHeader()
        if vertical_hdr is not None:
            vertical_hdr.setVisible(False)
        hdr = self.table.horizontalHeader()
        if hdr is not None:
            hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._on_row_selected)
        self._row_fitter = WholeRowFitter(self.table)
        splitter.addWidget(self.table)

        detail_frame = QFrame()
        detail_frame.setObjectName("InspectorSectionCard")
        detail_layout = QVBoxLayout(detail_frame)
        detail_layout.setContentsMargins(*CARD_MARGINS)
        detail_layout.setSpacing(SPACE_SM)

        detail_hdr = QHBoxLayout()
        detail_hdr.setSpacing(SPACE_SM)
        detail_title = QLabel(tr("Transaction Details (OSTree Commits)"))
        detail_title.setObjectName("InspectorSectionTitle")
        detail_hdr.addWidget(detail_title)
        detail_hdr.addStretch()

        self.copy_commit_btn = QPushButton(tr("Copy Commit Hash"))
        self.copy_commit_btn.setObjectName("HeaderToolBtn")
        self.copy_commit_btn.setIcon(theme_icon("edit-copy"))
        self.copy_commit_btn.setEnabled(False)
        self.copy_commit_btn.clicked.connect(self._on_copy_commit_clicked)
        detail_hdr.addWidget(self.copy_commit_btn)
        detail_layout.addLayout(detail_hdr)

        self.detail_view = QTextEdit()
        self.detail_view.setObjectName("ConsoleOutput")
        self.detail_view.setReadOnly(True)
        self.detail_view.setFont(scaled_fixed_font(DETAIL_PT_DELTA))
        self.detail_view.setMinimumHeight(96)
        detail_layout.addWidget(self.detail_view, 1)

        splitter.addWidget(detail_frame)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)

        note = QLabel(
            tr(
                "Note: 'flatpak history' reads OSTree commit records from the "
                "systemd journal and does not store application version strings."
            )
        )
        note.setObjectName("SubtleHelpLabel")
        note.setWordWrap(True)
        layout.addWidget(note)

        footer = QHBoxLayout()
        footer.setSpacing(SPACE_SM)
        self.status_label = QLabel(tr("Loading Flatpak history…"))
        self.status_label.setObjectName("SubtleHelpLabel")
        footer.addWidget(self.status_label, 1)

        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.clicked.connect(self.accept)
        footer.addWidget(self.close_btn)
        layout.addLayout(footer)

        apply_labelled_fonts(self)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._serial == 0:
            self.refresh_history()

    def _shutdown_workers(self) -> None:
        self._worker_scope.shutdown(wait=self._owns_thread_pool, timeout_ms=2000)

    def done(self, r: int) -> None:
        self._shutdown_workers()
        super().done(r)

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self._shutdown_workers()
        super().closeEvent(event)

    def changeEvent(self, a0: QEvent | None) -> None:
        super().changeEvent(a0)
        if a0 is not None and a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self.detail_view.setFont(scaled_fixed_font(DETAIL_PT_DELTA))

    def set_entries(self, entries: tuple[FlatpakHistoryEntry, ...]) -> None:
        self._all_entries = tuple(entries)
        self._apply_filters()

    @pyqtSlot()
    def refresh_history(self) -> None:
        self._serial += 1
        serial = self._serial
        self.refresh_btn.setEnabled(False)
        self.status_label.setText(tr("Loading Flatpak history…"))
        worker = FlatpakHistoryWorker(serial)
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.loaded,
            self._on_history_loaded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_history_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self.refresh_btn.setEnabled(True)
            self.status_label.setText(
                tr(
                    "Could not start Flatpak history load: {error_type}: {error}"
                ).format(
                    error_type=type(error).__name__,
                    error=error,
                )
            )

    @pyqtSlot(int, object)
    def _on_history_loaded(self, serial: int, entries: object) -> None:
        if serial != self._serial:
            return
        self.refresh_btn.setEnabled(True)
        self.set_entries(tuple(entries) if isinstance(entries, (list, tuple)) else ())

    @pyqtSlot(int, str)
    def _on_history_failed(self, serial: int, detail: str) -> None:
        if serial != self._serial:
            return
        self.refresh_btn.setEnabled(True)
        self.status_label.setText(
            tr("Failed to load Flatpak history: {detail}").format(detail=detail)
        )

    @pyqtSlot()
    def _apply_filters(self) -> None:
        query = self.search_input.text().strip().casefold()
        scope_filter = str(self.scope_combo.currentData() or "")
        change_filter = str(self.change_combo.currentData() or "all")

        filtered: list[FlatpakHistoryEntry] = []
        for entry in self._all_entries:
            if scope_filter:
                inst = entry.installation.strip().lower()
                if scope_filter == "user" and inst != "user":
                    continue
                if scope_filter == "system" and inst == "user":
                    continue
            if change_filter != "all" and change_filter not in entry.change.casefold():
                continue
            if query:
                haystack = " ".join(
                    (
                        entry.application,
                        entry.ref,
                        entry.remote,
                        entry.change,
                        entry.commit,
                        entry.old_commit,
                    )
                ).casefold()
                if query not in haystack:
                    continue
            filtered.append(entry)

        self._visible_entries = filtered
        self.table.setRowCount(len(filtered))
        for row, entry in enumerate(filtered):
            app_or_ref = entry.application or entry.ref
            values = (
                entry.time or "—",
                entry.change or "—",
                app_or_ref or "—",
                entry.branch or "—",
                entry.installation or "—",
                entry.remote or "—",
                entry.commit_transition,
            )
            for col, text in enumerate(values):
                item = QTableWidgetItem(text)
                if col == 2 and entry.ref:
                    item.setToolTip(entry.ref)
                elif col == 6:
                    item.setToolTip(
                        f"{entry.old_commit or '—'} -> {entry.commit or '—'}"
                    )
                self.table.setItem(row, col, item)
        self._row_fitter.fit()

        if not self._all_entries:
            self.status_label.setText(
                tr("No Flatpak transactions found in the systemd journal.")
            )
        else:
            self.status_label.setText(
                tr("Showing {shown} of {total} Flatpak history records.").format(
                    shown=format_number(len(filtered)),
                    total=format_number(len(self._all_entries)),
                )
            )
        self._on_row_selected()

    @pyqtSlot()
    def _on_row_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._visible_entries):
            self.detail_view.setPlainText(
                tr("Select a transaction row to inspect full OSTree commit hashes.")
            )
            self.copy_commit_btn.setEnabled(False)
            return
        entry = self._visible_entries[row]
        lines = [
            f"Time:         {entry.time or '—'}",
            f"Change:       {entry.change or '—'}",
            f"Ref:          {entry.ref or '—'}",
            f"Installation: {entry.installation or '—'}  |  Remote: {entry.remote or '—'}",
            f"Old Commit:   {entry.old_commit or '—'}",
            f"New Commit:   {entry.commit or '—'}",
            f"User / Tool:  {entry.user or '—'} / {entry.tool or '—'}",
        ]
        self.detail_view.setPlainText("\n".join(lines))
        self.copy_commit_btn.setEnabled(bool(entry.commit or entry.old_commit))

    @pyqtSlot()
    def _on_copy_commit_clicked(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._visible_entries):
            return
        entry = self._visible_entries[row]
        target = entry.commit or entry.old_commit
        if not target:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(target)
            self.status_label.setText(tr("Copied OSTree commit hash to clipboard."))


class FlatpakRepairDialog(QDialog):
    """Run ``flatpak repair --dry-run`` verification and ``--user`` repair."""

    repair_completed = pyqtSignal()

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        thread_pool: QThreadPool | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakRepairDialog")
        self.setWindowTitle(tr("Flatpak OSTree Verification & Repair"))
        fit_size_to_available_geometry(self, 780, 540)
        self.setMinimumSize(600, 420)

        self._owns_thread_pool = thread_pool is None
        self._thread_pool = thread_pool or QThreadPool()
        self._worker_scope = WorkerScope(
            self,
            thread_pool=self._thread_pool if self._owns_thread_pool else None,
        )
        self._serial = 0
        self._active_worker: FlatpakRepairWorker | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        intro = QLabel(
            tr(
                "Verify OSTree repository integrity and repair broken refs or missing "
                "objects. Per-user repairs run directly; system-wide installations can "
                "be verified here with --dry-run and repaired in a root terminal."
            )
        )
        intro.setObjectName("SubtleHelpLabel")
        intro.setWordWrap(True)
        layout.addWidget(intro)

        controls = QHBoxLayout()
        controls.setSpacing(SPACE_SM)

        controls.addWidget(QLabel(tr("Installation:")))
        self.scope_combo = QComboBox()
        self.scope_combo.addItem(tr("User (--user)"), "user")
        self.scope_combo.addItem(tr("System (--system, Dry-Run Verify)"), "system")
        self.scope_combo.currentIndexChanged.connect(self._sync_controls)
        controls.addWidget(self.scope_combo)

        self.reinstall_all_chk = QCheckBox(tr("Reinstall all refs (--reinstall-all)"))
        self.reinstall_all_chk.stateChanged.connect(self._sync_controls)
        controls.addWidget(self.reinstall_all_chk)
        controls.addStretch()
        layout.addLayout(controls)

        actions = QHBoxLayout()
        actions.setSpacing(SPACE_SM)

        self.verify_btn = QPushButton(tr("Verify (Dry Run)"))
        self.verify_btn.setObjectName("ApplyButton")
        self.verify_btn.setIcon(theme_icon("system-search", "document-preview"))
        self.verify_btn.clicked.connect(lambda: self._start_repair(dry_run=True))
        actions.addWidget(self.verify_btn)

        self.repair_user_btn = QPushButton(tr("Repair User Installation"))
        self.repair_user_btn.setObjectName("HeaderToolBtn")
        self.repair_user_btn.setIcon(theme_icon("tools-wizard", "applications-system"))
        self.repair_user_btn.clicked.connect(lambda: self._start_repair(dry_run=False))
        actions.addWidget(self.repair_user_btn)

        self.cancel_btn = QPushButton(tr("Cancel"))
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._on_cancel_clicked)
        actions.addWidget(self.cancel_btn)
        actions.addStretch()
        layout.addLayout(actions)

        self.terminal_frame = QFrame()
        self.terminal_frame.setObjectName("InspectorSectionCard")
        term_layout = QHBoxLayout(self.terminal_frame)
        term_layout.setContentsMargins(*COMPACT_CARD_MARGINS)
        term_layout.setSpacing(SPACE_SM)

        self.terminal_label = QLabel()
        self.terminal_label.setFont(scaled_fixed_font(DETAIL_PT_DELTA))
        self.terminal_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        term_layout.addWidget(self.terminal_label, 1)

        self.copy_cmd_btn = QPushButton(tr("Copy Command"))
        self.copy_cmd_btn.setObjectName("HeaderToolBtn")
        self.copy_cmd_btn.setIcon(theme_icon("edit-copy"))
        self.copy_cmd_btn.clicked.connect(self._on_copy_command_clicked)
        term_layout.addWidget(self.copy_cmd_btn)
        layout.addWidget(self.terminal_frame)

        self.output_view = QTextEdit()
        self.output_view.setObjectName("ConsoleOutput")
        self.output_view.setReadOnly(True)
        self.output_view.setFont(scaled_fixed_font(DETAIL_PT_DELTA))
        self.output_view.setPlaceholderText(
            tr("Run 'Verify (Dry Run)' to inspect OSTree objects and refs.")
        )
        layout.addWidget(self.output_view, 1)

        footer = QHBoxLayout()
        footer.setSpacing(SPACE_SM)
        self.status_label = QLabel(tr("Ready."))
        self.status_label.setObjectName("SubtleHelpLabel")
        self.status_label.setWordWrap(True)
        footer.addWidget(self.status_label, 1)

        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.clicked.connect(self.accept)
        footer.addWidget(self.close_btn)
        layout.addLayout(footer)

        apply_labelled_fonts(self)
        self._sync_controls()

    def _shutdown_workers(self) -> None:
        if self._active_worker is not None:
            self._active_worker.cancel()
            self._active_worker = None
        self._worker_scope.shutdown(wait=self._owns_thread_pool, timeout_ms=2000)

    def done(self, r: int) -> None:
        self._shutdown_workers()
        super().done(r)

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self._shutdown_workers()
        super().closeEvent(event)

    def changeEvent(self, a0: QEvent | None) -> None:
        super().changeEvent(a0)
        if a0 is not None and a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self.output_view.setFont(scaled_fixed_font(DETAIL_PT_DELTA))
            self.terminal_label.setFont(scaled_fixed_font(DETAIL_PT_DELTA))

    def _current_manual_command(self) -> str:
        cmd = "sudo flatpak repair --system"
        if self.reinstall_all_chk.isChecked():
            cmd += " --reinstall-all"
        return cmd

    def _sync_controls(self) -> None:
        running = self._active_worker is not None
        scope = str(self.scope_combo.currentData() or "user")
        self.scope_combo.setEnabled(not running)
        self.reinstall_all_chk.setEnabled(not running)
        self.verify_btn.setEnabled(not running)
        self.repair_user_btn.setEnabled((not running) and scope == "user")
        self.cancel_btn.setEnabled(running)
        self.terminal_frame.setVisible(scope == "system")
        self.terminal_label.setText(self._current_manual_command())

    def _start_repair(self, *, dry_run: bool) -> None:
        scope = str(self.scope_combo.currentData() or "user")
        if scope == "system" and not dry_run:
            return
        self._serial += 1
        serial = self._serial
        self.output_view.clear()
        self.status_label.setText(
            tr("Running Flatpak verification (dry run)…")
            if dry_run
            else tr("Repairing user Flatpak installation…")
        )
        worker = FlatpakRepairWorker(
            serial,
            scope,
            dry_run=dry_run,
            reinstall_all=self.reinstall_all_chk.isChecked(),
        )
        self._active_worker = worker
        self._sync_controls()
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.line_received,
            self._on_repair_line,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.finished,
            self._on_repair_finished,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_repair_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._active_worker = None
            self.status_label.setText(
                tr("Could not start Flatpak repair: {error_type}: {error}").format(
                    error_type=type(error).__name__,
                    error=error,
                )
            )
            self._sync_controls()

    @pyqtSlot()
    def _on_cancel_clicked(self) -> None:
        if self._active_worker is not None:
            self._active_worker.cancel()
            self.status_label.setText(tr("Cancelling Flatpak repair…"))

    @pyqtSlot(int, str)
    def _on_repair_line(self, serial: int, line: str) -> None:
        if serial != self._serial:
            return
        self.output_view.append(line)

    @pyqtSlot(int, object)
    def _on_repair_finished(self, serial: int, report: object) -> None:
        if serial != self._serial:
            return
        self._active_worker = None
        if isinstance(report, FlatpakRepairReport):
            if not self.output_view.toPlainText().strip():
                self.output_view.setPlainText(
                    "\n".join(report.lines)
                    if report.lines
                    else tr("No output lines emitted.")
                )
            self.status_label.setText(report.summary)
            if not report.dry_run:
                self.repair_completed.emit()
        self._sync_controls()

    @pyqtSlot(int, str)
    def _on_repair_failed(self, serial: int, detail: str) -> None:
        if serial != self._serial:
            return
        self._active_worker = None
        self.status_label.setText(detail)
        self._sync_controls()

    @pyqtSlot()
    def _on_copy_command_clicked(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self._current_manual_command())
            self.status_label.setText(tr("Copied system repair command to clipboard."))


__all__ = (
    "FlatpakHistoryDialog",
    "FlatpakMasksDialog",
    "FlatpakRepairDialog",
)
