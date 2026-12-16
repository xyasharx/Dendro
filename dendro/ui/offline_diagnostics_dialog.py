"""Dialog for DNF5 offline-transaction recovery diagnostics and logs."""

from __future__ import annotations

import contextlib
from typing import Final

from PyQt6.QtCore import QEvent, QSignalBlocker, Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from dendro.core.dnf5daemon_types import OfflineTransactionStatus
from dendro.core.host_environment import HostEnvironment
from dendro.core.i18n import format_number, tr
from dendro.core.offline_diagnostics import (
    OfflineBootEntry,
    OfflineBootListResult,
    OfflineCurrentStateKind,
    OfflineLogResult,
    classify_offline_status,
    format_offline_boot_command,
    offline_log_unavailable_hint,
)
from dendro.ui.design_tokens import DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import DETAIL_PT_DELTA, apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.table_rows import WholeRowFitter, configure_eliding_table
from dendro.ui.window_placement import fit_size_to_available_geometry

_COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Date & Time",
    "Outcome",
    "Release",
    "Boot ID",
)

__all__ = ("OfflineDiagnosticsDialog",)


class OfflineDiagnosticsDialog(QDialog):
    """Show current offline state, recovery guidance, and prior attempt logs."""

    refresh_requested = pyqtSignal()
    log_requested = pyqtSignal(str)
    schedule_requested = pyqtSignal()
    cancel_requested = pyqtSignal()
    clean_requested = pyqtSignal()
    reboot_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("OfflineDiagnosticsDialog")
        self.setWindowTitle(tr("Offline Update Diagnostics"))
        self.setModal(True)
        fit_size_to_available_geometry(self, 980, 700)
        self.setMinimumSize(min(680, self.width()), min(500, self.height()))

        self._environment = HostEnvironment.traditional()
        self._status: OfflineTransactionStatus | None = None
        self._boot_entries: tuple[OfflineBootEntry, ...] = ()
        self._selected_boot_id = ""
        self._logs_loading = False
        self._boots_loading = False
        self._boots_error_active = False

        root = QVBoxLayout(self)
        root.setContentsMargins(*DIALOG_MARGINS)
        root.setSpacing(SPACE_MD)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(SPACE_SM)

        icon = theme_icon("software-update-available", "system-software-update")
        if not icon.isNull():
            icon_label = QLabel()
            icon_label.setPixmap(icon.pixmap(20, 20))
            header_row.addWidget(icon_label, 0, Qt.AlignmentFlag.AlignTop)

        title_col = QVBoxLayout()
        title_col.setContentsMargins(0, 0, 0, 0)
        title_col.setSpacing(2)
        self.title_label = QLabel(tr("Offline update status and recovery"))
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_col.addWidget(self.title_label)
        self.subtitle_label = QLabel(
            tr(
                "Review the current staged offline transaction, whether it is still "
                "pending, and prior offline attempts recorded by DNF5."
            )
        )
        self.subtitle_label.setObjectName("MutedLabel")
        self.subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subtitle_label.setWordWrap(True)
        title_col.addWidget(self.subtitle_label)
        header_row.addLayout(title_col, 1)

        self.refresh_btn = QPushButton(tr("Refresh"))
        self.refresh_btn.setObjectName("HeaderToolBtn")
        self.refresh_btn.setAutoDefault(False)
        self.refresh_btn.setDefault(False)
        self.refresh_btn.clicked.connect(self._on_refresh_clicked)
        header_row.addWidget(self.refresh_btn, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(header_row)

        self.status_frame = QFrame()
        self.status_frame.setObjectName("CardFrame")
        status_layout = QVBoxLayout(self.status_frame)
        status_layout.setContentsMargins(14, 12, 14, 12)
        status_layout.setSpacing(6)

        self.status_badge = QLabel()
        self.status_badge.setObjectName("OfflineBannerBadge")
        self.status_badge.setTextFormat(Qt.TextFormat.PlainText)
        status_layout.addWidget(self.status_badge, 0, Qt.AlignmentFlag.AlignLeft)

        self.status_headline = QLabel()
        self.status_headline.setTextFormat(Qt.TextFormat.PlainText)
        self.status_headline.setWordWrap(True)
        status_layout.addWidget(self.status_headline)

        self.status_detail = QLabel()
        self.status_detail.setObjectName("MutedLabel")
        self.status_detail.setTextFormat(Qt.TextFormat.PlainText)
        self.status_detail.setWordWrap(True)
        status_layout.addWidget(self.status_detail)

        self.status_meta = QLabel()
        self.status_meta.setObjectName("MutedLabel")
        self.status_meta.setTextFormat(Qt.TextFormat.PlainText)
        self.status_meta.setWordWrap(True)
        self.status_meta.setVisible(False)
        status_layout.addWidget(self.status_meta)

        self.recovery_label = QLabel()
        self.recovery_label.setTextFormat(Qt.TextFormat.PlainText)
        self.recovery_label.setWordWrap(True)
        status_layout.addWidget(self.recovery_label)

        actions_row = QHBoxLayout()
        actions_row.setContentsMargins(0, 4, 0, 0)
        actions_row.setSpacing(SPACE_SM)
        self.schedule_btn = QPushButton(tr("Schedule for Next Boot"))
        self.schedule_btn.setObjectName("ApplyButton")
        self.schedule_btn.setAutoDefault(False)
        self.schedule_btn.setDefault(False)
        self.schedule_btn.clicked.connect(self._on_schedule_clicked)
        actions_row.addWidget(self.schedule_btn)
        self.cancel_btn = QPushButton(tr("Cancel Boot Update"))
        self.cancel_btn.setObjectName("HeaderToolBtn")
        self.cancel_btn.setAutoDefault(False)
        self.cancel_btn.setDefault(False)
        self.cancel_btn.clicked.connect(self._on_cancel_clicked)
        actions_row.addWidget(self.cancel_btn)
        self.clean_btn = QPushButton(tr("Clean Staged Cache"))
        self.clean_btn.setObjectName("HeaderToolBtn")
        self.clean_btn.setAutoDefault(False)
        self.clean_btn.setDefault(False)
        self.clean_btn.clicked.connect(self._on_clean_clicked)
        actions_row.addWidget(self.clean_btn)
        self.reboot_btn = QPushButton(tr("Restart & Apply Update"))
        self.reboot_btn.setObjectName("ApplyButton")
        self.reboot_btn.setAutoDefault(False)
        self.reboot_btn.setDefault(False)
        self.reboot_btn.clicked.connect(self._on_reboot_clicked)
        actions_row.addWidget(self.reboot_btn)
        actions_row.addStretch(1)
        status_layout.addLayout(actions_row)
        root.addWidget(self.status_frame)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        self.splitter = splitter
        root.addWidget(splitter, 1)

        top = QWidget()
        top_layout = QVBoxLayout(top)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.setSpacing(SPACE_SM)
        attempts_header = QHBoxLayout()
        attempts_header.setContentsMargins(0, 0, 0, 0)
        self.attempts_label = QLabel(tr("Prior offline attempts"))
        self.attempts_label.setTextFormat(Qt.TextFormat.PlainText)
        attempts_header.addWidget(self.attempts_label)
        attempts_header.addStretch(1)
        self.attempts_hint = QLabel()
        self.attempts_hint.setObjectName("MutedLabel")
        self.attempts_hint.setTextFormat(Qt.TextFormat.PlainText)
        attempts_header.addWidget(self.attempts_hint)
        top_layout.addLayout(attempts_header)

        self.attempts_table = QTableWidget(0, len(_COLUMN_HEADERS))
        self.attempts_table.setHorizontalHeaderLabels([tr(h) for h in _COLUMN_HEADERS])
        self.attempts_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.attempts_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.attempts_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.attempts_table.setAlternatingRowColors(True)
        v_header = self.attempts_table.verticalHeader()
        if v_header is not None:
            v_header.setVisible(False)
        attempts_header_view = self.attempts_table.horizontalHeader()
        if attempts_header_view is not None:
            attempts_header_view.setStretchLastSection(True)
            attempts_header_view.setSectionResizeMode(
                0, QHeaderView.ResizeMode.ResizeToContents
            )
            attempts_header_view.setSectionResizeMode(
                1, QHeaderView.ResizeMode.ResizeToContents
            )
            attempts_header_view.setSectionResizeMode(
                2, QHeaderView.ResizeMode.ResizeToContents
            )
        configure_eliding_table(self.attempts_table)
        self._row_fitter = WholeRowFitter(self.attempts_table)
        self.attempts_table.itemSelectionChanged.connect(self._on_attempt_selected)
        top_layout.addWidget(self.attempts_table, 1)
        splitter.addWidget(top)

        bottom = QWidget()
        bottom_layout = QVBoxLayout(bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        bottom_layout.setSpacing(SPACE_SM)
        log_header = QHBoxLayout()
        log_header.setContentsMargins(0, 0, 0, 0)
        self.log_label = QLabel(tr("Offline attempt log"))
        self.log_label.setTextFormat(Qt.TextFormat.PlainText)
        log_header.addWidget(self.log_label)
        log_header.addStretch(1)
        self.copy_command_btn = QPushButton(tr("Copy command"))
        self.copy_command_btn.setObjectName("HeaderToolBtn")
        self.copy_command_btn.clicked.connect(self._copy_log_command)
        self.copy_command_btn.setEnabled(False)
        log_header.addWidget(self.copy_command_btn)
        bottom_layout.addLayout(log_header)

        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.log_view.setMinimumHeight(180)
        self.log_view.setPlainText(
            tr("Select a prior offline attempt to load its journal log.")
        )
        bottom_layout.addWidget(self.log_view, 1)

        self.log_hint = QLabel()
        self.log_hint.setObjectName("MutedLabel")
        self.log_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.log_hint.setWordWrap(True)
        bottom_layout.addWidget(self.log_hint)
        splitter.addWidget(bottom)
        splitter.setSizes([260, 360])

        button_row = QHBoxLayout()
        button_row.setContentsMargins(0, 0, 0, 0)
        button_row.addStretch(1)
        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.setDefault(True)
        self.close_btn.clicked.connect(self.accept)
        button_row.addWidget(self.close_btn)
        root.addLayout(button_row)

        self._apply_fonts()
        self._apply_status(None)
        self._refresh_action_availability()
        self._refresh_log_hint()

    def _apply_fonts(self) -> None:
        mono = scaled_fixed_font(DETAIL_PT_DELTA)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.log_view.setFont(mono)
        apply_labelled_fonts(self)

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            self._apply_fonts()
            self._row_fitter.fit()

    def _is_busy(self) -> bool:
        return self._boots_loading or self._logs_loading

    def _on_refresh_clicked(self) -> None:
        if self._is_busy():
            return
        self.refresh_requested.emit()

    def _on_schedule_clicked(self) -> None:
        if (
            self._is_busy()
            or not self._environment.supports_dnf5_daemon_mutations
            or self._status is None
            or not self._status.is_pre_staged
        ):
            return
        self.schedule_requested.emit()

    def _on_cancel_clicked(self) -> None:
        if (
            self._is_busy()
            or not self._environment.supports_dnf5_daemon_mutations
            or self._status is None
            or not self._status.is_scheduled_for_boot
        ):
            return
        self.cancel_requested.emit()

    def _on_clean_clicked(self) -> None:
        if (
            self._is_busy()
            or not self._environment.supports_dnf5_daemon_mutations
            or self._status is None
            or not self._status.has_state
        ):
            return
        self.clean_requested.emit()

    def _on_reboot_clicked(self) -> None:
        if (
            self._is_busy()
            or not self._environment.supports_host_reboot_control
            or self._status is None
            or not self._status.is_scheduled_for_boot
        ):
            return
        self.reboot_requested.emit()

    def set_environment(self, environment: HostEnvironment) -> None:
        self._environment = environment
        self._apply_status(self._status)
        self._refresh_action_availability()
        self._refresh_log_hint()

    def set_status(self, status: OfflineTransactionStatus | None) -> None:
        self._status = status
        self._apply_status(status)
        self._refresh_action_availability()

    def _refresh_action_availability(self) -> None:
        mutations = self._environment.supports_dnf5_daemon_mutations
        status = self._status
        has_state = bool(status is not None and status.has_state)
        self.schedule_btn.setVisible(
            mutations and bool(status is not None and status.is_pre_staged)
        )
        self.cancel_btn.setVisible(
            mutations and bool(status is not None and status.is_scheduled_for_boot)
        )
        self.clean_btn.setVisible(mutations and has_state)
        self.reboot_btn.setVisible(
            bool(status is not None and status.is_scheduled_for_boot)
            and self._environment.supports_host_reboot_control
        )
        busy = self._boots_loading or self._logs_loading
        for btn in (
            self.schedule_btn,
            self.cancel_btn,
            self.clean_btn,
            self.reboot_btn,
            self.refresh_btn,
        ):
            btn.setEnabled(not busy)
        # Mutations may still be unavailable in the environment; show buttons only
        # when they make sense. The banner is the primary mutation surface.

    def _apply_status(self, status: OfflineTransactionStatus | None) -> None:
        kind = classify_offline_status(status)
        badge, headline, detail, recovery = self._status_text(kind, status)
        self.status_badge.setText(badge)
        self.status_headline.setText(headline)
        self.status_detail.setText(detail)
        self.recovery_label.setText(recovery)

        meta_parts: list[str] = []
        if status is not None and status.has_state:
            if status.cmd_line:
                meta_parts.append(
                    tr("Command: {command}").format(command=status.cmd_line)
                )
            elif status.verb:
                meta_parts.append(tr("Action: {verb}").format(verb=status.verb))
            if (
                status.target_releasever
                and status.system_releasever
                and status.target_releasever != status.system_releasever
            ):
                meta_parts.append(
                    tr("Release: Fedora {source} -> {target}").format(
                        source=status.system_releasever,
                        target=status.target_releasever,
                    )
                )
            elif status.target_releasever:
                meta_parts.append(
                    tr("Target release: Fedora {target}").format(
                        target=status.target_releasever
                    )
                )
            if status.is_scheduled_for_boot or status.is_pre_staged:
                meta_parts.append(
                    tr("After boot update: Power off")
                    if status.poweroff_after
                    else tr("After boot update: Restart")
                )
            if status.cachedir:
                meta_parts.append(tr("Cache: {path}").format(path=status.cachedir))
            if status.status:
                meta_parts.append(
                    tr("DNF5 status: {status}").format(status=status.status)
                )
        if meta_parts:
            self.status_meta.setText("  |  ".join(meta_parts))
            self.status_meta.setVisible(True)
        else:
            self.status_meta.clear()
            self.status_meta.setVisible(False)

    def _status_text(
        self, kind: OfflineCurrentStateKind, status: OfflineTransactionStatus | None
    ) -> tuple[str, str, str, str]:
        if kind is OfflineCurrentStateKind.SCHEDULED:
            return (
                tr("SCHEDULED"),
                tr("A staged offline transaction is scheduled for the next boot."),
                tr(
                    "Pending now: yes. The prepared packages are still waiting to be "
                    "applied during the next system restart."
                ),
                tr(
                    "Recovery path: restart now to apply it, or cancel the boot update "
                    "to keep the downloaded packages without running them. Use Clean "
                    "Staged Cache only if you want to discard the staged transaction "
                    "and downloaded packages."
                ),
            )
        if kind is OfflineCurrentStateKind.PRE_STAGED:
            return (
                tr("PRE-STAGED"),
                tr("Packages are downloaded, but no offline transaction is scheduled."),
                tr(
                    "Pending now: no. The transaction was prepared/downloaded, but it "
                    "has not been scheduled for the next boot."
                ),
                tr(
                    "Recovery path: schedule it for the next boot when ready, or clean "
                    "the staged cache to discard the prepared transaction."
                ),
            )
        if kind is OfflineCurrentStateKind.ATTEMPTED_INCOMPLETE:
            return (
                tr("FAILED"),
                tr(
                    "A previous offline transaction was attempted but failed to complete."
                ),
                tr(
                    "Pending now: no. DNF5 reports an incomplete offline transaction; "
                    "it was started at boot but did not finish successfully."
                ),
                tr(
                    "Recovery path: review the offline attempt logs below, fix the "
                    "underlying issue, then clean the staged cache before preparing a "
                    "new offline transaction. Use 'dnf5 offline log' on the host for the "
                    "full DNF5 log view."
                ),
            )
        if kind is OfflineCurrentStateKind.DOWNLOAD_INCOMPLETE:
            return (
                tr("INTERRUPTED"),
                tr("An offline package download was interrupted."),
                tr(
                    "Pending now: no. The download did not finish, so there is no "
                    "complete offline transaction scheduled for boot."
                ),
                tr(
                    "Recovery path: clean the staged cache, then start the download or "
                    "offline transaction again."
                ),
            )
        if kind is OfflineCurrentStateKind.INVALIDATED:
            return (
                tr("INVALIDATED"),
                tr("A prepared offline transaction is stale and no longer valid."),
                tr(
                    "Pending now: no. The system changed after the transaction was "
                    "prepared, so DNF5 will not apply this stale transaction."
                ),
                tr(
                    "Recovery path: clean the stale staged data, then resolve and stage "
                    "the transaction again. If you need the original command, check the "
                    "details above or run 'dnf5 offline status' on the host."
                ),
            )
        if kind is OfflineCurrentStateKind.UNKNOWN:
            raw = (
                status.status if status is not None and status.status else tr("unknown")
            )
            return (
                tr("STAGED"),
                tr("DNF5 reports an offline transaction state."),
                tr(
                    "Pending now: unknown. Dendro could not classify this DNF5 offline "
                    "state ({status}) safely."
                ).format(status=raw),
                tr(
                    "Recovery path: review the details and logs, then use "
                    "'dnf5 offline status' on the host before taking action."
                ),
            )
        return (
            tr("NO STAGED TRANSACTION"),
            tr("No staged offline transaction is currently stored."),
            tr(
                "Pending now: no. There is no offline transaction waiting to be "
                "applied on the next boot."
            ),
            tr(
                "If you expected an update to be applied, review the prior offline "
                "attempt logs below to see whether it was attempted, completed, or "
                "failed."
            ),
        )

    def set_boots_loading(self, loading: bool) -> None:
        self._boots_loading = bool(loading)
        if self._boots_loading:
            self._logs_loading = False
            self._boots_error_active = False
            self.attempts_hint.setText(tr("Loading prior offline attempts…"))
        elif not self._boot_entries and not self._boots_error_active:
            self.attempts_hint.clear()
        self._refresh_action_availability()

    def _find_row_for_boot_id(self, boot_id: str) -> int:
        if not boot_id:
            return -1
        for row in range(self.attempts_table.rowCount()):
            item = self.attempts_table.item(row, 0)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == boot_id:
                return row
        return -1

    def set_boots_result(self, result: OfflineBootListResult) -> None:
        previous_boot_id = self._selected_boot_id
        self._boots_loading = False
        self._logs_loading = False
        self._selected_boot_id = ""
        selection_model = self.attempts_table.selectionModel()
        was_sorting = self.attempts_table.isSortingEnabled()

        if result.error:
            self._boot_entries = ()
            self._boots_error_active = True
            self._refresh_action_availability()
            self.attempts_hint.setText(tr("Could not load offline attempt history."))
            self._show_boots_error(result.error)
            self._refresh_log_hint()
            return

        self._boots_error_active = False
        self._boot_entries = tuple(result.entries)
        with (
            QSignalBlocker(self.attempts_table),
            QSignalBlocker(selection_model)
            if selection_model is not None
            else contextlib.nullcontext(),
        ):
            self.attempts_table.setSortingEnabled(False)
            try:
                self.attempts_table.clearSelection()
                self.attempts_table.clearContents()
                self.attempts_table.setRowCount(0)
                if self._boot_entries:
                    self.attempts_table.setRowCount(len(self._boot_entries))
                    for row, entry in enumerate(self._boot_entries):
                        values = (
                            entry.timestamp_display or tr("Unknown time"),
                            self._outcome_label(entry),
                            entry.releasever_transition or "—",
                            entry.boot_id[:12],
                        )
                        for column, value in enumerate(values):
                            item = QTableWidgetItem(value)
                            if column == 3:
                                item.setToolTip(entry.boot_id)
                                item.setData(Qt.ItemDataRole.UserRole, entry.boot_id)
                            else:
                                item.setToolTip(value)
                                if column == 0:
                                    item.setData(
                                        Qt.ItemDataRole.UserRole, entry.boot_id
                                    )
                            self.attempts_table.setItem(row, column, item)
            finally:
                self.attempts_table.setSortingEnabled(was_sorting)

            if self._boot_entries:
                target_row = self._find_row_for_boot_id(previous_boot_id)
                if target_row < 0:
                    target_row = 0
                self.attempts_table.selectRow(target_row)
            else:
                self.attempts_table.setCurrentCell(-1, -1)

        self._refresh_action_availability()
        self._row_fitter.fit()

        if not self._boot_entries:
            hint = tr("No prior offline attempts were recorded in the system journal.")
            if self._environment.is_flatpak:
                hint = tr(
                    "No prior offline attempts are visible here. In Flatpak, Dendro "
                    "cannot read host journal logs."
                )
            self.attempts_hint.setText(hint)
            self.log_view.setPlainText(tr("No prior offline attempts were recorded."))
            self.copy_command_btn.setEnabled(False)
            self._refresh_log_hint()
            return

        self.attempts_hint.setText(
            tr("{count} recorded attempt(s)").format(
                count=format_number(len(self._boot_entries))
            )
        )
        self._on_attempt_selected()
        self._refresh_log_hint()

    def _show_boots_error(self, error: str) -> None:
        selection_model = self.attempts_table.selectionModel()
        was_sorting = self.attempts_table.isSortingEnabled()
        message = error.strip() or tr("Offline attempt history is unavailable.")
        with (
            QSignalBlocker(self.attempts_table),
            QSignalBlocker(selection_model)
            if selection_model is not None
            else contextlib.nullcontext(),
        ):
            self.attempts_table.setSortingEnabled(False)
            try:
                self.attempts_table.clearSelection()
                self.attempts_table.clearContents()
                self.attempts_table.setRowCount(1)
                for column in range(len(_COLUMN_HEADERS)):
                    item = QTableWidgetItem(message if column == 0 else "")
                    item.setToolTip(message)
                    item.setFlags(Qt.ItemFlag.NoItemFlags)
                    self.attempts_table.setItem(0, column, item)
                self.attempts_table.setCurrentCell(-1, -1)
            finally:
                self.attempts_table.setSortingEnabled(was_sorting)
        self._row_fitter.fit()
        self.log_view.setPlainText(message)
        self.copy_command_btn.setEnabled(False)

    def _outcome_label(self, entry: OfflineBootEntry) -> str:
        outcome = entry.outcome
        if outcome.value == "completed":
            return tr("Completed")
        if outcome.value == "started_not_finished":
            return tr("Failed (did not finish)")
        return tr("Unknown")

    def _on_attempt_selected(self) -> None:
        row = self.attempts_table.currentRow()
        boot_id = ""
        if row >= 0:
            item = self.attempts_table.item(row, 0)
            raw_id = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
            if isinstance(raw_id, str):
                boot_id = raw_id
        if not boot_id:
            if self._selected_boot_id or self._logs_loading:
                self._selected_boot_id = ""
                self._logs_loading = False
                self._refresh_action_availability()
                self._refresh_log_hint()
            self.copy_command_btn.setEnabled(False)
            return
        if boot_id == self._selected_boot_id:
            return
        self._selected_boot_id = boot_id
        if self._logs_loading:
            self._logs_loading = False
            self._refresh_action_availability()
        self.copy_command_btn.setEnabled(True)
        self.log_requested.emit(boot_id)

    def set_log_loading(self, boot_id: str) -> None:
        if boot_id != self._selected_boot_id:
            return
        self._logs_loading = True
        self._refresh_action_availability()
        self.log_view.setPlainText(tr("Loading offline attempt log…"))
        self._refresh_log_hint()

    def set_log_result(self, result: OfflineLogResult) -> None:
        if result.boot_id != self._selected_boot_id:
            return
        self._logs_loading = False
        self._refresh_action_availability()

        if result.error:
            message = result.error
            command = " ".join(result.command) if result.command else ""
            if command:
                message = tr("{error}\n\nCommand: {command}").format(
                    error=result.error,
                    command=command,
                )
            self.log_view.setPlainText(message)
            self._refresh_log_hint(command=command)
            return

        text = result.text or tr(
            "No journal entries were found for this offline attempt."
        )
        if result.truncated:
            text = tr("[Log output truncated for display]\n\n") + text
        self.log_view.setPlainText(text)
        command = " ".join(result.command) if result.command else ""
        self._refresh_log_hint(command=command)

    def _refresh_log_hint(self, *, command: str = "") -> None:
        if not self._boot_entries:
            self.log_hint.setText(
                offline_log_unavailable_hint(is_flatpak=self._environment.is_flatpak)
                if self._environment.is_flatpak
                else tr(
                    "DNF5 records offline attempts in the system journal. "
                    "Use 'dnf5 offline log' on the host for the full CLI view."
                )
            )
            return
        if command:
            self.log_hint.setText(tr("Command: {command}").format(command=command))
            return
        if self._selected_boot_id:
            self.log_hint.setText(
                tr("Command: {command}").format(
                    command=format_offline_boot_command(self._selected_boot_id)
                )
            )
            return
        self.log_hint.setText(tr("Select an attempt to view the recorded journal log."))

    def _copy_log_command(self) -> None:
        if not self._selected_boot_id:
            return
        command = format_offline_boot_command(self._selected_boot_id)
        if not command:
            return
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        clipboard.setText(command)
        self.log_hint.setText(tr("Copied command: {command}").format(command=command))

    def current_selected_boot_id(self) -> str:
        return self._selected_boot_id
