# dendro/ui/transaction_drawer.py
"""
Slide-out drawer and log viewer for reviewing queued package actions and executing DNF transactions.
Includes smart carriage-return processing for real-time terminal output.
Uses native FreeDesktop theme icons.
"""

from __future__ import annotations

import html
from typing import Any, cast

from PyQt6.QtCore import QEvent, Qt, pyqtSignal
from PyQt6.QtGui import QTextCursor
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from dendro.core.i18n import format_number, tr
from dendro.ui.design_tokens import SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.motion import fade_in_widget, hide_widget_instantly


class TransactionDrawer(QWidget):
    """
    Detailed drawer showing transaction details, progress bar,
    terminal output, and transaction controls.
    """

    cancel_requested = pyqtSignal()
    commit_requested = pyqtSignal()
    closed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(cast(Any, parent))
        self.setObjectName("TransactionDrawer")
        self._cancel_state = "cancel"
        self._summary_state = "empty"
        self._pending_carriage_return = False
        self._preview_data: (
            tuple[list[str], list[str], list[str], list[str], list[str]] | None
        ) = None
        self._init_ui()
        apply_labelled_fonts(self)
        self.reset()

    def _init_ui(self):
        drawer_layout = QVBoxLayout(self)
        self._drawer_layout = drawer_layout
        drawer_layout.setContentsMargins(16, 12, 16, 12)
        drawer_layout.setSpacing(SPACE_MD)

        # Header Info Bar
        header_layout = QHBoxLayout()
        header_layout.setSpacing(SPACE_SM)
        self.title_label = QLabel(tr("Transaction Queue & Progress"))
        self.title_label.setObjectName("DrawerTitleLabel")

        self.close_btn = QPushButton()
        self.close_btn.setObjectName("DrawerCloseBtn")
        close_icon = theme_icon("window-close", "dialog-close")
        if not close_icon.isNull():
            self.close_btn.setIcon(close_icon)
        else:
            self.close_btn.setText("x")
        self.close_btn.setAccessibleName(tr("Close transaction drawer"))
        self.close_btn.setToolTip(tr("Close drawer"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.closed.emit)

        header_layout.addWidget(self.title_label, stretch=1)
        header_layout.addWidget(self.close_btn)
        drawer_layout.addLayout(header_layout)

        # Transaction Summary Metrics
        self.summary_label = QLabel(tr("No operations queued."))
        self.summary_label.setObjectName("DrawerSummaryLabel")
        self.summary_label.setTextFormat(Qt.TextFormat.RichText)
        self.summary_label.setWordWrap(True)
        drawer_layout.addWidget(self.summary_label)

        # Separator line
        line = QFrame()
        line.setObjectName("StatSeparator")
        line.setFixedHeight(1)
        drawer_layout.addWidget(line)

        # Progress Bar (Hidden by default, shown during run)
        self.progress_bar = QProgressBar()
        self.progress_bar.setAccessibleName(tr("Transaction progress"))
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.hide()
        drawer_layout.addWidget(self.progress_bar)

        # Real-time Terminal Log Console
        self.console = QTextEdit()
        self.console.setObjectName("ConsoleOutput")
        self.console.setAccessibleName(tr("Transaction execution log"))
        self.console.setReadOnly(True)
        self.console.setFont(scaled_fixed_font())
        self.console.setPlaceholderText(
            tr("DNF5 daemon progress and authorization status will appear here…")
        )
        doc = self.console.document()
        if doc is not None:
            doc.setMaximumBlockCount(5000)  # Prevents unbound RAM growth
        drawer_layout.addWidget(self.console, stretch=1)

        # Bottom Action Bar
        action_layout = QHBoxLayout()
        action_layout.setSpacing(SPACE_SM)
        action_layout.addStretch(1)

        self.cancel_btn = QPushButton(tr("Cancel"))
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.clicked.connect(self.cancel_requested.emit)

        self.commit_btn = QPushButton(tr("Commit and Authenticate"))
        self.commit_btn.setObjectName("ApplyButton")
        self.commit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.commit_btn.clicked.connect(self.commit_requested.emit)

        action_layout.addWidget(self.cancel_btn)
        action_layout.addWidget(self.commit_btn)
        drawer_layout.addLayout(action_layout)
        self._sync_scaled_chrome()
        self.setTabOrder(self.close_btn, self.cancel_btn)
        self.setTabOrder(self.cancel_btn, self.commit_btn)
        self.setTabOrder(self.commit_btn, self.console)

    def _sync_scaled_chrome(self) -> None:
        side = max(28, self.fontMetrics().height() + 8)
        self.close_btn.setFixedSize(side, side)
        self.progress_bar.setMinimumHeight(max(18, self.fontMetrics().height() + 2))
        self.console.setFont(scaled_fixed_font())

    def changeEvent(self, event) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange and hasattr(self, "console"):
            apply_labelled_fonts(self)
            self._sync_scaled_chrome()

    def _render_preview(self) -> None:
        if self._preview_data is None:
            return
        installs, removals, upgrades, reinstalls, downgrades = self._preview_data

        def _format_group(heading: str, items: list[str], limit: int = 8) -> str:
            shown = ", ".join(html.escape(pkg, quote=True) for pkg in items[:limit])
            remainder = len(items) - limit
            if remainder > 0:
                shown = tr("{shown}, and {remainder} more").format(
                    shown=shown, remainder=format_number(remainder)
                )
            safe_heading = html.escape(heading, quote=True)
            return f"<b>{safe_heading} ({format_number(len(items))}):</b> {shown}"

        parts = []
        if upgrades:
            parts.append(_format_group(tr("Upgrade"), upgrades))
        if reinstalls:
            parts.append(_format_group(tr("Reinstall"), reinstalls))
        if downgrades:
            parts.append(_format_group(tr("Downgrade"), downgrades))
        if installs:
            parts.append(_format_group(tr("Install"), installs))
        if removals:
            parts.append(_format_group(tr("Remove"), removals))

        self.summary_label.setText("<br>".join(parts))

    def set_transaction_preview(
        self,
        installs: list[str],
        removals: list[str],
        upgrades: list[str] | None = None,
        reinstalls: list[str] | None = None,
        downgrades: list[str] | None = None,
    ):
        """Populates the summary text with package diffs."""
        if upgrades is None:
            upgrades = []
        if reinstalls is None:
            reinstalls = []
        if downgrades is None:
            downgrades = []
        total_ops = (
            len(installs)
            + len(removals)
            + len(upgrades)
            + len(reinstalls)
            + len(downgrades)
        )
        if total_ops == 0:
            self._preview_data = None
            self._summary_state = "no_changes"
            self.summary_label.setText(tr("No changes queued."))
            self.commit_btn.setEnabled(False)
            return

        self._preview_data = (
            list(installs),
            list(removals),
            list(upgrades),
            list(reinstalls),
            list(downgrades),
        )
        self._summary_state = "preview"
        self._render_preview()
        self.commit_btn.setEnabled(True)

    def start_execution_mode(self):
        """Prepares the drawer for live execution output."""
        self.progress_bar.show()
        self.progress_bar.setValue(0)
        self.commit_btn.setEnabled(False)
        self._cancel_state = "abort"
        self.cancel_btn.setText(tr("Abort"))
        self._pending_carriage_return = False
        self.console.clear()

    def set_progress(self, percent: int):
        clamped = max(0, min(100, int(percent)))
        self.progress_bar.setValue(clamped)

    @staticmethod
    def _clear_current_block_text(cursor: QTextCursor) -> None:
        """Remove text in the active block without deleting the prior line break."""
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.movePosition(
            QTextCursor.MoveOperation.StartOfBlock,
            QTextCursor.MoveMode.KeepAnchor,
        )
        cursor.removeSelectedText()

    def append_log(self, text: str):
        """Handles carriage return cleanups for DNF live progress rendering."""
        if not text:
            return

        # Normalize CRLF line endings so ``\r\n`` does not overwrite the line
        # preceding it, and handle a CRLF split across consecutive chunks.
        normalized = text.replace("\r\n", "\n")
        cursor = self.console.textCursor()
        cursor.beginEditBlock()
        try:
            cursor.movePosition(QTextCursor.MoveOperation.End)
            if self._pending_carriage_return:
                self._pending_carriage_return = False
                if not normalized.startswith("\n"):
                    self._clear_current_block_text(cursor)

            if "\r" in normalized:
                parts = normalized.split("\r")
                if parts[0]:
                    cursor.insertText(parts[0])
                for part in parts[1:]:
                    if part:
                        self._pending_carriage_return = False
                        self._clear_current_block_text(cursor)
                        cursor.insertText(part)
                    else:
                        self._pending_carriage_return = True
            else:
                cursor.insertText(normalized)
        finally:
            cursor.endEditBlock()

        self.console.setTextCursor(cursor)
        self.console.ensureCursorVisible()

    def finish_execution_mode(self, success: bool):
        self.progress_bar.setValue(100 if success else 0)
        self._cancel_state = "close"
        self._pending_carriage_return = False
        self.cancel_btn.setText(tr("Close"))
        self.commit_btn.setEnabled(False)
        if success:
            self._summary_state = "finished"
            self._preview_data = None
            self.summary_label.setText(tr("Transaction finished successfully."))

    def reset(self):
        """Resets drawer state."""
        self.progress_bar.hide()
        self.progress_bar.setValue(0)
        self._cancel_state = "cancel"
        self._summary_state = "empty"
        self._preview_data = None
        self._pending_carriage_return = False
        self.cancel_btn.setText(tr("Cancel"))
        self.summary_label.setText(tr("No operations queued."))
        self.commit_btn.setEnabled(False)
        self.console.clear()

    def show_animated(self) -> None:
        """Reveal the drawer with a short fade when motion is allowed."""
        fade_in_widget(self)

    def hide_animated(self) -> None:
        """Hide the drawer immediately and clear any active fade state."""
        hide_widget_instantly(self)

    def retranslate(self) -> None:
        """Refresh drawer labels and active preview text for the current locale."""
        self.title_label.setText(tr("Transaction Queue & Progress"))
        self.close_btn.setAccessibleName(tr("Close transaction drawer"))
        self.close_btn.setToolTip(tr("Close drawer"))
        self.progress_bar.setAccessibleName(tr("Transaction progress"))
        self.console.setAccessibleName(tr("Transaction execution log"))
        self.console.setPlaceholderText(
            tr("DNF5 daemon progress and authorization status will appear here…")
        )
        self.commit_btn.setText(tr("Commit and Authenticate"))
        cancel_labels = {
            "abort": "Abort",
            "close": "Close",
            "cancel": "Cancel",
        }
        self.cancel_btn.setText(tr(cancel_labels.get(self._cancel_state, "Cancel")))
        if self._summary_state == "preview" and self._preview_data is not None:
            self._render_preview()
        elif self._summary_state == "finished":
            self.summary_label.setText(tr("Transaction finished successfully."))
        elif self._summary_state == "no_changes":
            self.summary_label.setText(tr("No changes queued."))
        else:
            self.summary_label.setText(tr("No operations queued."))


__all__ = ("TransactionDrawer",)
