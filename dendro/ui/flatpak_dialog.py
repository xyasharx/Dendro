# dendro/ui/flatpak_dialog.py
"""
Workspace dialog for Flatpak apps, runtimes, remotes, and permissions on an RPM host.

Flatpak entries are shown separately from RPM packages. The dialog lets users:
- Inspect installed apps/runtimes, update or uninstall apps, update all scopes,
  and preview & clean unused runtimes.
- Inspect and manage configured Flatpak remotes, browse remote catalogs, and
  install apps.
- Inspect and customize per-user sandbox permissions and XDG portal grants.

Worker results arrive through queued connections to slots on this dialog, so every
widget update runs on the UI thread, and results from superseded requests are dropped.
"""

from __future__ import annotations

import logging
import weakref
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any, Final

from PyQt6.QtCore import (
    QEvent,
    QRunnable,
    QSignalBlocker,
    QSize,
    Qt,
    QThreadPool,
    pyqtSlot,
)
from PyQt6.QtGui import QCloseEvent, QFont, QResizeEvent, QShowEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.backend import format_byte_size
from dendro.core.flatpak_advanced import (
    FlatpakMaskEntry,
    FlatpakMasksWorker,
    flatpak_entry_is_masked,
)
from dendro.core.flatpak_cancel import CancellableRunner
from dendro.core.flatpak_inventory import (
    FlatpakEntry,
    FlatpakInventory,
    FlatpakInventoryWorker,
)
from dendro.core.flatpak_maintenance import (
    FlatpakMaintenanceWorker,
    FlatpakUnusedPreviewWorker,
    UnusedRuntimesPreview,
    run_flatpak_unused_cleanup,
    run_flatpak_update_all,
)
from dendro.core.flatpak_progress import FlatpakProgress, progress_line_handler
from dendro.core.flatpak_runtime_removal import (
    describe_runtime_removal,
    runtime_left_unused,
    uninstall_app_and_runtime,
)
from dendro.core.flatpak_system_uninstall import (
    FlatpakSystemUninstallWorker,
    describe_system_uninstall,
    run_flatpak_system_uninstall,
)
from dendro.core.flatpak_system_update import (
    FlatpakSystemUpdateWorker,
    is_system_app,
    run_flatpak_system_update,
)
from dendro.core.flatpak_uninstall import (
    FlatpakUserActionWorker,
    describe_uninstall,
    is_user_app,
    run_flatpak_uninstall,
    run_flatpak_user_action,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.package_icons import build_flatpak_icon_request
from dendro.core.worker_lifecycle import (
    WorkerScope,
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.design_tokens import (
    DIALOG_MARGINS,
    ICON_SIZE_HEADER_GLYPH,
    ICON_SIZE_LIST_ROW,
    SPACE_MD,
    SPACE_SM,
)
from dendro.ui.flatpak_maintenance_dialogs import (
    FlatpakHistoryDialog,
    FlatpakMasksDialog,
    FlatpakRepairDialog,
)
from dendro.ui.flatpak_permissions_widget import FlatpakPermissionsWidget
from dendro.ui.flatpak_remotes_widget import FlatpakRemotesWidget
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import app_icon, theme_icon
from dendro.ui.package_icons import provider_for_parent
from dendro.ui.segmented_tabs import SegmentedTabWidget
from dendro.ui.table_rows import (
    WholeRowFitter,
    configure_eliding_table,
    fit_table_columns,
)
from dendro.ui.window_placement import fit_size_to_available_geometry

_logger = logging.getLogger(__name__)

SCOPE_NOTICE = (
    "Flatpak apps and runtimes are managed by Flatpak, not by DNF. They are not part "
    "of RPM categories, dependency trees, or DNF updates. You can update or uninstall "
    "user or system-wide apps, update everything, clean unused runtimes, browse and manage "
    "Flatpak remotes, install apps, and customize per-user app permissions."
)

RUNTIME_REASON = (
    "Runtimes are shared by several apps, so Dendro does not update them or remove "
    "them on their own. Use Update All or Clean Unused… to manage runtimes in bulk, "
    'or run "flatpak update" / "flatpak uninstall --unused" in a terminal.'
)
UNSUPPORTED_REASON = (
    "Only apps installed for your user or system-wide can be changed here."
)
_UNINSTALL_TIP = (
    "Uninstall the selected app (your own apps, or system-wide apps with "
    "an administrator password)"
)
_UPDATE_TIP = (
    "Update the selected app. System-wide apps may ask for an administrator password."
)


def unavailable_reason(entry: FlatpakEntry | None) -> str:
    """Plain-language reason the selected row cannot be changed, or "" if it can."""
    if entry is None or is_user_app(entry) or is_system_app(entry):
        return ""
    if entry.kind == "runtime":
        return tr(RUNTIME_REASON)
    return tr(UNSUPPORTED_REASON)


COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Kind",
    "Name",
    "Application ID",
    "Version",
    "Branch",
    "Arch",
    "Origin",
    "Installation",
    "Installed size",
)
_UNUSED_PREVIEW_HEADERS: Final[tuple[str, ...]] = (
    "Name",
    "Application ID",
    "Branch",
    "Installation",
    "Installed size",
)
_SIZE_COLUMN = COLUMN_HEADERS.index("Installed size")
_APP_ID_COLUMN = COLUMN_HEADERS.index("Application ID")
_NAME_COLUMN = COLUMN_HEADERS.index("Name")
_ICON_KEY_ROLE = int(Qt.ItemDataRole.UserRole) + 1


class _SizeItem(QTableWidgetItem):
    """Sorts by numeric byte count instead of by the displayed text."""

    def __init__(self, text: str, size_bytes: int | None):
        super().__init__(text)
        self._size_bytes = -1 if size_bytes is None else size_bytes

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, _SizeItem):
            return self._size_bytes < other._size_bytes
        return self.text() < other.text()


@dataclass(frozen=True)
class UninstallChoice:
    """What the user ticked in the uninstall confirmation."""

    delete_data: bool
    remove_runtime: bool


class _UninstallConfirmDialog(QDialog):
    """Cancel is the default. Data deletion and runtime removal are separate, unticked boxes."""

    def __init__(
        self,
        entry: FlatpakEntry,
        runtime: FlatpakEntry | None,
        parent: QWidget | None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakUninstallConfirmDialog")
        self.setWindowTitle(tr("Uninstall Flatpak App"))
        self.setModal(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        title = QLabel(tr("Uninstall {name}?").format(name=entry.name))
        title.setObjectName("DialogTitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setWordWrap(True)
        layout.addWidget(title)

        describe = (
            describe_system_uninstall if is_system_app(entry) else describe_uninstall
        )
        info = QLabel(describe(entry, delete_data=False))
        info.setWordWrap(True)
        info.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(info)

        self.delete_box = QCheckBox(
            tr("Also delete this app's data. This cannot be undone.")
        )
        layout.addWidget(self.delete_box)

        self.runtime_box: QCheckBox | None = None
        if runtime is not None:
            spacer = QLabel("")
            spacer.setTextFormat(Qt.TextFormat.PlainText)
            layout.addWidget(spacer)
            runtime_info = QLabel(describe_runtime_removal(runtime))
            runtime_info.setWordWrap(True)
            runtime_info.setTextFormat(Qt.TextFormat.PlainText)
            layout.addWidget(runtime_info)
            self.runtime_box = QCheckBox(
                tr("Also remove the unused runtime {app_id} {branch}").format(
                    app_id=runtime.application_id,
                    branch=runtime.branch,
                )
            )
            layout.addWidget(self.runtime_box)

        button_row = QHBoxLayout()
        button_row.setSpacing(SPACE_SM)
        button_row.addStretch(1)
        cancel_button = QPushButton(tr("Cancel"))
        cancel_button.setDefault(True)
        cancel_button.clicked.connect(self.reject)
        uninstall_button = QPushButton(tr("Uninstall"))
        uninstall_button.setObjectName("DangerButton")
        uninstall_button.setAutoDefault(False)
        uninstall_button.clicked.connect(self.accept)
        button_row.addWidget(cancel_button)
        button_row.addWidget(uninstall_button)
        layout.addLayout(button_row)
        self.setTabOrder(self.delete_box, self.runtime_box or cancel_button)
        if self.runtime_box is not None:
            self.setTabOrder(self.runtime_box, cancel_button)
        self.setTabOrder(cancel_button, uninstall_button)
        apply_labelled_fonts(self)

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)

    def choice(self) -> UninstallChoice:
        return UninstallChoice(
            delete_data=self.delete_box.isChecked(),
            remove_runtime=(
                self.runtime_box is not None and self.runtime_box.isChecked()
            ),
        )


class _UnusedRuntimesDialog(QDialog):
    """Preview unused Flatpak runtimes and reclaimable space before cleanup."""

    def __init__(self, preview: UnusedRuntimesPreview, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakUnusedRuntimesDialog")
        self.setWindowTitle(tr("Clean Unused Flatpak Runtimes"))
        self.setModal(True)
        fit_size_to_available_geometry(self, 860, 480)
        self.setMinimumSize(min(700, self.width()), min(400, self.height()))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        title = QLabel(tr("Unused Flatpak Runtimes Ready to Remove"))
        title.setObjectName("DialogTitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(title)

        reclaim = (
            format_byte_size(preview.total_bytes) if preview.total_bytes > 0 else "—"
        )
        summary = QLabel(
            tr(
                "{count} can be safely removed, freeing approximately {size}. "
                "System-wide runtimes may ask for an administrator password."
            ).format(
                count=_count_label(len(preview.entries), "runtime"),
                size=reclaim,
            )
        )
        summary.setWordWrap(True)
        summary.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(summary)

        if preview.warnings:
            warning_label = QLabel(" ".join(preview.warnings).strip())
            warning_label.setObjectName("DialogErrorLabel")
            warning_label.setWordWrap(True)
            warning_label.setTextFormat(Qt.TextFormat.PlainText)
            layout.addWidget(warning_label)

        self.table = QTableWidget(len(preview.entries), len(_UNUSED_PREVIEW_HEADERS))
        self.table.setHorizontalHeaderLabels([tr(h) for h in _UNUSED_PREVIEW_HEADERS])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        configure_eliding_table(self.table)
        if (vh := self.table.verticalHeader()) is not None:
            vh.setVisible(False)
        if (hh := self.table.horizontalHeader()) is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            hh.setStretchLastSection(False)
        for row, entry in enumerate(preview.entries):
            values = (
                entry.name,
                entry.application_id,
                entry.branch,
                entry.installation,
                entry.installed_size_text or "—",
            )
            for col, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setFlags(Qt.ItemFlag.ItemIsEnabled)
                self.table.setItem(row, col, item)
        self._row_fitter = WholeRowFitter(self.table)
        layout.addWidget(self.table, stretch=1)
        self._fit_table_columns()

        button_row = QHBoxLayout()
        button_row.setSpacing(SPACE_SM)
        button_row.addStretch(1)
        cancel_btn = QPushButton(tr("Cancel"))
        cancel_btn.setDefault(True)
        cancel_btn.clicked.connect(self.reject)
        remove_btn = QPushButton(tr("Remove Unused Runtimes"))
        remove_btn.setObjectName("FlatpakUninstallButton")
        remove_btn.setAutoDefault(False)
        remove_btn.clicked.connect(self.accept)
        button_row.addWidget(cancel_btn)
        button_row.addWidget(remove_btn)
        layout.addLayout(button_row)
        apply_labelled_fonts(self)

    def _fit_table_columns(self) -> None:
        fit_table_columns(
            self.table,
            expand_columns=(0, 1),
            row_fitter=self._row_fitter,
        )

    def showEvent(self, a0: QShowEvent | None) -> None:
        if a0 is None:
            return
        super().showEvent(a0)
        if hasattr(self, "table"):
            self._fit_table_columns()

    def resizeEvent(self, a0: QResizeEvent | None) -> None:
        if a0 is None:
            return
        super().resizeEvent(a0)
        if hasattr(self, "table"):
            self._fit_table_columns()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            if hasattr(self, "table"):
                self._fit_table_columns()


class _UpdateAllScopeDialog(QDialog):
    """Choose which Flatpak installation scopes to update."""

    def __init__(
        self,
        *,
        has_user: bool,
        has_system: bool,
        parent: QWidget | None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakUpdateAllScopeDialog")
        self.setWindowTitle(tr("Update All Flatpaks"))
        self.setModal(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        title = QLabel(tr("Update Installed Flatpak Apps and Runtimes"))
        title.setObjectName("DialogTitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(title)

        self.user_box = QCheckBox(tr("Update user apps and runtimes (no password)"))
        self.user_box.setChecked(has_user or not has_system)
        self.user_box.setEnabled(has_user or not has_system)

        self.system_box = QCheckBox(
            tr("Update system-wide apps and runtimes (administrator password)")
        )
        self.system_box.setChecked(has_system)
        self.system_box.setEnabled(has_system)

        layout.addWidget(self.user_box)
        layout.addWidget(self.system_box)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel_btn = QPushButton(tr("Cancel"))
        cancel_btn.setAutoDefault(False)
        cancel_btn.clicked.connect(self.reject)
        self.update_btn = QPushButton(tr("Update All"))
        self.update_btn.setObjectName("FlatpakUpdateButton")
        self.update_btn.setDefault(True)
        self.update_btn.clicked.connect(self.accept)
        buttons.addWidget(cancel_btn)
        buttons.addWidget(self.update_btn)
        layout.addLayout(buttons)

        self.user_box.toggled.connect(self._sync_update_enabled)
        self.system_box.toggled.connect(self._sync_update_enabled)
        self._sync_update_enabled()
        apply_labelled_fonts(self)

    def _sync_update_enabled(self) -> None:
        self.update_btn.setEnabled(
            self.user_box.isChecked() or self.system_box.isChecked()
        )

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)

    def selected_scopes(self) -> tuple[str, ...]:
        scopes: list[str] = []
        if self.user_box.isChecked():
            scopes.append("user")
        if self.system_box.isChecked():
            scopes.append("system")
        return tuple(scopes)


def confirm_uninstall(
    entry: FlatpakEntry,
    parent: QWidget,
    runtime: FlatpakEntry | None = None,
) -> UninstallChoice | None:
    """Ask before uninstalling. Returns the user's choices if confirmed, else None.

    ``runtime`` is set only when removing the app would leave that runtime unused.
    """
    dialog = _UninstallConfirmDialog(entry, runtime, parent)
    try:
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return dialog.choice()
    finally:
        dialog.deleteLater()


def _count_label(count: int, noun: str) -> str:
    """Render localized singular/plural count labels without placeholders."""
    formatted = format_number(count)
    if noun == "app":
        return tr_plural("{count} app", "{count} apps", count).format(count=formatted)
    if noun == "runtime":
        return tr_plural("{count} runtime", "{count} runtimes", count).format(
            count=formatted
        )
    plural = noun if noun.endswith("s") else f"{noun}s"
    return f"{formatted} {noun if count == 1 else plural}"


class FlatpakInventoryDialog(QDialog):
    """Shows installed Flatpak inventory, remotes/app installer, and sandbox permissions."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("FlatpakInventoryDialog")
        self.setWindowTitle(tr("Flatpak Apps & Runtimes"))
        fit_size_to_available_geometry(self, 1260, 760)
        self.setMinimumSize(min(860, self.width()), min(540, self.height()))
        self._request_serial = 0
        # Active async action: "refresh", "uninstall", "update", "update_all",
        # "cleanup_preview", "cleanup", "install", "remote", or None.
        self._pending: str | None = None
        # Result of the last operation. Stays on the status line after refresh.
        self._last_result = ""
        # Last successful inventory, used for unused-runtime & Permissions sync.
        self._entries: tuple[FlatpakEntry, ...] = ()
        self._masks: tuple[FlatpakMaskEntry, ...] = ()
        self._mask_serial = 0
        # Cancel callback for active cancellable system-wide actions, or None.
        self._cancel: Callable[[], None] | None = None
        self._cancel_requested = False
        self._close_after_action = False
        self._warned_non_cancellable_close = False
        self._closing = False
        self._thread_pool = QThreadPool()
        self._worker_scope = WorkerScope(self, thread_pool=self._thread_pool)
        # The main window owns the shared gate that serializes host operations.
        self.host_operation_gate = getattr(parent, "host_operation_gate", None)
        self.icon_provider, self._owns_icon_provider = provider_for_parent(parent, self)
        connect_scoped_signal(
            self._worker_scope,
            self.icon_provider.icons_ready,
            self._on_icons_ready,
            worker=None,
        )
        self._init_ui()
        apply_labelled_fonts(self)
        self._update_controls()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        header_layout = QHBoxLayout()
        header_layout.setSpacing(SPACE_SM)
        flatpak_icon = theme_icon("application-x-flatpak", "system-software-install")
        if not flatpak_icon.isNull():
            icon = QLabel(self)
            icon.setPixmap(
                flatpak_icon.pixmap(ICON_SIZE_HEADER_GLYPH, ICON_SIZE_HEADER_GLYPH)
            )
            header_layout.addWidget(icon)

        self.title_label = QLabel(tr("Flatpak Apps & Runtimes"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.refresh_btn = QPushButton(tr("Refresh"))
        self.refresh_btn.setAutoDefault(False)
        refresh_icon = theme_icon("view-refresh")
        if not refresh_icon.isNull():
            self.refresh_btn.setIcon(refresh_icon)
        self.refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_btn.clicked.connect(self._on_refresh_clicked)
        self.uninstall_btn = QPushButton(tr("Uninstall…"))
        self.uninstall_btn.setObjectName("FlatpakUninstallButton")
        self.uninstall_btn.setAutoDefault(False)
        uninstall_icon = theme_icon("edit-delete", "user-trash")
        if not uninstall_icon.isNull():
            self.uninstall_btn.setIcon(uninstall_icon)
        self.uninstall_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.uninstall_btn.setToolTip(tr(_UNINSTALL_TIP))
        self.uninstall_btn.clicked.connect(self._on_uninstall_clicked)
        self.update_btn = QPushButton(tr("Update"))
        self.update_btn.setObjectName("FlatpakUpdateButton")
        self.update_btn.setAutoDefault(False)
        update_icon = theme_icon("software-update-available", "view-refresh")
        if not update_icon.isNull():
            self.update_btn.setIcon(update_icon)
        self.update_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_btn.setToolTip(tr(_UPDATE_TIP))
        self.update_btn.clicked.connect(self._on_update_clicked)
        header_layout.addWidget(self.title_label, stretch=1)
        header_layout.addWidget(self.update_btn)
        header_layout.addWidget(self.uninstall_btn)
        self.cancel_btn = QPushButton(tr("Cancel"))
        self.cancel_btn.setObjectName("FlatpakCancelButton")
        self.cancel_btn.setAutoDefault(False)
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.setToolTip(
            tr(
                "Stop this Flatpak operation. It may be partly applied, so refresh afterwards."
            )
        )
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._on_cancel_clicked)
        header_layout.addWidget(self.cancel_btn)
        header_layout.addWidget(self.refresh_btn)
        layout.addLayout(header_layout)

        self.notice_label = QLabel(tr(SCOPE_NOTICE))
        self.notice_label.setObjectName("FlatpakScopeNotice")
        self.notice_label.setWordWrap(True)
        self.notice_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.notice_label)

        self.status_label = QLabel("")
        self.status_label.setObjectName("FlatpakStatusLabel")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        # Shown while an update, update-all, or install streams progress.
        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("FlatpakProgressBar")
        self.progress_bar.setAccessibleName(tr("Flatpak operation progress"))
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        self.progress_steps_label = QLabel("")
        self.progress_steps_label.setObjectName("FlatpakProgressSteps")
        self.progress_steps_label.setTextFormat(Qt.TextFormat.PlainText)
        self.progress_steps_label.setWordWrap(True)
        self.progress_steps_label.setVisible(False)
        layout.addWidget(self.progress_steps_label)

        # Explains why the selected row cannot be changed.
        self.hint_label = QLabel("")
        self.hint_label.setObjectName("FlatpakSelectionHint")
        self.hint_label.setTextFormat(Qt.TextFormat.PlainText)
        self.hint_label.setWordWrap(True)
        self.hint_label.setVisible(False)
        layout.addWidget(self.hint_label)

        # ---- Tabbed workspace ----
        self.tab_widget = SegmentedTabWidget(fill_tabs=False)
        self.tab_widget.setObjectName("FlatpakWorkspaceTabs")
        self._apply_tab_font()
        self.tab_widget.currentChanged.connect(self._on_tab_changed)

        # Tab 0: Installed inventory (exact 9-column contract)
        installed_tab = QWidget()
        installed_layout = QVBoxLayout(installed_tab)
        installed_layout.setContentsMargins(0, SPACE_SM, 0, 0)
        installed_layout.setSpacing(SPACE_SM)

        bulk_bar = QHBoxLayout()
        bulk_bar.setSpacing(SPACE_SM)
        self.permissions_btn = QPushButton(tr("Permissions…"))
        self.permissions_btn.setObjectName("FlatpakPermissionsButton")
        self.permissions_btn.setAutoDefault(False)
        self.permissions_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.permissions_btn.setToolTip(
            tr(
                "Inspect or customize per-user sandbox permissions for the selected app."
            )
        )
        self.permissions_btn.clicked.connect(self._on_open_permissions_clicked)

        self.update_all_btn = QPushButton(tr("Update All…"))
        self.update_all_btn.setObjectName("FlatpakUpdateButton")
        self.update_all_btn.setAutoDefault(False)
        self.update_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_all_btn.setToolTip(
            tr("Update all installed Flatpak apps and runtimes.")
        )
        self.update_all_btn.clicked.connect(self._on_update_all_clicked)

        self.clean_unused_btn = QPushButton(tr("Clean Unused…"))
        self.clean_unused_btn.setObjectName("FlatpakCleanUnusedButton")
        self.clean_unused_btn.setAutoDefault(False)
        self.clean_unused_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clean_unused_btn.setToolTip(
            tr("Preview and remove Flatpak runtimes no longer used by any app.")
        )
        self.clean_unused_btn.clicked.connect(self._on_clean_unused_clicked)

        self.masks_btn = QPushButton(tr("Masks…"))
        self.masks_btn.setObjectName("FlatpakMasksButton")
        self.masks_btn.setAutoDefault(False)
        self.masks_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.masks_btn.setToolTip(
            tr("Pin or mask Flatpak refs to skip updates (flatpak mask).")
        )
        self.masks_btn.clicked.connect(self._on_open_masks_clicked)

        self.history_btn = QPushButton(tr("History…"))
        self.history_btn.setObjectName("FlatpakHistoryButton")
        self.history_btn.setAutoDefault(False)
        self.history_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.history_btn.setToolTip(
            tr("Browse Flatpak transaction history from the systemd journal.")
        )
        self.history_btn.clicked.connect(self._on_open_history_clicked)

        self.repair_btn = QPushButton(tr("Repair…"))
        self.repair_btn.setObjectName("FlatpakRepairButton")
        self.repair_btn.setAutoDefault(False)
        self.repair_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.repair_btn.setToolTip(
            tr("Verify OSTree integrity and repair user Flatpak installations.")
        )
        self.repair_btn.clicked.connect(self._on_open_repair_clicked)

        bulk_bar.addWidget(self.permissions_btn)
        bulk_bar.addWidget(self.masks_btn)
        bulk_bar.addWidget(self.history_btn)
        bulk_bar.addWidget(self.repair_btn)
        bulk_bar.addStretch(1)
        bulk_bar.addWidget(self.update_all_btn)
        bulk_bar.addWidget(self.clean_unused_btn)
        installed_layout.addLayout(bulk_bar)

        self.table = QTableWidget(0, len(COLUMN_HEADERS))
        self.table.setObjectName("FlatpakInventoryTable")
        self.table.setAccessibleName(tr("Flatpak apps and runtimes"))
        self.table.setHorizontalHeaderLabels([tr(text) for text in COLUMN_HEADERS])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setIconSize(QSize(ICON_SIZE_LIST_ROW, ICON_SIZE_LIST_ROW))
        configure_eliding_table(self.table)
        self.table.setMinimumHeight(340)
        if (vh := self.table.verticalHeader()) is not None:
            vh.setVisible(False)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(self._update_controls)
        header = self.table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            header.setStretchLastSection(False)
        self._row_fitter = WholeRowFitter(self.table)
        installed_layout.addWidget(self.table, stretch=1)

        # Tab 1: Remotes and App Browser
        self.remotes_widget = FlatpakRemotesWidget(
            self,
            on_begin_action=self.begin_external_action,
            on_action_progress=self.show_update_progress_if_current,
            on_action_done=self.finish_external_done_if_current,
            on_action_failed=self.finish_external_failed_if_current,
            thread_pool=self._thread_pool,
            worker_scope=self._worker_scope,
            icon_provider=self.icon_provider,
        )

        # Tab 2: Permissions
        self.permissions_widget = FlatpakPermissionsWidget(
            self,
            thread_pool=self._thread_pool,
            worker_scope=self._worker_scope,
        )

        self.tab_widget.addTab(installed_tab, tr("Installed"))
        self.tab_widget.addTab(self.remotes_widget, tr("Remotes and Apps"))
        self.tab_widget.addTab(self.permissions_widget, tr("Permissions"))
        layout.addWidget(self.tab_widget, stretch=1)

        button_row = QHBoxLayout()
        button_row.addStretch(1)
        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.setAutoDefault(False)
        self.close_btn.clicked.connect(self.close)
        button_row.addWidget(self.close_btn)
        layout.addLayout(button_row)

        self.setTabOrder(self.update_btn, self.uninstall_btn)
        self.setTabOrder(self.uninstall_btn, self.cancel_btn)
        self.setTabOrder(self.cancel_btn, self.refresh_btn)
        self.setTabOrder(self.refresh_btn, self.table)
        self.setTabOrder(self.table, self.close_btn)

    def _can_close_now(self) -> bool:
        if self._pending not in {
            "uninstall",
            "update",
            "update_all",
            "cleanup",
            "install",
            "remote",
        }:
            return True
        if self._cancel is not None:
            if not self._cancel_requested:
                self._on_cancel_clicked()
            self._close_after_action = True
            self.status_label.setText(
                tr("Cancelling active Flatpak operation before closing…")
            )
            self.status_label.setToolTip("")
            return False
        if not self._warned_non_cancellable_close:
            self._warned_non_cancellable_close = True
            self.status_label.setText(
                tr(
                    "A Flatpak operation is still running. Wait for it to finish, "
                    "or click Close again to close this window."
                )
            )
            self.status_label.setToolTip("")
            return False
        return True

    def _shutdown_workers(self) -> None:
        self._closing = True
        self._request_serial += 1
        self._mask_serial += 1
        remotes = getattr(self, "remotes_widget", None)
        if remotes is not None:
            remotes.shutdown()
        perms = getattr(self, "permissions_widget", None)
        if perms is not None:
            perms.shutdown()
        scope = getattr(self, "_worker_scope", None)
        if scope is not None:
            scope.shutdown(wait=True, timeout_ms=2000)
        if getattr(self, "_owns_icon_provider", False):
            provider = getattr(self, "icon_provider", None)
            if provider is not None and is_qobject_alive(provider):
                provider.shutdown(wait=True, timeout_ms=2000)

    def done(self, r: int) -> None:
        if not self._can_close_now():
            return
        self._shutdown_workers()
        super().done(r)

    def accept(self) -> None:
        if self._can_close_now():
            super().accept()

    def reject(self) -> None:
        if self._can_close_now():
            super().reject()

    def closeEvent(self, event: QCloseEvent | None) -> None:
        if event is None:
            return
        if self._can_close_now():
            self._shutdown_workers()
            event.accept()
            return
        event.ignore()

    # ------------------------------------------------------------------
    # Control state (all methods run on the UI thread)
    # ------------------------------------------------------------------
    def selected_entry(self) -> FlatpakEntry | None:
        items = self.table.selectedItems()
        if not items:
            return None
        col0 = self.table.item(items[0].row(), 0)
        if col0 is None:
            return None
        entry = col0.data(Qt.ItemDataRole.UserRole)
        return entry if isinstance(entry, FlatpakEntry) else None

    def _update_controls(self) -> None:
        idle = self._pending is None
        self.refresh_btn.setEnabled(idle)
        entry = self.selected_entry()
        changeable = entry is not None and (is_user_app(entry) or is_system_app(entry))
        self.uninstall_btn.setEnabled(idle and changeable)
        self.update_btn.setEnabled(idle and changeable)
        self.permissions_btn.setEnabled(
            idle and entry is not None and entry.kind == "app"
        )
        self.update_all_btn.setEnabled(idle and bool(self._entries))
        self.clean_unused_btn.setEnabled(idle and bool(self._entries))
        self.masks_btn.setEnabled(idle)
        self.history_btn.setEnabled(idle)
        self.repair_btn.setEnabled(idle)
        reason = unavailable_reason(entry)
        masked_note = (
            tr("Pinned (masked): updates for this entry are blocked by 'flatpak mask'.")
            if entry is not None and flatpak_entry_is_masked(entry, self._masks)
            else ""
        )
        hint = f"{reason} {masked_note}".strip()
        self.hint_label.setText(hint)
        self.hint_label.setVisible(bool(hint))
        # A disabled button gets its reason as a tooltip, so the user can see why.
        self.uninstall_btn.setToolTip(reason or tr(_UNINSTALL_TIP))
        self.update_btn.setToolTip(reason or tr(_UPDATE_TIP))
        cancelable = self._pending is not None and self._cancel is not None
        self.cancel_btn.setVisible(cancelable)
        self.cancel_btn.setEnabled(cancelable and not self._cancel_requested)
        self.remotes_widget.set_parent_busy(not idle)

    def _on_tab_changed(self, index: int) -> None:
        if index < 0 or self._closing:
            return
        if index == 0:
            self._fit_table_columns()
        elif index == 1:
            self.remotes_widget.ensure_loaded()
            self.remotes_widget.fit_columns()
        elif index == 2:
            entry = self.selected_entry()
            if entry is not None and entry.kind == "app":
                self.permissions_widget.select_app(
                    entry.application_id, installation=entry.installation
                )

    def _on_open_permissions_clicked(self) -> None:
        if self._closing:
            return
        entry = self.selected_entry()
        if entry is None or entry.kind != "app":
            return
        self.permissions_widget.select_app(
            entry.application_id, installation=entry.installation
        )
        self.tab_widget.setCurrentIndex(2)

    def _on_open_masks_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        entry = self.selected_entry()
        prefill_pattern = entry.application_id if entry is not None else ""
        prefill_scope = (
            "user"
            if entry is not None and entry.installation == "user"
            else "system"
            if entry is not None
            else "user"
        )
        dlg = FlatpakMasksDialog(
            self,
            operation_gate=self.host_operation_gate,
            thread_pool=self._thread_pool,
            prefill_pattern=prefill_pattern,
            prefill_scope=prefill_scope,
        )
        dlg.masks_changed.connect(self._start_masks_refresh)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    def _on_open_history_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        dlg = FlatpakHistoryDialog(self, thread_pool=self._thread_pool)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    def _on_open_repair_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        dlg = FlatpakRepairDialog(self, thread_pool=self._thread_pool)
        dlg.repair_completed.connect(self._on_refresh_clicked)
        try:
            dlg.exec()
        finally:
            dlg.deleteLater()

    @pyqtSlot()
    def _start_masks_refresh(self) -> None:
        if self._closing:
            return
        self._mask_serial += 1
        serial = self._mask_serial
        worker = FlatpakMasksWorker(serial)
        _connect_dialog_worker(
            self, worker.signals.loaded, self._on_masks_loaded, worker=worker
        )
        try:
            _start_dialog_worker(self, self._thread_pool, worker)
        except Exception:
            _logger.debug("Could not start Flatpak masks refresh", exc_info=True)

    @pyqtSlot(int, object)
    def _on_masks_loaded(self, serial: int, masks: object) -> None:
        if self._closing or serial != self._mask_serial:
            return
        self._masks = (
            tuple(item for item in masks if isinstance(item, FlatpakMaskEntry))
            if isinstance(masks, (list, tuple))
            else ()
        )
        if self._entries:
            self._fill_table(self._entries)

    def retranslate(self) -> None:
        self.setWindowTitle(tr("Flatpak Apps & Runtimes"))
        self.title_label.setText(tr("Flatpak Apps & Runtimes"))
        self.refresh_btn.setText(tr("Refresh"))
        self.uninstall_btn.setText(tr("Uninstall…"))
        self.update_btn.setText(tr("Update"))
        self.permissions_btn.setText(tr("Permissions…"))
        self.masks_btn.setText(tr("Masks…"))
        self.history_btn.setText(tr("History…"))
        self.repair_btn.setText(tr("Repair…"))
        self.update_all_btn.setText(tr("Update All…"))
        self.clean_unused_btn.setText(tr("Clean Unused…"))
        self.cancel_btn.setText(tr("Cancel"))
        self.cancel_btn.setToolTip(
            tr(
                "Stop this Flatpak operation. It may be partly applied, so refresh afterwards."
            )
        )
        self.notice_label.setText(tr(SCOPE_NOTICE))
        self.progress_bar.setAccessibleName(tr("Flatpak operation progress"))
        self.table.setAccessibleName(tr("Flatpak apps and runtimes"))
        self.table.setHorizontalHeaderLabels([tr(text) for text in COLUMN_HEADERS])
        self.tab_widget.setTabText(0, tr("Installed"))
        self.tab_widget.setTabText(1, tr("Remotes and Apps"))
        self.tab_widget.setTabText(2, tr("Permissions"))
        self.tab_widget.sync_tab_bar_geometry(relayout=True)
        self.remotes_widget.retranslate()
        self.permissions_widget.retranslate()
        self.close_btn.setText(tr("Close"))
        if self._entries:
            self._fill_table(self._entries)
            if self._pending is None:
                apps = sum(1 for entry in self._entries if entry.kind == "app")
                runtimes = len(self._entries) - apps
                self.status_label.setText(
                    tr("{apps}, {runtimes} installed.").format(
                        apps=_count_label(apps, "app"),
                        runtimes=_count_label(runtimes, "runtime"),
                    )
                )
        self._update_controls()
        self._fit_table_columns()

    # ------------------------------------------------------------------
    # Refresh lifecycle
    # ------------------------------------------------------------------
    def begin_loading(self) -> int:
        """Start a refresh; returns the serial that its result must carry."""
        self._request_serial += 1
        self._pending = "refresh"
        self._cancel = None
        self._cancel_requested = False
        self._close_after_action = False
        self._warned_non_cancellable_close = False
        self._hide_progress()
        self.status_label.setText(tr("Loading Flatpak apps and runtimes…"))
        self.status_label.setToolTip("")
        self._update_controls()
        return self._request_serial

    def _on_refresh_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        self._last_result = ""
        start_flatpak_refresh(self, self._thread_pool)

    def _apply_tab_font(self) -> None:
        if not hasattr(self, "tab_widget"):
            return
        tab_font = QFont(self.font())
        tab_font.setWeight(QFont.Weight.DemiBold)
        if (bar := self.tab_widget.tabBar()) is not None:
            bar.setFont(tab_font)
        self.tab_widget.sync_tab_bar_geometry(relayout=True)

    def showEvent(self, a0: QShowEvent | None) -> None:
        if a0 is None:
            return
        super().showEvent(a0)
        self._fit_table_columns()

    def resizeEvent(self, a0: QResizeEvent | None) -> None:
        if a0 is None:
            return
        super().resizeEvent(a0)
        if not hasattr(self, "tab_widget"):
            return
        if self.tab_widget.currentIndex() == 0:
            self._fit_table_columns()
        elif self.tab_widget.currentIndex() == 1:
            self.remotes_widget.fit_columns()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange):
            self._apply_tab_font()
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            if hasattr(self, "table"):
                self._fit_table_columns()

    @pyqtSlot(int, object)
    def show_inventory_if_current(self, serial: int, inventory: object) -> bool:
        if self._closing or serial != self._request_serial:
            return False
        if not isinstance(inventory, FlatpakInventory):
            return False
        self._pending = None
        self._entries = inventory.entries
        self._fill_table(inventory.entries)
        self.permissions_widget.set_installed_entries(inventory.entries)
        apps = sum(1 for entry in inventory.entries if entry.kind == "app")
        runtimes = len(inventory.entries) - apps
        if inventory.entries:
            counts = tr("{apps}, {runtimes} installed.").format(
                apps=_count_label(apps, "app"),
                runtimes=_count_label(runtimes, "runtime"),
            )
        else:
            counts = tr("No Flatpak apps or runtimes are installed.")
        self.status_label.setText(f"{self._last_result} {counts}".strip())
        self.status_label.setToolTip("")
        self._update_controls()
        self._fit_table_columns()
        self._start_masks_refresh()
        return True

    @pyqtSlot(int, str)
    def show_error_if_current(self, serial: int, detail: str) -> bool:
        if self._closing or serial != self._request_serial:
            return False
        self._pending = None
        self._entries = ()
        self._masks = ()
        self._mask_serial += 1
        was_sorting = self.table.isSortingEnabled()
        sel_model = self.table.selectionModel()
        with (
            QSignalBlocker(self.table),
            QSignalBlocker(sel_model) if sel_model is not None else nullcontext(),
        ):
            self.table.setSortingEnabled(False)
            try:
                self.table.clearSelection()
                self.table.clearContents()
                self.table.setRowCount(0)
            finally:
                self.table.setSortingEnabled(was_sorting)
        self.permissions_widget.set_installed_entries(())
        self.status_label.setText(detail)
        self.status_label.setToolTip(detail)
        self._update_controls()
        return True

    # ------------------------------------------------------------------
    # Action, maintenance, and install lifecycle
    # ------------------------------------------------------------------
    def begin_action(
        self,
        entry: FlatpakEntry,
        operation: str,
        cancel: Callable[[], None] | None = None,
    ) -> int:
        """Start an uninstall or update; returns the serial its result must carry."""
        self._request_serial += 1
        self._pending = operation
        self._last_result = ""
        self._cancel = cancel
        self._cancel_requested = False
        self._close_after_action = False
        self._warned_non_cancellable_close = False
        self.status_label.setText(
            tr("Uninstalling {name}…").format(name=entry.name)
            if operation == "uninstall"
            else tr("Updating {name}…").format(name=entry.name)
        )
        self.status_label.setToolTip("")
        if operation == "update":
            self._show_progress_busy()
        else:
            self._hide_progress()
        self._update_controls()
        return self._request_serial

    def begin_external_action(
        self,
        operation: str,
        status_text: str,
        cancel: Callable[[], None] | None = None,
        *,
        show_progress: bool | None = None,
    ) -> int:
        """Start a maintenance, remote, or app-install operation under dialog gating."""
        self._request_serial += 1
        self._pending = operation
        self._last_result = ""
        self._cancel = cancel
        self._cancel_requested = False
        self._close_after_action = False
        self._warned_non_cancellable_close = False
        self.status_label.setText(status_text)
        self.status_label.setToolTip("")
        if show_progress is None:
            show_progress = operation in {"update", "update_all", "install"}
        if show_progress:
            self._show_progress_busy()
        else:
            self._hide_progress()
        self._update_controls()
        return self._request_serial

    def _show_progress_busy(self) -> None:
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)
        self.progress_steps_label.setText("")
        self.progress_steps_label.setVisible(False)

    def _hide_progress(self) -> None:
        self.progress_bar.setVisible(False)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_steps_label.setText("")
        self.progress_steps_label.setVisible(False)

    @pyqtSlot(int, object)
    def show_update_progress_if_current(self, serial: int, snapshot: object) -> bool:
        """Show one progress snapshot of the pending update or install."""
        if (
            self._closing
            or serial != self._request_serial
            or self._pending not in {"update", "update_all", "install"}
            or not isinstance(snapshot, FlatpakProgress)
        ):
            return False
        overall = snapshot.overall_percent
        if overall is None:
            self.progress_bar.setRange(0, 0)
        else:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(max(0, min(100, int(overall))))
        self.progress_bar.setVisible(True)
        steps = snapshot.steps_text
        self.progress_steps_label.setText(steps)
        self.progress_steps_label.setVisible(bool(steps))
        if not self._cancel_requested:
            self.status_label.setText(snapshot.status_text)
        return True

    def begin_uninstall(self, entry: FlatpakEntry) -> int:
        return self.begin_action(entry, "uninstall")

    def begin_update(self, entry: FlatpakEntry) -> int:
        return self.begin_action(entry, "update")

    def _on_update_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        entry = self.selected_entry()
        if entry is None or not (is_user_app(entry) or is_system_app(entry)):
            return
        start_flatpak_update(self, self._thread_pool, entry)

    def _on_uninstall_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        entry = self.selected_entry()
        if entry is None or not (is_user_app(entry) or is_system_app(entry)):
            return
        runtime = runtime_left_unused(entry, self._entries)
        choice = confirm_uninstall(entry, self, runtime=runtime)
        if choice is None:
            return
        if (
            not is_qobject_alive(self)
            or self._closing
            or self._pending is not None
            or entry not in self._entries
        ):
            return
        start_flatpak_uninstall(
            self,
            self._thread_pool,
            entry,
            delete_data=choice.delete_data,
            runtime=runtime if choice.remove_runtime else None,
        )

    def _on_update_all_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        has_user = any(e.installation == "user" for e in self._entries)
        has_system = any(e.installation in ("system", "default") for e in self._entries)
        dlg = _UpdateAllScopeDialog(
            has_user=has_user, has_system=has_system, parent=self
        )
        try:
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            scopes = dlg.selected_scopes()
        finally:
            dlg.deleteLater()
        if (
            not scopes
            or not is_qobject_alive(self)
            or self._closing
            or self._pending is not None
        ):
            return
        start_flatpak_update_all(self, self._thread_pool, scopes)

    def _on_clean_unused_clicked(self) -> None:
        if self._pending is not None or self._closing:
            return
        start_flatpak_unused_preview(self, self._thread_pool)

    @pyqtSlot(int, object)
    def show_unused_preview_if_current(self, serial: int, preview: object) -> bool:
        if (
            self._closing
            or serial != self._request_serial
            or self._pending != "cleanup_preview"
        ):
            return False
        self._pending = None
        self._clear_cancel()
        self._update_controls()
        if not isinstance(preview, UnusedRuntimesPreview):
            return False
        warning_note = " ".join(preview.warnings).strip()
        if not preview.entries:
            message = tr("No unused Flatpak runtimes were found.")
            if warning_note:
                message = f"{message} {warning_note}"
            self.status_label.setText(message)
            self.status_label.setToolTip(warning_note)
            return True
        dlg = _UnusedRuntimesDialog(preview, self)
        try:
            accepted = dlg.exec() == QDialog.DialogCode.Accepted
        finally:
            dlg.deleteLater()
        if not is_qobject_alive(self) or self._closing:
            return True
        if not accepted:
            if self._pending is None:
                self.status_label.setText(tr("Unused runtime cleanup cancelled."))
                self.status_label.setToolTip("")
            return True
        if self._pending is not None:
            return True
        start_flatpak_unused_cleanup(self, self._thread_pool, preview.scopes)
        return True

    @pyqtSlot(int, str)
    def show_unused_preview_failed_if_current(self, serial: int, detail: str) -> bool:
        if (
            self._closing
            or serial != self._request_serial
            or self._pending != "cleanup_preview"
        ):
            return False
        self._pending = None
        self._clear_cancel()
        self.status_label.setText(detail)
        self.status_label.setToolTip(detail)
        self._update_controls()
        return True

    def _on_cancel_clicked(self) -> None:
        if self._pending is None or self._cancel is None or self._cancel_requested:
            return
        self._cancel_requested = True
        self.status_label.setText(tr("Cancelling…"))
        self.status_label.setToolTip("")
        self._cancel()
        self._update_controls()

    def _clear_cancel(self) -> None:
        self._cancel = None
        self._cancel_requested = False

    def _finish_done(self, serial: int, operation: str, message: str) -> bool:
        if (
            self._closing
            or serial != self._request_serial
            or self._pending != operation
        ):
            return False
        self._pending = None
        self._clear_cancel()
        self._warned_non_cancellable_close = False
        self._hide_progress()
        self._last_result = message
        close_now = self._close_after_action
        self._close_after_action = False
        self.status_label.setText(f"{message} {tr('Refreshing the list…')}".strip())
        self.status_label.setToolTip("")
        self._update_controls()
        if close_now:
            self.close()
            return True
        start_flatpak_refresh(self, self._thread_pool)
        return True

    def _finish_failed(self, serial: int, operation: str, detail: str) -> bool:
        if (
            self._closing
            or serial != self._request_serial
            or self._pending != operation
        ):
            return False
        self._pending = None
        self._clear_cancel()
        self._warned_non_cancellable_close = False
        self._hide_progress()
        close_now = self._close_after_action
        self._close_after_action = False
        self.status_label.setText(detail)
        self.status_label.setToolTip(detail)
        self._update_controls()
        if close_now:
            self.close()
            return True
        start_flatpak_refresh(self, self._thread_pool)
        return True

    @pyqtSlot(int, str, str)
    def finish_external_done_if_current(
        self, serial: int, operation: str, message: str
    ) -> bool:
        return self._finish_done(serial, operation, message)

    @pyqtSlot(int, str, str)
    def finish_external_failed_if_current(
        self, serial: int, operation: str, detail: str
    ) -> bool:
        return self._finish_failed(serial, operation, detail)

    @pyqtSlot(int, str)
    def show_uninstall_done_if_current(self, serial: int, message: str) -> bool:
        return self._finish_done(serial, "uninstall", message)

    @pyqtSlot(int, str)
    def show_uninstall_failed_if_current(self, serial: int, detail: str) -> bool:
        return self._finish_failed(serial, "uninstall", detail)

    @pyqtSlot(int, str)
    def show_update_done_if_current(self, serial: int, message: str) -> bool:
        return self._finish_done(serial, "update", message)

    @pyqtSlot(int, str)
    def show_system_update_done_if_current(self, serial: int, message: str) -> bool:
        return self._finish_done(serial, "update", message)

    @pyqtSlot(int, str)
    def show_update_failed_if_current(self, serial: int, detail: str) -> bool:
        return self._finish_failed(serial, "update", detail)

    @pyqtSlot(int, str)
    def show_update_all_done_if_current(self, serial: int, message: str) -> bool:
        return self._finish_done(serial, "update_all", message)

    @pyqtSlot(int, str)
    def show_update_all_failed_if_current(self, serial: int, detail: str) -> bool:
        return self._finish_failed(serial, "update_all", detail)

    @pyqtSlot(int, str)
    def show_cleanup_done_if_current(self, serial: int, message: str) -> bool:
        return self._finish_done(serial, "cleanup", message)

    @pyqtSlot(int, str)
    def show_cleanup_failed_if_current(self, serial: int, detail: str) -> bool:
        return self._finish_failed(serial, "cleanup", detail)

    def _fit_table_columns(self) -> None:
        """Size inventory columns for both their heading and their widest cell."""
        fit_table_columns(
            self.table,
            expand_columns=(_NAME_COLUMN, _APP_ID_COLUMN),
            row_fitter=self._row_fitter,
        )

    @pyqtSlot(object)
    def _on_icons_ready(self, ready_keys: object) -> None:
        if (
            self._closing
            or not is_qobject_alive(self)
            or not isinstance(ready_keys, frozenset)
            or not ready_keys
            or not is_qobject_alive(self.icon_provider)
        ):
            return
        dpr = max(1.0, float(self.devicePixelRatioF()))
        for row in range(self.table.rowCount()):
            name_item = self.table.item(row, _NAME_COLUMN)
            if name_item is None or name_item.data(_ICON_KEY_ROLE) not in ready_keys:
                continue
            col0 = self.table.item(row, 0)
            entry = col0.data(Qt.ItemDataRole.UserRole) if col0 is not None else None
            if not isinstance(entry, FlatpakEntry):
                continue
            req = build_flatpak_icon_request(entry)
            row_icon = self.icon_provider.request_icon(
                req, size_px=ICON_SIZE_LIST_ROW, dpr=dpr, enqueue=False
            )
            if not row_icon.isNull():
                name_item.setIcon(row_icon)

    def _fill_table(self, entries: tuple[FlatpakEntry, ...]) -> None:
        previous = self.selected_entry()
        previous_key = (
            (
                previous.application_id,
                previous.installation,
                previous.branch,
                previous.arch,
            )
            if previous is not None
            else None
        )
        mask_icon = app_icon(
            "category-versionlocked", "changes-prevent", "emblem-readonly"
        )
        was_sorting = self.table.isSortingEnabled()
        sel_model = self.table.selectionModel()
        with (
            QSignalBlocker(self.table),
            QSignalBlocker(sel_model) if sel_model is not None else nullcontext(),
        ):
            self.table.setSortingEnabled(False)
            try:
                self.table.clearSelection()
                self.table.clearContents()
                self.table.setRowCount(len(entries))
                for row, entry in enumerate(entries):
                    size_text = entry.installed_size_text or "—"
                    is_masked = flatpak_entry_is_masked(entry, self._masks)
                    kind_label = (
                        tr("App")
                        if entry.kind == "app"
                        else tr("Runtime")
                        if entry.kind == "runtime"
                        else entry.kind.capitalize()
                    )
                    values = (
                        kind_label,
                        entry.name,
                        entry.application_id,
                        entry.version,
                        entry.branch,
                        entry.arch,
                        entry.origin,
                        entry.installation,
                        size_text,
                    )
                    for column, text in enumerate(values):
                        if column == _SIZE_COLUMN:
                            item: QTableWidgetItem = _SizeItem(
                                text, entry.installed_size_bytes
                            )
                        else:
                            item = QTableWidgetItem(text)
                        item.setFlags(
                            Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                        )
                        item.setToolTip(
                            f"{text} — {tr('Pinned (masked)')}" if is_masked else text
                        )
                        if column == 0:
                            item.setData(Qt.ItemDataRole.UserRole, entry)
                            if is_masked and not mask_icon.isNull():
                                item.setIcon(mask_icon)
                        elif column == _NAME_COLUMN:
                            req = build_flatpak_icon_request(entry)
                            item.setData(_ICON_KEY_ROLE, req.cache_key)
                            row_icon = self.icon_provider.request_icon(
                                req,
                                size_px=ICON_SIZE_LIST_ROW,
                                dpr=max(1.0, float(self.devicePixelRatioF())),
                            )
                            if not row_icon.isNull():
                                item.setIcon(row_icon)
                        self.table.setItem(row, column, item)
            finally:
                self.table.setSortingEnabled(was_sorting)
            if previous_key is not None:
                for row in range(self.table.rowCount()):
                    col0 = self.table.item(row, 0)
                    row_entry = (
                        col0.data(Qt.ItemDataRole.UserRole)
                        if col0 is not None
                        else None
                    )
                    if (
                        isinstance(row_entry, FlatpakEntry)
                        and (
                            row_entry.application_id,
                            row_entry.installation,
                            row_entry.branch,
                            row_entry.arch,
                        )
                        == previous_key
                    ):
                        self.table.selectRow(row)
                        break
        self._fit_table_columns()
        self._update_controls()


def _weak_progress_callback(worker: Any) -> Callable[[FlatpakProgress], None]:
    """Forward progress snapshots without a worker -> runner -> worker cycle."""
    worker_ref = weakref.ref(worker)

    def _forward(snapshot: FlatpakProgress) -> None:
        active = worker_ref()
        if active is not None:
            active.report_progress(snapshot)

    return _forward


def _connect_dialog_worker(
    dialog: object,
    signal: Any,
    slot: Callable[..., Any],
    *,
    worker: QRunnable | None = None,
) -> None:
    scope = getattr(dialog, "_worker_scope", None)
    if scope is not None:
        connect_scoped_signal(scope, signal, slot, worker=worker)
    else:
        signal.connect(slot)


def _start_dialog_worker(
    dialog: object, thread_pool: QThreadPool, worker: QRunnable
) -> None:
    scope = getattr(dialog, "_worker_scope", None)
    if scope is not None:
        start_scoped_worker(scope, thread_pool, worker, raise_on_error=True)
    else:
        thread_pool.start(worker)


def start_flatpak_refresh(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
) -> None:
    """Begin one identified refresh and route its single result to the dialog."""
    if getattr(dialog, "_closing", False):
        return
    serial = dialog.begin_loading()
    worker = FlatpakInventoryWorker(serial)
    _connect_dialog_worker(
        dialog, worker.signals.loaded, dialog.show_inventory_if_current, worker=worker
    )
    _connect_dialog_worker(
        dialog, worker.signals.failed, dialog.show_error_if_current, worker=worker
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_error_if_current(
            serial,
            tr("Could not start Flatpak loading: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


def start_flatpak_action(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    entry: FlatpakEntry,
    operation: str,
    *,
    delete_data: bool = False,
) -> None:
    """Begin one identified uninstall or update and route its single result."""
    if getattr(dialog, "_closing", False):
        return
    if operation == "update":
        runner = CancellableRunner()
        serial = dialog.begin_action(entry, operation, cancel=runner.cancel)
        worker = FlatpakUserActionWorker(
            serial,
            entry,
            operation=operation,
            action=lambda: run_flatpak_user_action(entry, operation, runner=runner),
        )
        # Preserve signature compatibility with tests monkeypatching __init__.
        worker._cancellable = runner
        runner.set_on_line(progress_line_handler(_weak_progress_callback(worker)))
        _connect_dialog_worker(
            dialog,
            worker.signals.progress,
            dialog.show_update_progress_if_current,
            worker=worker,
        )
        done_slot = dialog.show_update_done_if_current
        failed_slot = dialog.show_update_failed_if_current
    else:
        serial = dialog.begin_action(entry, operation)
        worker = FlatpakUserActionWorker(
            serial, entry, operation=operation, delete_data=delete_data
        )
        done_slot = dialog.show_uninstall_done_if_current
        failed_slot = dialog.show_uninstall_failed_if_current
    _connect_dialog_worker(dialog, worker.signals.succeeded, done_slot, worker=worker)
    _connect_dialog_worker(dialog, worker.signals.failed, failed_slot, worker=worker)
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        failed_slot(
            serial,
            (
                tr("Could not start uninstall: {error_type}: {error}")
                if operation == "uninstall"
                else tr("Could not start update: {error_type}: {error}")
            ).format(error_type=type(error).__name__, error=error),
        )


def start_flatpak_system_uninstall(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    entry: FlatpakEntry,
    *,
    delete_data: bool,
) -> None:
    """Begin one identified system-wide uninstall through Flatpak's helper and Polkit."""
    if getattr(dialog, "_closing", False):
        return
    runner = CancellableRunner()
    serial = dialog.begin_action(entry, "uninstall", cancel=runner.cancel)
    gate = dialog.host_operation_gate
    worker = FlatpakSystemUninstallWorker(
        serial,
        entry,
        delete_data=delete_data,
        gate=gate,
        action=lambda: run_flatpak_system_uninstall(
            entry, delete_data=delete_data, gate=gate, runner=runner
        ),
        cancellable=runner,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.succeeded,
        dialog.show_uninstall_done_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.failed,
        dialog.show_uninstall_failed_if_current,
        worker=worker,
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_uninstall_failed_if_current(
            serial,
            tr("Could not start uninstall: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


def start_flatpak_uninstall_with_runtime(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    entry: FlatpakEntry,
    runtime: FlatpakEntry,
    *,
    delete_data: bool,
) -> None:
    """Uninstall one app, then its unused runtime, as one identified action."""
    if getattr(dialog, "_closing", False):
        return
    gate = dialog.host_operation_gate
    runner = CancellableRunner() if is_system_app(entry) else None
    serial = dialog.begin_action(
        entry, "uninstall", cancel=runner.cancel if runner else None
    )
    worker: FlatpakSystemUninstallWorker | FlatpakUserActionWorker
    if runner is not None:

        def remove_app() -> str:
            return run_flatpak_system_uninstall(
                entry, delete_data=delete_data, gate=gate, runner=runner
            )

        worker = FlatpakSystemUninstallWorker(
            serial,
            entry,
            delete_data=delete_data,
            gate=gate,
            action=lambda: uninstall_app_and_runtime(
                remove_app, runtime, gate=gate, runner=runner
            ),
            cancellable=runner,
        )
    else:

        def remove_user_app() -> str:
            return run_flatpak_uninstall(entry, delete_data=delete_data)

        worker = FlatpakUserActionWorker(
            serial,
            entry,
            operation="uninstall",
            action=lambda: uninstall_app_and_runtime(
                remove_user_app, runtime, gate=gate
            ),
        )
    _connect_dialog_worker(
        dialog,
        worker.signals.succeeded,
        dialog.show_uninstall_done_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.failed,
        dialog.show_uninstall_failed_if_current,
        worker=worker,
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_uninstall_failed_if_current(
            serial,
            tr("Could not start uninstall: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


def start_flatpak_uninstall(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    entry: FlatpakEntry,
    *,
    delete_data: bool,
    runtime: FlatpakEntry | None = None,
) -> None:
    if runtime is not None:
        start_flatpak_uninstall_with_runtime(
            dialog, thread_pool, entry, runtime, delete_data=delete_data
        )
        return
    if is_system_app(entry):
        start_flatpak_system_uninstall(
            dialog, thread_pool, entry, delete_data=delete_data
        )
    else:
        start_flatpak_action(
            dialog, thread_pool, entry, "uninstall", delete_data=delete_data
        )


def start_flatpak_system_update(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    entry: FlatpakEntry,
) -> None:
    """Begin one identified system-wide update through Flatpak's helper and Polkit."""
    if getattr(dialog, "_closing", False):
        return
    runner = CancellableRunner()
    serial = dialog.begin_action(entry, "update", cancel=runner.cancel)
    gate = dialog.host_operation_gate
    worker = FlatpakSystemUpdateWorker(
        serial,
        entry,
        gate=gate,
        action=lambda: run_flatpak_system_update(entry, gate=gate, runner=runner),
        cancellable=runner,
    )
    runner.set_on_line(progress_line_handler(_weak_progress_callback(worker)))
    _connect_dialog_worker(
        dialog,
        worker.signals.progress,
        dialog.show_update_progress_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.succeeded,
        dialog.show_system_update_done_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.failed,
        dialog.show_update_failed_if_current,
        worker=worker,
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_update_failed_if_current(
            serial,
            tr("Could not start update: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


def start_flatpak_update(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    entry: FlatpakEntry,
) -> None:
    if is_system_app(entry):
        start_flatpak_system_update(dialog, thread_pool, entry)
    else:
        start_flatpak_action(dialog, thread_pool, entry, "update")


def start_flatpak_unused_preview(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
) -> None:
    if getattr(dialog, "_closing", False):
        return
    serial = dialog.begin_external_action(
        "cleanup_preview",
        tr("Checking for unused Flatpak runtimes…"),
        show_progress=False,
    )
    worker = FlatpakUnusedPreviewWorker(serial)
    _connect_dialog_worker(
        dialog,
        worker.signals.loaded,
        dialog.show_unused_preview_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.failed,
        dialog.show_unused_preview_failed_if_current,
        worker=worker,
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_unused_preview_failed_if_current(
            serial,
            tr("Could not check unused runtimes: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


def start_flatpak_unused_cleanup(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    scopes: tuple[str, ...],
) -> None:
    if getattr(dialog, "_closing", False):
        return
    runner = CancellableRunner()
    serial = dialog.begin_external_action(
        "cleanup",
        tr("Removing unused Flatpak runtimes…"),
        cancel=runner.cancel,
        show_progress=False,
    )
    gate = dialog.host_operation_gate
    worker = FlatpakMaintenanceWorker(
        serial,
        "cleanup",
        action=lambda: run_flatpak_unused_cleanup(
            scopes, gate=gate, cancellable=runner
        ),
        cancellable=runner,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.succeeded,
        dialog.show_cleanup_done_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.failed,
        dialog.show_cleanup_failed_if_current,
        worker=worker,
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_cleanup_failed_if_current(
            serial,
            tr("Could not remove unused runtimes: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


def start_flatpak_update_all(
    dialog: FlatpakInventoryDialog,
    thread_pool: QThreadPool,
    scopes: tuple[str, ...],
) -> None:
    if getattr(dialog, "_closing", False):
        return
    runner = CancellableRunner()
    serial = dialog.begin_external_action(
        "update_all",
        tr("Updating all Flatpak apps and runtimes…"),
        cancel=runner.cancel,
        show_progress=True,
    )
    gate = dialog.host_operation_gate
    worker_ref_holder: list[Callable[[FlatpakProgress], None]] = []

    def _run_update() -> str:
        def _progress(snapshot: FlatpakProgress) -> None:
            if worker_ref_holder:
                worker_ref_holder[0](snapshot)

        return run_flatpak_update_all(
            scopes,
            gate=gate,
            cancellable=runner,
            on_progress=_progress,
        )

    worker = FlatpakMaintenanceWorker(
        serial, "update_all", action=_run_update, cancellable=runner
    )
    worker_ref_holder.append(_weak_progress_callback(worker))
    _connect_dialog_worker(
        dialog,
        worker.signals.progress,
        dialog.show_update_progress_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.succeeded,
        dialog.show_update_all_done_if_current,
        worker=worker,
    )
    _connect_dialog_worker(
        dialog,
        worker.signals.failed,
        dialog.show_update_all_failed_if_current,
        worker=worker,
    )
    try:
        _start_dialog_worker(dialog, thread_pool, worker)
    except Exception as error:
        dialog.show_update_all_failed_if_current(
            serial,
            tr("Could not start update all: {error_type}: {error}").format(
                error_type=type(error).__name__, error=error
            ),
        )


__all__ = (
    "COLUMN_HEADERS",
    "RUNTIME_REASON",
    "SCOPE_NOTICE",
    "UNSUPPORTED_REASON",
    "FlatpakInventoryDialog",
    "UninstallChoice",
    "confirm_uninstall",
    "start_flatpak_action",
    "start_flatpak_refresh",
    "start_flatpak_system_uninstall",
    "start_flatpak_system_update",
    "start_flatpak_uninstall",
    "start_flatpak_uninstall_with_runtime",
    "start_flatpak_unused_cleanup",
    "start_flatpak_unused_preview",
    "start_flatpak_update",
    "start_flatpak_update_all",
    "unavailable_reason",
)
