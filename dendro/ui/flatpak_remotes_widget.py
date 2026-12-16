# dendro/ui/flatpak_remotes_widget.py
"""
Flatpak remotes management & remote app browser/installer panel.

Embedded inside ``FlatpakInventoryDialog`` as the "Browse & Remotes" tab.
All Flatpak queries and mutations run on ``QThreadPool`` workers and respect
the parent dialog's busy lock, serial cancellation, and ``HostOperationGate``.
"""

from __future__ import annotations

import weakref
from collections.abc import Callable
from contextlib import nullcontext
from typing import Any, Final, cast

from PyQt6.QtCore import (
    QEvent,
    QSignalBlocker,
    QSize,
    Qt,
    QThreadPool,
    QTimer,
    pyqtSlot,
)
from PyQt6.QtGui import QCloseEvent, QResizeEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.flatpak_cancel import CancellableRunner
from dendro.core.flatpak_progress import FlatpakProgress
from dendro.core.flatpak_remotes import (
    FLATHUB_REMOTE_NAME,
    FLATHUB_REPO_URL,
    FlatpakRemote,
    FlatpakRemoteActionWorker,
    FlatpakRemoteApp,
    FlatpakRemoteAppsWorker,
    FlatpakRemotesWorker,
    run_flatpak_add_remote,
    run_flatpak_delete_remote,
    run_flatpak_install_app,
    run_flatpak_toggle_remote,
    validate_remote_name,
    validate_remote_url,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.package_icons import build_flatpak_remote_app_icon_request
from dendro.core.worker_lifecycle import (
    WeakBoundSlot,
    WorkerScope,
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.design_tokens import (
    DIALOG_MARGINS,
    ICON_SIZE_LIST_ROW,
    SPACE_MD,
    SPACE_SM,
)
from dendro.ui.fonts import DETAIL_PT_DELTA, apply_labelled_fonts, scaled_font
from dendro.ui.package_icons import PackageIconProvider, synchronous_fallback_icon
from dendro.ui.table_rows import (
    WholeRowFitter,
    configure_eliding_table,
    fit_table_columns,
)
from dendro.ui.window_placement import fit_size_to_available_geometry

REMOTE_COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Name",
    "Title",
    "Scope",
    "Status",
    "Filter",
    "URL",
    "Options",
)

APP_COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Name",
    "Application ID",
    "Version",
    "Branch",
    "Origin",
    "Download size",
    "Description",
)
_ICON_KEY_ROLE = int(Qt.ItemDataRole.UserRole) + 1
_VISIBLE_ICON_OVERSCAN = 20


class _AddRemoteDialog(QDialog):
    """Prompt for adding a Flatpak remote with HTTPS validation & Flathub preset."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("AddFlatpakRemoteDialog")
        self.setWindowTitle(tr("Add Flatpak Remote"))
        self.setModal(True)
        fit_size_to_available_geometry(self, 520, 260)
        self.setMinimumSize(min(520, self.width()), min(260, self.height()))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        title = QLabel(tr("Add a Flatpak Remote Repository"))
        title.setObjectName("DialogTitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(title)

        preset_row = QHBoxLayout()
        preset_row.setSpacing(SPACE_SM)
        preset_hint = QLabel(tr("Quick preset:"))
        preset_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.flathub_btn = QPushButton(tr("Fill Flathub"))
        self.flathub_btn.setAutoDefault(False)
        self.flathub_btn.setToolTip(
            tr("Pre-fill the official Flathub HTTPS repository definition.")
        )
        self.flathub_btn.clicked.connect(self._fill_flathub)
        preset_row.addWidget(preset_hint)
        preset_row.addWidget(self.flathub_btn)
        preset_row.addStretch(1)
        layout.addLayout(preset_row)

        form = QFormLayout()
        form.setSpacing(SPACE_SM)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText(tr("Remote identifier (e.g. flathub)"))
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText(
            "https://dl.flathub.org/repo/flathub.flatpakrepo"
        )
        self.scope_combo = QComboBox()
        self.scope_combo.addItem(tr("User installation (no password)"), "user")
        self.scope_combo.addItem(
            tr("System-wide installation (administrator password)"), "system"
        )
        form.addRow(tr("Remote name:"), self.name_edit)
        form.addRow(tr("HTTPS URL or .flatpakrepo:"), self.url_edit)
        form.addRow(tr("Installation scope:"), self.scope_combo)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setObjectName("DialogErrorLabel")
        self.error_label.setWordWrap(True)
        self.error_label.setTextFormat(Qt.TextFormat.PlainText)
        self.error_label.setVisible(False)
        layout.addWidget(self.error_label)

        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE_SM)
        buttons.addStretch(1)
        cancel_btn = QPushButton(tr("Cancel"))
        cancel_btn.clicked.connect(self.reject)
        self.add_btn = QPushButton(tr("Add Remote"))
        self.add_btn.setObjectName("ApplyButton")
        self.add_btn.setDefault(True)
        self.add_btn.clicked.connect(self._validate_and_accept)
        buttons.addWidget(cancel_btn)
        buttons.addWidget(self.add_btn)
        layout.addLayout(buttons)
        apply_labelled_fonts(self)

    def _fill_flathub(self) -> None:
        if not self.name_edit.text().strip():
            self.name_edit.setText(FLATHUB_REMOTE_NAME)
        self.url_edit.setText(FLATHUB_REPO_URL)
        self.error_label.setVisible(False)

    def _validate_and_accept(self) -> None:
        try:
            validate_remote_name(self.name_edit.text())
            validate_remote_url(self.url_edit.text())
        except ValueError as error:
            self.error_label.setText(str(error))
            self.error_label.setVisible(True)
            return
        self.accept()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)

    def values(self) -> tuple[str, str, str]:
        return (
            validate_remote_name(self.name_edit.text()),
            validate_remote_url(self.url_edit.text()),
            str(self.scope_combo.currentData()),
        )


class FlatpakRemotesWidget(QWidget):
    """Manage Flatpak remotes and browse/install remote Flatpak apps."""

    def __init__(
        self,
        parent_dialog: QWidget | None = None,
        *,
        on_begin_action: Callable[[str, str, Callable[[], None] | None], int]
        | None = None,
        on_action_progress: Callable[[int, object], bool] | None = None,
        on_action_done: Callable[[int, str, str], bool] | None = None,
        on_action_failed: Callable[[int, str, str], bool] | None = None,
        thread_pool: QThreadPool | None = None,
        worker_scope: WorkerScope | None = None,
        icon_provider: PackageIconProvider | None = None,
    ) -> None:
        # PyQt6 6.12 stubs annotate QWidget.__init__(parent: Self).
        super().__init__(cast(Any, parent_dialog))
        self.setObjectName("FlatpakRemotesWidget")
        self._parent_dialog_ref: weakref.ref[QWidget] | None = (
            weakref.ref(parent_dialog) if parent_dialog is not None else None
        )
        self._on_begin_action = (
            WeakBoundSlot(parent_dialog, on_begin_action)
            if on_begin_action is not None
            else None
        )
        self._on_action_progress = (
            WeakBoundSlot(parent_dialog, on_action_progress)
            if on_action_progress is not None
            else None
        )
        self._on_action_done = (
            WeakBoundSlot(parent_dialog, on_action_done)
            if on_action_done is not None
            else None
        )
        self._on_action_failed = (
            WeakBoundSlot(parent_dialog, on_action_failed)
            if on_action_failed is not None
            else None
        )
        self._owns_thread_pool = thread_pool is None
        self._owns_worker_scope = worker_scope is None
        self._thread_pool = thread_pool or QThreadPool()
        self._worker_scope = worker_scope or WorkerScope(
            self, thread_pool=self._thread_pool if self._owns_thread_pool else None
        )

        self._remotes_serial = 0
        self._apps_serial = 0
        self._apps_scope = ""
        self._apps_serial_scopes: dict[int, str] = {}
        self._icon_provider: PackageIconProvider | None = icon_provider
        if self._icon_provider is not None and is_qobject_alive(self._icon_provider):
            connect_scoped_signal(
                self._worker_scope,
                self._icon_provider.icons_ready,
                self._on_icons_ready,
                worker=None,
            )
        self._visible_icons_timer = QTimer(self)
        self._visible_icons_timer.setSingleShot(True)
        self._visible_icons_timer.setInterval(30)
        self._visible_icons_timer.timeout.connect(self._load_visible_app_icons)
        self._remotes: tuple[FlatpakRemote, ...] = ()
        self._remote_apps: tuple[FlatpakRemoteApp, ...] = ()
        self._pending_mutations: dict[int, tuple[str, bool]] = {}
        self._busy = False
        self._closing = False
        self._remotes_loaded_once = False

        self._init_ui()
        apply_labelled_fonts(self)
        self._update_controls()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)

        # ---- Top: Remotes configuration ----
        remotes_box = QWidget()
        remotes_layout = QVBoxLayout(remotes_box)
        remotes_layout.setContentsMargins(0, 0, 0, 0)
        remotes_layout.setSpacing(6)

        remotes_header = QHBoxLayout()
        self.remotes_title = QLabel(tr("Configured Remotes"))
        self.remotes_title.setObjectName("FlatpakSectionTitle")
        self.remotes_title.setTextFormat(Qt.TextFormat.PlainText)

        self.add_remote_btn = QPushButton(tr("Add Remote…"))
        self.add_remote_btn.setObjectName("FlatpakAddRemoteButton")
        self.add_remote_btn.setAutoDefault(False)
        self.add_remote_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_remote_btn.clicked.connect(self._on_add_remote_clicked)

        self.toggle_remote_btn = QPushButton(tr("Disable"))
        self.toggle_remote_btn.setAutoDefault(False)
        self.toggle_remote_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_remote_btn.clicked.connect(self._on_toggle_remote_clicked)

        self.remove_remote_btn = QPushButton(tr("Remove…"))
        self.remove_remote_btn.setObjectName("FlatpakUninstallButton")
        self.remove_remote_btn.setAutoDefault(False)
        self.remove_remote_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove_remote_btn.clicked.connect(self._on_remove_remote_clicked)

        self.refresh_remotes_btn = QPushButton(tr("Reload Remotes"))
        self.refresh_remotes_btn.setAutoDefault(False)
        self.refresh_remotes_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_remotes_btn.clicked.connect(self.refresh_remotes)

        remotes_header.addWidget(self.remotes_title, stretch=1)
        remotes_header.addWidget(self.add_remote_btn)
        remotes_header.addWidget(self.toggle_remote_btn)
        remotes_header.addWidget(self.remove_remote_btn)
        remotes_header.addWidget(self.refresh_remotes_btn)
        remotes_layout.addLayout(remotes_header)

        self.remotes_table = QTableWidget(0, len(REMOTE_COLUMN_HEADERS))
        self.remotes_table.setObjectName("FlatpakRemotesTable")
        self.remotes_table.setAccessibleName(tr("Configured Flatpak remotes"))
        self.remotes_table.setHorizontalHeaderLabels(
            [tr(text) for text in REMOTE_COLUMN_HEADERS]
        )
        self.remotes_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.remotes_table.setShowGrid(False)
        self.remotes_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.remotes_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.remotes_table.setAlternatingRowColors(True)
        configure_eliding_table(self.remotes_table)
        if (remotes_vh := self.remotes_table.verticalHeader()) is not None:
            remotes_vh.setVisible(False)
        if (remotes_hh := self.remotes_table.horizontalHeader()) is not None:
            remotes_hh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            remotes_hh.setStretchLastSection(False)
        self.remotes_table.itemSelectionChanged.connect(self._update_controls)
        self._remotes_row_fitter = WholeRowFitter(self.remotes_table)
        remotes_layout.addWidget(self.remotes_table, stretch=1)

        # ---- Bottom: Remote app browser & installer ----
        browser_box = QWidget()
        browser_layout = QVBoxLayout(browser_box)
        browser_layout.setContentsMargins(0, 4, 0, 0)
        browser_layout.setSpacing(6)

        browser_bar = QHBoxLayout()
        self.browser_title = QLabel(tr("Browse Remote Apps"))
        self.browser_title.setObjectName("FlatpakSectionTitle")
        self.browser_title.setTextFormat(Qt.TextFormat.PlainText)

        self.remote_picker = QComboBox()
        self.remote_picker.setAccessibleName(tr("Remote to browse"))
        self.remote_picker.setMinimumWidth(150)

        self.load_apps_btn = QPushButton(tr("Load Catalog"))
        self.load_apps_btn.setAutoDefault(False)
        self.load_apps_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.load_apps_btn.clicked.connect(self._on_load_apps_clicked)

        self.cached_checkbox = QCheckBox(tr("Cached only"))
        self.cached_checkbox.setToolTip(
            tr("Read cached AppStream metadata without refreshing remote indexes.")
        )

        self.app_search = QLineEdit()
        self.app_search.setClearButtonEnabled(True)
        self.app_search.setPlaceholderText(
            tr("Filter remote apps by name, ID, or description…")
        )
        self.app_search.textChanged.connect(self._apply_app_filter)

        self.install_scope_combo = QComboBox()
        self.install_scope_combo.setAccessibleName(tr("Target installation scope"))
        self.install_scope_combo.addItem(tr("Install: User"), "user")
        self.install_scope_combo.addItem(tr("Install: System"), "system")

        self.install_btn = QPushButton(tr("Install App"))
        self.install_btn.setObjectName("FlatpakUpdateButton")
        self.install_btn.setAutoDefault(False)
        self.install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.install_btn.clicked.connect(self._on_install_app_clicked)

        browser_bar.addWidget(self.browser_title)
        browser_bar.addWidget(self.remote_picker)
        browser_bar.addWidget(self.load_apps_btn)
        browser_bar.addWidget(self.cached_checkbox)
        browser_bar.addWidget(self.app_search, stretch=1)
        browser_bar.addWidget(self.install_scope_combo)
        browser_bar.addWidget(self.install_btn)
        browser_layout.addLayout(browser_bar)

        self.browser_status = QLabel(
            tr("Select an enabled remote and click Load Catalog to browse apps.")
        )
        self.browser_status.setTextFormat(Qt.TextFormat.PlainText)
        self.browser_status.setFont(scaled_font(DETAIL_PT_DELTA))
        self.browser_status.setWordWrap(True)
        browser_layout.addWidget(self.browser_status)

        self.apps_table = QTableWidget(0, len(APP_COLUMN_HEADERS))
        self.apps_table.setObjectName("FlatpakRemoteAppsTable")
        self.apps_table.setAccessibleName(tr("Available remote Flatpak apps"))
        self.apps_table.setHorizontalHeaderLabels(
            [tr(text) for text in APP_COLUMN_HEADERS]
        )
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.setShowGrid(False)
        self.apps_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.apps_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.apps_table.setAlternatingRowColors(True)
        self.apps_table.setIconSize(QSize(ICON_SIZE_LIST_ROW, ICON_SIZE_LIST_ROW))
        configure_eliding_table(self.apps_table)
        if (apps_vh := self.apps_table.verticalHeader()) is not None:
            apps_vh.setVisible(False)
        self.apps_table.setSortingEnabled(True)
        apps_hh = self.apps_table.horizontalHeader()
        if apps_hh is not None:
            apps_hh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            apps_hh.setStretchLastSection(False)
            apps_hh.sortIndicatorChanged.connect(self._schedule_visible_app_icons)
        if (apps_vsb := self.apps_table.verticalScrollBar()) is not None:
            apps_vsb.valueChanged.connect(self._schedule_visible_app_icons)
        self.apps_table.itemSelectionChanged.connect(self._update_controls)
        self._apps_row_fitter = WholeRowFitter(self.apps_table)
        browser_layout.addWidget(self.apps_table, stretch=1)

        splitter.addWidget(remotes_box)
        splitter.addWidget(browser_box)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        layout.addWidget(splitter, stretch=1)

    def _gate(self):
        parent = (
            self._parent_dialog_ref()
            if self._parent_dialog_ref is not None
            else self.parentWidget()
        )
        return getattr(parent, "host_operation_gate", None)

    def set_parent_busy(self, busy: bool) -> None:
        self._busy = busy
        self._update_controls()

    def ensure_loaded(self) -> None:
        if not self._remotes_loaded_once:
            self.refresh_remotes()

    def fit_columns(self) -> None:
        """Refit remotes and catalog columns after show, resize, or tab switch."""
        if not hasattr(self, "remotes_table"):
            return
        fit_table_columns(
            self.remotes_table,
            expand_columns=(1, 5),
            expand_weights=(40, 60),
            row_fitter=self._remotes_row_fitter,
        )
        fit_table_columns(
            self.apps_table,
            expand_columns=(0, 1, 6),
            expand_weights=(25, 30, 45),
            row_fitter=self._apps_row_fitter,
        )

    def shutdown(self) -> None:
        """Stop accepting new work and invalidate in-flight callbacks."""
        self._closing = True
        self._remotes_serial += 1
        self._apps_serial += 1
        self._apps_serial_scopes.clear()
        self._pending_mutations.clear()
        if (
            is_qobject_alive(self._visible_icons_timer)
            and self._visible_icons_timer.isActive()
        ):
            self._visible_icons_timer.stop()
        if self._owns_worker_scope:
            self._worker_scope.shutdown(wait=self._owns_thread_pool, timeout_ms=2000)

    def closeEvent(self, a0: QCloseEvent | None) -> None:
        if self._owns_worker_scope:
            self.shutdown()
        if a0 is None:
            return
        super().closeEvent(a0)

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self.browser_status.setFont(scaled_font(DETAIL_PT_DELTA))
            self.fit_columns()

    def resizeEvent(self, a0: QResizeEvent | None) -> None:
        if a0 is None:
            return
        super().resizeEvent(a0)
        self.fit_columns()
        self._schedule_visible_app_icons()

    def selected_remote(self) -> FlatpakRemote | None:
        items = self.remotes_table.selectedItems()
        if not items:
            return None
        col0 = self.remotes_table.item(items[0].row(), 0)
        if col0 is None:
            return None
        remote = col0.data(Qt.ItemDataRole.UserRole)
        return remote if isinstance(remote, FlatpakRemote) else None

    def selected_remote_app(self) -> FlatpakRemoteApp | None:
        items = self.apps_table.selectedItems()
        if not items:
            return None
        col0 = self.apps_table.item(items[0].row(), 0)
        if col0 is None:
            return None
        app = col0.data(Qt.ItemDataRole.UserRole)
        return app if isinstance(app, FlatpakRemoteApp) else None

    def _update_controls(self) -> None:
        idle = not self._busy
        remote = self.selected_remote()
        app = self.selected_remote_app()
        self.add_remote_btn.setEnabled(idle)
        self.refresh_remotes_btn.setEnabled(idle)
        self.toggle_remote_btn.setEnabled(idle and remote is not None)
        if remote is not None and not remote.enabled:
            self.toggle_remote_btn.setText(tr("Enable"))
        else:
            self.toggle_remote_btn.setText(tr("Disable"))
        self.remove_remote_btn.setEnabled(idle and remote is not None)
        has_remote_choice = self.remote_picker.count() > 0
        self.load_apps_btn.setEnabled(idle and has_remote_choice)
        self.cached_checkbox.setEnabled(idle and has_remote_choice)
        self.install_btn.setEnabled(idle and app is not None and bool(app.origin))

    def retranslate(self) -> None:
        self.remotes_title.setText(tr("Configured Remotes"))
        self.add_remote_btn.setText(tr("Add Remote…"))
        self.remove_remote_btn.setText(tr("Remove…"))
        self.refresh_remotes_btn.setText(tr("Reload Remotes"))
        self.remotes_table.setAccessibleName(tr("Configured Flatpak remotes"))
        self.remotes_table.setHorizontalHeaderLabels(
            [tr(text) for text in REMOTE_COLUMN_HEADERS]
        )
        self.browser_title.setText(tr("Browse Remote Apps"))
        self.remote_picker.setAccessibleName(tr("Remote to browse"))
        self.load_apps_btn.setText(tr("Load Catalog"))
        self.cached_checkbox.setText(tr("Cached only"))
        self.cached_checkbox.setToolTip(
            tr("Read cached AppStream metadata without refreshing remote indexes.")
        )
        self.app_search.setPlaceholderText(
            tr("Filter remote apps by name, ID, or description…")
        )
        self.install_scope_combo.setItemText(0, tr("Install: User"))
        self.install_scope_combo.setItemText(1, tr("Install: System"))
        self.install_btn.setText(tr("Install App"))
        self.apps_table.setAccessibleName(tr("Available remote Flatpak apps"))
        self.apps_table.setHorizontalHeaderLabels(
            [tr(text) for text in APP_COLUMN_HEADERS]
        )
        if self._remotes:
            self._populate_remotes_table(self._remotes)
        self._update_controls()
        self.fit_columns()

    # ------------------------------------------------------------------
    # Load remotes & catalog
    # ------------------------------------------------------------------
    def refresh_remotes(self) -> None:
        if self._closing:
            return
        self._remotes_loaded_once = True
        self._remotes_serial += 1
        serial = self._remotes_serial
        self.browser_status.setText(tr("Loading Flatpak remotes…"))
        worker = FlatpakRemotesWorker(serial)
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.loaded,
            self._on_remotes_loaded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_remotes_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self.browser_status.setText(
                tr(
                    "Could not start Flatpak remotes load: {error_type}: {error}"
                ).format(
                    error_type=type(error).__name__,
                    error=error,
                )
            )

    @pyqtSlot(int, object)
    def _on_remotes_loaded(self, serial: int, remotes: object) -> None:
        if self._closing or serial != self._remotes_serial:
            return
        validated = (
            tuple(item for item in remotes if isinstance(item, FlatpakRemote))
            if isinstance(remotes, (list, tuple))
            else ()
        )
        self._remotes = validated
        self._populate_remotes_table(validated)
        current_key = self.remote_picker.currentData()
        with QSignalBlocker(self.remote_picker):
            self.remote_picker.clear()
            for remote in validated:
                if remote.enabled:
                    label = f"{remote.title} ({remote.name}, {remote.installation})"
                    self.remote_picker.addItem(
                        label, (remote.name, remote.installation)
                    )
            if current_key is not None:
                idx = self.remote_picker.findData(current_key)
                if idx >= 0:
                    self.remote_picker.setCurrentIndex(idx)
        if validated:
            self.browser_status.setText(
                tr("Select an enabled remote and click Load Catalog to browse apps.")
            )
        else:
            self.browser_status.setText(
                tr(
                    "No Flatpak remotes are configured yet. Click Add Remote… to add one."
                )
            )
        self._update_controls()

    @pyqtSlot(int, str)
    def _on_remotes_failed(self, serial: int, detail: str) -> None:
        if self._closing or serial != self._remotes_serial:
            return
        self.browser_status.setText(detail)
        self._update_controls()

    def _populate_remotes_table(self, remotes: tuple[FlatpakRemote, ...]) -> None:
        previous = self.selected_remote()
        previous_key = (
            (previous.name, previous.installation) if previous is not None else None
        )
        restore_row = -1
        was_sorting = self.remotes_table.isSortingEnabled()
        sel_model = self.remotes_table.selectionModel()
        with (
            QSignalBlocker(self.remotes_table),
            QSignalBlocker(sel_model) if sel_model is not None else nullcontext(),
        ):
            self.remotes_table.setSortingEnabled(False)
            try:
                self.remotes_table.clearSelection()
                self.remotes_table.clearContents()
                self.remotes_table.setRowCount(len(remotes))
                for row, remote in enumerate(remotes):
                    status_text = tr("Enabled") if remote.enabled else tr("Disabled")
                    filter_parts: list[str] = []
                    if remote.subset:
                        filter_parts.append(f"subset={remote.subset}")
                    if remote.filter_path:
                        filter_parts.append(remote.filter_path)
                    if remote.is_oci:
                        filter_parts.append("OCI")
                    if not remote.gpg_verify:
                        filter_parts.append("no-gpg-verify")
                    filter_text = ", ".join(filter_parts) if filter_parts else "—"
                    opts_text = ", ".join(remote.options) if remote.options else "—"
                    values = (
                        remote.name,
                        remote.title,
                        remote.installation,
                        status_text,
                        filter_text,
                        remote.url or "—",
                        opts_text,
                    )
                    for col, text in enumerate(values):
                        item = QTableWidgetItem(text)
                        item.setFlags(
                            Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                        )
                        item.setToolTip(text)
                        if col == 0:
                            item.setData(Qt.ItemDataRole.UserRole, remote)
                        self.remotes_table.setItem(row, col, item)
                    if previous_key == (remote.name, remote.installation):
                        restore_row = row
            finally:
                self.remotes_table.setSortingEnabled(was_sorting)
            if restore_row >= 0:
                self.remotes_table.selectRow(restore_row)
        self.fit_columns()

    def _on_load_apps_clicked(self) -> None:
        if self._closing or self._busy:
            return
        choice = self.remote_picker.currentData()
        if not isinstance(choice, tuple) or len(choice) != 2:
            return
        remote_name, scope = choice
        if (
            not isinstance(remote_name, str)
            or not remote_name
            or scope not in {"user", "system"}
        ):
            return
        self._apps_serial += 1
        serial = self._apps_serial
        self._apps_serial_scopes[serial] = scope
        self.browser_status.setText(
            tr("Loading app catalog from {remote}…").format(remote=remote_name)
        )
        worker = FlatpakRemoteAppsWorker(
            serial,
            remote_name,
            scope=scope,
            cached=self.cached_checkbox.isChecked(),
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.loaded,
            self._on_remote_apps_loaded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_remote_apps_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._apps_serial_scopes.pop(serial, None)
            self.browser_status.setText(
                tr(
                    "Could not start remote app catalog load: {error_type}: {error}"
                ).format(
                    error_type=type(error).__name__,
                    error=error,
                )
            )

    @pyqtSlot(int, object)
    def _on_remote_apps_loaded(self, serial: int, apps: object) -> None:
        loaded_scope = self._apps_serial_scopes.pop(serial, "")
        if self._closing or serial != self._apps_serial:
            return
        self._apps_scope = loaded_scope
        validated = (
            tuple(item for item in apps if isinstance(item, FlatpakRemoteApp))
            if isinstance(apps, (list, tuple))
            else ()
        )
        self._remote_apps = validated
        self._apply_app_filter()

    @pyqtSlot(int, str)
    def _on_remote_apps_failed(self, serial: int, detail: str) -> None:
        self._apps_serial_scopes.pop(serial, None)
        if self._closing or serial != self._apps_serial:
            return
        self._remote_apps = ()
        was_sorting = self.apps_table.isSortingEnabled()
        sel_model = self.apps_table.selectionModel()
        with (
            QSignalBlocker(self.apps_table),
            QSignalBlocker(sel_model) if sel_model is not None else nullcontext(),
        ):
            self.apps_table.setSortingEnabled(False)
            try:
                self.apps_table.clearSelection()
                self.apps_table.clearContents()
                self.apps_table.setRowCount(0)
            finally:
                self.apps_table.setSortingEnabled(was_sorting)
        self.browser_status.setText(detail)
        self._update_controls()

    def _apply_app_filter(self) -> None:
        needle = self.app_search.text().strip().lower()
        if needle:
            visible = tuple(
                app
                for app in self._remote_apps
                if needle in app.name.lower()
                or needle in app.application_id.lower()
                or needle in app.description.lower()
            )
        else:
            visible = self._remote_apps
        self._populate_apps_table(visible)
        total_formatted = format_number(len(self._remote_apps))
        shown_formatted = format_number(len(visible))
        if needle:
            self.browser_status.setText(
                tr("Showing {shown} of {total} apps matching filter.").format(
                    shown=shown_formatted,
                    total=total_formatted,
                )
            )
        elif self._remote_apps:
            self.browser_status.setText(
                tr_plural(
                    "{count} app available in remote.",
                    "{count} apps available in remote.",
                    len(self._remote_apps),
                ).format(count=total_formatted)
            )

    def _schedule_visible_app_icons(self, *_args: object) -> None:
        if (
            self._closing
            or self._icon_provider is None
            or not is_qobject_alive(self._icon_provider)
            or self.apps_table.rowCount() == 0
        ):
            return
        if is_qobject_alive(self._visible_icons_timer):
            self._visible_icons_timer.start()

    @pyqtSlot()
    def _load_visible_app_icons(self) -> None:
        provider = self._icon_provider
        if (
            self._closing
            or provider is None
            or not is_qobject_alive(provider)
            or provider.is_shut_down
        ):
            return
        row_count = self.apps_table.rowCount()
        if row_count <= 0:
            return
        vp = self.apps_table.viewport()
        vp_height = vp.height() if vp is not None else 0
        top_row = self.apps_table.rowAt(0)
        if top_row < 0:
            top_row = 0
        bottom_row = (
            self.apps_table.rowAt(max(0, vp_height - 1)) if vp_height > 0 else -1
        )
        if bottom_row < 0:
            bottom_row = min(row_count - 1, top_row + 25)
        start = max(0, top_row - _VISIBLE_ICON_OVERSCAN)
        end = min(row_count, bottom_row + _VISIBLE_ICON_OVERSCAN + 1)
        dpr = max(1.0, float(self.devicePixelRatioF()))
        for row in range(start, end):
            item = self.apps_table.item(row, 0)
            if item is None:
                continue
            app = item.data(Qt.ItemDataRole.UserRole)
            if not isinstance(app, FlatpakRemoteApp):
                continue
            req = build_flatpak_remote_app_icon_request(app, scope=self._apps_scope)
            row_icon = provider.request_icon(
                req, size_px=ICON_SIZE_LIST_ROW, dpr=dpr, enqueue=True
            )
            if not row_icon.isNull():
                item.setIcon(row_icon)

    @pyqtSlot(object)
    def _on_icons_ready(self, ready_keys: object) -> None:
        provider = self._icon_provider
        if (
            self._closing
            or not is_qobject_alive(self)
            or provider is None
            or not is_qobject_alive(provider)
            or not isinstance(ready_keys, frozenset)
            or not ready_keys
        ):
            return
        dpr = max(1.0, float(self.devicePixelRatioF()))
        for row in range(self.apps_table.rowCount()):
            item = self.apps_table.item(row, 0)
            if item is None or item.data(_ICON_KEY_ROLE) not in ready_keys:
                continue
            app = item.data(Qt.ItemDataRole.UserRole)
            if not isinstance(app, FlatpakRemoteApp):
                continue
            req = build_flatpak_remote_app_icon_request(app, scope=self._apps_scope)
            row_icon = provider.request_icon(
                req, size_px=ICON_SIZE_LIST_ROW, dpr=dpr, enqueue=False
            )
            if not row_icon.isNull():
                item.setIcon(row_icon)

    def _populate_apps_table(self, apps: tuple[FlatpakRemoteApp, ...]) -> None:
        was_sorting = self.apps_table.isSortingEnabled()
        sel_model = self.apps_table.selectionModel()
        with (
            QSignalBlocker(self.apps_table),
            QSignalBlocker(sel_model) if sel_model is not None else nullcontext(),
        ):
            self.apps_table.setSortingEnabled(False)
            try:
                self.apps_table.clearSelection()
                self.apps_table.clearContents()
                self.apps_table.setRowCount(len(apps))
                for row, app in enumerate(apps):
                    values = (
                        app.name,
                        app.application_id,
                        app.version or "—",
                        app.branch or "—",
                        app.origin or "—",
                        app.download_size_text or app.installed_size_text or "—",
                        app.description or "—",
                    )
                    for col, text in enumerate(values):
                        item = QTableWidgetItem(text)
                        item.setFlags(
                            Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                        )
                        item.setToolTip(text)
                        if col == 0:
                            item.setData(Qt.ItemDataRole.UserRole, app)
                            req = build_flatpak_remote_app_icon_request(
                                app, scope=self._apps_scope
                            )
                            item.setData(_ICON_KEY_ROLE, req.cache_key)
                            provider = self._icon_provider
                            if (
                                provider is not None
                                and is_qobject_alive(provider)
                                and not provider.is_shut_down
                            ):
                                # Never enqueue thousands of jobs at once; load visible ±20 lazily.
                                row_icon = provider.request_icon(
                                    req,
                                    size_px=ICON_SIZE_LIST_ROW,
                                    dpr=max(1.0, float(self.devicePixelRatioF())),
                                    enqueue=False,
                                )
                            else:
                                row_icon = synchronous_fallback_icon(req)
                            if not row_icon.isNull():
                                item.setIcon(row_icon)
                        self.apps_table.setItem(row, col, item)
            finally:
                self.apps_table.setSortingEnabled(was_sorting)
        self.fit_columns()
        self._schedule_visible_app_icons()
        self._update_controls()

    # ------------------------------------------------------------------
    # Mutations (routed through parent dialog busy & gate lifecycle)
    # ------------------------------------------------------------------
    def _start_mutation(
        self,
        operation: str,
        status_text: str,
        action_fn: Callable[[], str],
        *,
        cancel: Callable[[], None] | None = None,
        with_progress: bool = False,
        refresh_remotes_after: bool = True,
        cancellable: CancellableRunner | None = None,
        worker_hook: Callable[[FlatpakRemoteActionWorker], None] | None = None,
        start_error_template: str | None = None,
    ) -> None:
        if self._closing or self._busy or self._on_begin_action is None:
            return
        serial = self._on_begin_action(operation, status_text, cancel)
        if not isinstance(serial, int):
            return
        self._pending_mutations[serial] = (operation, refresh_remotes_after)
        worker = FlatpakRemoteActionWorker(
            serial, operation, action=action_fn, cancellable=cancellable
        )
        if worker_hook is not None:
            worker_hook(worker)
        if with_progress and self._on_action_progress is not None:
            connect_scoped_signal(
                self._worker_scope,
                worker.signals.progress,
                self._on_action_progress,
                worker=worker,
            )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.succeeded,
            self._on_mutation_succeeded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_mutation_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            if start_error_template is not None:
                detail = start_error_template.format(
                    error_type=type(error).__name__,
                    error=error,
                )
            else:
                detail = tr(
                    "Could not start Flatpak {operation}: {error_type}: {error}"
                ).format(
                    operation=operation,
                    error_type=type(error).__name__,
                    error=error,
                )
            self._on_mutation_failed(serial, detail)

    @pyqtSlot(int, str)
    def _on_mutation_succeeded(self, res_serial: int, msg: str) -> None:
        meta = self._pending_mutations.pop(res_serial, None)
        if self._closing or meta is None:
            return
        op, refresh = meta
        accepted = True
        if self._on_action_done is not None:
            accepted = bool(self._on_action_done(res_serial, op, msg))
        if accepted and refresh and not self._closing:
            self.refresh_remotes()

    @pyqtSlot(int, str)
    def _on_mutation_failed(self, res_serial: int, detail: str) -> None:
        meta = self._pending_mutations.pop(res_serial, None)
        if self._closing or meta is None:
            return
        op, refresh = meta
        accepted = True
        if self._on_action_failed is not None:
            accepted = bool(self._on_action_failed(res_serial, op, detail))
        if accepted and refresh and not self._closing:
            self.refresh_remotes()

    def _on_add_remote_clicked(self) -> None:
        if self._closing or self._busy:
            return
        dlg = _AddRemoteDialog(self)
        try:
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            name, url, scope = dlg.values()
        finally:
            dlg.deleteLater()
        if not is_qobject_alive(self) or self._closing or self._busy:
            return
        if scope not in {"user", "system"}:
            scope = "user"
        gate = self._gate()
        self._start_mutation(
            "remote",
            tr("Adding Flatpak remote {name}…").format(name=name),
            lambda: run_flatpak_add_remote(name, url, scope=scope, gate=gate),
        )

    def _on_toggle_remote_clicked(self) -> None:
        if self._closing or self._busy:
            return
        remote = self.selected_remote()
        if remote is None:
            return
        new_enabled = not remote.enabled
        gate = self._gate()
        status = (
            tr("Enabling remote {name}…").format(name=remote.name)
            if new_enabled
            else tr("Disabling remote {name}…").format(name=remote.name)
        )
        self._start_mutation(
            "remote",
            status,
            lambda: run_flatpak_toggle_remote(
                remote.name,
                enabled=new_enabled,
                scope=remote.installation,
                gate=gate,
            ),
        )

    def _on_remove_remote_clicked(self) -> None:
        if self._closing or self._busy:
            return
        remote = self.selected_remote()
        if remote is None:
            return
        reply = QMessageBox.question(
            self,
            tr("Remove Flatpak Remote"),
            tr(
                "Remove remote {name} ({scope})? Installed apps from this remote will lose future updates from it."
            ).format(
                name=remote.name,
                scope=remote.installation,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if not is_qobject_alive(self) or self._closing or self._busy:
            return
        if not any(
            item.name == remote.name and item.installation == remote.installation
            for item in self._remotes
        ):
            return
        gate = self._gate()
        self._start_mutation(
            "remote",
            tr("Removing remote {name}…").format(name=remote.name),
            lambda: run_flatpak_delete_remote(
                remote.name, scope=remote.installation, gate=gate
            ),
        )

    def _on_install_app_clicked(self) -> None:
        if self._closing or self._busy:
            return
        app = self.selected_remote_app()
        if app is None or not app.origin:
            return
        scope = str(self.install_scope_combo.currentData() or "user")
        if scope not in {"user", "system"}:
            scope = "user"
        gate = self._gate()
        runner = CancellableRunner()
        worker_ref_holder: list[weakref.ref[FlatpakRemoteActionWorker]] = []

        def _attach_worker(worker: FlatpakRemoteActionWorker) -> None:
            worker_ref_holder.append(weakref.ref(worker))

        def _install() -> str:
            def _progress(snapshot: FlatpakProgress) -> None:
                if worker_ref_holder:
                    active_worker = worker_ref_holder[0]()
                    if active_worker is not None:
                        active_worker.report_progress(snapshot)

            return run_flatpak_install_app(
                app.origin,
                app.ref or app.application_id,
                app_display_name=app.name,
                scope=scope,
                gate=gate,
                cancellable=runner,
                on_progress=_progress,
            )

        self._start_mutation(
            "install",
            tr("Installing {name}…").format(name=app.name),
            _install,
            cancel=runner.cancel,
            with_progress=True,
            refresh_remotes_after=False,
            cancellable=runner,
            worker_hook=_attach_worker,
            start_error_template=tr(
                "Could not start Flatpak install: {error_type}: {error}"
            ),
        )


__all__ = (
    "APP_COLUMN_HEADERS",
    "REMOTE_COLUMN_HEADERS",
    "FlatpakRemotesWidget",
)
