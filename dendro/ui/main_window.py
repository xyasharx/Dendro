# dendro/ui/main_window.py
"""Main application window controller for Dendro.

Package-changing operations are resolved and executed through Fedora's DNF5
system daemon.  The UI owns no root command line, retains the daemon's resolved
plan until confirmation, and exposes cancellation only where the daemon says it
is safe.  Read-only RPM-host queries remain isolated from Flatpak host access.
"""

from __future__ import annotations

import logging
import os
import sys
import weakref
from collections.abc import Callable
from typing import Any, cast

from PyQt6.QtCore import (
    QByteArray,
    QEvent,
    QPoint,
    Qt,
    QThreadPool,
    QTimer,
)
from PyQt6.QtGui import (
    QAction,
    QCloseEvent,
    QDragEnterEvent,
    QDropEvent,
    QGuiApplication,
    QKeySequence,
    QResizeEvent,
    QShortcut,
    QShowEvent,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStatusBar,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from dendro.core.backend import (
    AvailableUpdateInfo,
    CompsGroupPackageMetadataWorker,
    CompsGroupsQueryWorker,
    ConfigDriftScanWorker,
    DependencyTreeWorker,
    DnfHistoryInfoWorker,
    DnfHistoryWorker,
    FedoraReleaseDiscoveryResult,
    FedoraReleasesQueryWorker,
    FileOwnerLookupWorker,
    InstalledKernelsQueryWorker,
    LocalRpmInspectionWorker,
    OfflineStatusQueryWorker,
    OrphanQueryWorker,
    PackageCapabilitiesWorker,
    PackageChangelogWorker,
    PackageFilesWorker,
    PackageInfo,
    PackageQueryWorker,
    PackageScriptletsWorker,
    PackageVerifyWorker,
    PackageVersionsQueryWorker,
    RecentChangesWorker,
    RemotePackageSearchWorker,
    ReverseDependencyWorker,
    SecurityAdvisoryWorker,
    SQLiteCapabilityCache,
    SystemRebootWorker,
    SystemUpdatesCheckWorker,
    UserInstalledQueryWorker,
    VersionlockQueryWorker,
    detect_current_fedora_release,
    get_system_protected_packages,
    is_running_in_flatpak,
)
from dendro.core.dnf5daemon import (
    Dnf5DaemonClient,
    OfflineTransactionStatus,
    RepositoryListWorker,
)
from dendro.core.host_environment import (
    HostEnvironment,
    detect_host_environment,
)
from dendro.core.i18n import (
    active_locale,
    resolve_locale,
    reverse_translate,
    tr,
)
from dendro.core.mark_runner import MarkRunner
from dendro.core.models import (
    COLUMN_HEADERS,
    STATUS_EXTRA_LABELS,
    STATUS_LABELS,
    DependencyTreeModel,
    PackageFilterProxyModel,
    _read_bool_setting,
)
from dendro.core.network_updates import MeteredNetworkMonitor
from dendro.core.operation_gate import HostOperationGate
from dendro.core.repository_addition import RepositoryAdditionRunner
from dendro.core.repository_deletion import RepositoryDeletionRunner
from dendro.core.restart_awareness import (
    PlanChangeSnapshot,
    RestartImpactReport,
    RestartImpactWorker,
)
from dendro.core.rpmostree_status import RpmOstreeHostStatus, RpmOstreeStatusWorker
from dendro.core.settings import CLOSE_TO_TRAY_PREFERENCE
from dendro.core.system_reboot import RebootCapability
from dendro.core.transaction_controller import DnfTransactionController
from dendro.core.versionlock import VersionlockSnapshot
from dendro.core.versionlock_runner import VersionlockRunner
from dendro.core.worker_lifecycle import (
    WeakBoundSlot,
    WorkerScope,
    connect_scoped_signal,
    is_qobject_alive,
)
from dendro.ui.advisory_dialog import SecurityAdvisoryDialog
from dendro.ui.config_drift_dialog import ConfigDriftDialog
from dendro.ui.delegates import DendroTreeView, PackageTreeItemDelegate
from dendro.ui.downgrade_dialog import DowngradePackageDialog, InstallVersionDialog
from dendro.ui.flatpak_dialog import FlatpakInventoryDialog, start_flatpak_refresh
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.groups_dialog import CompsGroupsDialog
from dendro.ui.header import HeaderBar
from dendro.ui.host_dialogs import HostModeBanner, LocalRpmInstallDialog, _field_name
from dendro.ui.i18n import (
    cancel_pending_sweep as cancel_pending_locale_sweep,
)
from dendro.ui.i18n import (
    install as install_locale,
)
from dendro.ui.icons import resolve_application_icon
from dendro.ui.inspector_panel import PackageInspectorPanel
from dendro.ui.kernel_cleanup_dialog import KernelCleanupDialog
from dendro.ui.key_import_dialog import RepositoryKeyImportDialog
from dendro.ui.main_window_actions import MainWindowActionsMixin
from dendro.ui.main_window_inspector import MainWindowInspectorMixin
from dendro.ui.main_window_maintenance_dialogs import (
    _cancel_tracked_worker,
    _delete_dialog_later,
    _live_tracked_dialog,
)
from dendro.ui.main_window_queries import MainWindowQueriesMixin
from dendro.ui.main_window_transactions import MainWindowTransactionsMixin
from dendro.ui.manifest_export_dialog import SystemManifestDialog
from dendro.ui.offline_banner import OfflineUpdateBanner
from dendro.ui.package_icons import PackageIconProvider
from dendro.ui.repo_dialog import RepoManagerDialog
from dendro.ui.restart_banner import RestartImpactBanner
from dendro.ui.sidebar import CategorySidebar
from dendro.ui.styles import _debug_log, is_system_reduced_motion
from dendro.ui.system_upgrade_dialog import SystemReleaseUpgradeDialog
from dendro.ui.theme_coordinator import ThemeCoordinator
from dendro.ui.transaction_drawer import TransactionDrawer
from dendro.ui.transaction_plan_dialog import TransactionPlanReviewDialog
from dendro.ui.versionlock_dialog import VersionlockDialog
from dendro.ui.window_placement import (
    fit_size_to_available_geometry,
    fit_to_available_geometry,
)
from dendro.ui.window_presentation import (
    refresh_window_empty_state as _refresh_window_empty_state,
)
from dendro.ui.window_presentation import (
    window_host_environment as _window_host_environment,
)

LOGGER = logging.getLogger(__name__)


def _has_active_mutating_operation(window: Any) -> bool:
    """Return True while any daemon transaction or privileged runner is still active."""
    controller = getattr(window, "transaction_controller", None)
    if controller is not None and (
        getattr(controller, "is_busy", False)
        or getattr(controller, "has_ready_plan", False)
    ):
        return True
    return any(
        bool(getattr(getattr(window, attr, None), "is_running", False))
        for attr in (
            "repository_addition_runner",
            "repository_deletion_runner",
            "versionlock_runner",
            "mark_runner",
        )
    )


def _restore_wait_cursor_if_owned(window: Any) -> None:
    """Release an application-wide wait cursor owned by ``window`` before closing."""
    busy_ops = getattr(window, "_busy_operations", None)
    if isinstance(busy_ops, set):
        busy_ops.clear()
    if not getattr(window, "_owns_wait_cursor", False):
        return
    if (
        isinstance(QGuiApplication.instance(), QGuiApplication)
        and QGuiApplication.overrideCursor() is not None
    ):
        QGuiApplication.restoreOverrideCursor()
    window._owns_wait_cursor = False


class MainWindow(
    MainWindowQueriesMixin,
    MainWindowActionsMixin,
    MainWindowInspectorMixin,
    MainWindowTransactionsMixin,
    ThemeCoordinator,
    QMainWindow,
):
    """Primary desktop window coordinating inventory, inspector, and transactions."""

    def __init__(self, *, host_environment: HostEnvironment | None = None):
        super().__init__()
        self.host_environment: HostEnvironment = (
            host_environment
            if host_environment is not None
            else detect_host_environment()
        )
        # One id, written in one place: the constructor and a language switch
        # both come through ``_refresh_window_title``.
        self._refresh_window_title()

        from dendro.core.settings import get_app_settings

        self.settings = get_app_settings()
        self._close_to_tray_enabled: bool = _read_bool_setting(
            self.settings, CLOSE_TO_TRAY_PREFERENCE, False
        )
        self.init_theme_state(self.settings)

        saved_geom = self.settings.value("geometry")
        if not (
            isinstance(saved_geom, QByteArray)
            and not saved_geom.isEmpty()
            and self.restoreGeometry(saved_geom)
        ):
            fit_size_to_available_geometry(self, 1280, 800)

        self.thread_pool = QThreadPool()
        self.thread_pool.setMaxThreadCount(16)
        self._worker_scope = WorkerScope(self, thread_pool=self.thread_pool)
        self._is_closing = False

        # Background worker tracking
        self.current_query_worker: PackageQueryWorker | None = None
        self.current_orphan_worker: OrphanQueryWorker | None = None
        self.current_userinstalled_worker: UserInstalledQueryWorker | None = None
        self.current_updates_worker: SystemUpdatesCheckWorker | None = None
        self.current_offline_status_worker: OfflineStatusQueryWorker | None = None
        self.current_offline_boot_list_worker: Any = None
        self.current_offline_boot_log_worker: Any = None
        self._offline_diagnostics_dialog = None
        self.current_reboot_worker: SystemRebootWorker | None = None
        self.current_rpmostree_worker: RpmOstreeStatusWorker | None = None
        self._rpmostree_status: RpmOstreeHostStatus | None = None
        self.current_remote_search_worker: RemotePackageSearchWorker | None = None
        self.current_file_owner_worker: FileOwnerLookupWorker | None = None
        self._file_owner_request_serial = 0
        self.current_local_rpm_inspection_worker: LocalRpmInspectionWorker | None = None
        self._local_rpm_inspection_request_serial = 0
        self.current_package_versions_worker: PackageVersionsQueryWorker | None = None
        self._package_versions_request_serial = 0
        self.current_fedora_releases_worker: FedoraReleasesQueryWorker | None = None
        self._fedora_releases_request_serial = 0
        self.current_release_upgrade_readiness_worker = None
        self._release_upgrade_readiness_serial = 0
        self.current_groups_worker: CompsGroupsQueryWorker | None = None
        self._groups_request_serial = 0
        self.current_group_metadata_worker: CompsGroupPackageMetadataWorker | None = (
            None
        )
        self._group_metadata_request_serial = 0
        self._package_tree_generation = 0
        self._inspector_generation = 0
        self._inspector_request_serials: dict[str, int] = {}
        self._update_request_serial = 0
        self._offline_status_request_serial = 0
        self._offline_status: OfflineTransactionStatus | None = None
        self._reboot_capability: RebootCapability = RebootCapability.UNAVAILABLE
        self._prompt_reboot_after_offline_refresh = False
        self.current_repository_worker: RepositoryListWorker | None = None
        self._repository_refresh_after_current_worker = False
        self.current_history_worker: DnfHistoryWorker | None = None
        self.current_history_info_worker: DnfHistoryInfoWorker | None = None
        self.current_recent_changes_worker: RecentChangesWorker | None = None
        self.current_advisories_worker: SecurityAdvisoryWorker | None = None
        self._advisories_request_serial = 0
        self.current_kernels_worker: InstalledKernelsQueryWorker | None = None
        self._active_kernel_dialog: KernelCleanupDialog | None = None
        self.current_versionlock_worker: VersionlockQueryWorker | None = None
        self._versionlock_snapshot: VersionlockSnapshot = VersionlockSnapshot()
        self._active_versionlock_dialog: VersionlockDialog | None = None
        self._install_reasons_cache: dict[str, str] = {}
        self.current_config_drift_worker: ConfigDriftScanWorker | None = None
        self._active_config_drift_dialog: ConfigDriftDialog | None = None
        self._busy_operations: set[str] = set()
        self._owns_wait_cursor = False
        self._tray_menu: QMenu | None = None
        self._tray_action_open: QAction | None = None
        self._tray_action_upgrade: QAction | None = None
        self._tray_action_system_upgrade: QAction | None = None
        self._tray_action_flatpak: QAction | None = None
        self._tray_action_appimage: QAction | None = None
        self._tray_action_manifest: QAction | None = None
        self._tray_action_offline_diagnostics: QAction | None = None
        self._tray_action_quit: QAction | None = None
        self._active_repo_dialog: RepoManagerDialog | None = None
        self._repo_dialog_op_kind = ""
        self._repo_inline_error_handled = False
        self._close_after_transaction = False
        self._sidebar_auto_collapsed = False
        self._manual_sidebar_override = False
        self._pre_collapse_splitter_state: QByteArray | None = None
        self._pending_transaction_kind = ""
        self._last_transaction_upgrades: list[str] = []
        self._last_transaction_removals: list[PackageInfo] = []
        self._last_transaction_plan_items: tuple[PlanChangeSnapshot, ...] = ()
        self._restart_impact_report: RestartImpactReport | None = None
        self.current_restart_impact_worker: RestartImpactWorker | None = None
        self._restart_impact_request_serial = 0
        self._deferred_scheduled_update_check = False
        self._startup_rpm_timer: QTimer | None = None
        self._was_maximized_before_fullscreen = False
        self._geometry_fitted = False
        self._background_update_timer = QTimer(self)
        self._background_update_timer.setSingleShot(False)
        self._background_update_timer.timeout.connect(
            self._on_scheduled_update_timer_tick
        )
        self._fit_screen_timer = QTimer(self)
        self._fit_screen_timer.setSingleShot(True)
        self._fit_screen_timer.setInterval(0)
        self._fit_screen_timer.timeout.connect(
            WeakBoundSlot(self, lambda owner: owner._fit_to_screen(), pass_owner=True)
        )
        self._close_defer_timer = QTimer(self)
        self._close_defer_timer.setSingleShot(True)
        self._close_defer_timer.setInterval(0)
        self._close_defer_timer.timeout.connect(
            WeakBoundSlot(self, lambda owner: owner.close(), pass_owner=True)
        )
        self._network_monitor: MeteredNetworkMonitor | None = None

        # Result caches to prevent asynchronous race conditions
        self._catalog_loaded = False
        self._catalog_error = ""
        self._last_scope_status_message = ""
        self._all_packages_cache: list[PackageInfo] = []
        self._user_installed_cache: set[str] = set()
        self._orphan_cache: set[str] = set()
        self._pending_updates_map: dict[str, AvailableUpdateInfo] = {}

        self._init_ui()
        apply_labelled_fonts(self)
        self._setup_shortcuts()
        self._connect_signals()
        self._init_theming()
        self._init_system_tray()
        self._configure_network_monitor()
        self._sync_background_update_timer()
        self._load_packages()

    def _init_ui(self) -> None:
        root_widget = QWidget()
        self.setCentralWidget(root_widget)
        root_layout = QVBoxLayout(root_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.header = HeaderBar()
        self.header.configure_host_environment(self.host_environment)
        root_layout.addWidget(self.header)

        self.host_mode_banner = HostModeBanner()
        self.host_mode_banner.configure(self.host_environment)
        self.host_mode_banner.flatpak_requested.connect(self._open_flatpak_dialog)
        self.host_mode_banner.appimage_requested.connect(self._open_appimage_dialog)
        root_layout.addWidget(self.host_mode_banner)

        self.offline_banner = OfflineUpdateBanner()
        root_layout.addWidget(self.offline_banner)

        self.restart_banner = RestartImpactBanner()
        root_layout.addWidget(self.restart_banner)

        self.main_splitter = QSplitter(Qt.Orientation.Horizontal)
        root_layout.addWidget(self.main_splitter, stretch=1)

        self.sidebar = CategorySidebar()
        self.sidebar.configure_host_environment(self.host_environment)
        self.main_splitter.addWidget(self.sidebar)

        self.workspace_splitter = QSplitter(Qt.Orientation.Vertical)

        self.tree_view = DendroTreeView()
        self.tree_view.setObjectName("PackageTreeView")
        self.tree_view.setUniformRowHeights(True)
        self.tree_view.setRootIsDecorated(True)
        self.tree_view.setIndentation(22)
        self.tree_view.setAnimated(not is_system_reduced_motion(allow_blocking=False))
        self.tree_view.setExpandsOnDoubleClick(True)
        self.tree_view.setItemsExpandable(True)
        self.tree_view.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection
        )

        self.tree_model = DependencyTreeModel(self)
        self.proxy_model = PackageFilterProxyModel(self)
        self.proxy_model.setSourceModel(self.tree_model)
        self.tree_view.setModel(self.proxy_model)

        self.icon_provider = PackageIconProvider(self)
        connect_scoped_signal(
            self._worker_scope,
            self.icon_provider.icons_ready,
            self._on_package_icons_ready,
            worker=None,
        )

        self.tree_delegate = PackageTreeItemDelegate(
            self.tree_view, icon_provider=self.icon_provider
        )
        self.tree_view.setItemDelegate(self.tree_delegate)

        self._configure_tree_columns()
        self.tree_view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

        self.workspace_splitter.addWidget(self.tree_view)

        self.transaction_drawer = TransactionDrawer()
        self.transaction_drawer.hide()
        self.workspace_splitter.addWidget(self.transaction_drawer)

        self.main_splitter.addWidget(self.workspace_splitter)

        self.inspector_panel = PackageInspectorPanel()
        self.inspector_panel.set_icon_provider(self.icon_provider)
        self.inspector_panel.set_host_environment(self.host_environment)
        self.inspector_panel.set_dock_compact_floor(True)
        self.inspector_panel.setAccessibleName(tr("Package details dock"))
        metadata_expanded = _read_bool_setting(
            self.settings, "inspector/metadata_expanded", True
        )
        self.inspector_panel.set_metadata_expanded(metadata_expanded)
        self.main_splitter.addWidget(self.inspector_panel)
        self.main_splitter.setCollapsible(1, False)
        self.workspace_splitter.setCollapsible(0, False)

        inspector_default = max(340, self._inspector_dock_preferred_width())

        def balanced_sizes() -> list[int]:
            sidebar_w = 220
            tree_w = max(360, 1260 - sidebar_w - inspector_default)
            return [sidebar_w, tree_w, inspector_default]

        saved_main_splitter = self.settings.value("main_splitter_state")
        if (
            isinstance(saved_main_splitter, QByteArray)
            and not saved_main_splitter.isEmpty()
            and self.main_splitter.restoreState(saved_main_splitter)
        ):
            sizes = self.main_splitter.sizes()
            if len(sizes) == 3 and sizes[1] < 240 and sum(sizes) >= 600:
                self.main_splitter.setSizes(balanced_sizes())
        else:
            self.main_splitter.setSizes(balanced_sizes())

        saved_workspace_splitter = self.settings.value("workspace_splitter_state")
        if (
            isinstance(saved_workspace_splitter, QByteArray)
            and not saved_workspace_splitter.isEmpty()
            and self.workspace_splitter.restoreState(saved_workspace_splitter)
        ):
            ws_sizes = self.workspace_splitter.sizes()
            if len(ws_sizes) == 2 and ws_sizes[0] < 160:
                self.workspace_splitter.setSizes([680, 0])
        else:
            self.workspace_splitter.setSizes([680, 0])

        self_ref = weakref.ref(self)

        def _detect_host_env() -> HostEnvironment:
            owner = self_ref()
            if owner is None or not is_qobject_alive(owner):
                return _window_host_environment(None)
            return _window_host_environment(owner)

        def _prompt_repo_key(prompt: Any) -> bool:
            owner = self_ref()
            if owner is None or not is_qobject_alive(owner):
                return False
            return bool(owner._ask_about_repository_key(prompt))

        self.dnf_client = Dnf5DaemonClient(
            environment_detector=_detect_host_env,
            key_import_prompt=_prompt_repo_key,
        )
        self.host_operation_gate = HostOperationGate()
        self.transaction_controller = DnfTransactionController(
            self.dnf_client,
            get_system_protected_packages,
            thread_pool=self.thread_pool,
            host_operation_gate=self.host_operation_gate,
            parent=self,
        )
        self.transaction_controller.log_received.connect(
            self._on_transaction_log_received
        )
        self.transaction_controller.progress_changed.connect(
            self.transaction_drawer.set_progress
        )
        self.transaction_controller.plan_ready.connect(self._on_dnf_plan_ready)
        self.transaction_controller.plan_discarded.connect(self._on_dnf_plan_discarded)
        self.transaction_controller.transaction_finished.connect(
            self._on_transaction_finished
        )
        self.transaction_controller.maintenance_finished.connect(
            self._on_maintenance_finished
        )
        self.transaction_controller.operation_failed.connect(
            self._on_dnf_operation_failed
        )
        self.transaction_controller.resolution_failed.connect(
            self._on_dnf_resolution_failed
        )

        self.repository_deletion_runner = RepositoryDeletionRunner(
            environment_detector=_detect_host_env,
            host_operation_gate=self.host_operation_gate,
            parent=self,
        )
        self.repository_deletion_runner.log_received.connect(
            self._on_repo_runner_log_received
        )
        self.repository_deletion_runner.finished.connect(
            self._on_repository_deletion_finished
        )
        self.repository_addition_runner = RepositoryAdditionRunner(
            environment_detector=_detect_host_env,
            host_operation_gate=self.host_operation_gate,
            thread_pool=self.thread_pool,
            parent=self,
        )
        self.repository_addition_runner.log_received.connect(
            self._on_repo_runner_log_received
        )
        self.repository_addition_runner.finished.connect(
            self._on_repository_addition_finished
        )
        self.versionlock_runner = VersionlockRunner(
            environment_detector=_detect_host_env,
            host_operation_gate=self.host_operation_gate,
            parent=self,
        )
        self.versionlock_runner.finished.connect(self._on_versionlock_runner_finished)
        self.mark_runner = MarkRunner(
            environment_detector=_detect_host_env,
            host_operation_gate=self.host_operation_gate,
            parent=self,
        )
        self.mark_runner.finished.connect(self._on_mark_runner_finished)

        self.batch_bar = QFrame()
        self.batch_bar.setObjectName("BatchSelectionBar")
        batch_layout = QHBoxLayout(self.batch_bar)
        batch_layout.setContentsMargins(14, 6, 14, 6)
        batch_layout.setSpacing(8)
        self.batch_summary_label = QLabel()
        self.batch_summary_label.setObjectName("BatchSelectionLabel")
        self.batch_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        batch_layout.addWidget(self.batch_summary_label, stretch=1)

        self.batch_install_btn = QPushButton(tr("Queue Install"))
        self.batch_install_btn.setObjectName("ApplyButton")
        self.batch_install_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_install_btn.clicked.connect(self._on_batch_install_clicked)
        batch_layout.addWidget(self.batch_install_btn)

        self.batch_upgrade_btn = QPushButton(tr("Queue Upgrade"))
        self.batch_upgrade_btn.setObjectName("UpdatesIndicatorBtn")
        self.batch_upgrade_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_upgrade_btn.clicked.connect(self._on_batch_upgrade_clicked)
        batch_layout.addWidget(self.batch_upgrade_btn)

        self.batch_remove_btn = QPushButton(tr("Queue Remove"))
        self.batch_remove_btn.setObjectName("HeaderDangerBtn")
        self.batch_remove_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_remove_btn.clicked.connect(self._on_batch_remove_clicked)
        batch_layout.addWidget(self.batch_remove_btn)

        self.batch_unqueue_btn = QPushButton(tr("Clear Queue"))
        self.batch_unqueue_btn.setObjectName("HeaderToolBtn")
        self.batch_unqueue_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_unqueue_btn.clicked.connect(self._batch_clear_queued)
        batch_layout.addWidget(self.batch_unqueue_btn)

        self.batch_clear_selection_btn = QPushButton(tr("Clear Selection"))
        self.batch_clear_selection_btn.setObjectName("HeaderToolBtn")
        self.batch_clear_selection_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.batch_clear_selection_btn.clicked.connect(self.tree_view.clearSelection)
        batch_layout.addWidget(self.batch_clear_selection_btn)

        self.batch_bar.hide()
        root_layout.addWidget(self.batch_bar)

        self.setAcceptDrops(True)

        self.status_bar = QStatusBar()
        self.status_bar.setAccessibleName(tr("Status bar"))
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage(tr("Ready."))

        self.setTabOrder(
            self.header.apply_btn, self.host_mode_banner.flatpak_action_btn
        )
        self.setTabOrder(
            self.host_mode_banner.flatpak_action_btn,
            self.offline_banner.poweroff_after_checkbox,
        )
        self.setTabOrder(
            self.offline_banner.poweroff_after_checkbox,
            self.offline_banner.schedule_btn,
        )
        self.setTabOrder(
            self.offline_banner.schedule_btn,
            self.offline_banner.reboot_btn,
        )
        self.setTabOrder(
            self.offline_banner.reboot_btn,
            self.offline_banner.cancel_btn,
        )
        self.setTabOrder(
            self.offline_banner.cancel_btn,
            self.offline_banner.clean_btn,
        )
        self.setTabOrder(
            self.offline_banner.clean_btn,
            self.offline_banner.details_btn,
        )
        self.setTabOrder(self.offline_banner.details_btn, self.sidebar)
        self.setTabOrder(self.sidebar, self.tree_view)
        self.setTabOrder(self.tree_view, self.inspector_panel.tabs)
        self.setTabOrder(self.inspector_panel.tabs, self.transaction_drawer.cancel_btn)

        self.proxy_model.set_category_filter("user_apps")
        _refresh_window_empty_state(self)

    def _on_package_icons_ready(self, _ready_keys: object) -> None:
        if not is_qobject_alive(self) or not hasattr(self, "tree_view"):
            return
        viewport = self.tree_view.viewport()
        if viewport is not None and is_qobject_alive(viewport):
            viewport.update()

    def _configure_tree_columns(self) -> None:
        header = self.tree_view.header()
        if header is None:
            return
        header.setMinimumSectionSize(64)
        header.setStretchLastSection(True)
        header.setSectionResizeMode(
            DependencyTreeModel.COL_NAME, QHeaderView.ResizeMode.Interactive
        )
        header.setSectionResizeMode(
            DependencyTreeModel.COL_STATUS, QHeaderView.ResizeMode.Interactive
        )
        header.setSectionResizeMode(
            DependencyTreeModel.COL_VERSION, QHeaderView.ResizeMode.Interactive
        )
        header.setSectionResizeMode(
            DependencyTreeModel.COL_SIZE, QHeaderView.ResizeMode.Interactive
        )
        header.setSectionResizeMode(
            DependencyTreeModel.COL_SUMMARY, QHeaderView.ResizeMode.Stretch
        )

        self.tree_view.setColumnWidth(DependencyTreeModel.COL_NAME, 256)
        self.tree_view.setColumnWidth(
            DependencyTreeModel.COL_STATUS, self._status_column_minimum_width()
        )
        self.tree_view.setColumnWidth(DependencyTreeModel.COL_VERSION, 140)
        self.tree_view.setColumnWidth(DependencyTreeModel.COL_SIZE, 85)

        saved_header_state = self.settings.value("tree_header_state")
        if (
            isinstance(saved_header_state, QByteArray)
            and not saved_header_state.isEmpty()
        ):
            header.restoreState(saved_header_state)

        self._ensure_status_column_min_width()

        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._on_header_context_menu)

        header.setSectionsClickable(True)
        header.setSortIndicatorShown(True)
        self.tree_view.setSortingEnabled(True)
        self.tree_view.sortByColumn(
            DependencyTreeModel.COL_NAME, Qt.SortOrder.AscendingOrder
        )

    def _status_column_minimum_width(self) -> int:
        """Width the status column needs for its widest un-elided state pill."""
        delegate = self.tree_delegate
        labels = (*STATUS_LABELS.values(), *STATUS_EXTRA_LABELS)
        return (
            max(
                delegate.fm_badge.horizontalAdvance(tr(label).upper())
                for label in labels
            )
            + 26
        )

    def _ensure_status_column_min_width(self) -> None:
        """Keep the visible status column wide enough for its widest localized badge."""
        if not hasattr(self, "tree_view") or not hasattr(self, "tree_delegate"):
            return
        header = self.tree_view.header()
        if header is None or header.isSectionHidden(DependencyTreeModel.COL_STATUS):
            return
        minimum_width = self._status_column_minimum_width()
        if self.tree_view.columnWidth(DependencyTreeModel.COL_STATUS) < minimum_width:
            self.tree_view.setColumnWidth(DependencyTreeModel.COL_STATUS, minimum_width)

    def _on_header_context_menu(self, pos: QPoint | None) -> None:
        """Header context menu to selectively toggle column visibility on demand."""
        if pos is None:
            return
        header = self.tree_view.header()
        if header is None:
            return
        menu = QMenu(self)
        for col_idx, col_name in enumerate(COLUMN_HEADERS):
            act = QAction(tr(col_name), menu)
            act.setCheckable(True)
            act.setChecked(not header.isSectionHidden(col_idx))
            if col_idx == 0:
                act.setEnabled(False)
            act.toggled.connect(
                WeakBoundSlot(
                    header,
                    lambda hdr, idx, checked: hdr.setSectionHidden(idx, not checked),
                    col_idx,
                    pass_owner=True,
                )
            )
            menu.addAction(act)

        try:
            menu.exec(header.mapToGlobal(pos))
        finally:
            _delete_dialog_later(menu)

    def _bind_shortcut(self, key: str, callback: Callable[..., Any]) -> QShortcut:
        shortcut = QShortcut(QKeySequence(key), self)
        shortcut.activated.connect(callback)
        return shortcut

    def _setup_shortcuts(self) -> None:
        self._bind_shortcut("Ctrl+F", self.header.search_input.setFocus)
        self._bind_shortcut("Ctrl+B", self._toggle_sidebar)
        self._bind_shortcut("Ctrl+R", self._load_packages)
        self._bind_shortcut("Ctrl+H", self._open_history_dialog)
        self._bind_shortcut("Ctrl+G", self._open_groups_dialog)
        self._bind_shortcut("Ctrl+Shift+U", self._open_system_release_upgrade_dialog)
        self._bind_shortcut("Ctrl+O", self._open_local_rpm_dialog)
        self._bind_shortcut("Ctrl+E", self._open_manifest_export_dialog)
        self._bind_shortcut("Ctrl+Shift+L", self._open_versionlock_dialog)
        self._bind_shortcut("Ctrl+Shift+D", self._open_config_drift_dialog)
        self._bind_shortcut("Ctrl+I", self._toggle_inspector_panel)
        space_shortcut = QShortcut(QKeySequence("Space"), self.tree_view)
        space_shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        space_shortcut.activated.connect(self._toggle_queue_selected_row)
        self._bind_shortcut("F11", self._toggle_fullscreen)
        self._bind_shortcut("Ctrl+,", self._open_settings_dialog)

    def _toggle_fullscreen(self) -> None:
        """Toggle fullscreen display while preserving previous maximized state."""
        if self.isFullScreen():
            if getattr(self, "_was_maximized_before_fullscreen", False):
                self.showMaximized()
            else:
                self.showNormal()
        else:
            self._was_maximized_before_fullscreen = self.isMaximized()
            self.showFullScreen()

    def _connect_signals(self) -> None:
        # 1. Header Bar
        self.header.search_changed.connect(self._on_search_query_changed)
        self.header.search_scope_toggled.connect(self._on_search_scope_toggled)
        self.header.remote_search_requested.connect(self._on_remote_search_requested)
        self.header.reload_clicked.connect(self._load_packages)
        self.header.apply_clicked.connect(self._on_header_apply_clicked)
        self.header.toggle_inspector_clicked.connect(self._toggle_inspector_panel)
        self.header.toggle_sidebar_clicked.connect(self._toggle_sidebar)
        self.header.clear_filter_clicked.connect(self._reset_to_all_packages)
        self.header.history_clicked.connect(self._open_history_dialog)
        self.header.advisories_clicked.connect(self._open_advisories_dialog)
        self.header.groups_clicked.connect(self._open_groups_dialog)
        self.header.flatpak_clicked.connect(self._open_flatpak_dialog)
        self.header.appimage_clicked.connect(self._open_appimage_dialog)
        self.header.open_rpm_clicked.connect(self._open_local_rpm_dialog)
        self.header.repos_clicked.connect(self._open_repo_dialog)
        self.header.kernels_clicked.connect(self._open_kernel_cleanup_dialog)
        self.header.settings_clicked.connect(self._open_settings_dialog)
        self.header.updates_clicked.connect(self._toggle_updates_view)
        self.header.upgrade_system_clicked.connect(self._on_system_upgrade_requested)
        self.header.system_upgrade_requested.connect(
            self._open_system_release_upgrade_dialog
        )
        self.header.queue_security_updates_clicked.connect(
            self._on_queue_security_updates_only
        )
        self.header.clean_orphans_clicked.connect(self._on_clean_all_orphans_clicked)
        self.header.discard_btn.clicked.connect(self._on_discard_all_clicked)
        self.header.refresh_updates_clicked.connect(
            self._on_force_refresh_updates_clicked
        )

        # 2. Sidebar Navigation
        self.sidebar.category_selected.connect(self._on_sidebar_category_selected)

        # 3. Tree View & Models
        self.tree_model.fetch_dependencies_requested.connect(
            self._on_fetch_dependencies_requested
        )
        self.tree_model.queue_state_changed.connect(self._sync_queue_states)
        self.tree_view.customContextMenuRequested.connect(self._on_tree_context_menu)
        sel_model = self.tree_view.selectionModel()
        if sel_model is not None:
            sel_model.selectionChanged.connect(self._on_tree_selection_changed)
        self.tree_view.expanded.connect(self._on_tree_item_expanded)
        self.tree_view.doubleClicked.connect(self._on_tree_item_double_clicked)

        # 4. Package Inspector Panel
        self.inspector_panel.closed.connect(self._hide_inspector_panel)
        self.inspector_panel.package_action_requested.connect(
            self._on_inspector_queue_action
        )
        self.inspector_panel.install_version_requested.connect(
            self._on_inspector_install_version_requested
        )
        self.inspector_panel.reinstall_requested.connect(
            self._on_inspector_reinstall_requested
        )
        self.inspector_panel.history_requested.connect(self._open_history_dialog)
        self.inspector_panel.package_navigate_requested.connect(
            self._navigate_to_package
        )
        self.inspector_panel.capabilities_requested.connect(
            self._on_fetch_capabilities_requested
        )
        self.inspector_panel.filter_query_requested.connect(
            self._on_inspector_filter_query_requested
        )
        self.inspector_panel.file_inspection_requested.connect(
            self._on_inspect_files_requested
        )
        self.inspector_panel.file_verification_requested.connect(
            self._on_verify_package_files_requested
        )
        self.inspector_panel.changelog_requested.connect(
            self._on_fetch_changelog_requested
        )
        self.inspector_panel.scriptlets_requested.connect(
            self._on_fetch_scriptlets_requested
        )
        self.inspector_panel.reverse_deps_requested.connect(
            self._on_fetch_reverse_deps_requested
        )
        self.inspector_panel.versionlock_add_requested.connect(
            self._on_versionlock_add_package
        )
        self.inspector_panel.versionlock_exclude_requested.connect(
            self._on_versionlock_exclude_package
        )
        self.inspector_panel.versionlock_delete_requested.connect(
            self._on_versionlock_delete_package
        )
        self.inspector_panel.manage_versionlocks_requested.connect(
            self._open_versionlock_dialog
        )
        self.inspector_panel.install_reason_change_requested.connect(
            self._on_mark_package_reason_requested
        )
        self.inspector_panel.config_drift_requested.connect(
            self._open_config_drift_dialog
        )
        self.inspector_panel.text_copied.connect(self._show_clipboard_status)
        self.inspector_panel.metadata_expanded_changed.connect(
            self._on_inspector_metadata_expanded_changed
        )

        # 5. Transaction Drawer
        self.transaction_drawer.closed.connect(self._close_transaction_drawer)
        self.transaction_drawer.cancel_requested.connect(self._on_drawer_cancel)
        self.transaction_drawer.commit_requested.connect(self._on_drawer_commit)

        # 6. Offline Update Lifecycle Banner
        self.offline_banner.schedule_requested.connect(
            self._on_offline_schedule_requested
        )
        self.offline_banner.cancel_requested.connect(self._on_offline_cancel_requested)
        self.offline_banner.clean_requested.connect(self._on_offline_clean_requested)
        self.offline_banner.finish_action_requested.connect(
            self._on_offline_finish_action_requested
        )
        self.offline_banner.reboot_requested.connect(self._on_offline_reboot_requested)
        self.offline_banner.details_requested.connect(
            self._open_offline_diagnostics_dialog
        )

        # 7. Post-Update Restart & Service Impact Banner
        self.restart_banner.reboot_requested.connect(
            self._on_post_update_reboot_requested
        )
        self.restart_banner.command_copied.connect(self._on_restart_command_copied)
        self.restart_banner.dismissed.connect(self._on_restart_banner_dismissed)

    def _on_inspector_metadata_expanded_changed(self, expanded: bool) -> None:
        self.settings.setValue("inspector/metadata_expanded", bool(expanded))

    def _on_close_to_tray_toggled(self, enabled: bool) -> None:
        """Apply the close-to-tray preference to future window-close events."""
        self._close_to_tray_enabled = bool(enabled)

    # -------------------------------------------------------------------------
    # System Tray Integration & Locale / Drop Handlers
    # -------------------------------------------------------------------------
    def _init_system_tray(self) -> None:
        """Initialize the system tray icon and its on-demand menu actions."""
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        existing_tray = getattr(self, "tray_icon", None)
        if existing_tray is not None and is_qobject_alive(existing_tray):
            return

        self.tray_icon = QSystemTrayIcon(self)

        app_icon = QApplication.windowIcon()
        if app_icon.isNull() or not app_icon.availableSizes():
            app_icon = resolve_application_icon()

        self.tray_icon.setIcon(app_icon)
        self.tray_icon.setToolTip(tr("Dendro Package Manager"))

        # QSystemTrayIcon.setContextMenu() does not take ownership of the menu
        # (Qt 6 docs), so parent it to MainWindow and retain a reference.
        tray_menu = QMenu(self)
        self._tray_menu = tray_menu
        self._tray_action_open = tray_menu.addAction(tr("Open Dendro"))
        if self._tray_action_open is not None:
            self._tray_action_open.triggered.connect(self._restore_from_tray)

        if self.host_environment.supports_dnf5_daemon_queries:
            self._tray_action_upgrade = tray_menu.addAction(tr("Check for Updates"))
            if self._tray_action_upgrade is not None:
                self._tray_action_upgrade.triggered.connect(
                    self._trigger_background_update_check
                )
        if self.host_environment.supports_dnf5_daemon_mutations:
            self._tray_action_system_upgrade = tray_menu.addAction(
                tr("System Release Upgrade…")
            )
            if self._tray_action_system_upgrade is not None:
                self._tray_action_system_upgrade.triggered.connect(
                    self._open_system_release_upgrade_dialog
                )
        elif (
            self.host_environment.is_immutable_host
            and self.host_environment.supports_flatpak_management
        ):
            self._tray_action_flatpak = tray_menu.addAction(tr("Manage Flatpaks"))
            if self._tray_action_flatpak is not None:
                self._tray_action_flatpak.triggered.connect(self._open_flatpak_dialog)
        if (
            self.host_environment.is_immutable_host
            and self.host_environment.supports_appimage_management
        ):
            self._tray_action_appimage = tray_menu.addAction(tr("Manage AppImages"))
            if self._tray_action_appimage is not None:
                self._tray_action_appimage.triggered.connect(self._open_appimage_dialog)

        self._tray_action_manifest = tray_menu.addAction(tr("System Manifest…"))
        if self._tray_action_manifest is not None:
            self._tray_action_manifest.triggered.connect(
                self._open_manifest_export_dialog
            )
        if self.host_environment.supports_dnf5_daemon_queries:
            self._tray_action_offline_diagnostics = tray_menu.addAction(
                tr("Offline Update Diagnostics…")
            )
            if self._tray_action_offline_diagnostics is not None:
                self._tray_action_offline_diagnostics.triggered.connect(
                    self._open_offline_diagnostics_dialog
                )

        tray_menu.addSeparator()
        self._tray_action_quit = tray_menu.addAction(tr("Quit"))
        app_inst: Any = QApplication.instance()
        if self._tray_action_quit is not None and app_inst is not None:
            self._tray_action_quit.triggered.connect(app_inst.quit)

        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self.tray_icon.show()

    def _restore_from_tray(self) -> None:
        if self.isMaximized() and not self.isMinimized():
            self.showMaximized()
        elif self.isFullScreen() and not self.isMinimized():
            self.showFullScreen()
        else:
            self.showNormal()
        self.activateWindow()
        self.raise_()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self._restore_from_tray()

    def _apply_language_choice(self, preference: str) -> None:
        """Switch languages live and repaint the window in the new locale."""
        resolved = resolve_locale(preference, os.environ.get("LANG", ""))
        previous_locale = active_locale()
        status_message = self.status_bar.currentMessage()
        was_scope_status = bool(
            status_message and status_message == self._last_scope_status_message
        )
        source_status = (
            reverse_translate(status_message, previous_locale)
            if status_message and not was_scope_status
            else ""
        )
        install_locale(resolved.locale)
        self._refresh_window_title()
        if was_scope_status and self.proxy_model.search_query:
            self._update_search_scope_status_message(self.proxy_model.search_query)
        elif source_status:
            self.status_bar.showMessage(tr(source_status))

    def _refresh_window_title(self) -> None:
        """Write the window title for the current language."""
        self.setWindowTitle(tr("Fedora Package Tree & Dependency Inspector (Dendro)"))

    @staticmethod
    def _extract_dropped_rpm_paths(event: QDropEvent | QDragEnterEvent) -> list[str]:
        """Extract local existing ``.rpm`` file paths from a Qt drag/drop event."""
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return []
        paths: list[str] = []
        for url in mime.urls():
            if not url.isLocalFile():
                continue
            local_path = url.toLocalFile()
            if not local_path or "\x00" in local_path:
                continue
            if not local_path.lower().endswith(".rpm"):
                continue
            try:
                if os.path.isfile(local_path):
                    paths.append(local_path)
            except OSError:
                continue
        return paths

    def dragEnterEvent(self, a0: QDragEnterEvent | None) -> None:
        if a0 is None:
            return
        if self._extract_dropped_rpm_paths(a0):
            a0.acceptProposedAction()
            return
        super().dragEnterEvent(a0)

    def dropEvent(self, a0: QDropEvent | None) -> None:
        if a0 is None:
            return
        paths = self._extract_dropped_rpm_paths(a0)
        if not paths:
            super().dropEvent(a0)
            return
        a0.acceptProposedAction()
        self.open_local_rpm(paths[0])

    @staticmethod
    def _resolve_window_hook(name: str, default: Any) -> Any:
        module = sys.modules.get(__name__)
        if module is not None and hasattr(module, name):
            return getattr(module, name)
        return default

    # -------------------------------------------------------------------------
    # Responsive Geometry, Translation & Shutdown Lifecycle
    # -------------------------------------------------------------------------
    def _continue_close_if_requested(self) -> None:
        if (
            self._close_after_transaction
            and not getattr(self, "_is_closing", False)
            and not _has_active_mutating_operation(self)
        ):
            self._close_after_transaction = False
            timer = getattr(self, "_close_defer_timer", None)
            if isinstance(timer, QTimer) and is_qobject_alive(timer):
                timer.start()
            else:
                QTimer.singleShot(0, WeakBoundSlot(self, self.close))

    def _update_responsive_panes(self) -> None:
        """Auto-collapse the sidebar on narrow tiled widths when inspector is open."""
        if not self.isVisible():
            return
        inspector_visible = self.inspector_panel.isVisible()
        three_pane_floor = (
            self.sidebar.minimumWidth() + 140 + self._inspector_dock_preferred_width()
        )
        if self.width() >= three_pane_floor:
            self._manual_sidebar_override = False
            if self._sidebar_auto_collapsed:
                self._sidebar_auto_collapsed = False
                saved_state = self._pre_collapse_splitter_state
                self._pre_collapse_splitter_state = None
                self.sidebar.show()
                if saved_state is not None:
                    self.main_splitter.restoreState(saved_state)
                    self.inspector_panel.setVisible(inspector_visible)
            return

        if inspector_visible and not self._manual_sidebar_override:
            if self.sidebar.isVisible():
                self._pre_collapse_splitter_state = self.main_splitter.saveState()
                self._sidebar_auto_collapsed = True
                self.sidebar.hide()
        elif not inspector_visible and self._sidebar_auto_collapsed:
            self._sidebar_auto_collapsed = False
            saved_state = self._pre_collapse_splitter_state
            self._pre_collapse_splitter_state = None
            self.sidebar.show()
            if saved_state is not None:
                self.main_splitter.restoreState(saved_state)
                self.inspector_panel.setVisible(False)

    def resizeEvent(self, a0: QResizeEvent | None) -> None:
        if a0 is None:
            return
        super().resizeEvent(a0)
        self._update_responsive_panes()
        if os.environ.get("DENDRO_DEBUG"):
            state = self.windowState()
            state_label = getattr(state, "name", None) or str(state)
            _debug_log(
                f"Window resize: size={a0.size().width()}x{a0.size().height()} "
                f"min={self.minimumWidth()}x{self.minimumHeight()} "
                f"state={state_label}"
            )

    def retranslate(self) -> None:
        """Refresh window-owned text and status columns on live locale switches."""
        if getattr(self, "_is_closing", False):
            return
        self._refresh_window_title()
        if hasattr(self, "status_bar"):
            self.status_bar.setAccessibleName(tr("Status bar"))
        if hasattr(self, "inspector_panel"):
            self.inspector_panel.setAccessibleName(tr("Package details dock"))
        if hasattr(self, "tree_model"):
            self.tree_model.retranslate()
        self._ensure_status_column_min_width()
        tray_icon = getattr(self, "tray_icon", None)
        if tray_icon is not None and is_qobject_alive(tray_icon):
            tray_icon.setToolTip(tr("Dendro Package Manager"))
        for action, label in (
            (self._tray_action_open, tr("Open Dendro")),
            (self._tray_action_upgrade, tr("Check for Updates")),
            (self._tray_action_system_upgrade, tr("System Release Upgrade…")),
            (self._tray_action_flatpak, tr("Manage Flatpaks")),
            (self._tray_action_appimage, tr("Manage AppImages")),
            (self._tray_action_manifest, tr("System Manifest…")),
            (self._tray_action_offline_diagnostics, tr("Offline Update Diagnostics…")),
            (self._tray_action_quit, tr("Quit")),
        ):
            if action is not None and is_qobject_alive(action):
                action.setText(label)
        if (
            active_vl := _live_tracked_dialog(self, "_active_versionlock_dialog")
        ) is not None:
            active_vl.retranslate()
        if (
            active_cd := _live_tracked_dialog(self, "_active_config_drift_dialog")
        ) is not None:
            active_cd.retranslate()
        _refresh_window_empty_state(self)
        self._refresh_active_inspector_status()
        self._sync_batch_selection_bar()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self._ensure_status_column_min_width()
            self._update_responsive_panes()
            return
        if a0.type() == QEvent.Type.WindowStateChange and os.environ.get(
            "DENDRO_DEBUG"
        ):
            state_event = cast(Any, a0)
            old_state = state_event.oldState()
            new_state = self.windowState()
            old_label = getattr(old_state, "name", None) or str(old_state)
            new_label = getattr(new_state, "name", None) or str(new_state)
            _debug_log(
                f"Window state changed: {old_label} -> {new_label} "
                f"size={self.width()}x{self.height()}"
            )

    def showEvent(self, a0: QShowEvent | None) -> None:
        """Fit the window to this screen before the first paint."""
        if a0 is None:
            return
        super().showEvent(a0)
        self._update_responsive_panes()
        if getattr(self, "_geometry_fitted", False):
            return
        self._geometry_fitted = True
        timer = getattr(self, "_fit_screen_timer", None)
        if isinstance(timer, QTimer) and is_qobject_alive(timer):
            timer.start()
        else:
            QTimer.singleShot(0, WeakBoundSlot(self, self._fit_to_screen))

    def _fit_to_screen(self) -> None:
        """Apply :func:`fit_to_available_geometry` to this window."""
        fit_to_available_geometry(self)
        self._update_responsive_panes()
        if os.environ.get("DENDRO_DEBUG"):
            _debug_log(
                f"Window fitted: size={self.width()}x{self.height()} "
                f"min={self.minimumWidth()}x{self.minimumHeight()}"
            )

    def closeEvent(self, a0: QCloseEvent | None) -> None:
        if a0 is None:
            return
        if getattr(self, "_is_closing", False):
            a0.accept()
            return

        # Intercept only window-close requests. The tray menu's Quit action
        # calls QApplication.quit() directly, so it still exits the app.
        if getattr(self, "_close_to_tray_enabled", False) and not getattr(
            self, "_close_after_transaction", False
        ):
            tray_icon = getattr(self, "tray_icon", None)
            if tray_icon is not None and is_qobject_alive(tray_icon):
                tray_is_visible = getattr(tray_icon, "isVisible", None)
                if (
                    callable(tray_is_visible)
                    and tray_is_visible()
                    and QSystemTrayIcon.isSystemTrayAvailable()
                ):
                    a0.ignore()
                    self.hide()
                    return

        if _has_active_mutating_operation(self):
            if not getattr(self, "_close_after_transaction", False):
                reply = QMessageBox.question(
                    self,
                    tr("Operation Still Active"),
                    tr(
                        "A package or repository operation is still active. Dendro will request safe cancellation "
                        "and close only after a terminal result. Continue?"
                    ),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                )
                if not is_qobject_alive(self) or getattr(self, "_is_closing", False):
                    a0.accept()
                    return
                if reply != QMessageBox.StandardButton.Yes:
                    a0.ignore()
                    return
                if _has_active_mutating_operation(self):
                    self._close_after_transaction = True
                    self._on_drawer_cancel()
                    a0.ignore()
                    return
            else:
                a0.ignore()
                return

        self._is_closing = True
        self._inspector_generation += 1
        _restore_wait_cursor_if_owned(self)
        for timer_attr in (
            "_background_update_timer",
            "_fit_screen_timer",
            "_close_defer_timer",
            "_startup_rpm_timer",
        ):
            timer = getattr(self, timer_attr, None)
            if isinstance(timer, QTimer) and is_qobject_alive(timer):
                timer.stop()

        app_instance: Any = QApplication.instance()
        top_levels = (
            app_instance.topLevelWidgets()
            if isinstance(app_instance, QApplication)
            else []
        )
        if not any(
            isinstance(candidate, MainWindow)
            and candidate is not self
            and is_qobject_alive(candidate)
            and not getattr(candidate, "_is_closing", False)
            for candidate in top_levels
        ):
            cancel_pending_locale_sweep()

        network_monitor = getattr(self, "_network_monitor", None)
        if network_monitor is not None:
            shutdown_monitor = getattr(network_monitor, "shutdown", None)
            if callable(shutdown_monitor):
                shutdown_monitor()
            self._network_monitor = None

        shutdown_theme = getattr(self, "_shutdown_theme_coordinator", None)
        if callable(shutdown_theme):
            shutdown_theme()

        if getattr(self, "_sidebar_auto_collapsed", False):
            self._sidebar_auto_collapsed = False
            saved_state = getattr(self, "_pre_collapse_splitter_state", None)
            self._pre_collapse_splitter_state = None
            inspector_was_visible = self.inspector_panel.isVisible()
            self.sidebar.show()
            if saved_state is not None:
                self.main_splitter.restoreState(saved_state)
                self.inspector_panel.setVisible(inspector_was_visible)
        self.settings.setValue("geometry", self.saveGeometry())
        self.settings.setValue("main_splitter_state", self.main_splitter.saveState())
        self.settings.setValue(
            "workspace_splitter_state", self.workspace_splitter.saveState()
        )
        hdr = self.tree_view.header()
        if hdr is not None:
            self.settings.setValue("tree_header_state", hdr.saveState())
        inspector = getattr(self, "inspector_panel", None)
        if inspector is not None:
            self.settings.setValue(
                "inspector/metadata_expanded",
                inspector.is_metadata_expanded(),
            )
        sync_settings = getattr(self.settings, "sync", None)
        if callable(sync_settings):
            sync_settings()

        for runner_attr in (
            "icon_provider",
            "transaction_controller",
            "repository_addition_runner",
            "repository_deletion_runner",
            "versionlock_runner",
            "mark_runner",
        ):
            runner = getattr(self, runner_attr, None)
            shutdown_fn = getattr(runner, "shutdown", None)
            if callable(shutdown_fn):
                shutdown_fn()

        for worker_attr in (
            "current_query_worker",
            "current_orphan_worker",
            "current_userinstalled_worker",
            "current_updates_worker",
            "current_offline_status_worker",
            "current_offline_boot_list_worker",
            "current_offline_boot_log_worker",
            "current_reboot_worker",
            "current_rpmostree_worker",
            "current_remote_search_worker",
            "current_file_owner_worker",
            "current_local_rpm_inspection_worker",
            "current_package_versions_worker",
            "current_fedora_releases_worker",
            "current_release_upgrade_readiness_worker",
            "current_groups_worker",
            "current_group_metadata_worker",
            "current_restart_impact_worker",
            "current_repository_worker",
            "current_history_worker",
            "current_history_info_worker",
            "current_recent_changes_worker",
            "current_advisories_worker",
            "current_kernels_worker",
            "current_versionlock_worker",
            "current_config_drift_worker",
        ):
            _cancel_tracked_worker(self, worker_attr)

        cancel_gsettings_fallback = getattr(
            self, "_cancel_async_gsettings_fallback", None
        )
        if callable(cancel_gsettings_fallback):
            cancel_gsettings_fallback()

        worker_scope = getattr(self, "_worker_scope", None)
        if worker_scope is not None:
            worker_scope.shutdown(wait=True, timeout_ms=2000)
        else:
            pool = getattr(self, "thread_pool", None)
            if pool is not None:
                clear_fn = getattr(pool, "clear", None)
                if callable(clear_fn):
                    clear_fn()
                wait_fn = getattr(pool, "waitForDone", None)
                if callable(wait_fn):
                    wait_fn(2000)

        tray_icon = getattr(self, "tray_icon", None)
        if tray_icon is not None and is_qobject_alive(tray_icon):
            hide_fn = getattr(tray_icon, "hide", None)
            if callable(hide_fn):
                hide_fn()

        dnf_client = getattr(self, "dnf_client", None)
        if dnf_client is not None:
            close_fn = getattr(dnf_client, "close", None)
            if callable(close_fn):
                close_fn()
        SQLiteCapabilityCache.close_instance()
        a0.accept()


__all__ = (
    "CompsGroupPackageMetadataWorker",
    "CompsGroupsDialog",
    "CompsGroupsQueryWorker",
    "DependencyTreeWorker",
    "DnfHistoryInfoWorker",
    "DnfHistoryWorker",
    "DowngradePackageDialog",
    "FedoraReleaseDiscoveryResult",
    "FedoraReleasesQueryWorker",
    "FlatpakInventoryDialog",
    "HostModeBanner",
    "InstallVersionDialog",
    "LocalRpmInspectionWorker",
    "LocalRpmInstallDialog",
    "MainWindow",
    "OfflineStatusQueryWorker",
    "OfflineUpdateBanner",
    "PackageCapabilitiesWorker",
    "PackageChangelogWorker",
    "PackageFilesWorker",
    "PackageScriptletsWorker",
    "PackageVerifyWorker",
    "PackageVersionsQueryWorker",
    "RecentChangesWorker",
    "RepoManagerDialog",
    "RepositoryKeyImportDialog",
    "RepositoryListWorker",
    "RestartImpactBanner",
    "RestartImpactWorker",
    "ReverseDependencyWorker",
    "SQLiteCapabilityCache",
    "SecurityAdvisoryDialog",
    "SecurityAdvisoryWorker",
    "SystemManifestDialog",
    "SystemRebootWorker",
    "SystemReleaseUpgradeDialog",
    "TransactionPlanReviewDialog",
    "_field_name",
    "_window_host_environment",
    "detect_current_fedora_release",
    "is_running_in_flatpak",
    "start_flatpak_refresh",
)
