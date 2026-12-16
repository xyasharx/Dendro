# dendro/ui/main_window_queries.py
"""MainWindow mixin handling background queries, scheduled checks, and searches."""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any, cast

from PyQt6.QtCore import QObject, QSettings, Qt, QThreadPool, QTimer
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import QStatusBar, QSystemTrayIcon

from dendro.core.backend import (
    AvailableUpdateInfo,
    FileOwnerLookupWorker,
    OfflineStatusQueryWorker,
    OrphanQueryWorker,
    PackageInfo,
    PackageQueryWorker,
    RemotePackageSearchWorker,
    SystemUpdatesCheckWorker,
    UserInstalledQueryWorker,
    VersionlockQueryWorker,
    parse_remote_search_query,
)
from dendro.core.dnf5daemon import OfflineTransactionStatus
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.mark_runner import is_mark_helper_installed
from dendro.core.models import (
    DependencyTreeModel,
    PackageFilterProxyModel,
    _read_bool_setting,
)
from dendro.core.network_updates import (
    BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE,
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
    SKIP_METERED_UPDATES_PREFERENCE,
    UPDATE_CHECK_INTERVAL_PREFERENCE,
    MeteredNetworkMonitor,
    NetworkCheckState,
    evaluate_scheduled_check_gate,
    interval_milliseconds,
    normalize_check_interval_hours,
    read_network_check_state,
    should_show_tray_notification,
)
from dendro.core.restart_awareness import (
    PlanChangeSnapshot,
    RestartImpactReport,
    RestartImpactWorker,
)
from dendro.core.rpmostree_status import (
    RpmOstreeHostStatus,
    RpmOstreeOriginKind,
    RpmOstreeStatusWorker,
)
from dendro.core.system_reboot import RebootCapability
from dendro.core.taxonomy import matching_sidebar_categories, sidebar_category_ids
from dendro.core.versionlock import VersionlockSnapshot, summarize_package_versionlocks
from dendro.core.versionlock_runner import is_versionlock_helper_installed
from dendro.core.worker_lifecycle import (
    connect_scoped_signal,
    is_deleted_qobject_error,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.main_window_inspector import _mw_hook
from dendro.ui.window_presentation import (
    refresh_window_empty_state as _refresh_window_empty_state,
)
from dendro.ui.window_presentation import (
    window_host_environment as _raw_window_host_environment,
)

_MAX_QTIMER_INTERVAL_MS = 2_147_483_647


def _window_host_environment(window: object) -> Any:
    fn = _mw_hook("_window_host_environment", _raw_window_host_environment)
    return fn(window)


def _bound_query_slot(owner: object, name: str) -> Any:
    """Resolve a mixin callback on ``owner``, supporting ``SimpleNamespace`` doubles."""
    method = getattr(owner, name, None)
    if callable(method):
        return method
    return getattr(MainWindowQueriesMixin, name).__get__(owner, type(owner))


def _apply_update_to_package(
    package: PackageInfo, update: AvailableUpdateInfo | None
) -> None:
    """Apply or clear pending update metadata on a single ``PackageInfo`` record."""
    if update is not None:
        package.has_update = True
        package.available_update_version = update.full_version
        package.available_update_repo = update.repository
        package.is_security_update = update.is_security
        package.advisory_id = update.advisory_id
        package.advisory_severity = update.advisory_severity
    else:
        package.has_update = False
        package.available_update_version = ""
        package.available_update_repo = ""
        package.is_security_update = False
        package.advisory_id = ""
        package.advisory_severity = ""


def _cancel_worker(owner: object, attr: str) -> None:
    """Cancel an active worker attribute on ``owner`` and clear it if present."""
    worker = getattr(owner, attr, None)
    if worker is None:
        return
    cancel = getattr(worker, "cancel", None)
    if callable(cancel):
        cancel()
    setattr(owner, attr, None)


if TYPE_CHECKING:
    from dendro.ui.header import HeaderBar
    from dendro.ui.host_dialogs import HostModeBanner
    from dendro.ui.inspector_panel import PackageInspectorPanel
    from dendro.ui.offline_banner import OfflineUpdateBanner
    from dendro.ui.offline_diagnostics_dialog import OfflineDiagnosticsDialog
    from dendro.ui.restart_banner import RestartImpactBanner
    from dendro.ui.sidebar import CategorySidebar

LOGGER = logging.getLogger(__name__)


class MainWindowQueriesMixin:
    """Background package, update, offline-status, file-owner, and search queries."""

    if TYPE_CHECKING:
        settings: QSettings
        thread_pool: QThreadPool
        status_bar: QStatusBar
        header: HeaderBar
        host_mode_banner: HostModeBanner
        offline_banner: OfflineUpdateBanner
        restart_banner: RestartImpactBanner
        sidebar: CategorySidebar
        inspector_panel: PackageInspectorPanel
        tray_icon: QSystemTrayIcon
        tree_model: DependencyTreeModel
        proxy_model: PackageFilterProxyModel

        current_query_worker: PackageQueryWorker | None
        current_orphan_worker: OrphanQueryWorker | None
        current_userinstalled_worker: UserInstalledQueryWorker | None
        current_updates_worker: SystemUpdatesCheckWorker | None
        current_offline_status_worker: OfflineStatusQueryWorker | None
        current_rpmostree_worker: RpmOstreeStatusWorker | None
        current_remote_search_worker: RemotePackageSearchWorker | None
        current_file_owner_worker: FileOwnerLookupWorker | None
        current_restart_impact_worker: RestartImpactWorker | None
        current_versionlock_worker: VersionlockQueryWorker | None

        _versionlock_snapshot: VersionlockSnapshot
        _install_reasons_cache: dict[str, str]
        _rpmostree_status: RpmOstreeHostStatus | None
        _offline_status: OfflineTransactionStatus | None
        _offline_diagnostics_dialog: OfflineDiagnosticsDialog | None
        _reboot_capability: RebootCapability
        _prompt_reboot_after_offline_refresh: bool
        _restart_impact_report: RestartImpactReport | None
        _file_owner_request_serial: int
        _package_tree_generation: int
        _update_request_serial: int
        _offline_status_request_serial: int
        _restart_impact_request_serial: int
        _busy_operations: set[str]
        _owns_wait_cursor: bool
        _close_after_transaction: bool
        _deferred_scheduled_update_check: bool
        _background_update_timer: QTimer
        _network_monitor: MeteredNetworkMonitor | None
        _catalog_loaded: bool
        _catalog_error: str
        _all_packages_cache: list[PackageInfo]
        _active_versionlock_dialog: Any

        _user_installed_cache: set[str]
        _orphan_cache: set[str]
        _pending_updates_map: dict[str, AvailableUpdateInfo]

        def _set_inspector_package_info(self, package: PackageInfo) -> None: ...
        def _refresh_active_inspector_status(self) -> None: ...
        def _clear_inspector_panel(self) -> None: ...
        def _sync_queue_states(self) -> None: ...
        def _sync_search_scope_ui(self) -> None: ...
        def _update_search_scope_status_message(self, query: str) -> None: ...
        def _navigate_to_package(self, package: PackageInfo | str) -> None: ...
        def _prompt_reboot_to_apply_offline_update(
            self, status: OfflineTransactionStatus
        ) -> None: ...

    # -------------------------------------------------------------------------
    # Tray & Scheduled Network-Aware Update Checks
    # -------------------------------------------------------------------------
    def _trigger_background_update_check(self) -> None:
        """Run one user-requested, daemon-backed update check from the tray."""
        self._start_update_check(force_refresh=False, notify=True, user_initiated=True)

    def _configure_network_monitor(self) -> None:
        """Initialize Qt 6 ``QNetworkInformation`` metered/reachability monitoring."""
        if getattr(self, "_network_monitor", None) is not None:
            return
        monitor = MeteredNetworkMonitor(cast(QObject, self))
        self._network_monitor = monitor
        monitor.network_state_changed.connect(self._on_network_state_changed)

    def _current_network_check_state(self) -> NetworkCheckState:
        monitor = getattr(self, "_network_monitor", None)
        if monitor is not None:
            return monitor.current_state()
        return read_network_check_state()

    def _sync_background_update_timer(self) -> None:
        """Start, reschedule, or stop the periodic background update timer."""
        timer = getattr(self, "_background_update_timer", None)
        if timer is None:
            return
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_queries:
            timer.stop()
            return
        interval_hours = normalize_check_interval_hours(
            self.settings.value(
                UPDATE_CHECK_INTERVAL_PREFERENCE,
                DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            )
        )
        if interval_hours <= 0:
            timer.stop()
            self._deferred_scheduled_update_check = False
            _bound_query_slot(self, "_update_tray_tooltip_for_network")()
            return
        interval_ms = min(
            max(1, int(interval_milliseconds(interval_hours))),
            _MAX_QTIMER_INTERVAL_MS,
        )
        timer.start(interval_ms)

    def _update_tray_tooltip_for_network(self, decision_summary: str = "") -> None:
        if not hasattr(self, "tray_icon"):
            return
        base = tr("Dendro Package Manager")
        if decision_summary:
            self.tray_icon.setToolTip(f"{base}\n{decision_summary}")
        else:
            self.tray_icon.setToolTip(base)

    def _on_scheduled_update_timer_tick(self) -> None:
        """Run scheduled background update check unless paused on metered/offline link."""
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_queries:
            return
        interval_hours = normalize_check_interval_hours(
            self.settings.value(
                UPDATE_CHECK_INTERVAL_PREFERENCE,
                DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            )
        )
        skip_on_metered = _read_bool_setting(
            self.settings, SKIP_METERED_UPDATES_PREFERENCE, True
        )
        decision = evaluate_scheduled_check_gate(
            interval_hours=interval_hours,
            skip_on_metered=skip_on_metered,
            network_state=self._current_network_check_state(),
        )
        if not decision.allowed:
            if decision.reason in {"metered", "offline"}:
                self._deferred_scheduled_update_check = True
                self._update_tray_tooltip_for_network(decision.summary)
            else:
                self._deferred_scheduled_update_check = False
                self._update_tray_tooltip_for_network()
            return
        self._deferred_scheduled_update_check = False
        self._update_tray_tooltip_for_network()
        self._start_update_check(
            force_refresh=True,
            notify=True,
            user_initiated=False,
        )

    def _on_network_state_changed(self, state: NetworkCheckState) -> None:
        """Resume deferred scheduled checks quietly once network becomes unmetered."""
        if not _window_host_environment(self).supports_dnf5_daemon_queries:
            return
        skip_on_metered = _read_bool_setting(
            self.settings, SKIP_METERED_UPDATES_PREFERENCE, True
        )
        interval_hours = normalize_check_interval_hours(
            self.settings.value(
                UPDATE_CHECK_INTERVAL_PREFERENCE,
                DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            )
        )
        decision = evaluate_scheduled_check_gate(
            interval_hours=interval_hours,
            skip_on_metered=skip_on_metered,
            network_state=state,
        )
        if not decision.allowed:
            if decision.reason in {"metered", "offline"}:
                self._update_tray_tooltip_for_network(decision.summary)
            else:
                self._deferred_scheduled_update_check = False
                self._update_tray_tooltip_for_network()
            return
        self._update_tray_tooltip_for_network()
        if getattr(self, "_deferred_scheduled_update_check", False):
            self._deferred_scheduled_update_check = False
            self._start_update_check(
                force_refresh=True,
                notify=True,
                user_initiated=False,
            )

    def _on_update_schedule_changed(self, hours: int) -> None:
        self.settings.setValue(
            UPDATE_CHECK_INTERVAL_PREFERENCE,
            normalize_check_interval_hours(hours),
        )
        self._sync_background_update_timer()

    def _on_metered_policy_changed(self, skip_metered: bool) -> None:
        self.settings.setValue(SKIP_METERED_UPDATES_PREFERENCE, bool(skip_metered))
        self._on_network_state_changed(self._current_network_check_state())

    def _on_tray_notifications_toggled(self, enabled: bool) -> None:
        self.settings.setValue(BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE, bool(enabled))

    # -------------------------------------------------------------------------
    # Package Inventory & Auxiliary Metadata Queries
    # -------------------------------------------------------------------------
    def _set_busy_state(self, busy: bool, operation: str = "default") -> None:
        """Track independent UI operations without clearing another operation's cursor."""
        op = operation or "default"
        if busy:
            self._busy_operations.add(op)
        else:
            self._busy_operations.discard(op)

        has_gui = QGuiApplication.instance() is not None
        if self._busy_operations:
            if (
                has_gui
                and not self._owns_wait_cursor
                and QGuiApplication.overrideCursor() is None
            ):
                QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
                self._owns_wait_cursor = True
            return

        if self._owns_wait_cursor:
            if has_gui and QGuiApplication.overrideCursor() is not None:
                QGuiApplication.restoreOverrideCursor()
            self._owns_wait_cursor = False

    def _load_packages(self) -> None:
        # Dependency workers belong to the package tree they started against.
        # A reload invalidates all of their eventual success and error callbacks.
        self._package_tree_generation += 1
        _cancel_worker(self, "current_query_worker")
        _cancel_worker(self, "current_orphan_worker")
        _cancel_worker(self, "current_userinstalled_worker")
        if getattr(self, "current_updates_worker", None) is not None:
            _cancel_worker(self, "current_updates_worker")
            self._update_request_serial += 1
        if getattr(self, "current_offline_status_worker", None) is not None:
            _cancel_worker(self, "current_offline_status_worker")
            self._offline_status_request_serial += 1
            self._prompt_reboot_after_offline_refresh = False
        _cancel_worker(self, "current_rpmostree_worker")
        _cancel_worker(self, "current_versionlock_worker")
        if getattr(self, "current_restart_impact_worker", None) is not None:
            _cancel_worker(self, "current_restart_impact_worker")
            self._restart_impact_request_serial = (
                getattr(self, "_restart_impact_request_serial", 0) + 1
            )

        self._catalog_error = ""
        _refresh_window_empty_state(self)
        self._set_busy_state(True, "package-load")
        self.status_bar.showMessage(tr("Reading system RPM database..."))

        worker: PackageQueryWorker | None = None
        try:
            worker_cls = _mw_hook("PackageQueryWorker", PackageQueryWorker)
            worker = worker_cls(category="all", search_query="")
            self.current_query_worker = worker
            assert worker is not None
            connect_scoped_signal(
                self,
                worker.signals.packages_loaded,
                _bound_query_slot(self, "_on_packages_loaded"),
                worker,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.status_update,
                _bound_query_slot(self, "_show_status_for_current_worker"),
                "current_query_worker",
                worker,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.error_occurred,
                _bound_query_slot(self, "_on_package_query_error"),
                worker,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is None or worker is self.current_query_worker:
                self.current_query_worker = None
                self._set_busy_state(False, "package-load")
                error_msg = tr(
                    "Could not start the installed-package scan: {error_type}: {error}"
                ).format(error_type=type(error).__name__, error=error)
                if not getattr(self, "_catalog_loaded", False):
                    self._catalog_error = error_msg
                    _refresh_window_empty_state(self)
                self._on_query_error("", error_msg)

    def _start_auxiliary_queries(self) -> None:
        """Dispatch non-blocking host metadata queries suited to the runtime mode."""
        environment = _window_host_environment(self)

        if environment.supports_local_rpm_inspection:
            self._start_versionlock_query()

        if environment.supports_rpmostree_readonly:
            self._start_rpmostree_status_query()
            return

        if environment.supports_dnf_cli_queries:
            _cancel_worker(self, "current_userinstalled_worker")
            userinstalled_worker = UserInstalledQueryWorker()
            self.current_userinstalled_worker = userinstalled_worker
            connect_scoped_signal(
                self,
                userinstalled_worker.signals.userinstalled_loaded,
                _bound_query_slot(self, "_on_userinstalled_loaded"),
                userinstalled_worker,
                worker=userinstalled_worker,
            )
            connect_scoped_signal(
                self,
                userinstalled_worker.signals.install_reasons_loaded,
                _bound_query_slot(self, "_on_install_reasons_loaded"),
                userinstalled_worker,
                worker=userinstalled_worker,
            )
            connect_scoped_signal(
                self,
                userinstalled_worker.signals.status_update,
                _bound_query_slot(self, "_show_status_for_current_worker"),
                "current_userinstalled_worker",
                userinstalled_worker,
                worker=userinstalled_worker,
            )
            connect_scoped_signal(
                self,
                userinstalled_worker.signals.error_occurred,
                _bound_query_slot(self, "_on_userinstalled_query_error"),
                userinstalled_worker,
                worker=userinstalled_worker,
            )
            try:
                start_scoped_worker(
                    self, self.thread_pool, userinstalled_worker, raise_on_error=True
                )
            except Exception as error:
                if userinstalled_worker is self.current_userinstalled_worker:
                    self.current_userinstalled_worker = None
                    self._on_query_error(
                        "",
                        tr(
                            "Could not start user-installed package detection: {error_type}: {error}"
                        ).format(error_type=type(error).__name__, error=error),
                    )

        if environment.supports_orphan_detection:
            _cancel_worker(self, "current_orphan_worker")
            orphan_worker = OrphanQueryWorker()
            self.current_orphan_worker = orphan_worker
            connect_scoped_signal(
                self,
                orphan_worker.signals.orphans_loaded,
                _bound_query_slot(self, "_on_orphans_loaded"),
                orphan_worker,
                worker=orphan_worker,
            )
            connect_scoped_signal(
                self,
                orphan_worker.signals.status_update,
                _bound_query_slot(self, "_show_status_for_current_worker"),
                "current_orphan_worker",
                orphan_worker,
                worker=orphan_worker,
            )
            connect_scoped_signal(
                self,
                orphan_worker.signals.error_occurred,
                _bound_query_slot(self, "_on_orphan_query_error"),
                orphan_worker,
                worker=orphan_worker,
            )
            try:
                start_scoped_worker(
                    self, self.thread_pool, orphan_worker, raise_on_error=True
                )
            except Exception as error:
                if orphan_worker is self.current_orphan_worker:
                    self.current_orphan_worker = None
                    self._on_query_error(
                        "",
                        tr(
                            "Could not start unneeded-package detection: {error_type}: {error}"
                        ).format(error_type=type(error).__name__, error=error),
                    )

        if environment.supports_dnf5_daemon_queries:
            self._start_update_check(force_refresh=False, notify=False)
            self._start_offline_status_check()

    def _start_rpmostree_status_query(self) -> None:
        """Read unprivileged OSTree deployment metadata on Fedora Atomic hosts."""
        _cancel_worker(self, "current_rpmostree_worker")
        worker = RpmOstreeStatusWorker()
        self.current_rpmostree_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.status_update,
            _bound_query_slot(self, "_show_status_for_current_worker"),
            "current_rpmostree_worker",
            worker,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            _bound_query_slot(self, "_on_rpmostree_status_loaded"),
            worker,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            _bound_query_slot(self, "_on_rpmostree_status_failed"),
            worker,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is self.current_rpmostree_worker:
                self.current_rpmostree_worker = None
                LOGGER.info(
                    "Could not start read-only rpm-ostree inspection: %s",
                    error,
                )

    def _apply_rpmostree_status_to_packages(
        self, packages: list[PackageInfo], status: RpmOstreeHostStatus
    ) -> set[str]:
        """Annotate installed packages with OSTree base/layered provenance."""
        layered_nevras: set[str] = set()
        for package in packages:
            origin = status.classify_installed_package(
                name=package.name,
                arch=package.arch,
                nevra=package.nevra,
                full_nevra=package.full_nevra,
            )
            package.ostree_origin = origin
            is_layered = origin in {
                RpmOstreeOriginKind.LAYERED,
                RpmOstreeOriginKind.LOCAL,
                RpmOstreeOriginKind.OVERRIDE,
            }
            package.is_user_installed = is_layered
            package.is_orphan = False
            if is_layered:
                layered_nevras.add(package.full_nevra)
        return layered_nevras

    def _on_rpmostree_status_loaded(
        self, worker: RpmOstreeStatusWorker, status: object
    ) -> None:
        if worker is not self.current_rpmostree_worker:
            return
        self.current_rpmostree_worker = None
        if not isinstance(status, RpmOstreeHostStatus):
            return

        self._rpmostree_status = status
        self._orphan_cache = set()
        self._pending_updates_map = {}

        layered_nevras: set[str] = set()
        if self._all_packages_cache:
            layered_nevras = self._apply_rpmostree_status_to_packages(
                self._all_packages_cache, status
            )
            self._user_installed_cache = layered_nevras
            self.tree_model.update_user_installed(layered_nevras)
            self.tree_model.update_orphans(set())
            self._update_sidebar_counts(self._all_packages_cache)
            self.sidebar.update_category_counts({"orphans": 0, "updates_available": 0})
            self.proxy_model.refresh_filter()

            inspector = getattr(self, "inspector_panel", None)
            if (
                inspector is not None
                and is_qobject_alive(inspector)
                and inspector._current_package is not None
            ):
                fresh_item = self.tree_model.item_for_package(
                    inspector._current_package,
                    allow_name_arch_fallback=True,
                )
                if fresh_item and isinstance(fresh_item.payload, PackageInfo):
                    self._set_inspector_package_info(fresh_item.payload)

        if hasattr(self, "host_mode_banner"):
            self.host_mode_banner.set_deployment_summary(status.summary_line())

        layered_count = len(layered_nevras)
        pending_note = (
            " " + tr("(staged OS update pending reboot)")
            if status.has_pending_deployment
            else ""
        )
        self.status_bar.showMessage(
            tr_plural(
                "Fedora Atomic deployment inspected: {count} layered/overridden RPM detected{pending}.",
                "Fedora Atomic deployment inspected: {count} layered/overridden RPMs detected{pending}.",
                layered_count,
            ).format(count=format_number(layered_count), pending=pending_note),
            6000,
        )

    def _on_rpmostree_status_failed(
        self, worker: RpmOstreeStatusWorker, detail: str
    ) -> None:
        if worker is not self.current_rpmostree_worker:
            return
        self.current_rpmostree_worker = None
        LOGGER.info("Read-only rpm-ostree deployment query unavailable: %s", detail)
        self.status_bar.showMessage(
            tr(
                "Loaded installed RPM inventory (layered deployment metadata unavailable)."
            ),
            5000,
        )

    def _on_packages_loaded(
        self, worker: PackageQueryWorker, packages: list[PackageInfo]
    ) -> None:
        if worker is not self.current_query_worker:
            return
        packages = list(packages)
        self._catalog_loaded = True
        self._catalog_error = ""
        self._all_packages_cache = packages

        rpmostree_status = getattr(self, "_rpmostree_status", None)
        if isinstance(rpmostree_status, RpmOstreeHostStatus):
            self._user_installed_cache = self._apply_rpmostree_status_to_packages(
                packages, rpmostree_status
            )
        else:
            if self._user_installed_cache:
                for p in packages:
                    p.is_user_installed = p.full_nevra in self._user_installed_cache
            reasons_cache = getattr(self, "_install_reasons_cache", None)
            if reasons_cache:
                for p in packages:
                    p.install_reason = reasons_cache.get(p.full_nevra, "")
            if self._orphan_cache:
                for p in packages:
                    p.is_orphan = p.full_nevra in self._orphan_cache
        if self._pending_updates_map:
            for p in packages:
                up = self._pending_updates_map.get(p.name_arch)
                if up is not None:
                    _apply_update_to_package(p, up)
        vl_snapshot = getattr(self, "_versionlock_snapshot", None)
        if isinstance(vl_snapshot, VersionlockSnapshot) and vl_snapshot.rules:
            for p in packages:
                locked, summary = summarize_package_versionlocks(vl_snapshot, p.name)
                p.is_versionlocked = locked
                p.versionlock_summary = summary

        self.tree_model.set_packages(packages)
        self._update_sidebar_counts(packages)
        self._sync_queue_states()
        _refresh_window_empty_state(self)

        inspector = getattr(self, "inspector_panel", None)
        if (
            inspector is not None
            and is_qobject_alive(inspector)
            and inspector._current_package
        ):
            fresh_item = self.tree_model.item_for_package(
                inspector._current_package,
                allow_name_arch_fallback=True,
            )
            if fresh_item and isinstance(fresh_item.payload, PackageInfo):
                self._set_inspector_package_info(fresh_item.payload)
            else:
                self._clear_inspector_panel()

        self.status_bar.showMessage(
            tr_plural(
                "Loaded {count} package successfully.",
                "Loaded {count} packages successfully.",
                len(packages),
            ).format(count=format_number(len(packages)))
        )
        self._set_busy_state(False, "package-load")
        self.current_query_worker = None

        self._start_auxiliary_queries()

    def _on_install_reasons_loaded(
        self, worker: UserInstalledQueryWorker, reasons_map: dict[str, str]
    ) -> None:
        if worker is not self.current_userinstalled_worker:
            return
        copied_reasons = dict(reasons_map)
        self._install_reasons_cache = copied_reasons
        self.tree_model.update_install_reasons(copied_reasons)
        if self._all_packages_cache:
            for p in self._all_packages_cache:
                p.install_reason = copied_reasons.get(p.full_nevra, "")
        self.proxy_model.refresh_filter()
        _refresh_window_empty_state(self)
        self.inspector_panel.set_mark_helper_installed(is_mark_helper_installed())
        self._refresh_active_inspector_status()

    def _on_userinstalled_loaded(
        self, worker: UserInstalledQueryWorker, user_pkg_nevras: set[str]
    ) -> None:
        if worker is not self.current_userinstalled_worker:
            return
        copied_nevras = set(user_pkg_nevras)
        self._user_installed_cache = copied_nevras
        self.tree_model.update_user_installed(copied_nevras)
        if self._all_packages_cache:
            for p in self._all_packages_cache:
                p.is_user_installed = p.full_nevra in copied_nevras
            self._update_sidebar_counts(self._all_packages_cache)
        self.proxy_model.refresh_filter()
        _refresh_window_empty_state(self)
        self._refresh_active_inspector_status()
        self.current_userinstalled_worker = None

    def _on_userinstalled_query_error(
        self, worker: UserInstalledQueryWorker, pkg_name: str, message: str
    ) -> None:
        if worker is not self.current_userinstalled_worker:
            return
        self.current_userinstalled_worker = None
        self._on_query_error(pkg_name, message)

    def _on_orphans_loaded(
        self, worker: OrphanQueryWorker, orphan_nevras: set[str]
    ) -> None:
        if worker is not self.current_orphan_worker:
            return
        copied_orphans = set(orphan_nevras)
        self._orphan_cache = copied_orphans
        self.tree_model.update_orphans(copied_orphans)
        if self._all_packages_cache:
            for p in self._all_packages_cache:
                p.is_orphan = p.full_nevra in copied_orphans
        self.sidebar.update_category_counts({"orphans": len(copied_orphans)})
        self.proxy_model.refresh_filter()
        _refresh_window_empty_state(self)
        if self.proxy_model.category_filter == "orphans":
            self.header.set_orphan_clean_visible(True, len(copied_orphans))
        self._refresh_active_inspector_status()
        self.current_orphan_worker = None

    def _on_orphan_query_error(
        self, worker: OrphanQueryWorker, pkg_name: str, message: str
    ) -> None:
        if worker is not self.current_orphan_worker:
            return
        self.current_orphan_worker = None
        self._on_query_error(pkg_name, message)

    def _start_versionlock_query(self) -> None:
        """Read ``/etc/dnf/versionlock.toml`` off the GUI thread."""
        _cancel_worker(self, "current_versionlock_worker")
        worker_cls = _mw_hook("VersionlockQueryWorker", VersionlockQueryWorker)
        worker = worker_cls()
        self.current_versionlock_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            _bound_query_slot(self, "_on_versionlock_loaded"),
            worker,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.error_occurred,
            _bound_query_slot(self, "_on_versionlock_failed"),
            worker,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is getattr(self, "current_versionlock_worker", None):
                self.current_versionlock_worker = None
                LOGGER.info("Could not start versionlock query: %s", error)

    def _on_versionlock_loaded(
        self, worker: VersionlockQueryWorker, snapshot: Any
    ) -> None:
        if worker is not getattr(self, "current_versionlock_worker", None):
            return
        self.current_versionlock_worker = None
        if not isinstance(snapshot, VersionlockSnapshot):
            return
        self._versionlock_snapshot = snapshot
        self.tree_model.update_versionlocks(snapshot)
        if self._all_packages_cache:
            for p in self._all_packages_cache:
                locked, summary = summarize_package_versionlocks(snapshot, p.name)
                p.is_versionlocked = locked
                p.versionlock_summary = summary
            self._update_sidebar_counts(self._all_packages_cache)
        else:
            locked_count = sum(
                1 for r in snapshot.rules if r.is_valid and r.rule_kind != "exclude"
            )
            self.sidebar.update_category_counts({"versionlocked": locked_count})
        self.proxy_model.refresh_filter()
        _refresh_window_empty_state(self)
        helper_ok = is_versionlock_helper_installed()
        self.inspector_panel.set_versionlock_snapshot(
            snapshot, helper_installed=helper_ok
        )
        self._refresh_active_inspector_status()
        active_vl_dialog = getattr(self, "_active_versionlock_dialog", None)
        if active_vl_dialog is not None:
            if not is_qobject_alive(active_vl_dialog):
                self._active_versionlock_dialog = None
            else:
                try:
                    active_vl_dialog.set_busy(False)
                    active_vl_dialog.set_snapshot(snapshot)
                except RuntimeError as exc:
                    if is_deleted_qobject_error(exc):
                        self._active_versionlock_dialog = None
                    else:
                        raise

    def _on_versionlock_failed(
        self, worker: VersionlockQueryWorker, message: str
    ) -> None:
        if worker is not getattr(self, "current_versionlock_worker", None):
            return
        self.current_versionlock_worker = None
        LOGGER.info("Versionlock query failed: %s", message)
        active_vl_dialog = getattr(self, "_active_versionlock_dialog", None)
        if active_vl_dialog is not None:
            if not is_qobject_alive(active_vl_dialog):
                self._active_versionlock_dialog = None
            else:
                try:
                    active_vl_dialog.set_busy(False)
                    active_vl_dialog.set_operation_status(message, tone="error")
                except RuntimeError as exc:
                    if is_deleted_qobject_error(exc):
                        self._active_versionlock_dialog = None
                    else:
                        raise

    def _start_update_check(
        self,
        *,
        force_refresh: bool,
        notify: bool,
        user_initiated: bool = True,
    ) -> None:
        """Start one identified update request and ignore stale worker callbacks."""
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_queries:
            self.status_bar.showMessage(
                environment.feature_unavailable("System update checks"), 6000
            )
            return
        if self.current_updates_worker is not None:
            return

        self._update_request_serial += 1
        request_serial = self._update_request_serial
        worker = SystemUpdatesCheckWorker(force_refresh=force_refresh)
        self.current_updates_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.status_update,
            _bound_query_slot(self, "_on_update_check_status"),
            worker,
            request_serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.error_occurred,
            MainWindowQueriesMixin._on_update_check_worker_error.__get__(
                self, type(self)
            ),
            worker,
            request_serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.system_updates_loaded,
            MainWindowQueriesMixin._on_updates_worker_loaded.__get__(self, type(self)),
            worker,
            request_serial,
            notify,
            user_initiated,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                request_serial == self._update_request_serial
                and worker is self.current_updates_worker
            ):
                self.current_updates_worker = None
                self.status_bar.showMessage(
                    tr("Update check could not start: {error_type}: {error}").format(
                        error_type=type(error).__name__, error=error
                    ),
                    8000,
                )

    def _on_update_check_worker_error(
        self,
        worker: SystemUpdatesCheckWorker,
        request_serial: int,
        _package: str,
        detail: str,
    ) -> None:
        self._on_update_check_failed(worker, request_serial, detail)

    def _on_updates_worker_loaded(
        self,
        worker: SystemUpdatesCheckWorker,
        request_serial: int,
        show_notification: bool,
        explicit: bool,
        updates: dict[str, AvailableUpdateInfo],
    ) -> None:
        self._on_updates_loaded(
            worker, request_serial, updates, show_notification, explicit
        )

    def _on_update_check_status(
        self, worker: SystemUpdatesCheckWorker, request_serial: int, message: str
    ) -> None:
        """Keep a stale update worker from replacing newer status feedback."""
        if (
            request_serial == self._update_request_serial
            and worker is self.current_updates_worker
        ):
            self.status_bar.showMessage(message)

    def _on_update_check_failed(
        self, worker: SystemUpdatesCheckWorker, request_serial: int, detail: str
    ) -> None:
        if (
            request_serial != self._update_request_serial
            or worker is not self.current_updates_worker
        ):
            return
        self.current_updates_worker = None
        self.status_bar.showMessage(
            tr("Update check failed: {detail}").format(detail=detail), 8000
        )

    def _on_updates_loaded(
        self,
        worker: SystemUpdatesCheckWorker,
        request_serial: int,
        updates_map: dict[str, AvailableUpdateInfo],
        show_notification: bool,
        user_initiated: bool = True,
    ) -> None:
        if (
            request_serial != self._update_request_serial
            or worker is not self.current_updates_worker
        ):
            return
        self.current_updates_worker = None
        copied_updates = dict(updates_map)
        self._pending_updates_map = copied_updates
        self.tree_model.update_available_upgrades(copied_updates, replace=True)
        if self._all_packages_cache:
            for package in self._all_packages_cache:
                _apply_update_to_package(package, copied_updates.get(package.name_arch))
            self._update_sidebar_counts(self._all_packages_cache)

        count = len(copied_updates)
        security_count = sum(
            1 for update in copied_updates.values() if update.is_security
        )
        self.sidebar.update_category_counts({"updates_available": count})
        self.header.update_available_updates_badge(count, security_count=security_count)
        if self.proxy_model.category_filter == "updates_available":
            self.header.set_updates_view_active(
                True, count, security_count=security_count
            )
        self.proxy_model.refresh_filter()
        _refresh_window_empty_state(self)
        self._refresh_active_inspector_status()
        if count > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "{count} software update is available for your system.",
                    "{count} software updates are available for your system.",
                    count,
                ).format(count=format_number(count))
            )
        else:
            self.status_bar.showMessage(tr("Your system is completely up to date."))

        tray_notifications_enabled = _read_bool_setting(
            self.settings, BACKGROUND_TRAY_NOTIFICATIONS_PREFERENCE, True
        )
        skip_on_metered = _read_bool_setting(
            self.settings, SKIP_METERED_UPDATES_PREFERENCE, True
        )
        if (
            should_show_tray_notification(
                notify_requested=show_notification,
                tray_notifications_enabled=tray_notifications_enabled,
                skip_on_metered=skip_on_metered,
                network_state=self._current_network_check_state(),
                user_initiated=user_initiated,
            )
            and count > 0
            and hasattr(self, "tray_icon")
            and self.tray_icon.isVisible()
        ):
            self.tray_icon.showMessage(
                tr("Dendro - Software Updates"),
                tr_plural(
                    "{count} package update is available for your Fedora system.",
                    "{count} package updates are available for your Fedora system.",
                    count,
                ).format(count=format_number(count)),
                QSystemTrayIcon.MessageIcon.Information,
                6000,
            )

    def _start_offline_status_check(
        self, *, prompt_reboot_if_ready: bool = False
    ) -> None:
        """Query ``org.rpm.dnf.v0.Offline.get_status()`` without blocking the UI."""
        environment = _window_host_environment(self)
        offline_banner = getattr(self, "offline_banner", None)
        if not environment.supports_dnf5_daemon_queries:
            self._offline_status = None
            self._reboot_capability = RebootCapability.UNAVAILABLE
            self._prompt_reboot_after_offline_refresh = False
            if offline_banner is not None:
                offline_banner.update_status(
                    None, environment, RebootCapability.UNAVAILABLE
                )
            return

        _cancel_worker(self, "current_offline_status_worker")
        self._offline_status_request_serial += 1
        request_serial = self._offline_status_request_serial
        if prompt_reboot_if_ready:
            self._prompt_reboot_after_offline_refresh = True

        worker = OfflineStatusQueryWorker()
        self.current_offline_status_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            _bound_query_slot(self, "_on_offline_status_loaded"),
            worker,
            request_serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            _bound_query_slot(self, "_on_offline_status_failed"),
            worker,
            request_serial,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                request_serial == self._offline_status_request_serial
                and worker is self.current_offline_status_worker
            ):
                self.current_offline_status_worker = None
                self._prompt_reboot_after_offline_refresh = False
                LOGGER.info("Could not check DNF5 offline status: %s", error)

    def _on_offline_status_loaded(
        self,
        worker: OfflineStatusQueryWorker,
        request_serial: int,
        status: object,
        reboot_capability: object,
    ) -> None:
        if (
            request_serial != self._offline_status_request_serial
            or worker is not self.current_offline_status_worker
        ):
            return
        self.current_offline_status_worker = None
        if not isinstance(status, OfflineTransactionStatus):
            self._prompt_reboot_after_offline_refresh = False
            return
        capability = (
            reboot_capability
            if isinstance(reboot_capability, RebootCapability)
            else RebootCapability.UNAVAILABLE
        )
        environment = _window_host_environment(self)
        self._offline_status = status
        self._reboot_capability = capability
        offline_banner = getattr(self, "offline_banner", None)
        if offline_banner is not None:
            offline_banner.update_status(status, environment, capability)
        diagnostics_dialog = getattr(self, "_offline_diagnostics_dialog", None)
        if diagnostics_dialog is not None:
            if not is_qobject_alive(diagnostics_dialog):
                self._offline_diagnostics_dialog = None
            else:
                try:
                    diagnostics_dialog.set_status(status)
                except RuntimeError as exc:
                    if is_deleted_qobject_error(exc):
                        self._offline_diagnostics_dialog = None
                    else:
                        raise
        self._sync_restart_banner()

        should_prompt = self._prompt_reboot_after_offline_refresh
        self._prompt_reboot_after_offline_refresh = False
        if (
            should_prompt
            and status.is_scheduled_for_boot
            and environment.supports_host_reboot_control
            and capability.can_trigger_immediately
            and not getattr(self, "_close_after_transaction", False)
        ):
            self._prompt_reboot_to_apply_offline_update(status)

    def _on_offline_status_failed(
        self,
        worker: OfflineStatusQueryWorker,
        request_serial: int,
        title: str,
        detail: str,
    ) -> None:
        if (
            request_serial != self._offline_status_request_serial
            or worker is not self.current_offline_status_worker
        ):
            return
        self.current_offline_status_worker = None
        self._prompt_reboot_after_offline_refresh = False
        LOGGER.info("Offline status check failed (%s): %s", title, detail)

    def _update_sidebar_counts(self, packages: list[PackageInfo]) -> None:
        """Count through the same registry predicate used by visible filtering."""
        counts: dict[str, int] = dict.fromkeys(sidebar_category_ids(), 0)
        for package in packages:
            for identifier in matching_sidebar_categories(package):
                counts[identifier] += 1
        self.sidebar.update_category_counts(counts)

    def _on_package_query_error(
        self, worker: PackageQueryWorker, pkg_name: str, message: str
    ) -> None:
        """Finish only the package-load cursor token for its current worker."""
        if worker is not self.current_query_worker:
            return
        self.current_query_worker = None
        self._set_busy_state(False, "package-load")
        if not getattr(self, "_catalog_loaded", False):
            self._catalog_error = message
            _refresh_window_empty_state(self)
        self._on_query_error(pkg_name, message)
        if (
            _window_host_environment(self).supports_dnf5_daemon_queries
            and self.current_offline_status_worker is None
            and self._offline_status is None
        ):
            self._start_offline_status_check()

    def _show_status_for_current_worker(
        self, worker_attribute: str, worker: object, message: str
    ) -> None:
        """Do not let a cancelled predecessor overwrite current UI feedback."""
        if getattr(self, worker_attribute, None) is worker:
            self.status_bar.showMessage(message)

    def _on_query_error(self, pkg_name: str, message: str) -> None:
        """Present an auxiliary-query error without changing unrelated busy state."""
        self.status_bar.showMessage(
            tr("Error: {message}").format(message=message), 8000
        )
        if pkg_name:
            self.tree_model.reset_loading_state(pkg_name)

    # -------------------------------------------------------------------------
    # Search, File-Owner Lookup & Remote Repository Search
    # -------------------------------------------------------------------------
    def _on_search_query_changed(self, query: str) -> None:
        """Filter immediately, then resolve an existing file path off the GUI thread."""
        raw_query = query or ""
        self._file_owner_request_serial += 1
        request_serial = self._file_owner_request_serial
        _cancel_worker(self, "current_file_owner_worker")

        clean = raw_query.strip()
        clean_path = clean[5:].strip() if clean[:5].casefold() == "file:" else clean
        self.proxy_model.set_search_query(raw_query)
        sync_scope_fn = getattr(self, "_sync_search_scope_ui", None)
        if callable(sync_scope_fn):
            sync_scope_fn()
        _refresh_window_empty_state(self)

        try:
            path_exists = (
                clean_path.startswith("/")
                and len(clean_path) > 1
                and "\x00" not in clean_path
                and os.path.exists(clean_path)
            )
        except OSError:
            path_exists = False

        if not path_exists:
            from dendro.ui.header import is_file_lookup_query

            if not is_file_lookup_query(raw_query):
                update_scope_status = getattr(
                    self, "_update_search_scope_status_message", None
                )
                if callable(update_scope_status):
                    update_scope_status(raw_query)
            return

        worker = FileOwnerLookupWorker(clean_path)
        self.current_file_owner_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.resolved,
            _bound_query_slot(self, "_on_file_owner_lookup_resolved"),
            worker,
            request_serial,
            raw_query,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            _bound_query_slot(self, "_on_file_owner_lookup_failed"),
            worker,
            request_serial,
            worker=worker,
        )
        self.status_bar.showMessage(
            tr("Looking up the RPM owner of '{path}'…").format(path=clean_path)
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                request_serial == self._file_owner_request_serial
                and worker is self.current_file_owner_worker
            ):
                self.current_file_owner_worker = None
                self.status_bar.showMessage(
                    tr(
                        "Could not start the RPM ownership lookup for '{path}': {error_type}: {error}"
                    ).format(
                        path=clean_path, error_type=type(error).__name__, error=error
                    ),
                    8000,
                )

    def _on_file_owner_lookup_resolved(
        self,
        worker: FileOwnerLookupWorker,
        request_serial: int,
        query: str,
        file_path: str,
        owner: object,
    ) -> None:
        if (
            request_serial != self._file_owner_request_serial
            or worker is not self.current_file_owner_worker
        ):
            return
        self.current_file_owner_worker = None
        if isinstance(owner, PackageInfo):
            self.status_bar.showMessage(
                tr("File '{path}' is owned by package '{package}'.").format(
                    path=file_path, package=owner.full_nevra
                ),
                4000,
            )
            self.proxy_model.set_search_query(owner.name)
            sync_scope_fn = getattr(self, "_sync_search_scope_ui", None)
            if callable(sync_scope_fn):
                sync_scope_fn()
            _refresh_window_empty_state(self)
            self._navigate_to_package(owner)
        elif owner is not None:
            self.status_bar.showMessage(
                tr("Could not interpret the RPM owner returned for '{path}'.").format(
                    path=file_path
                ),
                8000,
            )
        elif query.strip().lower().startswith("file:"):
            self.status_bar.showMessage(
                tr(
                    "Dendro could not identify an installed RPM package that owns '{path}'."
                ).format(path=file_path),
                5000,
            )

    def _on_file_owner_lookup_failed(
        self,
        worker: FileOwnerLookupWorker,
        request_serial: int,
        file_path: str,
        detail: str,
    ) -> None:
        if (
            request_serial == self._file_owner_request_serial
            and worker is self.current_file_owner_worker
        ):
            self.current_file_owner_worker = None
            self.status_bar.showMessage(
                tr("Could not inspect the RPM owner for '{path}': {detail}").format(
                    path=file_path, detail=detail
                ),
                8000,
            )

    def _on_inspector_filter_query_requested(self, query: str) -> None:
        """Apply a capability filter emitted by the inspector and trigger remote lookup when enabled."""
        from dendro.ui.header import should_trigger_remote_search_on_enter

        clean = (query or "").strip()
        if not clean:
            return
        self.header.search_input.setText(clean)
        self.header.debounce_timer.stop()
        self._on_search_query_changed(clean)
        environment = _window_host_environment(self)
        if should_trigger_remote_search_on_enter(clean) and (
            environment.supports_dnf_cli_queries or environment.is_flatpak
        ):
            self._on_remote_search_requested(clean)

    def _on_remote_search_requested(self, query: str) -> None:
        """Dispatch an on-demand background query for uninstalled packages in DNF repositories."""
        clean = (query or "").strip()
        search_mode, spec = parse_remote_search_query(clean)
        if len(clean) < 2 or len(spec.strip("*?")) < 2:
            self.status_bar.showMessage(
                tr("Please enter at least 2 characters to search remote repositories."),
                3500,
            )
            return

        environment = _window_host_environment(self)
        if not environment.supports_dnf_cli_queries and not environment.is_flatpak:
            self.status_bar.showMessage(
                environment.feature_unavailable("Remote repository search"),
                6000,
            )
            return

        _cancel_worker(self, "current_remote_search_worker")
        self._set_busy_state(True, "remote-search")
        if search_mode == "whatprovides":
            self.status_bar.showMessage(
                tr("Searching remote repositories for providers of '{spec}'...").format(
                    spec=spec
                )
            )
        elif search_mode == "whatrequires":
            self.status_bar.showMessage(
                tr(
                    "Searching remote repositories for packages requiring '{spec}'..."
                ).format(spec=spec)
            )
        else:
            self.status_bar.showMessage(
                tr("Searching remote repositories for '{query}'...").format(query=clean)
            )

        worker: RemotePackageSearchWorker | None = None
        try:
            worker = RemotePackageSearchWorker(query=clean)
            self.current_remote_search_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.remote_search_finished,
                _bound_query_slot(self, "_on_remote_search_finished"),
                worker,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.error_occurred,
                _bound_query_slot(self, "_on_remote_search_failed"),
                worker,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            error_msg = tr(
                "Could not start remote repository search: {error_type}: {error}"
            ).format(error_type=type(error).__name__, error=error)
            if worker is None:
                self._set_busy_state(False, "remote-search")
                _bound_query_slot(self, "_on_query_error")("", error_msg)
            else:
                _bound_query_slot(self, "_on_remote_search_failed")(
                    worker, "", error_msg
                )

    def _on_remote_search_finished(
        self,
        worker: RemotePackageSearchWorker,
        query: str,
        packages: list[PackageInfo],
    ) -> None:
        if worker is not self.current_remote_search_worker:
            return
        self.current_remote_search_worker = None
        self._set_busy_state(False, "remote-search")
        packages = list(packages)
        if not packages:
            self.status_bar.showMessage(
                tr(
                    "No packages matching '{query}' found in enabled repositories."
                ).format(query=query),
                4000,
            )
            return

        added = self.tree_model.merge_remote_packages(packages)
        if hasattr(self.proxy_model, "record_remote_query_matches"):
            self.proxy_model.record_remote_query_matches(query, packages)
        sidebar = getattr(self, "sidebar", None)
        if sidebar is not None and hasattr(sidebar, "select_category"):
            sidebar.select_category("all", emit=False)
        header = getattr(self, "header", None)
        if header is not None:
            if hasattr(header, "set_orphan_clean_visible"):
                header.set_orphan_clean_visible(
                    False, len(getattr(self, "_orphan_cache", ()))
                )
            if hasattr(header, "set_updates_view_active"):
                pending_updates = getattr(self, "_pending_updates_map", {})
                header.set_updates_view_active(
                    False,
                    len(pending_updates),
                    security_count=sum(
                        1
                        for update in pending_updates.values()
                        if getattr(update, "is_security", False)
                    ),
                )
        self.proxy_model.set_category_filter("all")
        self.proxy_model.set_search_query(query)
        sync_scope_fn = getattr(self, "_sync_search_scope_ui", None)
        if callable(sync_scope_fn):
            sync_scope_fn()
        _refresh_window_empty_state(self)
        action_hint = (
            tr("Select to review and install.")
            if _window_host_environment(self).supports_dnf5_daemon_mutations
            else tr("Select to inspect package metadata.")
        )
        found_text = tr_plural(
            "Found {count} repository package ({added} new).",
            "Found {count} repository packages ({added} new).",
            len(packages),
        ).format(count=format_number(len(packages)), added=format_number(added))
        self.status_bar.showMessage(f"{found_text} {action_hint}", 5000)

    def _on_remote_search_failed(
        self, worker: RemotePackageSearchWorker, pkg_name: str, message: str
    ) -> None:
        if worker is not self.current_remote_search_worker:
            return
        self.current_remote_search_worker = None
        self._set_busy_state(False, "remote-search")
        self._on_query_error(pkg_name, message)

    # -------------------------------------------------------------------------
    # Post-Update Restart & Service Impact Awareness
    # -------------------------------------------------------------------------
    def _start_restart_impact_check(
        self, changes: tuple[PlanChangeSnapshot, ...]
    ) -> None:
        """Assess post-update reboot, desktop session, and service impacts."""
        from dendro.core.host_environment import HostEnvironmentKind

        environment = _window_host_environment(self)
        _cancel_worker(self, "current_restart_impact_worker")
        self._restart_impact_request_serial += 1
        request_serial = self._restart_impact_request_serial
        worker = RestartImpactWorker(
            changes,
            environment=environment,
            probe_cli=(
                environment.kind is HostEnvironmentKind.TRADITIONAL_FEDORA
                and not environment.is_flatpak
                and not environment.usr_read_only
            ),
        )
        self.current_restart_impact_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.completed,
            _bound_query_slot(self, "_on_restart_impact_ready"),
            worker,
            request_serial,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                request_serial == self._restart_impact_request_serial
                and worker is self.current_restart_impact_worker
            ):
                self.current_restart_impact_worker = None
                LOGGER.info("Could not start restart-impact check: %s", error)

    def _on_restart_impact_ready(
        self,
        worker: RestartImpactWorker,
        request_serial: int,
        report: object,
    ) -> None:
        if (
            request_serial != self._restart_impact_request_serial
            or worker is not self.current_restart_impact_worker
        ):
            return
        self.current_restart_impact_worker = None
        if not isinstance(report, RestartImpactReport):
            return
        self._restart_impact_report = report
        self._sync_restart_banner()

    def _sync_restart_banner(self) -> None:
        banner = getattr(self, "restart_banner", None)
        if banner is None:
            return
        banner.set_restart_report(
            getattr(self, "_restart_impact_report", None),
            environment=_window_host_environment(self),
            reboot_capability=getattr(
                self, "_reboot_capability", RebootCapability.UNAVAILABLE
            ),
        )

    def _on_restart_banner_dismissed(self) -> None:
        self._restart_impact_report = None


__all__ = ("MainWindowQueriesMixin",)
