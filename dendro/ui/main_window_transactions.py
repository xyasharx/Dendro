# dendro/ui/main_window_transactions.py
"""MainWindow mixin handling DNF5 transaction resolution, execution, and offline updates."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, cast

from PyQt6.QtWidgets import QDialog, QMessageBox, QSplitter, QStatusBar, QWidget

from dendro.core.backend import (
    AppStreamCatalog,
    AvailableUpdateInfo,
    CompsGroupPackageMetadataWorker,
    CompsGroupsQueryWorker,
    DnfHistoryInfoWorker,
    DnfHistoryWorker,
    FedoraCompsCatalog,
    FedoraReleaseDiscoveryResult,
    FedoraReleasesQueryWorker,
    LocalRpmInspectionWorker,
    PackageInfo,
    PackageState,
    RecentChangesWorker,
    SecurityAdvisoryWorker,
    SQLiteCapabilityCache,
    SystemDesktopIndex,
    SystemRebootWorker,
    is_running_in_flatpak,
)
from dendro.core.dnf5daemon import (
    Dnf5DaemonError,
    Dnf5DaemonResolutionError,
    OfflineTransactionStatus,
    RepositoryListWorker,
    SecurityAdvisory,
    TransactionPlan,
    TransactionRequest,
    advisory_affected_targets,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel
from dendro.core.restart_awareness import PlanChangeSnapshot, snapshot_plan_items
from dendro.core.worker_lifecycle import (
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.advisory_dialog import SecurityAdvisoryDialog
from dendro.ui.flatpak_dialog import FlatpakInventoryDialog, start_flatpak_refresh
from dendro.ui.groups_dialog import CompsGroupsDialog
from dendro.ui.history_dialog import DnfHistoryDialog
from dendro.ui.host_dialogs import LocalRpmInstallDialog
from dendro.ui.key_import_dialog import RepositoryKeyImportDialog
from dendro.ui.main_window_dialogs import MainWindowDialogsMixin
from dendro.ui.main_window_maintenance_dialogs import (
    _delete_dialog_later,
    _live_tracked_dialog,
    _mw_hook,
)
from dendro.ui.repo_dialog import RepoManagerDialog
from dendro.ui.system_upgrade_dialog import SystemReleaseUpgradeDialog
from dendro.ui.transaction_plan_dialog import TransactionPlanReviewDialog
from dendro.ui.window_presentation import (
    window_host_environment as _window_host_environment,
)

if TYPE_CHECKING:
    from dendro.core.repository_addition import RepositoryAdditionRunner
    from dendro.core.repository_deletion import RepositoryDeletionRunner
    from dendro.core.transaction_controller import DnfTransactionController
    from dendro.ui.header import HeaderBar
    from dendro.ui.offline_banner import OfflineUpdateBanner
    from dendro.ui.sidebar import CategorySidebar
    from dendro.ui.transaction_drawer import TransactionDrawer

LOGGER = logging.getLogger(__name__)

_OFFLINE_MAINTENANCE_ACTIONS = frozenset(
    {
        "schedule offline update",
        "cancel pending boot update",
        "clean staged update cache",
        "set offline finish action",
    }
)


def _window_still_active(window: object) -> bool:
    """Return True while ``window`` is alive and has not entered shutdown."""
    return is_qobject_alive(window) and not getattr(window, "_is_closing", False)


def _finish_repo_runner_operation(
    owner: Any,
    *,
    success: bool,
    detail: str,
    success_message: str,
    failure_title: str,
    clear_address: bool = False,
) -> None:
    """Update drawer, live repo dialog, caches, and close flow after a repo runner exits."""
    owner._repo_dialog_op_kind = ""
    owner.transaction_drawer.finish_execution_mode(success)
    dialog = _live_tracked_dialog(owner, "_active_repo_dialog")
    if success:
        owner._reset_metadata_catalogs()
        owner.status_bar.showMessage(success_message)
        if dialog is not None:
            if clear_address:
                dialog.clear_repository_address()
            dialog.finish_operation(True, success_message)
    else:
        owner.status_bar.showMessage(detail)
        if dialog is not None:
            dialog.finish_operation(False, failure_title, detail=detail)
        else:
            owner._show_transaction_error(failure_title, detail)
    if dialog is not None and not getattr(owner, "_close_after_transaction", False):
        owner._load_repositories_from_daemon()
    owner._continue_close_if_requested()


class MainWindowTransactionsMixin(MainWindowDialogsMixin):
    """DNF5 transaction resolution, drawer control, offline staging, and error handling."""

    if TYPE_CHECKING:
        status_bar: QStatusBar
        workspace_splitter: QSplitter
        header: HeaderBar
        sidebar: CategorySidebar
        offline_banner: OfflineUpdateBanner
        transaction_drawer: TransactionDrawer
        transaction_controller: DnfTransactionController
        repository_addition_runner: RepositoryAdditionRunner
        repository_deletion_runner: RepositoryDeletionRunner
        tree_model: DependencyTreeModel
        proxy_model: PackageFilterProxyModel

        current_reboot_worker: SystemRebootWorker | None
        _active_repo_dialog: RepoManagerDialog | None
        _repo_dialog_op_kind: str
        _repo_inline_error_handled: bool
        _pending_transaction_kind: str
        _last_transaction_upgrades: list[str]
        _last_transaction_removals: list[PackageInfo]
        _last_transaction_plan_items: tuple[PlanChangeSnapshot, ...]
        _pending_updates_map: dict[str, AvailableUpdateInfo]
        _orphan_cache: set[str]
        _user_installed_cache: set[str]
        _close_after_transaction: bool

        def _load_packages(self) -> None: ...
        def _continue_close_if_requested(self) -> None: ...
        def _start_offline_status_check(
            self, *, prompt_reboot_if_ready: bool = False
        ) -> None: ...
        def _start_restart_impact_check(
            self, changes: tuple[PlanChangeSnapshot, ...]
        ) -> None: ...

    def _open_transaction_drawer(self) -> None:
        """Prepare and open the execution drawer with consistent geometry."""
        self.transaction_drawer.start_execution_mode()
        self.workspace_splitter.setSizes([450, 320])
        self.transaction_drawer.show_animated()

    def _on_system_upgrade_requested(self) -> None:
        """Resolve a full system upgrade through the daemon before any authentication."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("perform a DNF5 system upgrade")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return
        if not self._pending_updates_map:
            QMessageBox.information(
                cast(QWidget, self),
                tr("System Up to Date"),
                tr("Your system is already up to date."),
            )
            return

        up_count = len(self._pending_updates_map)
        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Review System Upgrade"),
            tr_plural(
                "There is {count} package update available for your system.",
                "There are {count} package updates available for your system.",
                up_count,
            ).format(count=format_number(up_count))
            + "\n\n"
            + tr(
                "Dendro will ask the DNF5 daemon to resolve the full upgrade first. "
                "You can review the exact package plan before authenticating."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes and _window_still_active(self):
            self._begin_transaction_resolution(
                TransactionRequest.from_values(upgrade_all=True),
                "system_upgrade",
            )

    def _on_clean_all_orphans_clicked(self) -> None:
        """Resolve explicit currently-unneeded packages; never invoke a command runner."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("remove unneeded packages")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return
        orphans = sorted(self._orphan_cache)
        if not orphans:
            QMessageBox.information(
                cast(QWidget, self),
                tr("No Leaf Orphans"),
                tr("No unneeded leaf packages found."),
            )
            return

        count = len(orphans)
        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Review Unneeded Package Removal"),
            tr_plural(
                "Dendro found {count} currently unneeded package.",
                "Dendro found {count} currently unneeded packages.",
                count,
            ).format(count=format_number(count))
            + "\n\n"
            + tr(
                "The DNF5 daemon will resolve the explicit removal set and show all dependent changes before authentication."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes and _window_still_active(self):
            try:
                request = TransactionRequest.from_values(removals=orphans)
            except Dnf5DaemonError as error:
                self._show_transaction_error(error.title, error.detail)
                return
            self._begin_transaction_resolution(request, "orphan_cleanup")

    def _on_transaction_log_received(self, text: str) -> None:
        self.transaction_drawer.append_log(text)
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        if dialog is not None and getattr(self, "_repo_dialog_op_kind", "") in {
            "clean_cache",
            "toggle",
        }:
            dialog.append_operation_log(text)

    def _on_repo_runner_log_received(self, text: str) -> None:
        self.transaction_drawer.append_log(text)
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        if dialog is not None and getattr(self, "_repo_dialog_op_kind", "") in {
            "add",
            "remove",
        }:
            dialog.append_operation_log(text)

    def _queued_upgrade_name_arches(self) -> set[str]:
        """Return ``name.arch`` selectors currently staged for upgrade."""
        return {
            item.payload.name_arch
            for item in self.tree_model.root_item.child_items
            if isinstance(item.payload, PackageInfo)
            and item.payload.state == PackageState.QUEUED_UPGRADE
        }

    def _on_queue_security_updates_only(self) -> None:
        """Queue only pending package updates that resolve a security advisory."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("queue security updates")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return

        newly_queued, already_queued = self.tree_model.queue_upgrade_packages(
            security_only=True
        )
        self._sync_queue_states()
        self.proxy_model.refresh_filter()
        if newly_queued > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "Queued {count} security update for review.",
                    "Queued {count} security updates for review.",
                    newly_queued,
                ).format(count=format_number(newly_queued)),
                6000,
            )
        elif already_queued > 0:
            self.status_bar.showMessage(
                tr("All pending security updates are already queued."), 6000
            )
        else:
            self.status_bar.showMessage(
                tr("No pending security updates are available to queue."), 6000
            )

    def _queue_advisories_for_remediation(
        self,
        advisories: tuple[SecurityAdvisory, ...],
        dialog: object | None = None,
    ) -> None:
        """Queue available updates for packages covered by ``advisories``."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("queue security updates")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return

        targets = advisory_affected_targets(advisories)
        if not targets:
            self.status_bar.showMessage(
                tr("No installed packages match the selected advisory."), 6000
            )
            return

        newly_queued, already_queued = self.tree_model.queue_upgrade_packages(
            advisory_targets=targets
        )
        self._sync_queue_states()
        self.proxy_model.refresh_filter()

        set_queued_fn = (
            getattr(dialog, "set_queued_name_arches", None)
            if is_qobject_alive(dialog)
            else None
        )
        if callable(set_queued_fn):
            set_queued_fn(self._queued_upgrade_name_arches())

        if newly_queued > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "Queued {count} security update for review.",
                    "Queued {count} security updates for review.",
                    newly_queued,
                ).format(count=format_number(newly_queued)),
                6000,
            )
        elif already_queued > 0:
            self.status_bar.showMessage(
                tr("Selected advisory updates are already queued."), 6000
            )
        else:
            self.status_bar.showMessage(
                tr(
                    "No matching installed packages were found in the current package list to queue."
                ),
                6000,
            )

    def _on_header_apply_clicked(self) -> None:
        specs = self.tree_model.get_queued_transaction_specs()
        if specs.total_count == 0:
            if self._pending_updates_map:
                self._on_system_upgrade_requested()
            return
        try:
            request = TransactionRequest.from_values(
                installs=specs.installs,
                removals=specs.removals,
                upgrades=specs.upgrades,
                reinstalls=specs.reinstalls,
                downgrades=specs.downgrades,
                distro_syncs=specs.distro_syncs,
                install_repo_ids=specs.install_repo_ids,
                upgrade_repo_ids=specs.upgrade_repo_ids,
                distro_sync_repo_ids=specs.distro_sync_repo_ids,
            )
        except Dnf5DaemonError as error:
            self._show_transaction_error(error.title, error.detail)
            return
        self._begin_transaction_resolution(request, "staged")

    def _on_manifest_install_plan_requested(self, specs: object) -> None:
        """Build a reviewable DNF5 install plan from an imported manifest comparison."""
        if not isinstance(specs, (list, tuple)):
            return
        cleaned = [str(spec).strip() for spec in specs if str(spec).strip()]
        if not cleaned:
            return
        try:
            request = TransactionRequest.from_values(installs=cleaned)
        except Dnf5DaemonError as error:
            self._show_transaction_error(error.title, error.detail)
            return
        self._begin_transaction_resolution(request, "manifest_import")

    def _begin_transaction_resolution(
        self,
        request: TransactionRequest,
        transaction_kind: str,
        *,
        allow_erasing: bool = False,
    ) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("resolve package transactions")
            )
            self._show_transaction_error(title, detail)
            return
        try:
            self._pending_transaction_kind = transaction_kind
            self._last_transaction_upgrades = [
                *request.upgrades,
                *request.distro_syncs,
            ]
            self._last_transaction_removals = self.tree_model.queued_removal_packages()
            self._last_transaction_plan_items = ()
            self._open_transaction_drawer()
            self.status_bar.showMessage(
                tr("Resolving transaction through Fedora's DNF5 daemon…")
            )
            if allow_erasing or request.allow_erasing:
                self.transaction_controller.resolve(request, allow_erasing=True)
            else:
                self.transaction_controller.resolve(request)
        except Dnf5DaemonError as error:
            self._pending_transaction_kind = ""
            self._last_transaction_upgrades = []
            self._last_transaction_removals = []
            self._last_transaction_plan_items = ()
            self.transaction_drawer.finish_execution_mode(False)
            self._show_transaction_error(error.title, error.detail)

    def _on_dnf_plan_ready(self, plan: object) -> None:
        if not isinstance(plan, TransactionPlan):
            self._show_transaction_error(
                tr("Invalid transaction plan"),
                tr("The DNF5 daemon controller returned an invalid plan object."),
            )
            return
        if not plan.has_changes:
            try:
                QMessageBox.information(
                    cast(QWidget, self),
                    tr("No Package Changes"),
                    tr(
                        "DNF resolved the request successfully, but no package changes are required."
                    ),
                )
            finally:
                if is_qobject_alive(self):
                    self.transaction_controller.discard_ready_plan()
            return

        plan_dialog_cls = _mw_hook(
            "TransactionPlanReviewDialog", TransactionPlanReviewDialog
        )
        readiness_report = None
        if plan.request.is_system_upgrade:
            readiness_report = getattr(
                self, "_last_release_upgrade_readiness_report", None
            )
            if (
                readiness_report is not None
                and getattr(readiness_report, "target_releasever", "")
                != plan.request.system_upgrade_releasever
            ):
                readiness_report = None
        try:
            dialog = plan_dialog_cls(
                plan=plan, parent=self, readiness_report=readiness_report
            )
        except TypeError as exc:
            if "readiness_report" not in str(exc):
                raise
            dialog = plan_dialog_cls(plan=plan, parent=self)

        accepted = False
        comment = ""
        stage_for_boot = False
        download_only = False
        finish_action = "reboot"
        try:
            accepted = dialog.exec() == QDialog.DialogCode.Accepted
            if accepted and is_qobject_alive(dialog):
                comment_fn = getattr(dialog, "transaction_comment", None)
                comment = str(comment_fn()).strip() if callable(comment_fn) else ""
                stage_for_boot = bool(
                    dialog.stage_for_next_boot() or plan.request.is_system_upgrade
                )
                if stage_for_boot:
                    download_only_fn = getattr(dialog, "stage_download_only", None)
                    finish_action_fn = getattr(dialog, "stage_finish_action", None)
                    download_only = (
                        bool(download_only_fn())
                        if callable(download_only_fn)
                        else False
                    )
                    finish_action = (
                        str(finish_action_fn())
                        if callable(finish_action_fn)
                        else "reboot"
                    )
        finally:
            _delete_dialog_later(dialog)

        if not is_qobject_alive(self):
            return
        if not accepted or getattr(self, "_is_closing", False):
            self._last_transaction_plan_items = ()
            self.transaction_controller.discard_ready_plan()
            return

        self._last_transaction_plan_items = snapshot_plan_items(plan)
        installs, removals, upgrades, reinstalls, downgrades = plan.grouped_names()
        if reinstalls or downgrades:
            self.transaction_drawer.set_transaction_preview(
                installs, removals, upgrades, reinstalls, downgrades
            )
        else:
            self.transaction_drawer.set_transaction_preview(
                installs, removals, upgrades
            )
        self.transaction_drawer.start_execution_mode()
        if stage_for_boot:
            self._pending_transaction_kind = (
                "stage_download_only" if download_only else "stage_offline"
            )
            try:
                self.status_bar.showMessage(
                    tr("Downloading packages for offline pre-staging…")
                    if download_only
                    else tr("Staging this transaction for the next boot…")
                )
                if not download_only and finish_action == "reboot" and not comment:
                    self.transaction_controller.stage_ready_plan()
                elif not comment:
                    self.transaction_controller.stage_ready_plan(
                        download_only=download_only,
                        finish_action=finish_action,
                    )
                else:
                    self.transaction_controller.stage_ready_plan(
                        download_only=download_only,
                        finish_action=finish_action,
                        comment=comment,
                    )
            except Dnf5DaemonError as error:
                self._pending_transaction_kind = ""
                self._last_transaction_plan_items = ()
                self.transaction_drawer.finish_execution_mode(False)
                self._show_transaction_error(error.title, error.detail)
            return
        try:
            self.status_bar.showMessage(tr("Awaiting DNF5 daemon authorization…"))
            if comment:
                self.transaction_controller.execute_ready_plan(comment=comment)
            else:
                self.transaction_controller.execute_ready_plan()
        except Dnf5DaemonError as error:
            self._pending_transaction_kind = ""
            self._last_transaction_plan_items = ()
            self.transaction_drawer.finish_execution_mode(False)
            self._show_transaction_error(error.title, error.detail)

    def _on_dnf_plan_discarded(self) -> None:
        if not self.transaction_controller.is_busy:
            self.transaction_drawer.finish_execution_mode(False)
            self.status_bar.showMessage(tr("Transaction plan discarded."))
        self._continue_close_if_requested()

    def _close_transaction_drawer(self) -> None:
        if (
            self.transaction_controller.is_busy
            or self.transaction_controller.has_ready_plan
        ):
            self.status_bar.showMessage(
                tr(
                    "A DNF5 operation is still active. Use Cancel to request a safe daemon cancellation."
                )
            )
            return
        if self.repository_addition_runner.is_running:
            self.status_bar.showMessage(
                tr(
                    "Repository-file addition is still active. Use Cancel to request cancellation."
                )
            )
            return
        if self.repository_deletion_runner.is_running:
            self.status_bar.showMessage(
                tr(
                    "Repository-file deletion is still active. Use Cancel to request termination."
                )
            )
            return
        self.transaction_drawer.hide_animated()
        self.workspace_splitter.setSizes([750, 0])

    def _on_drawer_cancel(self) -> None:
        if self.repository_addition_runner.is_running:
            self.repository_addition_runner.cancel()
            return
        if self.repository_deletion_runner.is_running:
            self.repository_deletion_runner.cancel()
            return
        versionlock_runner = getattr(self, "versionlock_runner", None)
        if versionlock_runner is not None and versionlock_runner.is_running:
            versionlock_runner.cancel()
            return
        mark_runner = getattr(self, "mark_runner", None)
        if mark_runner is not None and mark_runner.is_running:
            mark_runner.cancel()
            return
        if (
            self.transaction_controller.is_busy
            or self.transaction_controller.has_ready_plan
        ):
            self.transaction_controller.request_cancellation()
            return
        self._close_transaction_drawer()

    def _on_drawer_commit(self) -> None:
        if not self.transaction_controller.has_ready_plan:
            return
        self.transaction_drawer.start_execution_mode()
        try:
            self.transaction_controller.execute_ready_plan()
        except Dnf5DaemonError as error:
            self.transaction_drawer.finish_execution_mode(False)
            self._show_transaction_error(error.title, error.detail)

    def _reset_metadata_catalogs(self, *, include_desktop: bool = False) -> None:
        """Drop stale metadata singletons so reloads read fresh host state."""
        _mw_hook("AppStreamCatalog", AppStreamCatalog).reset_instance()
        _mw_hook("FedoraCompsCatalog", FedoraCompsCatalog).reset_instance()
        if include_desktop:
            _mw_hook("SystemDesktopIndex", SystemDesktopIndex).reset_instance()
        provider = getattr(self, "icon_provider", None)
        if provider is not None:
            invalidate_fn = getattr(provider, "invalidate_catalog", None)
            if callable(invalidate_fn):
                invalidate_fn()

    def _on_transaction_finished(self, success: bool, detail: str) -> None:
        transaction_kind = self._pending_transaction_kind
        self.transaction_drawer.finish_execution_mode(success)
        refresh_offline = getattr(self, "_start_offline_status_check", None)
        if success:
            if transaction_kind in {"stage_offline", "stage_download_only"}:
                self.tree_model.clear_all_queued()
                self._sync_queue_states()
                if detail:
                    self.status_bar.showMessage(
                        tr(
                            "Transaction staged, but DNF session cleanup reported an error. See the transaction log."
                        )
                    )
                elif transaction_kind == "stage_download_only":
                    self.status_bar.showMessage(
                        tr(
                            "Packages downloaded and verified for offline pre-staging (not yet scheduled for next boot)."
                        )
                    )
                else:
                    self.status_bar.showMessage(
                        tr("Transaction staged for application during the next boot.")
                    )
                if callable(refresh_offline):
                    refresh_offline(
                        prompt_reboot_if_ready=(transaction_kind == "stage_offline")
                    )
            else:
                self.status_bar.showMessage(tr("Transaction completed successfully."))
                if transaction_kind == "system_upgrade":
                    self._pending_updates_map.clear()
                else:
                    for package in self._last_transaction_upgrades:
                        self._pending_updates_map.pop(package, None)
                    for pkg_info in self._last_transaction_removals:
                        self._pending_updates_map.pop(pkg_info.name_arch, None)
                        self._orphan_cache.discard(pkg_info.full_nevra)
                        self._user_installed_cache.discard(pkg_info.full_nevra)

                remaining_updates = len(self._pending_updates_map)
                remaining_security = sum(
                    1
                    for update in self._pending_updates_map.values()
                    if getattr(update, "is_security", False)
                )
                self.header.update_available_updates_badge(
                    remaining_updates, security_count=remaining_security
                )
                if self.proxy_model.category_filter == "updates_available":
                    self.header.set_updates_view_active(
                        True, remaining_updates, security_count=remaining_security
                    )
                self.sidebar.update_category_counts(
                    {
                        "updates_available": remaining_updates,
                        "orphans": len(self._orphan_cache),
                    }
                )
                cache_cls = _mw_hook("SQLiteCapabilityCache", SQLiteCapabilityCache)
                cache_cls.get_instance().invalidate()
                self._reset_metadata_catalogs(include_desktop=True)
                self.tree_model.clear_all_queued()
                self._sync_queue_states()
                self._load_packages()
                self.proxy_model.refresh_filter()
                if detail:
                    self.status_bar.showMessage(
                        tr(
                            "Transaction completed, but DNF session cleanup reported an error. See the transaction log."
                        )
                    )
                if callable(refresh_offline):
                    refresh_offline(prompt_reboot_if_ready=False)
                plan_items = tuple(getattr(self, "_last_transaction_plan_items", ()))
                self._last_transaction_plan_items = ()
                restart_check = getattr(self, "_start_restart_impact_check", None)
                if callable(restart_check):
                    restart_check(plan_items)
                kernel_dialog = _live_tracked_dialog(self, "_active_kernel_dialog")
                load_kernels = getattr(self, "_load_installed_kernels", None)
                if (
                    kernel_dialog is not None
                    and callable(load_kernels)
                    and not getattr(self, "_close_after_transaction", False)
                ):
                    load_kernels()
        else:
            self.status_bar.showMessage(
                tr("Transaction failed or was cancelled: {detail}").format(
                    detail=detail
                )
            )
            if transaction_kind in {
                "stage_offline",
                "stage_download_only",
            } and callable(refresh_offline):
                refresh_offline(prompt_reboot_if_ready=False)
        self._pending_transaction_kind = ""
        self._last_transaction_upgrades = []
        self._last_transaction_removals = []
        self._last_transaction_plan_items = ()
        self._continue_close_if_requested()

    def _on_maintenance_finished(self, action: str, success: bool, detail: str) -> None:
        self._repo_dialog_op_kind = ""
        self.transaction_drawer.finish_execution_mode(success)
        offline_banner = getattr(self, "offline_banner", None)
        if action in _OFFLINE_MAINTENANCE_ACTIONS and offline_banner is not None:
            offline_banner.set_busy(False)
        if success and action not in _OFFLINE_MAINTENANCE_ACTIONS:
            self._reset_metadata_catalogs()
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        if dialog is not None and action not in _OFFLINE_MAINTENANCE_ACTIONS:
            if success:
                dialog.finish_operation(
                    True, tr("Completed: {action}.").format(action=action)
                )
            else:
                self._repo_inline_error_handled = True
                dialog.finish_operation(
                    False,
                    tr("Failed to {action}").format(action=action),
                    detail=detail,
                )
            if not getattr(self, "_close_after_transaction", False):
                self._load_repositories_from_daemon()
        if action in _OFFLINE_MAINTENANCE_ACTIONS:
            if success:
                offline_messages = {
                    "schedule offline update": tr(
                        "Pre-staged offline update scheduled for the next boot."
                    ),
                    "cancel pending boot update": tr(
                        "Pending next-boot update cancelled; downloaded packages remain cached."
                    ),
                    "clean staged update cache": tr(
                        "Staged offline update cache cleaned."
                    ),
                    "set offline finish action": tr(
                        "Offline update finish action updated."
                    ),
                }
                self.status_bar.showMessage(offline_messages[action])
            else:
                self.status_bar.showMessage(
                    tr("Offline update action failed: {detail}").format(detail=detail)
                )
            refresh_offline = getattr(self, "_start_offline_status_check", None)
            if callable(refresh_offline):
                refresh_offline(prompt_reboot_if_ready=False)
        else:
            self.status_bar.showMessage(
                tr("DNF5 daemon completed: {action}.").format(action=action)
                if success
                else tr("DNF5 daemon failed to {action}: {detail}").format(
                    action=action, detail=detail
                )
            )
        self._continue_close_if_requested()

    def _run_offline_maintenance_action(
        self, action_fn: Callable[[], None], *, status_text: str
    ) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("manage staged offline updates")
            )
            self._show_transaction_error(title, detail)
            return

        offline_banner = getattr(self, "offline_banner", None)
        if offline_banner is not None:
            offline_banner.set_busy(True)
        self.status_bar.showMessage(status_text)
        try:
            action_fn()
        except Dnf5DaemonError as error:
            if offline_banner is not None:
                offline_banner.set_busy(False)
            refresh_offline = getattr(self, "_start_offline_status_check", None)
            if callable(refresh_offline):
                refresh_offline(prompt_reboot_if_ready=False)
            self._show_transaction_error(error.title, error.detail)

    def _on_offline_schedule_requested(self) -> None:
        self._run_offline_maintenance_action(
            self.transaction_controller.schedule_offline_transaction,
            status_text=tr(
                "Requesting authorization to schedule the pre-staged update for the next boot…"
            ),
        )

    def _on_offline_cancel_requested(self) -> None:
        self._run_offline_maintenance_action(
            self.transaction_controller.cancel_offline_transaction,
            status_text=tr(
                "Requesting authorization to cancel the pending next-boot update…"
            ),
        )

    def _on_offline_clean_requested(self) -> None:
        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Clean Staged Offline Cache?"),
            tr(
                "This cancels any scheduled next-boot update and deletes downloaded "
                "offline packages and transaction metadata from DNF's cache. Continue?"
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes or not _window_still_active(self):
            return
        self._run_offline_maintenance_action(
            self.transaction_controller.clean_offline_transaction,
            status_text=tr(
                "Requesting authorization to clean the staged offline update cache…"
            ),
        )

    def _on_offline_finish_action_requested(self, action: str) -> None:
        self._run_offline_maintenance_action(
            lambda: self.transaction_controller.set_offline_finish_action(action),
            status_text=tr(
                "Requesting authorization to update the offline finish action…"
            ),
        )

    def _on_offline_reboot_requested(self) -> None:
        status = getattr(self, "_offline_status", None)
        if not isinstance(status, OfflineTransactionStatus):
            return
        self._prompt_reboot_to_apply_offline_update(status)

    def _on_post_update_reboot_requested(self) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_host_reboot_control:
            return
        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Restart System to Complete Live Updates?"),
            tr(
                "Core system packages (such as the kernel, glibc, or systemd) were "
                "updated in the running system.\n\n"
                "Save all open work before restarting now."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes and _window_still_active(self):
            self._start_system_reboot()

    def _prompt_reboot_to_apply_offline_update(
        self, status: OfflineTransactionStatus
    ) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_host_reboot_control:
            return
        if status.poweroff_after:
            message = tr(
                "Your system is scheduled to install the staged DNF5 update during the "
                "next restart and power off automatically once complete.\n\n"
                "Save all open work before restarting now."
            )
        else:
            message = tr(
                "Your system is scheduled to install the staged DNF5 update during the "
                "next restart and boot back into Fedora once complete.\n\n"
                "Save all open work before restarting now."
            )
        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Restart System to Apply Staged Update?"),
            message,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes and _window_still_active(self):
            self._start_system_reboot()

    def _start_system_reboot(self) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_host_reboot_control:
            if environment.is_flatpak:
                self._show_transaction_error(
                    tr("Restart from Flatpak is unavailable"),
                    tr(
                        "Dendro's Flatpak sandbox does not access systemd-logind. "
                        "Restart your computer from your desktop menu to apply the staged update."
                    ),
                )
            else:
                self._show_transaction_error(
                    tr("System restart control is unavailable"),
                    tr(
                        "Dendro only triggers system restarts on traditional mutable Fedora hosts."
                    ),
                )
            return

        if getattr(self, "current_reboot_worker", None) is not None:
            return

        offline_banner = getattr(self, "offline_banner", None)
        if offline_banner is not None:
            offline_banner.set_busy(True)
        self.status_bar.showMessage(tr("Requesting system restart via systemd-logind…"))

        worker_cls = _mw_hook("SystemRebootWorker", SystemRebootWorker)
        worker: Any = None
        try:
            worker = worker_cls()
            self.current_reboot_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.succeeded,
                self._on_system_reboot_succeeded,
                worker,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.failed,
                self._on_system_reboot_failed,
                worker,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is None or worker is getattr(self, "current_reboot_worker", None):
                self.current_reboot_worker = None
            if offline_banner is not None:
                offline_banner.set_busy(False)
            self._show_transaction_error(
                tr("System restart failed"),
                f"{type(error).__name__}: {error}",
            )

    def _on_system_reboot_succeeded(self, worker: SystemRebootWorker) -> None:
        if worker is not getattr(self, "current_reboot_worker", None):
            return
        self.current_reboot_worker = None
        self.status_bar.showMessage(
            tr("System restart requested; waiting for session shutdown…")
        )

    def _on_system_reboot_failed(
        self, worker: SystemRebootWorker, title: str, detail: str
    ) -> None:
        if worker is not getattr(self, "current_reboot_worker", None):
            return
        self.current_reboot_worker = None
        offline_banner = getattr(self, "offline_banner", None)
        if offline_banner is not None:
            offline_banner.set_busy(False)
        refresh_offline = getattr(self, "_start_offline_status_check", None)
        if callable(refresh_offline):
            refresh_offline(prompt_reboot_if_ready=False)
        self.status_bar.showMessage(f"{title}: {detail}")
        self._show_transaction_error(title, detail)

    def _on_repository_addition_finished(self, success: bool, detail: str) -> None:
        _finish_repo_runner_operation(
            self,
            success=success,
            detail=detail,
            success_message=tr("Repository configuration file added."),
            failure_title=tr("Repository addition failed"),
            clear_address=True,
        )

    def _on_repository_deletion_finished(self, success: bool, detail: str) -> None:
        _finish_repo_runner_operation(
            self,
            success=success,
            detail=detail,
            success_message=tr("Repository configuration file deleted."),
            failure_title=tr("Repository deletion failed"),
        )

    def _on_dnf_resolution_failed(self, request: object, error: object) -> None:
        if not isinstance(error, Dnf5DaemonResolutionError):
            self._on_dnf_operation_failed(
                getattr(error, "title", tr("Unable to resolve transaction")),
                getattr(error, "detail", str(error)),
            )
            return
        if (
            error.allow_erasing_attempted
            or not error.is_allow_erasing_actionable
            or not isinstance(request, TransactionRequest)
            or getattr(self, "_close_after_transaction", False)
        ):
            title = (
                tr("Protected System Package Cannot Be Removed")
                if error.requires_protected_removal
                else error.title
            )
            self._on_dnf_operation_failed(title, error.detail)
            return

        transaction_kind = getattr(self, "_pending_transaction_kind", "") or "queued"
        self.transaction_drawer.finish_execution_mode(False)
        self.status_bar.showMessage(f"{error.title}: {error.detail}")
        prompt_body = f"{error.detail}\n\n" + tr(
            "Allow DNF5 to erase conflicting packages and re-resolve the transaction plan? "
            "You will still review every removal before applying any changes."
        )
        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Dependency Conflict Requires Package Removal"),
            prompt_body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if not is_qobject_alive(self):
            return
        if reply == QMessageBox.StandardButton.Yes and not getattr(
            self, "_is_closing", False
        ):
            self._begin_transaction_resolution(
                request, transaction_kind, allow_erasing=True
            )
            return

        self._pending_transaction_kind = ""
        self._last_transaction_upgrades = []
        self._last_transaction_removals = []
        self._last_transaction_plan_items = ()
        self._continue_close_if_requested()

    def _on_dnf_operation_failed(self, title: str, detail: str) -> None:
        if getattr(self, "_repo_inline_error_handled", False):
            self._repo_inline_error_handled = False
            self.status_bar.showMessage(f"{title}: {detail}")
            self._continue_close_if_requested()
            return
        self.transaction_drawer.finish_execution_mode(False)
        if (
            not self.transaction_controller.is_busy
            and not self.transaction_controller.has_ready_plan
        ):
            self._pending_transaction_kind = ""
            self._last_transaction_upgrades = []
            self._last_transaction_removals = []
            self._last_transaction_plan_items = ()
        self.status_bar.showMessage(f"{title}: {detail}")
        self._show_transaction_error(title, detail)
        if is_qobject_alive(self):
            self._continue_close_if_requested()

    def _show_transaction_error(self, title: str, detail: str) -> None:
        QMessageBox.critical(cast(QWidget, self), title, detail)


__all__ = (
    "AppStreamCatalog",
    "CompsGroupPackageMetadataWorker",
    "CompsGroupsDialog",
    "CompsGroupsQueryWorker",
    "DnfHistoryDialog",
    "DnfHistoryInfoWorker",
    "DnfHistoryWorker",
    "FedoraCompsCatalog",
    "FedoraReleaseDiscoveryResult",
    "FedoraReleasesQueryWorker",
    "FlatpakInventoryDialog",
    "LocalRpmInspectionWorker",
    "LocalRpmInstallDialog",
    "MainWindowTransactionsMixin",
    "QMessageBox",
    "RecentChangesWorker",
    "RepoManagerDialog",
    "RepositoryKeyImportDialog",
    "RepositoryListWorker",
    "SQLiteCapabilityCache",
    "SecurityAdvisoryDialog",
    "SecurityAdvisoryWorker",
    "SystemDesktopIndex",
    "SystemRebootWorker",
    "SystemReleaseUpgradeDialog",
    "TransactionPlanReviewDialog",
    "_window_host_environment",
    "is_running_in_flatpak",
    "start_flatpak_refresh",
)
