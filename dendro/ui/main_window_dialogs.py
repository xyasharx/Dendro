# dendro/ui/main_window_dialogs.py
"""MainWindow mixin handling dialog launches and dialog-driven worker queries."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, cast

from PyQt6.QtCore import QModelIndex, QThreadPool
from PyQt6.QtWidgets import (
    QDialog,
    QFileDialog,
    QMessageBox,
    QSplitter,
    QStatusBar,
    QWidget,
)

from dendro.core.backend import (
    DnfHistoryInfoWorker,
    DnfHistoryWorker,
    FedoraReleaseDiscoveryResult,
    FedoraReleasesQueryWorker,
    HistoryEntry,
    HistoryPackageChange,
    LocalRpmInspectionResult,
    LocalRpmInspectionWorker,
    PackageInfo,
    PackageState,
    PackageVersionsQueryWorker,
    RecentChangesSummary,
    RecentChangesWorker,
    SecurityAdvisoryWorker,
    build_local_fallback_targets,
    detect_current_fedora_release,
    is_running_in_flatpak,
)
from dendro.core.dnf5daemon import (
    Dnf5DaemonError,
    DnfPackageRecord,
    OfflineTransactionStatus,
    PackageRepoVersions,
    RepositoryKeyPrompt,
    RepositoryListWorker,
    SecurityAdvisory,
    TransactionRequest,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel, TreeItem
from dendro.core.release_upgrade_readiness import (
    ReleaseUpgradeReadinessReport,
    ReleaseUpgradeReadinessWorker,
)
from dendro.core.rpmostree_status import RpmOstreeHostStatus
from dendro.core.worker_lifecycle import (
    cancel_worker,
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.advisory_dialog import SecurityAdvisoryDialog
from dendro.ui.appimage_dialog import AppImageManagerDialog, start_appimage_refresh
from dendro.ui.downgrade_dialog import (
    DowngradePackageDialog,
    InstallVersionDialog,
    _BasePackageVersionDialog,
)
from dendro.ui.flatpak_dialog import FlatpakInventoryDialog, start_flatpak_refresh
from dendro.ui.history_dialog import DnfHistoryDialog
from dendro.ui.host_dialogs import LocalRpmInstallDialog
from dendro.ui.key_import_dialog import RepositoryKeyImportDialog
from dendro.ui.main_window_maintenance_dialogs import (
    MainWindowMaintenanceDialogsMixin,
    _cancel_tracked_worker,
    _delete_dialog_later,
    _live_tracked_dialog,
    _mw_hook,
)
from dendro.ui.manifest_export_dialog import SystemManifestDialog
from dendro.ui.offline_diagnostics_dialog import OfflineDiagnosticsDialog
from dendro.ui.repo_dialog import RepoManagerDialog
from dendro.ui.system_upgrade_dialog import SystemReleaseUpgradeDialog
from dendro.ui.window_presentation import (
    window_host_environment as _window_host_environment,
)

if TYPE_CHECKING:
    from dendro.core.dnf5daemon import Dnf5DaemonClient
    from dendro.core.repository_addition import RepositoryAdditionRunner
    from dendro.core.repository_deletion import RepositoryDeletionRunner
    from dendro.core.transaction_controller import DnfTransactionController
    from dendro.ui.transaction_drawer import TransactionDrawer

LOGGER = logging.getLogger(__name__)


def _bound_dialog_slot(owner: Any, method_name: str, fallback: Any) -> Any:
    """Return ``owner.<method_name>`` or bind ``fallback`` for bare test doubles."""
    candidate = getattr(owner, method_name, None)
    if callable(candidate):
        return candidate
    return fallback.__get__(owner, type(owner))


class MainWindowDialogsMixin(MainWindowMaintenanceDialogsMixin):
    """Modal dialogs and supporting worker queries for repos, history, RPMs, and groups."""

    if TYPE_CHECKING:
        thread_pool: QThreadPool
        status_bar: QStatusBar
        workspace_splitter: QSplitter
        tree_model: DependencyTreeModel
        proxy_model: PackageFilterProxyModel
        dnf_client: Dnf5DaemonClient
        transaction_controller: DnfTransactionController
        transaction_drawer: TransactionDrawer
        repository_addition_runner: RepositoryAdditionRunner
        repository_deletion_runner: RepositoryDeletionRunner

        def _on_manifest_install_plan_requested(self, specs: object) -> None: ...

        current_local_rpm_inspection_worker: LocalRpmInspectionWorker | None
        _local_rpm_inspection_request_serial: int
        current_package_versions_worker: PackageVersionsQueryWorker | None
        _package_versions_request_serial: int
        current_fedora_releases_worker: FedoraReleasesQueryWorker | None
        _fedora_releases_request_serial: int
        current_release_upgrade_readiness_worker: ReleaseUpgradeReadinessWorker | None
        _release_upgrade_readiness_serial: int
        current_repository_worker: RepositoryListWorker | None
        _repository_refresh_after_current_worker: bool
        current_history_worker: DnfHistoryWorker | None
        current_history_info_worker: DnfHistoryInfoWorker | None
        current_recent_changes_worker: RecentChangesWorker | None
        current_advisories_worker: SecurityAdvisoryWorker | None
        _advisories_request_serial: int
        _active_repo_dialog: RepoManagerDialog | None
        _repo_dialog_op_kind: str
        _offline_status: OfflineTransactionStatus | None
        current_offline_boot_list_worker: Any
        current_offline_boot_log_worker: Any
        _offline_diagnostics_dialog: OfflineDiagnosticsDialog | None
        _rpmostree_status: RpmOstreeHostStatus | None
        _all_packages_cache: list[PackageInfo]

        def _set_theme_choice(self, choice: str) -> None: ...
        def _apply_language_choice(self, preference: str) -> None: ...
        def _on_update_schedule_changed(self, hours: int) -> None: ...
        def _on_metered_policy_changed(self, skip_metered: bool) -> None: ...
        def _on_tray_notifications_toggled(self, enabled: bool) -> None: ...
        def _on_close_to_tray_toggled(self, enabled: bool) -> None: ...
        def _on_query_error(self, pkg_name: str, message: str) -> None: ...
        def _sync_queue_states(self) -> None: ...
        def _show_clipboard_status(self, text: str) -> None: ...
        def _navigate_to_package(self, package: PackageInfo | str) -> None: ...
        def _find_local_package_item(self, target: str) -> TreeItem | None: ...
        def _open_transaction_drawer(self) -> None: ...
        def _begin_transaction_resolution(
            self,
            request: TransactionRequest,
            transaction_kind: str,
            *,
            allow_erasing: bool = False,
        ) -> None: ...
        def _show_transaction_error(self, title: str, detail: str) -> None: ...
        def _queued_upgrade_name_arches(self) -> set[str]: ...
        def _queue_advisories_for_remediation(
            self,
            advisories: tuple[SecurityAdvisory, ...],
            dialog: object | None = None,
        ) -> None: ...
        def _on_offline_schedule_requested(self) -> None: ...
        def _on_offline_cancel_requested(self) -> None: ...
        def _on_offline_clean_requested(self) -> None: ...
        def _on_offline_reboot_requested(self) -> None: ...
        def _start_offline_status_check(
            self, *, prompt_reboot_if_ready: bool = False
        ) -> None: ...

    # -------------------------------------------------------------------------
    # Settings, Manifest, Repository Key & Local RPM Dialogs
    # -------------------------------------------------------------------------
    def _open_settings_dialog(self) -> None:
        from dendro.ui.settings_dialog import DendroSettingsDialog

        dlg = DendroSettingsDialog(
            cast(QWidget, self),
            host_environment=_mw_hook(
                "_window_host_environment", _window_host_environment
            )(self),
        )
        dlg.epoch_display_toggled.connect(self.tree_model.set_show_epoch)
        dlg.theme_changed.connect(self._set_theme_choice)
        dlg.language_changed.connect(self._apply_language_choice)
        dlg.update_check_schedule_changed.connect(self._on_update_schedule_changed)
        dlg.metered_network_policy_changed.connect(self._on_metered_policy_changed)
        dlg.tray_notifications_toggled.connect(self._on_tray_notifications_toggled)
        dlg.close_to_tray_toggled.connect(self._on_close_to_tray_toggled)
        dlg.export_manifest_requested.connect(self._open_manifest_export_dialog)
        dlg.manage_versionlocks_requested.connect(self._open_versionlock_dialog)
        dlg.scan_config_drift_requested.connect(self._open_config_drift_dialog)
        try:
            dlg.exec()
        finally:
            _delete_dialog_later(dlg)

    def _open_manifest_export_dialog(self) -> None:
        """Open the system manifest export/import-compare dialog."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        dialog = SystemManifestDialog(
            packages=getattr(self, "_all_packages_cache", ()),
            rpmostree_status=getattr(self, "_rpmostree_status", None),
            host_environment=host_env_fn(self),
            thread_pool=self.thread_pool,
            parent=cast(QWidget, self),
        )
        dialog.install_plan_requested.connect(self._on_manifest_install_plan_requested)
        try:
            dialog.exec()
        finally:
            _delete_dialog_later(dialog)

    def _ask_about_repository_key(self, prompt: RepositoryKeyPrompt) -> bool:
        """Ask whether this repository's signing key may be trusted."""
        dialog: Any = None
        try:
            key_dialog_cls = _mw_hook(
                "RepositoryKeyImportDialog", RepositoryKeyImportDialog
            )
            dialog = key_dialog_cls(prompt, self)
            accepted = dialog.exec() == QDialog.DialogCode.Accepted
            if accepted and is_qobject_alive(dialog):
                dialog.apply_remembered_choice()
            return accepted
        except Exception:
            LOGGER.exception("Could not ask about a repository signing key.")
            return False
        finally:
            _delete_dialog_later(dialog)

    def _open_local_rpm_dialog(self) -> None:
        """Let the user choose a local ``.rpm`` package file for inspection/install."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        if host_env_fn(self).is_flatpak:
            QMessageBox.information(
                cast(QWidget, self),
                tr("Local RPM Installation Is Unavailable"),
                tr(
                    "Flatpak Dendro does not expose the host filesystem or run host commands. "
                    "Open this RPM with an RPM-host Dendro installation instead."
                ),
            )
            return
        path, _selected_filter = QFileDialog.getOpenFileName(
            cast(QWidget, self),
            tr("Open Local RPM Package"),
            "",
            tr("RPM Packages (*.rpm)"),
        )
        if path and is_qobject_alive(self) and not getattr(self, "_is_closing", False):
            self.open_local_rpm(path)

    def open_local_rpm(self, file_path: str) -> None:
        """Inspect a standalone RPM in a worker before opening its install prompt."""
        clean_path = file_path.strip() if isinstance(file_path, str) else ""
        if not clean_path or "\x00" in clean_path:
            return
        flatpak_fn = _mw_hook("is_running_in_flatpak", is_running_in_flatpak)
        if flatpak_fn():
            QMessageBox.information(
                cast(QWidget, self),
                tr("Local RPM Installation Is Unavailable"),
                tr(
                    "Flatpak Dendro does not expose the host filesystem or run host commands. "
                    "Open this RPM with an RPM-host Dendro installation instead."
                ),
            )
            return

        self._local_rpm_inspection_request_serial += 1
        request_serial = self._local_rpm_inspection_request_serial
        _cancel_tracked_worker(self, "current_local_rpm_inspection_worker")

        worker_cls = _mw_hook("LocalRpmInspectionWorker", LocalRpmInspectionWorker)
        worker: Any = None
        self.status_bar.showMessage(
            tr("Inspecting local package: {name}...").format(
                name=os.path.basename(clean_path)
            )
        )
        try:
            worker = worker_cls(clean_path)
            self.current_local_rpm_inspection_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.inspected,
                _bound_dialog_slot(
                    self,
                    "_on_local_rpm_inspected",
                    MainWindowDialogsMixin._on_local_rpm_inspected,
                ),
                worker,
                request_serial,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.failed,
                _bound_dialog_slot(
                    self,
                    "_on_local_rpm_inspection_failed",
                    MainWindowDialogsMixin._on_local_rpm_inspection_failed,
                ),
                worker,
                request_serial,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if request_serial == self._local_rpm_inspection_request_serial and (
                worker is None or worker is self.current_local_rpm_inspection_worker
            ):
                self.current_local_rpm_inspection_worker = None
                QMessageBox.warning(
                    cast(QWidget, self),
                    tr("Could Not Inspect RPM File"),
                    tr("Dendro could not start inspection of:")
                    + f"\n{clean_path}\n\n{type(error).__name__}: {error}",
                )

    def _on_local_rpm_inspected(
        self,
        worker: LocalRpmInspectionWorker,
        request_serial: int,
        file_path: str,
        info: LocalRpmInspectionResult | None,
    ) -> None:
        if (
            request_serial != self._local_rpm_inspection_request_serial
            or worker is not self.current_local_rpm_inspection_worker
        ):
            return
        self.current_local_rpm_inspection_worker = None
        if getattr(self, "_is_closing", False):
            return
        if info is None:
            self.status_bar.showMessage(
                tr("Could not parse the RPM package header for '{path}'.").format(
                    path=file_path
                ),
                8000,
            )
            QMessageBox.warning(
                cast(QWidget, self),
                tr("Invalid RPM File"),
                tr("Could not parse RPM package header:") + f"\n{file_path}",
            )
            return

        self.status_bar.showMessage(
            tr("Inspected local RPM file '{path}'.").format(path=file_path), 3000
        )
        dlg_cls = _mw_hook("LocalRpmInstallDialog", LocalRpmInstallDialog)
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        dlg = dlg_cls(info, self, host_environment=host_env_fn(self))
        dlg.install_requested.connect(self._on_install_local_rpm_requested)
        try:
            dlg.exec()
        finally:
            _delete_dialog_later(dlg)

    def _on_local_rpm_inspection_failed(
        self,
        worker: LocalRpmInspectionWorker,
        request_serial: int,
        file_path: str,
        detail: str,
    ) -> None:
        if (
            request_serial != self._local_rpm_inspection_request_serial
            or worker is not self.current_local_rpm_inspection_worker
        ):
            return
        self.current_local_rpm_inspection_worker = None
        self.status_bar.showMessage(
            tr("Could not inspect local RPM file '{path}': {detail}").format(
                path=file_path, detail=detail
            ),
            8000,
        )
        QMessageBox.warning(
            cast(QWidget, self),
            tr("Could Not Inspect RPM File"),
            tr("Dendro could not inspect:") + f"\n{file_path}\n\n{detail}",
        )

    def _on_install_local_rpm_requested(self, file_path: str) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("install a local RPM file")
            )
            self._show_transaction_error(title, detail)
            return
        try:
            request = TransactionRequest.from_values(installs=[file_path])
        except Dnf5DaemonError as error:
            self._show_transaction_error(error.title, error.detail)
            return
        self._begin_transaction_resolution(request, "local_rpm")

    # -------------------------------------------------------------------------
    # Downgrade, Install Version/Repo, Sync & System Release Upgrade Dialogs
    # -------------------------------------------------------------------------
    def _open_version_picker_dialog(
        self,
        source_index: QModelIndex,
        *,
        action_label: str,
        dialog_hook_name: str,
        default_dialog_cls: type[_BasePackageVersionDialog],
        on_selected: Callable[[QModelIndex, PackageInfo, DnfPackageRecord], None],
    ) -> None:
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_mutations:
            _title, detail = environment.dnf5_daemon_unavailable(action_label)
            self.status_bar.showMessage(detail, 6000)
            return
        if not environment.supports_dnf5_daemon_queries:
            self.status_bar.showMessage(
                environment.feature_unavailable(tr("Repository version inspection")),
                6000,
            )
            return
        if not source_index.isValid():
            return
        item: TreeItem | None = source_index.internalPointer()
        if item is None or not isinstance(item.payload, PackageInfo):
            return
        package = item.payload

        _cancel_tracked_worker(self, "current_package_versions_worker")
        self._package_versions_request_serial += 1
        request_serial = self._package_versions_request_serial

        resolve_hook = getattr(self, "_resolve_window_hook", None)
        dialog_cls = (
            resolve_hook(dialog_hook_name, default_dialog_cls)
            if callable(resolve_hook)
            else _mw_hook(dialog_hook_name, default_dialog_cls)
        )
        dialog = dialog_cls(package, self)
        worker_cls = (
            resolve_hook("PackageVersionsQueryWorker", PackageVersionsQueryWorker)
            if callable(resolve_hook)
            else _mw_hook("PackageVersionsQueryWorker", PackageVersionsQueryWorker)
        )
        worker: Any = None
        try:
            worker = worker_cls(
                package.name,
                arch=package.arch,
                installed_evr=package.evr_tuple,
            )
            self.current_package_versions_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.loaded,
                MainWindowDialogsMixin._on_downgrade_versions_loaded.__get__(
                    self, type(self)
                ),
                dialog,
                request_serial,
                package.name,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.failed,
                MainWindowDialogsMixin._on_downgrade_versions_failed.__get__(
                    self, type(self)
                ),
                dialog,
                request_serial,
                package.name,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if request_serial == self._package_versions_request_serial:
                self._package_versions_request_serial += 1
            if worker is not None and self.current_package_versions_worker is worker:
                self.current_package_versions_worker = None
            dialog.set_error(f"{type(error).__name__}: {error}")

        chosen = None
        try:
            accepted = dialog.exec() == QDialog.DialogCode.Accepted
            if accepted and is_qobject_alive(dialog):
                chosen = dialog.selected_record()
        finally:
            if is_qobject_alive(self):
                if request_serial == self._package_versions_request_serial:
                    self._package_versions_request_serial += 1
                if worker is not None:
                    cancel_worker(worker)
                    if self.current_package_versions_worker is worker:
                        self.current_package_versions_worker = None
            elif worker is not None:
                cancel_worker(worker)
            _delete_dialog_later(dialog)

        if (
            chosen is None
            or not is_qobject_alive(self)
            or getattr(self, "_is_closing", False)
        ):
            return
        fresh_item = self.tree_model.item_for_package(package)
        if fresh_item is None:
            return
        target_index = self.tree_model.createIndex(fresh_item.row(), 0, fresh_item)
        on_selected(target_index, package, chosen)

    def _open_downgrade_dialog(self, source_index: QModelIndex) -> None:
        def _apply_downgrade(
            target_index: QModelIndex,
            package: PackageInfo,
            chosen: DnfPackageRecord,
        ) -> None:
            if self.tree_model.set_package_queue_state(
                target_index,
                PackageState.QUEUED_DOWNGRADE,
                target_spec=chosen.full_nevra,
                target_version=chosen.evr,
            ):
                self.status_bar.showMessage(
                    tr("Queued downgrade of {name} to {version}.").format(
                        name=package.name, version=chosen.evr
                    ),
                    4000,
                )

        MainWindowDialogsMixin._open_version_picker_dialog(
            self,
            source_index,
            action_label=tr("downgrade packages"),
            dialog_hook_name="DowngradePackageDialog",
            default_dialog_cls=DowngradePackageDialog,
            on_selected=_apply_downgrade,
        )

    def _open_install_version_dialog(self, source_index: QModelIndex) -> None:
        def _apply_install_choice(
            target_index: QModelIndex,
            package: PackageInfo,
            chosen: DnfPackageRecord,
        ) -> None:
            if self.tree_model.set_package_queue_state(
                target_index,
                PackageState.QUEUED_INSTALL,
                target_spec=chosen.full_nevra,
                target_version=chosen.evr,
                target_repo=chosen.repository,
            ):
                repo_label = chosen.repository or tr("Unknown")
                self.status_bar.showMessage(
                    tr(
                        "Queued {name} ({version} from {repo}) for installation."
                    ).format(
                        name=package.name,
                        version=chosen.evr,
                        repo=repo_label,
                    ),
                    4000,
                )

        MainWindowDialogsMixin._open_version_picker_dialog(
            self,
            source_index,
            action_label=tr("install packages"),
            dialog_hook_name="InstallVersionDialog",
            default_dialog_cls=InstallVersionDialog,
            on_selected=_apply_install_choice,
        )

    def _on_downgrade_versions_loaded(
        self,
        dialog: _BasePackageVersionDialog,
        request_serial: int,
        expected_name: str,
        pkg_name: str,
        versions: object,
    ) -> None:
        if (
            request_serial != self._package_versions_request_serial
            or pkg_name != expected_name
            or not isinstance(versions, PackageRepoVersions)
            or not is_qobject_alive(dialog)
        ):
            return
        dialog.set_versions(versions)

    def _on_downgrade_versions_failed(
        self,
        dialog: _BasePackageVersionDialog,
        request_serial: int,
        expected_name: str,
        pkg_name: str,
        detail: str,
    ) -> None:
        if (
            request_serial != self._package_versions_request_serial
            or pkg_name != expected_name
            or not is_qobject_alive(dialog)
        ):
            return
        dialog.set_error(detail)

    def _sync_package_to_repo_version(self, source_index: QModelIndex) -> None:
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_mutations:
            _title, detail = environment.dnf5_daemon_unavailable(
                tr("sync packages to repository versions")
            )
            self.status_bar.showMessage(detail, 6000)
            return
        if not environment.supports_dnf5_daemon_queries:
            self.status_bar.showMessage(
                environment.feature_unavailable(tr("Repository version inspection")),
                6000,
            )
            return
        if not source_index.isValid():
            return
        item: TreeItem | None = source_index.internalPointer()
        if item is None or not isinstance(item.payload, PackageInfo):
            return
        package = item.payload

        _cancel_tracked_worker(self, "current_package_versions_worker")
        self._package_versions_request_serial += 1
        request_serial = self._package_versions_request_serial

        resolve_hook = getattr(self, "_resolve_window_hook", None)
        worker_cls = (
            resolve_hook("PackageVersionsQueryWorker", PackageVersionsQueryWorker)
            if callable(resolve_hook)
            else _mw_hook("PackageVersionsQueryWorker", PackageVersionsQueryWorker)
        )
        worker: Any = None
        self.status_bar.showMessage(
            tr("Checking repository versions for {name}…").format(name=package.name)
        )
        try:
            worker = worker_cls(
                package.name,
                arch=package.arch,
                installed_evr=package.evr_tuple,
            )
            self.current_package_versions_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.loaded,
                MainWindowDialogsMixin._on_sync_versions_loaded.__get__(
                    self, type(self)
                ),
                worker,
                request_serial,
                package,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.failed,
                MainWindowDialogsMixin._on_sync_versions_failed.__get__(
                    self, type(self)
                ),
                worker,
                request_serial,
                package.name,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if request_serial == self._package_versions_request_serial:
                self._package_versions_request_serial += 1
            if worker is not None and self.current_package_versions_worker is worker:
                self.current_package_versions_worker = None
            self.status_bar.showMessage(f"{type(error).__name__}: {error}", 6000)

    def _on_sync_versions_loaded(
        self,
        worker: object,
        request_serial: int,
        package: PackageInfo,
        pkg_name: str,
        versions: object,
    ) -> None:
        if (
            request_serial != self._package_versions_request_serial
            or pkg_name != package.name
            or not isinstance(versions, PackageRepoVersions)
        ):
            return
        if self.current_package_versions_worker is worker:
            self.current_package_versions_worker = None
        if versions.sync_target is None:
            self.status_bar.showMessage(
                tr("No build of {name} was found in enabled repositories.").format(
                    name=package.name
                ),
                5000,
            )
            return
        if not versions.sync_needed:
            self.status_bar.showMessage(
                tr("{name} ({version}) already matches the repository version.").format(
                    name=package.name, version=package.full_version
                ),
                5000,
            )
            return
        fresh_item = self.tree_model.item_for_package(package)
        if fresh_item is None:
            return
        target_index = self.tree_model.createIndex(fresh_item.row(), 0, fresh_item)
        if self.tree_model.set_package_queue_state(
            target_index,
            PackageState.QUEUED_DISTRO_SYNC,
            target_spec=package.name_arch,
            target_version=versions.sync_target.evr,
        ):
            self.status_bar.showMessage(
                tr("Queued {name} to sync to {version}.").format(
                    name=package.name, version=versions.sync_target.evr
                ),
                4000,
            )

    def _on_sync_versions_failed(
        self,
        worker: object,
        request_serial: int,
        expected_name: str,
        pkg_name: str,
        detail: str,
    ) -> None:
        if (
            request_serial != self._package_versions_request_serial
            or pkg_name != expected_name
        ):
            return
        if self.current_package_versions_worker is worker:
            self.current_package_versions_worker = None
        self.status_bar.showMessage(detail, 6000)

    def _open_system_release_upgrade_dialog(self) -> None:
        """Open the guided Fedora system release upgrade assistant wizard."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("upgrade the Fedora system release")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return

        if (
            self.transaction_controller.is_busy
            or self.transaction_controller.has_ready_plan
        ):
            QMessageBox.information(
                cast(QWidget, self),
                tr("Transaction Already Active"),
                tr(
                    "Finish or discard the current transaction before starting a system release upgrade."
                ),
            )
            return

        detect_fn = _mw_hook(
            "detect_current_fedora_release", detect_current_fedora_release
        )
        current_release = detect_fn(
            offline_status=getattr(self, "_offline_status", None)
        )
        dialog_cls = _mw_hook("SystemReleaseUpgradeDialog", SystemReleaseUpgradeDialog)
        dialog = dialog_cls(current_release, parent=self)

        worker_cls = _mw_hook("FedoraReleasesQueryWorker", FedoraReleasesQueryWorker)
        self._start_fedora_releases_discovery(dialog, worker_cls, current_release)

        connect_scoped_signal(
            self,
            dialog.refresh_releases_requested,
            self._start_fedora_releases_discovery,
            dialog,
            worker_cls,
            current_release,
        )

        readiness_worker_cls = _mw_hook(
            "ReleaseUpgradeReadinessWorker", ReleaseUpgradeReadinessWorker
        )
        if hasattr(dialog, "readiness_requested"):
            connect_scoped_signal(
                self,
                dialog.readiness_requested,
                self._start_release_upgrade_readiness_check,
                dialog,
                readiness_worker_cls,
                current_release,
            )

        selected_request: TransactionRequest | None = None
        try:
            if dialog.exec() == QDialog.DialogCode.Accepted and is_qobject_alive(
                dialog
            ):
                selected_request = dialog.selected_request()
        finally:
            if is_qobject_alive(self):
                self._fedora_releases_request_serial = (
                    getattr(self, "_fedora_releases_request_serial", 0) + 1
                )
                _cancel_tracked_worker(self, "current_fedora_releases_worker")
                self._release_upgrade_readiness_serial = (
                    getattr(self, "_release_upgrade_readiness_serial", 0) + 1
                )
                _cancel_tracked_worker(self, "current_release_upgrade_readiness_worker")
            _delete_dialog_later(dialog)

        if (
            selected_request is not None
            and is_qobject_alive(self)
            and not getattr(self, "_is_closing", False)
        ):
            self._begin_transaction_resolution(
                selected_request, "fedora_release_upgrade"
            )

    def _start_fedora_releases_discovery(
        self,
        dialog: SystemReleaseUpgradeDialog,
        worker_cls: Any,
        current_release: Any,
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        _cancel_tracked_worker(self, "current_fedora_releases_worker")
        serial = getattr(self, "_fedora_releases_request_serial", 0) + 1
        self._fedora_releases_request_serial = serial
        dialog.set_discovery_loading()
        worker: Any = None
        try:
            worker = worker_cls(current_release)
            self.current_fedora_releases_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.loaded,
                self._on_fedora_releases_loaded,
                dialog,
                worker,
                serial,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception:
            if serial == getattr(self, "_fedora_releases_request_serial", 0):
                self._fedora_releases_request_serial = serial + 1
            if (
                worker is not None
                and getattr(self, "current_fedora_releases_worker", None) is worker
            ):
                self.current_fedora_releases_worker = None
            if is_qobject_alive(dialog):
                dialog.set_discovery_result(
                    FedoraReleaseDiscoveryResult(
                        targets=build_local_fallback_targets(current_release),
                        source="local",
                        notice=tr(
                            "Could not start online release lookup; showing local release suggestions."
                        ),
                    )
                )

    def _on_fedora_releases_loaded(
        self,
        dialog: SystemReleaseUpgradeDialog,
        worker: object,
        serial: int,
        result: object,
    ) -> None:
        if serial != getattr(
            self, "_fedora_releases_request_serial", 0
        ) or not isinstance(result, FedoraReleaseDiscoveryResult):
            return
        if getattr(self, "current_fedora_releases_worker", None) is worker:
            self.current_fedora_releases_worker = None
        if is_qobject_alive(dialog):
            dialog.set_discovery_result(result)

    def _start_release_upgrade_readiness_check(
        self,
        dialog: SystemReleaseUpgradeDialog,
        worker_cls: Any,
        current_release: Any,
        target_releasever: str = "",
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        _cancel_tracked_worker(self, "current_release_upgrade_readiness_worker")
        serial = getattr(self, "_release_upgrade_readiness_serial", 0) + 1
        self._release_upgrade_readiness_serial = serial
        dialog.set_readiness_loading(target_releasever)

        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        worker: Any = None
        try:
            worker = worker_cls(
                current_release=current_release,
                target_releasever=target_releasever,
                environment=environment,
                dnf_client=getattr(self, "dnf_client", None),
                in_flatpak=is_running_in_flatpak(),
                probe_network=True,
            )
            self.current_release_upgrade_readiness_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.loaded,
                self._on_release_upgrade_readiness_loaded,
                dialog,
                worker,
                serial,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.failed,
                self._on_release_upgrade_readiness_failed,
                dialog,
                worker,
                serial,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as exc:
            if serial == getattr(self, "_release_upgrade_readiness_serial", 0):
                self._release_upgrade_readiness_serial = serial + 1
            if (
                worker is not None
                and getattr(self, "current_release_upgrade_readiness_worker", None)
                is worker
            ):
                self.current_release_upgrade_readiness_worker = None
            if is_qobject_alive(dialog):
                dialog.set_readiness_error(
                    tr("Unable to check release-upgrade readiness"),
                    str(exc),
                )

    def _on_release_upgrade_readiness_loaded(
        self,
        dialog: SystemReleaseUpgradeDialog,
        worker: object,
        serial: int,
        report: object,
    ) -> None:
        if serial != getattr(
            self, "_release_upgrade_readiness_serial", 0
        ) or not isinstance(report, ReleaseUpgradeReadinessReport):
            return
        if getattr(self, "current_release_upgrade_readiness_worker", None) is worker:
            self.current_release_upgrade_readiness_worker = None
        self._last_release_upgrade_readiness_report = report
        if is_qobject_alive(dialog):
            dialog.set_readiness_report(report)

    def _on_release_upgrade_readiness_failed(
        self,
        dialog: SystemReleaseUpgradeDialog,
        worker: object,
        serial: int,
        title: str,
        detail: str,
    ) -> None:
        if serial != getattr(self, "_release_upgrade_readiness_serial", 0):
            return
        if getattr(self, "current_release_upgrade_readiness_worker", None) is worker:
            self.current_release_upgrade_readiness_worker = None
        if is_qobject_alive(dialog):
            dialog.set_readiness_error(str(title), str(detail))

    # -------------------------------------------------------------------------
    # Repositories, History, Advisories, Flatpak & Comps Groups Dialogs
    # -------------------------------------------------------------------------
    def _open_repo_dialog(self) -> None:
        repo_dialog_cls = _mw_hook("RepoManagerDialog", RepoManagerDialog)
        dialog = repo_dialog_cls(self)
        self._active_repo_dialog = dialog
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("manage DNF5 repositories")
            )
            dialog.set_read_only_mode(True, note=detail)
            dialog.set_load_error(title, detail)
            connect_scoped_signal(
                self,
                dialog.finished,
                self._on_repo_dialog_finished,
                dialog,
            )
            try:
                dialog.exec()
            finally:
                if is_qobject_alive(self):
                    self._clear_active_repo_dialog(dialog)
                _delete_dialog_later(dialog)
            return
        if self.repository_addition_runner.is_running:
            self._repo_dialog_op_kind = "add"
            dialog.start_operation(
                tr("Adding repository configuration…"), cancellable=True
            )
        elif self.repository_deletion_runner.is_running:
            self._repo_dialog_op_kind = "remove"
            dialog.start_operation(
                tr("Removing repository configuration…"), cancellable=True
            )
        elif self.transaction_controller.is_busy and getattr(
            self, "_repo_dialog_op_kind", ""
        ) in {"clean_cache", "toggle"}:
            dialog.start_operation(
                tr("Running repository maintenance through DNF5…"),
                cancellable=False,
                cancel_tooltip=tr(
                    "DNF5 daemon maintenance calls cannot be cancelled mid-flight."
                ),
            )
        dialog.repo_toggle_requested.connect(self._on_repo_toggle_requested)
        dialog.repo_add_requested.connect(self._on_repo_add_requested)
        dialog.repo_remove_requested.connect(self._on_repo_remove_requested)
        dialog.clean_cache_requested.connect(self._on_clean_cache_requested)
        dialog.refresh_requested.connect(self._load_repositories_from_daemon)
        dialog.cancel_operation_requested.connect(self._on_repo_dialog_cancel_requested)
        connect_scoped_signal(
            self,
            dialog.finished,
            self._on_repo_dialog_finished,
            dialog,
        )
        self._load_repositories_from_daemon()
        try:
            dialog.exec()
        finally:
            if is_qobject_alive(self):
                self._clear_active_repo_dialog(dialog)
            _delete_dialog_later(dialog)

    def _on_repo_dialog_finished(
        self, dialog: RepoManagerDialog, _result: int = 0
    ) -> None:
        self._clear_active_repo_dialog(dialog)

    def _clear_active_repo_dialog(self, dialog: RepoManagerDialog) -> None:
        if self._active_repo_dialog is not dialog:
            return
        self._active_repo_dialog = None
        if hasattr(self, "_repository_refresh_after_current_worker"):
            self._repository_refresh_after_current_worker = False
        _cancel_tracked_worker(self, "current_repository_worker")
        op_kind = getattr(self, "_repo_dialog_op_kind", "")
        still_running = (
            self.repository_addition_runner.is_running
            or self.repository_deletion_runner.is_running
            or (
                self.transaction_controller.is_busy
                and op_kind in {"clean_cache", "toggle"}
            )
        )
        if still_running and self.transaction_drawer.isHidden():
            self.workspace_splitter.setSizes([450, 320])
            self.transaction_drawer.show_animated()

    def _on_repo_dialog_cancel_requested(self) -> None:
        if self.repository_addition_runner.is_running:
            self.repository_addition_runner.cancel()
        elif self.repository_deletion_runner.is_running:
            self.repository_deletion_runner.cancel()

    def _load_repositories_from_daemon(self) -> None:
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        if dialog is None:
            return
        if self.current_repository_worker is not None:
            self._repository_refresh_after_current_worker = True
            return
        try:
            self.dnf_client.ensure_available()
        except Dnf5DaemonError as error:
            dialog.set_load_error(error.title, error.detail)
            return
        dialog.set_loading(True)
        worker_cls = _mw_hook("RepositoryListWorker", RepositoryListWorker)
        worker: Any = None
        try:
            worker = worker_cls(self.dnf_client)
            self.current_repository_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.loaded,
                self._on_daemon_repositories_loaded,
                worker,
                dialog,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.failed,
                self._on_daemon_repositories_failed,
                worker,
                dialog,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is None or worker is self.current_repository_worker:
                self.current_repository_worker = None
                self._repository_refresh_after_current_worker = False
                if _live_tracked_dialog(self, "_active_repo_dialog") is dialog:
                    dialog.set_load_error(
                        tr("Could Not Load Repositories"),
                        tr(
                            "Could not start the repository query: {error_type}: {error}"
                        ).format(error_type=type(error).__name__, error=error),
                    )

    def _on_daemon_repositories_loaded(
        self,
        worker: RepositoryListWorker,
        dialog: RepoManagerDialog,
        repositories: Any,
    ) -> None:
        if worker is not self.current_repository_worker:
            return
        self.current_repository_worker = None
        refresh_after_current_worker = self._repository_refresh_after_current_worker
        self._repository_refresh_after_current_worker = False
        if _live_tracked_dialog(self, "_active_repo_dialog") is dialog:
            dialog.set_repositories(repositories)
        if refresh_after_current_worker:
            self._load_repositories_from_daemon()

    def _on_daemon_repositories_failed(
        self,
        worker: RepositoryListWorker,
        dialog: RepoManagerDialog,
        title: str,
        detail: str,
    ) -> None:
        if worker is not self.current_repository_worker:
            return
        self.current_repository_worker = None
        refresh_after_current_worker = self._repository_refresh_after_current_worker
        self._repository_refresh_after_current_worker = False
        if _live_tracked_dialog(self, "_active_repo_dialog") is dialog:
            dialog.set_load_error(title, detail)
        if refresh_after_current_worker:
            self._load_repositories_from_daemon()

    def _on_repo_add_requested(self, repository_url: str) -> None:
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        self._repo_dialog_op_kind = "add"
        self.transaction_drawer.start_execution_mode()
        if dialog is not None:
            dialog.start_operation(
                tr("Downloading and validating repository configuration…"),
                cancellable=True,
            )
        else:
            self._open_transaction_drawer()
        try:
            self.repository_addition_runner.add_from_url(repository_url)
        except Dnf5DaemonError as error:
            self._repo_dialog_op_kind = ""
            self.transaction_drawer.finish_execution_mode(False)
            live_dialog = _live_tracked_dialog(self, "_active_repo_dialog")
            if live_dialog is not None:
                live_dialog.finish_operation(False, error.title, detail=error.detail)
            else:
                self._show_transaction_error(error.title, error.detail)

    def _on_repo_remove_requested(self, repo_id: str, repo_file: str) -> None:
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        self._repo_dialog_op_kind = "remove"
        self.transaction_drawer.start_execution_mode()
        if dialog is not None:
            dialog.start_operation(
                tr("Removing repository '{repo_id}'…").format(repo_id=repo_id),
                cancellable=True,
            )
        else:
            self._open_transaction_drawer()
        try:
            self.repository_deletion_runner.delete(repo_file)
        except Dnf5DaemonError as error:
            self._repo_dialog_op_kind = ""
            self.transaction_drawer.finish_execution_mode(False)
            live_dialog = _live_tracked_dialog(self, "_active_repo_dialog")
            if live_dialog is not None:
                live_dialog.finish_operation(False, error.title, detail=error.detail)
            else:
                self._show_transaction_error(error.title, error.detail)

    def _on_clean_cache_requested(self, cache_type: str = "all") -> None:
        normalized = (cache_type or "all").strip().casefold() or "all"
        status_messages = {
            "expire-cache": tr("Refreshing DNF repository metadata through DNF5…"),
            "packages": tr("Cleaning downloaded DNF packages through DNF5…"),
            "metadata": tr("Cleaning DNF repository metadata through DNF5…"),
            "dbcache": tr("Cleaning DNF database cache through DNF5…"),
            "all": tr("Cleaning DNF package cache through DNF5…"),
        }
        status_text = status_messages.get(
            normalized, tr("Cleaning DNF package cache through DNF5…")
        )
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        self._repo_dialog_op_kind = "clean_cache"
        self.transaction_drawer.start_execution_mode()
        if dialog is not None:
            dialog.start_operation(
                status_text,
                cancellable=False,
                cancel_tooltip=tr(
                    "DNF5 daemon maintenance calls cannot be cancelled mid-flight."
                ),
            )
        else:
            self._open_transaction_drawer()
        try:
            if normalized == "all":
                self.transaction_controller.clean_cache()
            else:
                self.transaction_controller.clean_cache(normalized)
        except Dnf5DaemonError as error:
            self._repo_dialog_op_kind = ""
            self.transaction_drawer.finish_execution_mode(False)
            live_dialog = _live_tracked_dialog(self, "_active_repo_dialog")
            if live_dialog is not None:
                live_dialog.finish_operation(False, error.title, detail=error.detail)
            else:
                self._show_transaction_error(error.title, error.detail)

    def _on_repo_toggle_requested(self, repo_id: str, enable: bool) -> None:
        dialog = _live_tracked_dialog(self, "_active_repo_dialog")
        self._repo_dialog_op_kind = "toggle"
        self.transaction_drawer.start_execution_mode()
        description = (
            tr("Enabling repository '{repo_id}'…").format(repo_id=repo_id)
            if enable
            else tr("Disabling repository '{repo_id}'…").format(repo_id=repo_id)
        )
        if dialog is not None:
            dialog.start_operation(
                description,
                cancellable=False,
                cancel_tooltip=tr(
                    "DNF5 daemon maintenance calls cannot be cancelled mid-flight."
                ),
            )
        else:
            self._open_transaction_drawer()
        try:
            self.transaction_controller.set_repository_enabled(repo_id, enable)
        except Dnf5DaemonError as error:
            self._repo_dialog_op_kind = ""
            self.transaction_drawer.finish_execution_mode(False)
            live_dialog = _live_tracked_dialog(self, "_active_repo_dialog")
            if live_dialog is not None:
                live_dialog.finish_operation(False, error.title, detail=error.detail)
                self._load_repositories_from_daemon()
            else:
                self._show_transaction_error(error.title, error.detail)

    def _open_history_dialog(self, package_name: str = "") -> None:
        cleaned_package = package_name.strip() if isinstance(package_name, str) else ""
        history_dialog_cls = _mw_hook("DnfHistoryDialog", DnfHistoryDialog)
        dialog = history_dialog_cls(self)
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            _title, reason = environment.dnf5_daemon_unavailable(
                tr("copy terminal undo commands")
            )
            dialog.set_undo_supported(False, tooltip=reason)
        if cleaned_package:
            set_scope_fn = getattr(dialog, "set_package_scope", None)
            if callable(set_scope_fn):
                set_scope_fn(cleaned_package)

        connect_scoped_signal(
            self,
            dialog.refresh_requested,
            self._on_history_refresh_requested,
            dialog,
            cleaned_package,
        )
        pkg_filter_signal = getattr(dialog, "package_filter_requested", None)
        if pkg_filter_signal is not None:
            connect_scoped_signal(
                self,
                pkg_filter_signal,
                self._load_dnf_history,
                dialog,
            )
        tx_info_signal = getattr(dialog, "transaction_info_requested", None)
        if tx_info_signal is not None:
            connect_scoped_signal(
                self,
                tx_info_signal,
                self._load_history_entry_info,
                dialog,
            )
        recent_signal = getattr(dialog, "recent_changes_requested", None)
        if recent_signal is not None:
            connect_scoped_signal(
                self,
                recent_signal,
                self._on_history_recent_changes_requested,
                dialog,
            )
        nav_signal = getattr(dialog, "package_navigate_requested", None)
        if nav_signal is not None:
            connect_scoped_signal(
                self,
                nav_signal,
                self._on_history_package_navigate,
                dialog,
            )
        reverse_signal = getattr(dialog, "reverse_preview_requested", None)
        if reverse_signal is not None:
            connect_scoped_signal(
                self,
                reverse_signal,
                self._on_history_reverse_preview_requested,
                dialog,
            )

        self._load_dnf_history(dialog, cleaned_package)
        try:
            dialog.exec()
        finally:
            if is_qobject_alive(self):
                _cancel_tracked_worker(self, "current_history_worker")
                _cancel_tracked_worker(self, "current_history_info_worker")
                _cancel_tracked_worker(self, "current_recent_changes_worker")
            _delete_dialog_later(dialog)

    def _on_history_refresh_requested(
        self, dialog: DnfHistoryDialog, fallback_package: str
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        pkg_scope = (
            dialog.package_scope()
            if callable(getattr(dialog, "package_scope", None))
            else fallback_package
        )
        self._load_dnf_history(dialog, pkg_scope)

    def _on_history_recent_changes_requested(
        self,
        dialog: DnfHistoryDialog,
        since: int | None,
        include_advisory: bool,
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        self._load_recent_changes(
            dialog, since=since, include_advisory=include_advisory
        )

    def _load_dnf_history(
        self, dialog: DnfHistoryDialog, package_name: str = ""
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        cleaned_package = package_name.strip() if isinstance(package_name, str) else ""
        if cleaned_package:
            self.status_bar.showMessage(
                tr("Loading DNF history for {package}...").format(
                    package=cleaned_package
                )
            )
        else:
            self.status_bar.showMessage(tr("Loading DNF transaction history..."))
        _cancel_tracked_worker(self, "current_history_worker")
        request_serial = dialog.set_history_loading()
        worker_cls = _mw_hook("DnfHistoryWorker", DnfHistoryWorker)
        worker: Any = None
        try:
            worker = (
                worker_cls(package_name=cleaned_package)
                if cleaned_package
                else worker_cls()
            )
            self.current_history_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.history_loaded,
                self._on_dnf_history_loaded,
                dialog,
                request_serial,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.error_occurred,
                self._on_dnf_history_failed,
                dialog,
                request_serial,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                worker is not None
                and getattr(self, "current_history_worker", None) is worker
            ):
                self.current_history_worker = None
            self._on_dnf_history_failed(
                dialog,
                request_serial,
                "",
                tr("Could not start DNF history loading: {error_type}: {error}").format(
                    error_type=type(error).__name__, error=error
                ),
            )

    def _on_dnf_history_loaded(
        self, dialog: DnfHistoryDialog, request_serial: int, entries: list[HistoryEntry]
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        if dialog.set_history_entries_if_current(request_serial, entries):
            self.status_bar.showMessage(tr("DNF transaction history loaded."), 3000)

    def _on_dnf_history_failed(
        self,
        dialog: DnfHistoryDialog,
        request_serial: int,
        package_name: str,
        detail: str,
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        if dialog.set_history_error_if_current(request_serial, package_name, detail):
            self._on_query_error(package_name, detail)

    def _load_history_entry_info(self, dialog: DnfHistoryDialog, tx_id: int) -> None:
        if not is_qobject_alive(dialog):
            return
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if (
            not environment.supports_dnf5_daemon_queries
            and not environment.supports_dnf_cli_queries
        ):
            set_err = getattr(dialog, "set_transaction_info_error", None)
            if callable(set_err):
                set_err(
                    tx_id,
                    tr(
                        "Per-package diffs are provided by DNF5 daemon 5.4+ or host CLI 'dnf5 history info'."
                    ),
                )
            return
        _cancel_tracked_worker(self, "current_history_info_worker")
        worker_cls = _mw_hook("DnfHistoryInfoWorker", DnfHistoryInfoWorker)
        worker: Any = None
        try:
            worker = worker_cls(tx_id)
            self.current_history_info_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.history_info_loaded,
                self._on_history_info_loaded,
                dialog,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.error_occurred,
                self._on_history_info_failed,
                dialog,
                tx_id,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                worker is not None
                and getattr(self, "current_history_info_worker", None) is worker
            ):
                self.current_history_info_worker = None
            if is_qobject_alive(dialog):
                dialog.set_transaction_info_error(
                    tx_id, f"{type(error).__name__}: {error}"
                )

    def _on_history_info_loaded(
        self, dialog: DnfHistoryDialog, loaded_tx_id: int, packages: object
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        seq = (
            tuple(pkg for pkg in packages if isinstance(pkg, HistoryPackageChange))
            if isinstance(packages, (list, tuple))
            else ()
        )
        dialog.set_transaction_packages_if_current(loaded_tx_id, list(seq))

    def _on_history_info_failed(
        self,
        dialog: DnfHistoryDialog,
        target_id: int,
        _tx_str: str,
        detail: str,
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        dialog.set_transaction_info_error(target_id, detail)

    def _load_recent_changes(
        self,
        dialog: DnfHistoryDialog,
        *,
        since: int | None,
        include_advisory: bool,
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        self.status_bar.showMessage(
            tr("Loading recently changed packages and applied advisories...")
        )
        _cancel_tracked_worker(self, "current_recent_changes_worker")
        request_serial = dialog.set_recent_changes_loading()
        worker_cls = _mw_hook("RecentChangesWorker", RecentChangesWorker)
        worker: Any = None
        try:
            worker = worker_cls(since=since, include_advisory=include_advisory)
            self.current_recent_changes_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.recent_changes_loaded,
                self._on_recent_changes_loaded,
                dialog,
                request_serial,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.error_occurred,
                self._on_recent_changes_failed,
                dialog,
                request_serial,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if (
                worker is not None
                and getattr(self, "current_recent_changes_worker", None) is worker
            ):
                self.current_recent_changes_worker = None
            self._on_recent_changes_failed(
                dialog,
                request_serial,
                "",
                tr(
                    "Could not start recent-changes query: {error_type}: {error}"
                ).format(error_type=type(error).__name__, error=error),
            )

    def _on_recent_changes_loaded(
        self,
        dialog: DnfHistoryDialog,
        request_serial: int,
        summary: object,
    ) -> None:
        if not isinstance(summary, RecentChangesSummary) or not is_qobject_alive(
            dialog
        ):
            return
        if dialog.set_recent_changes_if_current(request_serial, summary):
            self.status_bar.showMessage(tr("Recent package changes loaded."), 3000)

    def _on_recent_changes_failed(
        self,
        dialog: DnfHistoryDialog,
        request_serial: int,
        package_name: str,
        detail: str,
    ) -> None:
        if not is_qobject_alive(dialog):
            return
        if dialog.set_recent_changes_error_if_current(
            request_serial, package_name, detail
        ):
            self.status_bar.showMessage(
                tr("Could not load recent package changes: {detail}").format(
                    detail=detail
                ),
                6000,
            )

    def _on_history_package_navigate(
        self, dialog: DnfHistoryDialog, pkg_target: str
    ) -> None:
        find_fn = getattr(self, "_find_local_package_item", None)
        item = find_fn(pkg_target) if callable(find_fn) else None
        if item is None:
            message = tr("Package '{name}' is not installed locally.").format(
                name=pkg_target
            )
            self.status_bar.showMessage(message, 4000)
            if is_qobject_alive(dialog):
                status_lbl = getattr(dialog, "status_label", None)
                if status_lbl is not None and is_qobject_alive(status_lbl):
                    status_lbl.setText(message)
            return
        if is_qobject_alive(dialog):
            dialog.accept()
        if item.payload is not None:
            self._navigate_to_package(item.payload)

    def _on_history_reverse_preview_requested(
        self, dialog: DnfHistoryDialog, entry: object
    ) -> None:
        from dendro.core.dnf5daemon import build_reverse_transaction_preview

        if not isinstance(entry, HistoryEntry):
            return
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("preview reverse package transactions")
            )
            QMessageBox.information(dialog, title, detail)
            return
        if (
            self.transaction_controller.is_busy
            or self.transaction_controller.has_ready_plan
        ):
            QMessageBox.information(
                dialog,
                tr("Transaction Review Already Active"),
                tr(
                    "Finish or discard the current transaction plan before previewing another transaction."
                ),
            )
            return
        try:
            preview = build_reverse_transaction_preview(entry.packages)
        except Dnf5DaemonError as error:
            self._show_transaction_error(error.title, error.detail)
            return

        body = (
            tr(
                "Fedora's DNF5 daemon exposes read-only history without a native transaction rollback RPC."
            )
            + "\n\n"
            + tr(
                "Dendro can resolve an approximate inverse transaction for #{id} ({count} package actions) "
                "via Goal.resolve and open the Transaction Plan Review before anything is modified."
            ).format(id=entry.id, count=format_number(preview.reversible_count))
        )
        if preview.skipped_items:
            shown = ", ".join(preview.skipped_items[:6])
            remaining = len(preview.skipped_items) - 6
            if remaining > 0:
                shown = f"{shown}, +{format_number(remaining)}"
            body += "\n\n" + tr("Skipped non-reversible entries: {items}").format(
                items=shown
            )
        reply = QMessageBox.question(
            dialog,
            tr("Preview Approximate Reverse Plan?"),
            body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if (
            reply != QMessageBox.StandardButton.Yes
            or not is_qobject_alive(self)
            or getattr(self, "_is_closing", False)
        ):
            return
        if is_qobject_alive(dialog):
            dialog.accept()
        self._begin_transaction_resolution(preview.request, "history_reverse")

    def _open_advisories_dialog(self) -> None:
        """Fetch pending security advisories, then show them."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_queries:
            _title, detail = environment.dnf5_daemon_unavailable(
                tr("read security advisories")
            )
            self._show_transaction_error(tr("Security advisories unavailable"), detail)
            return
        _cancel_tracked_worker(self, "current_advisories_worker")
        request_serial = getattr(self, "_advisories_request_serial", 0) + 1
        self._advisories_request_serial = request_serial
        self.status_bar.showMessage(tr("Reading security advisories..."))
        worker_cls = _mw_hook("SecurityAdvisoryWorker", SecurityAdvisoryWorker)
        worker: Any = None
        try:
            worker = worker_cls()
            self.current_advisories_worker = worker
            connect_scoped_signal(
                self,
                worker.signals.security_advisories_loaded,
                _bound_dialog_slot(
                    self,
                    "_on_scoped_advisories_loaded",
                    MainWindowDialogsMixin._on_scoped_advisories_loaded,
                ),
                worker,
                request_serial,
                worker=worker,
            )
            connect_scoped_signal(
                self,
                worker.signals.error_occurred,
                _bound_dialog_slot(
                    self,
                    "_on_scoped_advisories_failed",
                    MainWindowDialogsMixin._on_scoped_advisories_failed,
                ),
                worker,
                request_serial,
                worker=worker,
            )
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if request_serial == getattr(self, "_advisories_request_serial", 0):
                self._advisories_request_serial = request_serial + 1
            if (
                worker is not None
                and getattr(self, "current_advisories_worker", None) is worker
            ):
                self.current_advisories_worker = None
            self._on_advisories_failed(
                tr("Could not start the advisory query"),
                f"{type(error).__name__}: {error}",
            )

    def _on_scoped_advisories_loaded(
        self,
        worker: SecurityAdvisoryWorker,
        request_serial: int,
        advisories: object,
    ) -> None:
        if request_serial != getattr(self, "_advisories_request_serial", 0):
            return
        if getattr(self, "current_advisories_worker", None) is worker:
            self.current_advisories_worker = None
        if getattr(self, "_is_closing", False):
            return
        self._on_advisories_loaded(advisories)

    def _on_scoped_advisories_failed(
        self,
        worker: SecurityAdvisoryWorker,
        request_serial: int,
        title: str,
        detail: str,
    ) -> None:
        if request_serial != getattr(self, "_advisories_request_serial", 0):
            return
        if getattr(self, "current_advisories_worker", None) is worker:
            self.current_advisories_worker = None
        if getattr(self, "_is_closing", False):
            return
        self._on_advisories_failed(title, detail)

    def _on_advisories_failed(self, title: str, detail: str) -> None:
        """Report a failed advisory query where the user asked for it."""
        self.status_bar.showMessage(tr("Error: {detail}").format(detail=detail), 8000)
        self._show_transaction_error(
            title or tr("Could not read security advisories"), detail
        )

    def _on_advisories_loaded(self, advisories: object) -> None:
        seq = advisories if isinstance(advisories, (list, tuple)) else ()
        entries = tuple(item for item in seq if isinstance(item, SecurityAdvisory))
        if not entries:
            self.status_bar.showMessage(
                tr("No security advisory affects an installed package."), 5000
            )
        else:
            total = len(entries)
            self.status_bar.showMessage(
                tr_plural(
                    "{count} security advisory affects installed packages.",
                    "{count} security advisories affect installed packages.",
                    total,
                ).format(count=format_number(total)),
                5000,
            )
        dialog_cls = _mw_hook("SecurityAdvisoryDialog", SecurityAdvisoryDialog)
        dialog = dialog_cls(entries, self)
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        configure_ro = getattr(dialog, "configure_host_read_only", None)
        if callable(configure_ro) and not environment.supports_dnf5_daemon_mutations:
            _title, reason = environment.dnf5_daemon_unavailable(
                tr("queue security updates")
            )
            configure_ro(True, reason)
        set_queued_fn = getattr(dialog, "set_queued_name_arches", None)
        if callable(set_queued_fn):
            set_queued_fn(self._queued_upgrade_name_arches())
        copied_signal = getattr(dialog, "advisory_copied", None)
        if copied_signal is not None:
            copied_signal.connect(self._show_clipboard_status)
        queue_one_signal = getattr(dialog, "queue_affected_requested", None)
        if queue_one_signal is not None:
            connect_scoped_signal(
                self,
                queue_one_signal,
                self._on_advisory_queue_one_requested,
                dialog,
            )
        queue_all_signal = getattr(dialog, "queue_all_security_requested", None)
        if queue_all_signal is not None:
            connect_scoped_signal(
                self,
                queue_all_signal,
                self._on_advisory_queue_all_requested,
                dialog,
            )
        try:
            dialog.exec()
        finally:
            _delete_dialog_later(dialog)

    def _on_advisory_queue_one_requested(self, dialog: object, adv: object) -> None:
        if isinstance(adv, SecurityAdvisory):
            self._queue_advisories_for_remediation((adv,), dialog)

    def _on_advisory_queue_all_requested(self, dialog: object, advs: object) -> None:
        seq = advs if isinstance(advs, (list, tuple)) else ()
        self._queue_advisories_for_remediation(
            tuple(item for item in seq if isinstance(item, SecurityAdvisory)),
            dialog,
        )

    def _open_flatpak_dialog(self) -> None:
        dialog_cls = _mw_hook("FlatpakInventoryDialog", FlatpakInventoryDialog)
        refresh_fn = _mw_hook("start_flatpak_refresh", start_flatpak_refresh)
        dialog = dialog_cls(self)
        try:
            refresh_fn(dialog, getattr(dialog, "_thread_pool", self.thread_pool))
            dialog.exec()
        finally:
            _delete_dialog_later(dialog)

    def _open_appimage_dialog(self) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_appimage_management:
            self.status_bar.showMessage(
                environment.feature_unavailable(tr("AppImage management")),
                6000,
            )
            return
        dialog_cls = _mw_hook("AppImageManagerDialog", AppImageManagerDialog)
        refresh_fn = _mw_hook("start_appimage_refresh", start_appimage_refresh)
        dialog = dialog_cls(self)
        try:
            refresh_fn(dialog, getattr(dialog, "_thread_pool", self.thread_pool))
            dialog.exec()
        finally:
            _delete_dialog_later(dialog)

    def _open_offline_diagnostics_dialog(self) -> None:
        # Show offline transaction status, recovery guidance, and prior logs.
        from dendro.core.dnf_workers import (
            OfflineBootListWorker,
            OfflineBootLogWorker,
        )
        from dendro.core.offline_diagnostics import (
            OfflineBootListResult,
            OfflineLogResult,
        )

        dialog_cls = _mw_hook("OfflineDiagnosticsDialog", OfflineDiagnosticsDialog)
        dialog = dialog_cls(self)
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        dialog.set_environment(environment)
        dialog.set_status(getattr(self, "_offline_status", None))
        self._offline_diagnostics_dialog = dialog

        def _load_boots() -> None:
            if not is_qobject_alive(self) or not is_qobject_alive(dialog):
                return
            _cancel_tracked_worker(self, "current_offline_boot_list_worker")
            dialog.set_boots_loading(True)
            worker: Any = None
            try:
                worker = OfflineBootListWorker(is_flatpak=environment.is_flatpak)
                self.current_offline_boot_list_worker = worker
                connect_scoped_signal(
                    self,
                    worker.signals.loaded,
                    _bound_dialog_slot(
                        self,
                        "_on_offline_boots_loaded",
                        MainWindowDialogsMixin._on_offline_boots_loaded,
                    ),
                    dialog,
                    worker,
                    worker=worker,
                )
                start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
            except Exception as error:
                if (
                    worker is None
                    or getattr(self, "current_offline_boot_list_worker", None) is worker
                ):
                    self.current_offline_boot_list_worker = None
                if is_qobject_alive(dialog):
                    dialog.set_boots_loading(False)
                    dialog.set_boots_result(
                        OfflineBootListResult(error=f"{type(error).__name__}: {error}")
                    )

        def _load_log(boot_id: str) -> None:
            if not is_qobject_alive(self) or not is_qobject_alive(dialog):
                return
            _cancel_tracked_worker(self, "current_offline_boot_log_worker")
            dialog.set_log_loading(boot_id)
            worker: Any = None
            try:
                worker = OfflineBootLogWorker(
                    boot_id, is_flatpak=environment.is_flatpak
                )
                self.current_offline_boot_log_worker = worker
                connect_scoped_signal(
                    self,
                    worker.signals.loaded,
                    _bound_dialog_slot(
                        self,
                        "_on_offline_boot_log_loaded",
                        MainWindowDialogsMixin._on_offline_boot_log_loaded,
                    ),
                    dialog,
                    worker,
                    boot_id,
                    worker=worker,
                )
                start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
            except Exception as error:
                if (
                    worker is None
                    or getattr(self, "current_offline_boot_log_worker", None) is worker
                ):
                    self.current_offline_boot_log_worker = None
                if is_qobject_alive(dialog):
                    dialog.set_log_result(
                        OfflineLogResult(
                            boot_id=boot_id,
                            text="",
                            command=(),
                            error=f"{type(error).__name__}: {error}",
                        )
                    )

        def _refresh() -> None:
            if not is_qobject_alive(self) or not is_qobject_alive(dialog):
                return
            dialog.set_status(getattr(self, "_offline_status", None))
            refresh_status = getattr(self, "_start_offline_status_check", None)
            if callable(refresh_status):
                refresh_status()
            _load_boots()

        dialog.refresh_requested.connect(_refresh)
        dialog.log_requested.connect(_load_log)
        dialog.schedule_requested.connect(self._on_offline_schedule_requested)
        dialog.cancel_requested.connect(self._on_offline_cancel_requested)
        dialog.clean_requested.connect(self._on_offline_clean_requested)
        dialog.reboot_requested.connect(self._on_offline_reboot_requested)

        _refresh()
        try:
            dialog.exec()
        finally:
            if is_qobject_alive(self):
                _cancel_tracked_worker(self, "current_offline_boot_list_worker")
                _cancel_tracked_worker(self, "current_offline_boot_log_worker")
                if getattr(self, "_offline_diagnostics_dialog", None) is dialog:
                    self._offline_diagnostics_dialog = None
            _delete_dialog_later(dialog)

    def _on_offline_boots_loaded(
        self, dialog: OfflineDiagnosticsDialog, worker: object, result: object
    ) -> None:
        from dendro.core.offline_diagnostics import OfflineBootListResult

        if worker is not getattr(self, "current_offline_boot_list_worker", None):
            return
        self.current_offline_boot_list_worker = None
        if not is_qobject_alive(dialog):
            return
        if isinstance(result, OfflineBootListResult):
            dialog.set_boots_result(result)
        else:
            dialog.set_boots_result(
                OfflineBootListResult(
                    error=tr("Offline attempt history is unavailable.")
                )
            )

    def _on_offline_boot_log_loaded(
        self,
        dialog: OfflineDiagnosticsDialog,
        worker: object,
        boot_id: str,
        result: object,
    ) -> None:
        from dendro.core.offline_diagnostics import OfflineLogResult

        if worker is not getattr(self, "current_offline_boot_log_worker", None):
            return
        self.current_offline_boot_log_worker = None
        if not is_qobject_alive(dialog):
            return
        if isinstance(result, OfflineLogResult):
            dialog.set_log_result(result)
        else:
            dialog.set_log_result(
                OfflineLogResult(
                    boot_id=boot_id,
                    text="",
                    command=(),
                    error=tr("Offline attempt log is unavailable."),
                )
            )


__all__ = ("MainWindowDialogsMixin", "_mw_hook")
