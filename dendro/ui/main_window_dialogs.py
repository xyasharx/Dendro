# dendro/ui/main_window_dialogs.py
"""MainWindow mixin handling dialog launches and dialog-driven worker queries."""

from __future__ import annotations

import logging
import os
import sys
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
    AppStreamCatalog,
    CompsGroupPackageMetadataWorker,
    CompsGroupsQueryWorker,
    ConfigDriftScanWorker,
    DnfHistoryInfoWorker,
    DnfHistoryWorker,
    FedoraCompsCatalog,
    FedoraReleaseDiscoveryResult,
    FedoraReleasesQueryWorker,
    HistoryEntry,
    HistoryPackageChange,
    InstalledKernelsQueryWorker,
    LocalRpmInspectionResult,
    LocalRpmInspectionWorker,
    PackageInfo,
    PackageState,
    PackageVersionsQueryWorker,
    ProductionTaxonomyEngine,
    RecentChangesSummary,
    RecentChangesWorker,
    SecurityAdvisoryWorker,
    TaxonomyInputScope,
    build_local_fallback_targets,
    detect_current_fedora_release,
    is_running_in_flatpak,
)
from dendro.core.config_drift import ConfigDriftScanReport
from dendro.core.dnf5daemon import (
    Dnf5DaemonError,
    DnfCompsGroup,
    DnfPackageRecord,
    InstalledKernelsInventory,
    OfflineTransactionStatus,
    PackageRepoVersions,
    RepositoryKeyPrompt,
    RepositoryListWorker,
    SecurityAdvisory,
    TransactionRequest,
)
from dendro.core.i18n import active_locale, format_number, tr, tr_plural
from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel, TreeItem
from dendro.core.rpmostree_status import RpmOstreeHostStatus
from dendro.core.versionlock import VersionlockSnapshot, format_package_evr
from dendro.core.versionlock_runner import (
    VersionlockRunner,
    is_versionlock_helper_installed,
)
from dendro.core.worker_lifecycle import connect_scoped_signal, start_scoped_worker
from dendro.ui.advisory_dialog import SecurityAdvisoryDialog
from dendro.ui.appimage_dialog import AppImageManagerDialog, start_appimage_refresh
from dendro.ui.config_drift_dialog import ConfigDriftDialog
from dendro.ui.downgrade_dialog import (
    DowngradePackageDialog,
    InstallVersionDialog,
    _BasePackageVersionDialog,
)
from dendro.ui.flatpak_dialog import FlatpakInventoryDialog, start_flatpak_refresh
from dendro.ui.groups_dialog import CompsGroupsDialog
from dendro.ui.history_dialog import DnfHistoryDialog
from dendro.ui.host_dialogs import LocalRpmInstallDialog
from dendro.ui.kernel_cleanup_dialog import KernelCleanupDialog
from dendro.ui.key_import_dialog import RepositoryKeyImportDialog
from dendro.ui.manifest_export_dialog import SystemManifestDialog
from dendro.ui.repo_dialog import RepoManagerDialog
from dendro.ui.system_upgrade_dialog import SystemReleaseUpgradeDialog
from dendro.ui.versionlock_dialog import VersionlockDialog
from dendro.ui.window_presentation import (
    window_host_environment as _window_host_environment,
)

if TYPE_CHECKING:
    from dendro.core.dnf5daemon import Dnf5DaemonClient
    from dendro.core.mark_runner import MarkRunner
    from dendro.core.repository_addition import RepositoryAdditionRunner
    from dendro.core.repository_deletion import RepositoryDeletionRunner
    from dendro.core.transaction_controller import DnfTransactionController
    from dendro.ui.transaction_drawer import TransactionDrawer

LOGGER = logging.getLogger(__name__)


def _mw_hook(name: str, default: Any) -> Any:
    """Resolve optional monkeypatches applied to ``ui.main_window`` or transactions."""
    for mod_name in ("dendro.ui.main_window", "dendro.ui.main_window_transactions"):
        module = sys.modules.get(mod_name)
        if module is not None and hasattr(module, name):
            candidate = getattr(module, name)
            if candidate is not default:
                return candidate
    return default


class MainWindowDialogsMixin:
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
        versionlock_runner: VersionlockRunner
        mark_runner: MarkRunner
        header: Any
        _versionlock_snapshot: VersionlockSnapshot
        _active_versionlock_dialog: VersionlockDialog | None
        _active_config_drift_dialog: ConfigDriftDialog | None
        current_config_drift_worker: ConfigDriftScanWorker | None

        current_local_rpm_inspection_worker: LocalRpmInspectionWorker | None
        _local_rpm_inspection_request_serial: int
        current_package_versions_worker: PackageVersionsQueryWorker | None
        _package_versions_request_serial: int
        current_fedora_releases_worker: FedoraReleasesQueryWorker | None
        _fedora_releases_request_serial: int
        current_groups_worker: CompsGroupsQueryWorker | None
        _groups_request_serial: int
        current_group_metadata_worker: CompsGroupPackageMetadataWorker | None
        _group_metadata_request_serial: int
        current_repository_worker: RepositoryListWorker | None
        _repository_refresh_after_current_worker: bool
        _active_repo_dialog: RepoManagerDialog | None
        _repo_dialog_op_kind: str
        _offline_status: OfflineTransactionStatus | None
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
        def _start_versionlock_query(self) -> None: ...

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
            dlg.deleteLater()

    def _open_manifest_export_dialog(self) -> None:
        """Open the reproducible JSON / TOML / Kickstart manifest export dialog."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        dialog = SystemManifestDialog(
            packages=getattr(self, "_all_packages_cache", ()),
            rpmostree_status=getattr(self, "_rpmostree_status", None),
            host_environment=host_env_fn(self),
            thread_pool=self.thread_pool,
            parent=cast(QWidget, self),
        )
        try:
            dialog.exec()
        finally:
            dialog.deleteLater()

    def _ask_about_repository_key(self, prompt: RepositoryKeyPrompt) -> bool:
        """Ask whether this repository's signing key may be trusted."""
        try:
            key_dialog_cls = _mw_hook(
                "RepositoryKeyImportDialog", RepositoryKeyImportDialog
            )
            dialog = key_dialog_cls(prompt, self)
            accepted = dialog.exec() == QDialog.DialogCode.Accepted
            if accepted:
                dialog.apply_remembered_choice()
            return accepted
        except Exception:
            LOGGER.exception("Could not ask about a repository signing key.")
            return False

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
        if path:
            self.open_local_rpm(path)

    def open_local_rpm(self, file_path: str) -> None:
        """Inspect a standalone RPM in a worker before opening its install prompt."""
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
        if self.current_local_rpm_inspection_worker is not None:
            self.current_local_rpm_inspection_worker.cancel()
            self.current_local_rpm_inspection_worker = None

        worker_cls = _mw_hook("LocalRpmInspectionWorker", LocalRpmInspectionWorker)
        worker = worker_cls(file_path)
        self.current_local_rpm_inspection_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.inspected,
            getattr(self, "_on_local_rpm_inspected", None)
            or MainWindowDialogsMixin._on_local_rpm_inspected.__get__(self, type(self)),
            worker,
            request_serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            getattr(self, "_on_local_rpm_inspection_failed", None)
            or MainWindowDialogsMixin._on_local_rpm_inspection_failed.__get__(
                self, type(self)
            ),
            worker,
            request_serial,
            worker=worker,
        )
        self.status_bar.showMessage(
            tr("Inspecting local package: {name}...").format(
                name=os.path.basename(file_path)
            )
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is self.current_local_rpm_inspection_worker:
                self.current_local_rpm_inspection_worker = None
                QMessageBox.warning(
                    cast(QWidget, self),
                    tr("Could Not Inspect RPM File"),
                    tr("Dendro could not start inspection of:")
                    + f"\n{file_path}\n\n{type(error).__name__}: {error}",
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
            delete_fn = getattr(dlg, "deleteLater", None)
            if callable(delete_fn):
                delete_fn()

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
        item: TreeItem | None = source_index.internalPointer()
        if item is None or not isinstance(item.payload, PackageInfo):
            return
        package = item.payload

        prior_worker = getattr(self, "current_package_versions_worker", None)
        if prior_worker is not None:
            prior_worker.cancel()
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
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if request_serial == self._package_versions_request_serial:
                self._package_versions_request_serial += 1
            if self.current_package_versions_worker is worker:
                self.current_package_versions_worker = None
            dialog.set_error(f"{type(error).__name__}: {error}")

        chosen = None
        try:
            accepted = dialog.exec() == QDialog.DialogCode.Accepted
            if accepted:
                chosen = dialog.selected_record()
        finally:
            if request_serial == self._package_versions_request_serial:
                self._package_versions_request_serial += 1
            worker.cancel()
            if self.current_package_versions_worker is worker:
                self.current_package_versions_worker = None
            delete_fn = getattr(dialog, "deleteLater", None)
            if callable(delete_fn):
                delete_fn()

        if chosen is None:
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
        item: TreeItem | None = source_index.internalPointer()
        if item is None or not isinstance(item.payload, PackageInfo):
            return
        package = item.payload

        prior_worker = getattr(self, "current_package_versions_worker", None)
        if prior_worker is not None:
            prior_worker.cancel()
        self._package_versions_request_serial += 1
        request_serial = self._package_versions_request_serial

        resolve_hook = getattr(self, "_resolve_window_hook", None)
        worker_cls = (
            resolve_hook("PackageVersionsQueryWorker", PackageVersionsQueryWorker)
            if callable(resolve_hook)
            else _mw_hook("PackageVersionsQueryWorker", PackageVersionsQueryWorker)
        )
        worker = worker_cls(
            package.name,
            arch=package.arch,
            installed_evr=package.evr_tuple,
        )
        self.current_package_versions_worker = worker
        self.status_bar.showMessage(
            tr("Checking repository versions for {name}…").format(name=package.name)
        )

        connect_scoped_signal(
            self,
            worker.signals.loaded,
            MainWindowDialogsMixin._on_sync_versions_loaded.__get__(self, type(self)),
            worker,
            request_serial,
            package,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            MainWindowDialogsMixin._on_sync_versions_failed.__get__(self, type(self)),
            worker,
            request_serial,
            package.name,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if request_serial == self._package_versions_request_serial:
                self._package_versions_request_serial += 1
            if self.current_package_versions_worker is worker:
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

        selected_request: TransactionRequest | None = None
        try:
            if dialog.exec() == QDialog.DialogCode.Accepted:
                selected_request = dialog.selected_request()
        finally:
            self._fedora_releases_request_serial = (
                getattr(self, "_fedora_releases_request_serial", 0) + 1
            )
            active_worker = getattr(self, "current_fedora_releases_worker", None)
            if active_worker is not None:
                active_worker.cancel()
                self.current_fedora_releases_worker = None
            dialog.deleteLater()

        if selected_request is not None:
            self._begin_transaction_resolution(
                selected_request, "fedora_release_upgrade"
            )

    def _start_fedora_releases_discovery(
        self,
        dialog: SystemReleaseUpgradeDialog,
        worker_cls: Any,
        current_release: Any,
    ) -> None:
        prior_worker = getattr(self, "current_fedora_releases_worker", None)
        if prior_worker is not None:
            prior_worker.cancel()
        serial = getattr(self, "_fedora_releases_request_serial", 0) + 1
        self._fedora_releases_request_serial = serial
        dialog.set_discovery_loading()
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
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception:
            if serial == getattr(self, "_fedora_releases_request_serial", 0):
                self._fedora_releases_request_serial = serial + 1
            if getattr(self, "current_fedora_releases_worker", None) is worker:
                self.current_fedora_releases_worker = None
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
        dialog.set_discovery_result(result)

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
                self._clear_active_repo_dialog(dialog)
                dialog.deleteLater()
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
            self._clear_active_repo_dialog(dialog)
            dialog.deleteLater()

    def _on_repo_dialog_finished(
        self, dialog: RepoManagerDialog, _result: int = 0
    ) -> None:
        self._clear_active_repo_dialog(dialog)

    def _clear_active_repo_dialog(self, dialog: RepoManagerDialog) -> None:
        if self._active_repo_dialog is not dialog:
            return
        self._active_repo_dialog = None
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
            self.transaction_drawer.show()
            self.workspace_splitter.setSizes([450, 320])

    def _on_repo_dialog_cancel_requested(self) -> None:
        if self.repository_addition_runner.is_running:
            self.repository_addition_runner.cancel()
        elif self.repository_deletion_runner.is_running:
            self.repository_deletion_runner.cancel()

    def _load_repositories_from_daemon(self) -> None:
        dialog = self._active_repo_dialog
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
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is self.current_repository_worker:
                self.current_repository_worker = None
                self._repository_refresh_after_current_worker = False
                if self._active_repo_dialog is dialog:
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
        if self._active_repo_dialog is dialog:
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
        if self._active_repo_dialog is dialog:
            dialog.set_load_error(title, detail)
        if refresh_after_current_worker:
            self._load_repositories_from_daemon()

    def _on_repo_add_requested(self, repository_url: str) -> None:
        dialog = self._active_repo_dialog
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
            if dialog is not None:
                dialog.finish_operation(False, error.title, detail=error.detail)
            else:
                self._show_transaction_error(error.title, error.detail)

    def _on_repo_remove_requested(self, repo_id: str, repo_file: str) -> None:
        dialog = self._active_repo_dialog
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
            if dialog is not None:
                dialog.finish_operation(False, error.title, detail=error.detail)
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
        dialog = self._active_repo_dialog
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
            if dialog is not None:
                dialog.finish_operation(False, error.title, detail=error.detail)
            else:
                self._show_transaction_error(error.title, error.detail)

    def _on_repo_toggle_requested(self, repo_id: str, enable: bool) -> None:
        dialog = self._active_repo_dialog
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
            if dialog is not None:
                dialog.finish_operation(False, error.title, detail=error.detail)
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
            delete_fn = getattr(dialog, "deleteLater", None)
            if callable(delete_fn):
                delete_fn()

    def _on_history_refresh_requested(
        self, dialog: DnfHistoryDialog, fallback_package: str
    ) -> None:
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
        self._load_recent_changes(
            dialog, since=since, include_advisory=include_advisory
        )

    def _load_dnf_history(
        self, dialog: DnfHistoryDialog, package_name: str = ""
    ) -> None:
        cleaned_package = package_name.strip() if isinstance(package_name, str) else ""
        if cleaned_package:
            self.status_bar.showMessage(
                tr("Loading DNF history for {package}...").format(
                    package=cleaned_package
                )
            )
        else:
            self.status_bar.showMessage(tr("Loading DNF transaction history..."))
        request_serial = dialog.set_history_loading()
        worker_cls = _mw_hook("DnfHistoryWorker", DnfHistoryWorker)
        worker = (
            worker_cls(package_name=cleaned_package)
            if cleaned_package
            else worker_cls()
        )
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
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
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
        if dialog.set_history_entries_if_current(request_serial, entries):
            self.status_bar.showMessage(tr("DNF transaction history loaded."), 3000)

    def _on_dnf_history_failed(
        self,
        dialog: DnfHistoryDialog,
        request_serial: int,
        package_name: str,
        detail: str,
    ) -> None:
        if dialog.set_history_error_if_current(request_serial, package_name, detail):
            self._on_query_error(package_name, detail)

    def _load_history_entry_info(self, dialog: DnfHistoryDialog, tx_id: int) -> None:
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf_cli_queries:
            set_err = getattr(dialog, "set_transaction_info_error", None)
            if callable(set_err):
                set_err(
                    tx_id,
                    tr(
                        "Per-package diffs are provided by DNF5 daemon 5.4+ or host CLI 'dnf5 history info'."
                    ),
                )
            return
        worker_cls = _mw_hook("DnfHistoryInfoWorker", DnfHistoryInfoWorker)
        worker = worker_cls(tx_id)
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
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            dialog.set_transaction_info_error(tx_id, f"{type(error).__name__}: {error}")

    def _on_history_info_loaded(
        self, dialog: DnfHistoryDialog, loaded_tx_id: int, packages: object
    ) -> None:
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
        dialog.set_transaction_info_error(target_id, detail)

    def _load_recent_changes(
        self,
        dialog: DnfHistoryDialog,
        *,
        since: int | None,
        include_advisory: bool,
    ) -> None:
        self.status_bar.showMessage(
            tr("Loading recently changed packages and applied advisories...")
        )
        request_serial = dialog.set_recent_changes_loading()
        worker_cls = _mw_hook("RecentChangesWorker", RecentChangesWorker)
        worker = worker_cls(since=since, include_advisory=include_advisory)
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
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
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
        if not isinstance(summary, RecentChangesSummary):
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
            status_lbl = getattr(dialog, "status_label", None)
            if status_lbl is not None:
                status_lbl.setText(message)
            return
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
        if reply != QMessageBox.StandardButton.Yes:
            return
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
        self.status_bar.showMessage(tr("Reading security advisories..."))
        worker_cls = _mw_hook("SecurityAdvisoryWorker", SecurityAdvisoryWorker)
        worker = worker_cls()
        connect_scoped_signal(
            self,
            worker.signals.security_advisories_loaded,
            self._on_advisories_loaded,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.error_occurred,
            self._on_advisories_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._on_advisories_failed(
                tr("Could not start the advisory query"),
                f"{type(error).__name__}: {error}",
            )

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
            delete_fn = getattr(dialog, "deleteLater", None)
            if callable(delete_fn):
                delete_fn()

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
            dialog.deleteLater()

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
            dialog.deleteLater()

    def _comps_package_index(self) -> dict[str, PackageInfo]:
        """Build a name -> PackageInfo index favoring installed/queued RPM rows."""
        priority = {
            PackageState.QUEUED_REMOVE: 5,
            PackageState.QUEUED_INSTALL: 4,
            PackageState.QUEUED_UPGRADE: 4,
            PackageState.QUEUED_REINSTALL: 4,
            PackageState.QUEUED_DOWNGRADE: 4,
            PackageState.QUEUED_DISTRO_SYNC: 4,
            PackageState.INSTALLED: 3,
            PackageState.AVAILABLE: 1,
            PackageState.MISSING: 0,
        }
        index: dict[str, PackageInfo] = {}
        for item in self.tree_model.root_item.child_items:
            payload = getattr(item, "payload", None)
            if not isinstance(payload, PackageInfo):
                continue
            existing = index.get(payload.name)
            if existing is None or priority.get(payload.state, 0) > priority.get(
                existing.state, 0
            ):
                index[payload.name] = payload
        return index

    def _open_groups_dialog(self) -> None:
        """Open the Fedora Comps Groups & Software Collections browser."""
        groups_dialog_cls = _mw_hook("CompsGroupsDialog", CompsGroupsDialog)
        dialog = groups_dialog_cls(
            package_index=self._comps_package_index(),
            parent=self,
        )
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            _title, reason = environment.dnf5_daemon_unavailable(
                tr("stage package installations or removals")
            )
            dialog.set_mutations_supported(False, reason)

        connect_scoped_signal(
            self, dialog.refresh_requested, self._load_comps_groups, dialog
        )
        connect_scoped_signal(
            self,
            dialog.group_selected,
            self._load_comps_group_package_metadata,
            dialog,
        )
        connect_scoped_signal(
            self,
            dialog.stage_install_requested,
            self._on_comps_stage_install_requested,
            dialog,
        )
        connect_scoped_signal(
            self,
            dialog.stage_remove_requested,
            self._on_comps_stage_remove_requested,
            dialog,
        )

        self._load_comps_groups(dialog)
        try:
            dialog.exec()
        finally:
            if self.current_groups_worker is not None:
                self.current_groups_worker.cancel()
                self.current_groups_worker = None
            if self.current_group_metadata_worker is not None:
                self.current_group_metadata_worker.cancel()
                self.current_group_metadata_worker = None
            delete_fn = getattr(dialog, "deleteLater", None)
            if callable(delete_fn):
                delete_fn()

    def _on_comps_stage_install_requested(
        self, dialog: object, group: object, pkgs: tuple[str, ...]
    ) -> None:
        self._stage_comps_group_install(group, pkgs, dialog)

    def _on_comps_stage_remove_requested(
        self, dialog: object, group: object, pkgs: tuple[str, ...]
    ) -> None:
        self._stage_comps_group_remove(group, pkgs, dialog)

    def _load_comps_groups(self, dialog: object) -> None:
        self._groups_request_serial = getattr(self, "_groups_request_serial", 0) + 1
        request_serial = self._groups_request_serial
        if (
            getattr(self, "current_groups_worker", None) is not None
            and self.current_groups_worker is not None
        ):
            self.current_groups_worker.cancel()
            self.current_groups_worker = None

        set_loading = getattr(dialog, "set_loading", None)
        if callable(set_loading):
            set_loading(True)

        locale_code = active_locale()
        query_lang = "" if locale_code == "en" else locale_code
        worker_cls = _mw_hook("CompsGroupsQueryWorker", CompsGroupsQueryWorker)
        worker = worker_cls(scope="all", with_hidden=True, lang=query_lang)
        self.current_groups_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.groups_loaded,
            self._on_comps_groups_loaded,
            worker,
            request_serial,
            dialog,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            self._on_comps_groups_failed,
            worker,
            request_serial,
            dialog,
            worker=worker,
        )
        self.status_bar.showMessage(tr("Loading Fedora Comps groups…"))
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._on_comps_groups_failed(
                worker,
                request_serial,
                dialog,
                tr("Could not start Comps groups query"),
                f"{type(error).__name__}: {error}",
            )

    def _on_comps_groups_loaded(
        self,
        worker: CompsGroupsQueryWorker,
        serial: int,
        dialog: object,
        groups: tuple[DnfCompsGroup, ...],
        notice: str,
    ) -> None:
        if worker is not getattr(
            self, "current_groups_worker", None
        ) or serial != getattr(self, "_groups_request_serial", 0):
            return
        self.current_groups_worker = None
        set_groups = getattr(dialog, "set_groups", None)
        if callable(set_groups):
            set_groups(groups, notice)
        self.status_bar.showMessage(
            tr_plural(
                "Loaded {count} Fedora Comps group.",
                "Loaded {count} Fedora Comps groups.",
                len(groups),
            ).format(count=format_number(len(groups))),
            5000,
        )

    def _on_comps_groups_failed(
        self,
        worker: CompsGroupsQueryWorker,
        serial: int,
        dialog: object,
        title: str,
        detail: str,
    ) -> None:
        if worker is not getattr(
            self, "current_groups_worker", None
        ) or serial != getattr(self, "_groups_request_serial", 0):
            return
        self.current_groups_worker = None
        set_error = getattr(dialog, "set_error", None)
        if callable(set_error):
            set_error(title, detail)
        self.status_bar.showMessage(f"{title}: {detail}", 8000)

    def _load_comps_group_package_metadata(self, dialog: object, group: object) -> None:
        if not isinstance(group, DnfCompsGroup):
            return
        enriched_fn = getattr(dialog, "enriched_package_metadata", None)
        if callable(enriched_fn) and enriched_fn(group.groupid):
            return

        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        if not host_env_fn(self).supports_dnf5_daemon_queries:
            return

        known_index = self._comps_package_index()
        missing_names = tuple(
            dict.fromkeys(
                pkg.name
                for pkg in group.packages
                if pkg.name and pkg.name not in known_index
            )
        )[:200]
        if not missing_names:
            return

        self._group_metadata_request_serial = (
            getattr(self, "_group_metadata_request_serial", 0) + 1
        )
        request_serial = self._group_metadata_request_serial
        if (
            getattr(self, "current_group_metadata_worker", None) is not None
            and self.current_group_metadata_worker is not None
        ):
            self.current_group_metadata_worker.cancel()
            self.current_group_metadata_worker = None

        worker_cls = _mw_hook(
            "CompsGroupPackageMetadataWorker", CompsGroupPackageMetadataWorker
        )
        worker = worker_cls(group.groupid, missing_names)
        self.current_group_metadata_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            self._on_comps_group_metadata_loaded,
            worker,
            request_serial,
            dialog,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception:
            if worker is getattr(self, "current_group_metadata_worker", None):
                self.current_group_metadata_worker = None

    def _on_comps_group_metadata_loaded(
        self,
        worker: CompsGroupPackageMetadataWorker,
        serial: int,
        dialog: object,
        groupid: str,
        metadata: dict[str, dict[str, Any]],
    ) -> None:
        if worker is not getattr(
            self, "current_group_metadata_worker", None
        ) or serial != getattr(self, "_group_metadata_request_serial", 0):
            return
        self.current_group_metadata_worker = None
        setter = getattr(dialog, "set_enriched_package_metadata", None)
        if callable(setter):
            setter(groupid, metadata)

    def _stage_comps_group_install(
        self,
        group: object,
        package_names: tuple[str, ...],
        dialog: object | None = None,
    ) -> None:
        """Stage checked group packages into Dendro's ``Rpm.install`` queue."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("stage group packages for installation")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return

        if not isinstance(group, DnfCompsGroup) or not package_names:
            return

        rows_by_name: dict[str, list[Any]] = {}
        for item in self.tree_model.root_item.child_items:
            payload = getattr(item, "payload", None)
            if isinstance(payload, PackageInfo):
                rows_by_name.setdefault(payload.name, []).append(item)

        enriched_fn = (
            getattr(dialog, "enriched_package_metadata", None)
            if dialog is not None
            else None
        )
        enriched = enriched_fn(group.groupid) if callable(enriched_fn) else {}
        appstream = AppStreamCatalog.get_instance()
        comps_catalog = FedoraCompsCatalog.get_instance()
        default_repo = group.repos[0] if group.repos else "Fedora Comps"
        default_summary = tr("Member of Fedora Comps group '{group}'.").format(
            group=group.display_name
        )

        to_merge: list[PackageInfo] = []
        queued_count = 0
        already_count = 0
        for pkg_name in dict.fromkeys(
            name.strip() for name in package_names if str(name).strip()
        ):
            existing_items = rows_by_name.get(pkg_name, [])
            if any(
                it.payload.state == PackageState.QUEUED_INSTALL for it in existing_items
            ):
                already_count += 1
                continue
            if any(
                it.payload.state
                in {
                    PackageState.INSTALLED,
                    PackageState.QUEUED_UPGRADE,
                    PackageState.QUEUED_REINSTALL,
                    PackageState.QUEUED_DOWNGRADE,
                    PackageState.QUEUED_DISTRO_SYNC,
                }
                for it in existing_items
            ):
                already_count += 1
                continue

            available_item = next(
                (
                    it
                    for it in existing_items
                    if it.payload.state == PackageState.AVAILABLE
                ),
                None,
            )
            if available_item is not None:
                idx = self.tree_model.index(available_item.row(), 0)
                if self.tree_model.set_package_queue_state(
                    idx, PackageState.QUEUED_INSTALL
                ):
                    queued_count += 1
                continue

            removed_item = next(
                (
                    it
                    for it in existing_items
                    if it.payload.state == PackageState.QUEUED_REMOVE
                ),
                None,
            )
            if removed_item is not None:
                idx = self.tree_model.index(removed_item.row(), 0)
                if self.tree_model.set_package_queue_state(idx, PackageState.INSTALLED):
                    queued_count += 1
                continue

            meta = enriched.get(pkg_name, {})
            summary = str(meta.get("summary", "") or "").strip() or default_summary
            repo_id = str(meta.get("repo_id", "") or "").strip() or default_repo
            decision = ProductionTaxonomyEngine.classify(
                pkg_name,
                summary=summary,
                appstream=appstream,
                comps=comps_catalog,
                input_scope=TaxonomyInputScope.REMOTE_METADATA,
            )
            to_merge.append(
                PackageInfo(
                    name=pkg_name,
                    epoch=str(meta.get("epoch", "0") or "0"),
                    version=str(meta.get("version", "") or ""),
                    release=str(meta.get("release", "") or ""),
                    arch=str(meta.get("arch", "") or ""),
                    size_bytes=int(meta.get("install_size", 0) or 0),
                    summary=summary,
                    repository=repo_id,
                    state=PackageState.QUEUED_INSTALL,
                    parent_pillar=decision.parent_pillar,
                    sub_category=decision.sub_category,
                    primary_category=decision.primary_category,
                    classification_confidence=decision.confidence,
                    classification_evidence=decision.evidence.value,
                    classification_input_scope=decision.input_scope.value,
                    classification_rationale=list(decision.rationale),
                    secondary_tags=list(decision.secondary_tags),
                    has_dependencies=False,
                    dependencies_loaded=True,
                )
            )

        if to_merge:
            added = self.tree_model.merge_remote_packages(to_merge)
            queued_count += added
            if added > 0:
                self.tree_model.queue_state_changed.emit()

        self._sync_queue_states()
        self.proxy_model.refresh_filter()
        set_pkg_index = (
            getattr(dialog, "set_package_index", None) if dialog is not None else None
        )
        if callable(set_pkg_index):
            set_pkg_index(self._comps_package_index())

        if queued_count > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "Queued {count} package from '{group}' for installation.",
                    "Queued {count} packages from '{group}' for installation.",
                    queued_count,
                ).format(count=format_number(queued_count), group=group.display_name),
                6000,
            )
        elif already_count > 0:
            self.status_bar.showMessage(
                tr(
                    "Selected packages from '{group}' are already installed or queued."
                ).format(group=group.display_name),
                6000,
            )

    def _stage_comps_group_remove(
        self,
        group: object,
        package_names: tuple[str, ...],
        dialog: object | None = None,
    ) -> None:
        """Stage checked installed group packages into Dendro's ``Rpm.remove`` queue."""
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("stage group packages for removal")
            )
            QMessageBox.information(cast(QWidget, self), title, detail)
            return

        if not isinstance(group, DnfCompsGroup) or not package_names:
            return

        target_names = {name.strip() for name in package_names if str(name).strip()}
        queued_count = 0
        already_count = 0
        for item in self.tree_model.root_item.child_items:
            payload = getattr(item, "payload", None)
            if not isinstance(payload, PackageInfo) or payload.name not in target_names:
                continue
            if payload.state == PackageState.QUEUED_REMOVE:
                already_count += 1
                continue
            if payload.state in {
                PackageState.INSTALLED,
                PackageState.QUEUED_UPGRADE,
                PackageState.QUEUED_REINSTALL,
                PackageState.QUEUED_DOWNGRADE,
                PackageState.QUEUED_DISTRO_SYNC,
            }:
                idx = self.tree_model.index(item.row(), 0)
                if self.tree_model.set_package_queue_state(
                    idx, PackageState.QUEUED_REMOVE
                ):
                    queued_count += 1

        self._sync_queue_states()
        self.proxy_model.refresh_filter()
        set_pkg_index = (
            getattr(dialog, "set_package_index", None) if dialog is not None else None
        )
        if callable(set_pkg_index):
            set_pkg_index(self._comps_package_index())

        if queued_count > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "Queued {count} package from '{group}' for removal.",
                    "Queued {count} packages from '{group}' for removal.",
                    queued_count,
                ).format(count=format_number(queued_count), group=group.display_name),
                6000,
            )
        elif already_count > 0:
            self.status_bar.showMessage(
                tr(
                    "Selected packages from '{group}' are already queued for removal."
                ).format(group=group.display_name),
                6000,
            )

    # -------------------------------------------------------------------------
    # Installed Linux Kernel Cleanup Dialog
    # -------------------------------------------------------------------------
    def _open_kernel_cleanup_dialog(self) -> None:
        kernel_dialog_cls = _mw_hook("KernelCleanupDialog", KernelCleanupDialog)
        dialog = kernel_dialog_cls(self)
        self._active_kernel_dialog = dialog
        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        if not environment.supports_dnf5_daemon_queries:
            title, detail = environment.dnf5_daemon_unavailable(
                tr("inspect installed Linux kernels")
            )
            dialog.set_read_only_mode(True, note=detail)
            dialog.set_load_error(title, detail)
            connect_scoped_signal(
                self,
                dialog.finished,
                self._clear_active_kernel_dialog,
                dialog,
            )
            try:
                dialog.exec()
            finally:
                self._clear_active_kernel_dialog(dialog)
                dialog.deleteLater()
            return

        if not environment.supports_dnf5_daemon_mutations:
            _, ro_detail = environment.dnf5_daemon_unavailable(
                tr("remove old Linux kernels")
            )
            dialog.set_read_only_mode(True, note=ro_detail)

        dialog.refresh_requested.connect(self._load_installed_kernels)
        dialog.remove_kernels_requested.connect(self._on_remove_kernels_requested)
        connect_scoped_signal(
            self,
            dialog.finished,
            self._clear_active_kernel_dialog,
            dialog,
        )
        self._load_installed_kernels()
        try:
            dialog.exec()
        finally:
            self._clear_active_kernel_dialog(dialog)
            dialog.deleteLater()

    def _clear_active_kernel_dialog(
        self, dialog: KernelCleanupDialog, _result: int = 0
    ) -> None:
        if getattr(self, "_active_kernel_dialog", None) is dialog:
            self._active_kernel_dialog = None

    def _load_installed_kernels(self) -> None:
        dialog = getattr(self, "_active_kernel_dialog", None)
        if dialog is None:
            return
        if getattr(self, "current_kernels_worker", None) is not None:
            return
        try:
            self.dnf_client.ensure_available()
        except Dnf5DaemonError as error:
            dialog.set_load_error(error.title, error.detail)
            return

        dialog.set_loading(True)
        worker_cls = _mw_hook(
            "InstalledKernelsQueryWorker", InstalledKernelsQueryWorker
        )
        worker = worker_cls(client=self.dnf_client)
        self.current_kernels_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            self._on_installed_kernels_loaded,
            worker,
            dialog,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            self._on_installed_kernels_failed,
            worker,
            dialog,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is getattr(self, "current_kernels_worker", None):
                self.current_kernels_worker = None
                active = getattr(self, "_active_kernel_dialog", None)
                if active is not None and active is dialog:
                    active.set_load_error(
                        tr("Could Not Inspect Installed Kernels"),
                        tr(
                            "Could not start the kernel query: {error_type}: {error}"
                        ).format(error_type=type(error).__name__, error=error),
                    )

    def _on_installed_kernels_loaded(
        self,
        worker: InstalledKernelsQueryWorker,
        dialog: KernelCleanupDialog,
        inventory: Any,
    ) -> None:
        if worker is not getattr(self, "current_kernels_worker", None):
            return
        self.current_kernels_worker = None
        if getattr(self, "_active_kernel_dialog", None) is dialog and isinstance(
            inventory, InstalledKernelsInventory
        ):
            dialog.set_inventory(inventory)

    def _on_installed_kernels_failed(
        self,
        worker: InstalledKernelsQueryWorker,
        dialog: KernelCleanupDialog,
        title: str,
        detail: str,
    ) -> None:
        if worker is not getattr(self, "current_kernels_worker", None):
            return
        self.current_kernels_worker = None
        if getattr(self, "_active_kernel_dialog", None) is dialog:
            dialog.set_load_error(title, detail)

    def _on_remove_kernels_requested(self, nevras: Any) -> None:
        specs = tuple(str(spec).strip() for spec in nevras if str(spec).strip())
        if not specs:
            return
        self._begin_transaction_resolution(
            TransactionRequest.from_values(removals=specs),
            "kernel_cleanup",
        )

    # -------------------------------------------------------------------------
    # DNF5 Versionlock Management & Read-Only Configuration Drift Scanner
    # -------------------------------------------------------------------------
    def _open_versionlock_dialog(self, prefill_pkg: object = None) -> None:
        existing = getattr(self, "_active_versionlock_dialog", None)
        if existing is not None:
            if isinstance(prefill_pkg, PackageInfo):
                evr = format_package_evr(prefill_pkg.epoch, prefill_pkg.version)
                existing.prefill_package(prefill_pkg.name, evr, prefill_pkg.arch)
            existing.raise_()
            existing.activateWindow()
            return

        host_env_fn = _mw_hook("_window_host_environment", _window_host_environment)
        environment = host_env_fn(self)
        helper_ok = is_versionlock_helper_installed()
        vl_cls = _mw_hook("VersionlockDialog", VersionlockDialog)
        dialog = vl_cls(
            cast(QWidget, self),
            host_environment=environment,
            helper_installed=helper_ok,
        )
        self._active_versionlock_dialog = dialog
        dialog.set_snapshot(
            getattr(self, "_versionlock_snapshot", VersionlockSnapshot())
        )
        if isinstance(prefill_pkg, PackageInfo):
            evr = format_package_evr(prefill_pkg.epoch, prefill_pkg.version)
            dialog.prefill_package(prefill_pkg.name, evr, prefill_pkg.arch)

        dialog.refresh_requested.connect(self._on_versionlock_refresh_requested)
        dialog.add_rule_requested.connect(self._on_versionlock_add_rule)
        dialog.exclude_rule_requested.connect(self._on_versionlock_exclude_rule)
        dialog.delete_rule_requested.connect(self._on_versionlock_delete_rule)
        dialog.clear_all_requested.connect(self._on_versionlock_clear_all)
        dialog.filter_locked_requested.connect(self._on_versionlock_filter_locked)
        dialog.inspect_package_requested.connect(self._navigate_to_package)
        connect_scoped_signal(
            self,
            dialog.finished,
            self._clear_active_versionlock_dialog,
            dialog,
        )
        dialog.show()
        self._on_versionlock_refresh_requested()

    def _clear_active_versionlock_dialog(
        self, dialog: VersionlockDialog, _result: int = 0
    ) -> None:
        if getattr(self, "_active_versionlock_dialog", None) is dialog:
            self._active_versionlock_dialog = None
        dialog.deleteLater()

    def _on_versionlock_refresh_requested(self) -> None:
        dialog = getattr(self, "_active_versionlock_dialog", None)
        if dialog is not None:
            dialog.set_busy(True, tr("Loading /etc/dnf/versionlock.toml…"))
        self._start_versionlock_query()

    def _on_versionlock_add_rule(
        self, name: str, evr: str, arch: str, comment: str
    ) -> None:
        dialog = getattr(self, "_active_versionlock_dialog", None)
        try:
            if dialog is not None:
                dialog.set_busy(
                    True,
                    tr("Adding versionlock for {name} (waiting for Polkit)…").format(
                        name=name
                    ),
                )
            self.versionlock_runner.add_lock(name, evr, arch=arch, comment=comment)
        except Exception as exc:
            if dialog is not None:
                dialog.set_busy(False)
                dialog.set_operation_status(str(exc), tone="error")
            else:
                self._show_transaction_error(tr("Versionlock Error"), str(exc))

    def _on_versionlock_exclude_rule(
        self, name: str, evr: str, arch: str, comment: str
    ) -> None:
        dialog = getattr(self, "_active_versionlock_dialog", None)
        try:
            if dialog is not None:
                dialog.set_busy(
                    True,
                    tr("Excluding version for {name} (waiting for Polkit)…").format(
                        name=name
                    ),
                )
            self.versionlock_runner.exclude_version(
                name, evr, arch=arch, comment=comment
            )
        except Exception as exc:
            if dialog is not None:
                dialog.set_busy(False)
                dialog.set_operation_status(str(exc), tone="error")
            else:
                self._show_transaction_error(tr("Versionlock Error"), str(exc))

    def _on_versionlock_delete_rule(self, name: str, index: int) -> None:
        dialog = getattr(self, "_active_versionlock_dialog", None)
        try:
            if dialog is not None:
                dialog.set_busy(
                    True,
                    tr("Removing versionlock for {name} (waiting for Polkit)…").format(
                        name=name
                    ),
                )
            self.versionlock_runner.delete_rule(name, index=index)
        except Exception as exc:
            if dialog is not None:
                dialog.set_busy(False)
                dialog.set_operation_status(str(exc), tone="error")
            else:
                self._show_transaction_error(tr("Versionlock Error"), str(exc))

    def _on_versionlock_clear_all(self) -> None:
        dialog = getattr(self, "_active_versionlock_dialog", None)
        try:
            if dialog is not None:
                dialog.set_busy(
                    True, tr("Clearing all versionlocks (waiting for Polkit)…")
                )
            self.versionlock_runner.clear_all()
        except Exception as exc:
            if dialog is not None:
                dialog.set_busy(False)
                dialog.set_operation_status(str(exc), tone="error")
            else:
                self._show_transaction_error(tr("Versionlock Error"), str(exc))

    def _on_versionlock_add_package(self, package: object) -> None:
        if isinstance(package, PackageInfo):
            evr = format_package_evr(package.epoch, package.version)
            self._on_versionlock_add_rule(package.name, evr, package.arch, "")

    def _on_versionlock_exclude_package(self, package: object) -> None:
        if isinstance(package, PackageInfo):
            evr = format_package_evr(package.epoch, package.version)
            self._on_versionlock_exclude_rule(package.name, evr, package.arch, "")

    def _on_versionlock_delete_package(self, package: object) -> None:
        if isinstance(package, PackageInfo):
            self._on_versionlock_delete_rule(package.name, -1)

    def _on_versionlock_runner_finished(self, success: bool, summary: str) -> None:
        dialog = getattr(self, "_active_versionlock_dialog", None)
        if dialog is not None:
            dialog.set_busy(False)
            dialog.set_operation_status(summary, tone="success" if success else "error")
        if success:
            self.status_bar.showMessage(summary, 5000)
            self._start_versionlock_query()
        else:
            self.status_bar.showMessage(summary, 7000)
            if dialog is None:
                self._show_transaction_error(tr("Versionlock Update Failed"), summary)

    def _on_mark_package_reason_requested(self, package: object, reason: str) -> None:
        if isinstance(package, PackageInfo):
            self._on_mark_packages_reason_requested((package.full_nevra,), reason)

    def _on_mark_packages_reason_requested(
        self, specs: tuple[str, ...] | list[str], reason: str
    ) -> None:
        try:
            self.status_bar.showMessage(
                tr("Updating package install reason (waiting for Polkit)…"), 5000
            )
            self.mark_runner.mark_packages(reason, list(specs))
        except Exception as exc:
            self._show_transaction_error(tr("Install Reason Error"), str(exc))

    def _on_mark_runner_finished(self, success: bool, summary: str) -> None:
        if success:
            self.status_bar.showMessage(summary, 6000)
            start_aux = getattr(self, "_start_auxiliary_queries", None)
            if callable(start_aux):
                start_aux()
        else:
            self.status_bar.showMessage(summary, 7000)
            self._show_transaction_error(tr("Install Reason Update Failed"), summary)

    def _on_versionlock_filter_locked(self) -> None:
        header = getattr(self, "header", None)
        if header is not None and hasattr(header, "search_input"):
            header.search_input.setText("status:locked")
        dialog = getattr(self, "_active_versionlock_dialog", None)
        if dialog is not None:
            dialog.close()

    def _open_config_drift_dialog(self, package_name: str = "") -> None:
        existing = getattr(self, "_active_config_drift_dialog", None)
        if existing is not None:
            if package_name:
                existing.set_package_filter(package_name)
            existing.raise_()
            existing.activateWindow()
            return

        cd_cls = _mw_hook("ConfigDriftDialog", ConfigDriftDialog)
        dialog = cd_cls(cast(QWidget, self))
        self._active_config_drift_dialog = dialog
        if package_name:
            dialog.set_package_filter(package_name)
        dialog.rescan_requested.connect(self._load_config_drift)
        dialog.inspect_package_requested.connect(self._navigate_to_package)
        connect_scoped_signal(
            self,
            dialog.finished,
            self._clear_active_config_drift_dialog,
            dialog,
        )
        dialog.show()
        self._load_config_drift()

    def _clear_active_config_drift_dialog(
        self, dialog: ConfigDriftDialog, _result: int = 0
    ) -> None:
        if getattr(self, "_active_config_drift_dialog", None) is dialog:
            self._active_config_drift_dialog = None
        worker = getattr(self, "current_config_drift_worker", None)
        if worker is not None:
            worker.cancel()
            self.current_config_drift_worker = None
        dialog.deleteLater()

    def _load_config_drift(self) -> None:
        dialog = getattr(self, "_active_config_drift_dialog", None)
        if dialog is None:
            return
        prev = getattr(self, "current_config_drift_worker", None)
        if prev is not None:
            prev.cancel()
            self.current_config_drift_worker = None

        dialog.set_scanning(True)
        worker_cls = _mw_hook("ConfigDriftScanWorker", ConfigDriftScanWorker)
        worker = worker_cls()
        self.current_config_drift_worker = worker
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            self._on_config_drift_loaded,
            worker,
            dialog,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.error_occurred,
            self._on_config_drift_failed,
            worker,
            dialog,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self.thread_pool, worker, raise_on_error=True)
        except Exception as error:
            if worker is getattr(self, "current_config_drift_worker", None):
                self.current_config_drift_worker = None
                active = getattr(self, "_active_config_drift_dialog", None)
                if active is dialog and active is not None:
                    active.set_error(
                        tr(
                            "Could not start configuration drift scan: {error_type}: {error}"
                        ).format(error_type=type(error).__name__, error=error)
                    )

    def _on_config_drift_loaded(
        self,
        worker: ConfigDriftScanWorker,
        dialog: ConfigDriftDialog,
        report: Any,
    ) -> None:
        if worker is not getattr(self, "current_config_drift_worker", None):
            return
        self.current_config_drift_worker = None
        if getattr(self, "_active_config_drift_dialog", None) is dialog and isinstance(
            report, ConfigDriftScanReport
        ):
            dialog.set_report(report)

    def _on_config_drift_failed(
        self,
        worker: ConfigDriftScanWorker,
        dialog: ConfigDriftDialog,
        message: str,
    ) -> None:
        if worker is not getattr(self, "current_config_drift_worker", None):
            return
        self.current_config_drift_worker = None
        if getattr(self, "_active_config_drift_dialog", None) is dialog:
            dialog.set_error(message)


__all__ = ("MainWindowDialogsMixin",)
