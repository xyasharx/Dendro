# dendro/ui/main_window_maintenance_dialogs.py
"""MainWindow mixin for Comps groups, kernel cleanup, versionlock, and config drift."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any, cast

from PyQt6.QtCore import QThreadPool
from PyQt6.QtWidgets import QMessageBox, QStatusBar, QWidget

from dendro.core.backend import (
    AppStreamCatalog,
    CompsGroupPackageMetadataWorker,
    CompsGroupsQueryWorker,
    ConfigDriftScanWorker,
    FedoraCompsCatalog,
    InstalledKernelsQueryWorker,
    PackageInfo,
    PackageState,
    ProductionTaxonomyEngine,
    TaxonomyInputScope,
)
from dendro.core.config_drift import ConfigDriftScanReport
from dendro.core.dnf5daemon import (
    Dnf5DaemonError,
    DnfCompsGroup,
    InstalledKernelsInventory,
    TransactionRequest,
)
from dendro.core.i18n import active_locale, format_number, tr, tr_plural
from dendro.core.models import DependencyTreeModel, PackageFilterProxyModel
from dendro.core.versionlock import VersionlockSnapshot, format_package_evr
from dendro.core.versionlock_runner import (
    VersionlockRunner,
    is_versionlock_helper_installed,
)
from dendro.core.worker_lifecycle import connect_scoped_signal, start_scoped_worker
from dendro.ui.config_drift_dialog import ConfigDriftDialog
from dendro.ui.groups_dialog import CompsGroupsDialog
from dendro.ui.kernel_cleanup_dialog import KernelCleanupDialog
from dendro.ui.versionlock_dialog import VersionlockDialog
from dendro.ui.window_presentation import (
    window_host_environment as _window_host_environment,
)

if TYPE_CHECKING:
    from dendro.core.dnf5daemon import Dnf5DaemonClient
    from dendro.core.mark_runner import MarkRunner


def _mw_hook(name: str, default: Any) -> Any:
    """Resolve optional monkeypatches applied to ``MainWindow`` or dialog mixins."""
    for mod_name in (
        "dendro.ui.main_window",
        "dendro.ui.main_window_transactions",
        "dendro.ui.main_window_dialogs",
        "dendro.ui.main_window_maintenance_dialogs",
    ):
        module = sys.modules.get(mod_name)
        if module is not None and hasattr(module, name):
            candidate = getattr(module, name)
            if candidate is not default:
                return candidate
    return default


class MainWindowMaintenanceDialogsMixin:
    """Comps groups, kernel cleanup, versionlock, and config drift dialogs."""

    if TYPE_CHECKING:
        thread_pool: QThreadPool
        status_bar: QStatusBar
        tree_model: DependencyTreeModel
        proxy_model: PackageFilterProxyModel
        dnf_client: Dnf5DaemonClient
        versionlock_runner: VersionlockRunner
        mark_runner: MarkRunner
        header: Any
        _versionlock_snapshot: VersionlockSnapshot
        _active_versionlock_dialog: VersionlockDialog | None
        _active_config_drift_dialog: ConfigDriftDialog | None
        _active_kernel_dialog: KernelCleanupDialog | None
        current_config_drift_worker: ConfigDriftScanWorker | None
        current_kernels_worker: InstalledKernelsQueryWorker | None
        current_groups_worker: CompsGroupsQueryWorker | None
        _groups_request_serial: int
        current_group_metadata_worker: CompsGroupPackageMetadataWorker | None
        _group_metadata_request_serial: int

        def _sync_queue_states(self) -> None: ...
        def _navigate_to_package(self, package: PackageInfo | str) -> None: ...
        def _begin_transaction_resolution(
            self,
            request: TransactionRequest,
            transaction_kind: str,
            *,
            allow_erasing: bool = False,
        ) -> None: ...
        def _show_transaction_error(self, title: str, detail: str) -> None: ...
        def _start_versionlock_query(self) -> None: ...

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


__all__ = ("MainWindowMaintenanceDialogsMixin", "_mw_hook")
