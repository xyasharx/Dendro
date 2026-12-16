# dendro/ui/main_window_actions.py
"""MainWindow mixin handling navigation, selection batches, queueing, and menus."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from PyQt6.QtCore import QModelIndex, QPersistentModelIndex, QPoint, pyqtSlot
from PyQt6.QtGui import QAction, QClipboard, QGuiApplication, QIcon
from PyQt6.QtWidgets import (
    QLabel,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStatusBar,
    QWidget,
)

from dendro.core.backend import (
    AvailableUpdateInfo,
    DependencyNode,
    PackageInfo,
    PackageState,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.mark_runner import is_mark_helper_installed
from dendro.core.models import (
    QUEUED_INSTALLED_STATES,
    DependencyTreeModel,
    PackageFilterProxyModel,
    TreeItem,
    query_has_explicit_category_filter,
)
from dendro.core.taxonomy import category_label
from dendro.core.worker_lifecycle import (
    WeakBoundSlot,
    is_qobject_alive,
)
from dendro.ui.icons import theme_icon
from dendro.ui.main_window_inspector import _mw_hook
from dendro.ui.window_presentation import (
    refresh_window_empty_state as _refresh_window_empty_state,
)
from dendro.ui.window_presentation import (
    window_host_environment as _raw_window_host_environment,
)


def _window_host_environment(window: object) -> Any:
    fn = _mw_hook("_window_host_environment", _raw_window_host_environment)
    return fn(window)


def _escape_action_text(text: str) -> str:
    """Escape ampersands so Qt does not interpret dynamic text as a mnemonic."""
    return (text or "").replace("&", "&&")


def _selection_state_counts(
    selected: list[tuple[QModelIndex, TreeItem]],
) -> tuple[int, int, int, int]:
    """Return ``(installable, upgradable, removable, queued)`` counts for rows."""
    installable = 0
    upgradable = 0
    removable = 0
    queued = 0
    for _idx, item in selected:
        payload = item.payload
        if not isinstance(payload, PackageInfo):
            continue
        state = payload.state
        if state == PackageState.AVAILABLE:
            installable += 1
        elif state == PackageState.INSTALLED:
            removable += 1
            if payload.has_update:
                upgradable += 1
        elif state == PackageState.QUEUED_INSTALL or state in QUEUED_INSTALLED_STATES:
            queued += 1
    return installable, upgradable, removable, queued


if TYPE_CHECKING:
    from dendro.ui.delegates import DendroTreeView
    from dendro.ui.header import HeaderBar
    from dendro.ui.inspector_panel import PackageInspectorPanel
    from dendro.ui.sidebar import CategorySidebar


class MainWindowActionsMixin:
    """Tree filtering, category selection, navigation, queueing, and context menus."""

    if TYPE_CHECKING:
        status_bar: QStatusBar
        header: HeaderBar
        sidebar: CategorySidebar
        main_splitter: QSplitter
        tree_view: DendroTreeView
        tree_model: DependencyTreeModel
        proxy_model: PackageFilterProxyModel
        inspector_panel: PackageInspectorPanel

        batch_bar: Any
        batch_summary_label: QLabel
        batch_install_btn: QPushButton
        batch_upgrade_btn: QPushButton
        batch_remove_btn: QPushButton
        batch_unqueue_btn: QPushButton
        batch_clear_selection_btn: QPushButton

        current_file_owner_worker: object
        current_remote_search_worker: object
        _orphan_cache: set[str]
        _pending_updates_map: dict[str, AvailableUpdateInfo]
        _last_scope_status_message: str
        _sidebar_auto_collapsed: bool
        _manual_sidebar_override: bool

        def _on_versionlock_add_package(self, package: object) -> None: ...
        def _on_versionlock_exclude_package(self, package: object) -> None: ...
        def _on_versionlock_delete_package(self, package: object) -> None: ...
        def _open_versionlock_dialog(self, prefill_pkg: object = None) -> None: ...
        def _open_config_drift_dialog(self, package_name: str = "") -> None: ...
        def _on_mark_packages_reason_requested(
            self, specs: tuple[str, ...] | list[str], reason: str
        ) -> None: ...

        def width(self) -> int: ...
        def _start_update_check(
            self, *, force_refresh: bool, notify: bool, user_initiated: bool = True
        ) -> None: ...
        def _set_inspector_package_info(self, package: PackageInfo) -> None: ...
        def _refresh_active_inspector_status(self) -> None: ...
        def _inspector_panel_is_open(self) -> bool: ...
        def _show_inspector_panel(self) -> None: ...
        def _on_fetch_dependencies_requested(
            self,
            pkg_name: str,
            target_index: QPersistentModelIndex,
            *,
            max_depth: int = 1,
        ) -> None: ...
        def _on_fetch_reverse_deps_requested(
            self, package: PackageInfo | str
        ) -> None: ...
        def _on_verify_package_files_requested(
            self, package: PackageInfo | str
        ) -> None: ...
        def _open_downgrade_dialog(self, source_index: QModelIndex) -> None: ...
        def _open_install_version_dialog(self, source_index: QModelIndex) -> None: ...
        def _sync_package_to_repo_version(self, source_index: QModelIndex) -> None: ...

    # -------------------------------------------------------------------------
    # Category Filtering & Navigation
    # -------------------------------------------------------------------------
    def _on_sidebar_category_selected(self, category: str) -> None:
        from dendro.ui.header import is_file_lookup_query

        self.proxy_model.set_category_filter(category)
        is_orphans = category == "orphans"
        is_updates = category == "updates_available"

        self.header.set_orphan_clean_visible(is_orphans, len(self._orphan_cache))
        security_count = sum(
            1 for update in self._pending_updates_map.values() if update.is_security
        )
        self.header.set_updates_view_active(
            is_updates,
            len(self._pending_updates_map),
            security_count=security_count,
        )
        self._sync_search_scope_ui()
        _refresh_window_empty_state(self)
        if self.proxy_model.search_query and not is_file_lookup_query(
            self.proxy_model.search_query
        ):
            self._update_search_scope_status_message(self.proxy_model.search_query)

    def _filter_to_updates(self) -> None:
        """Switch the view to show the list of available updates for review."""
        self.sidebar.select_category("updates_available", emit=False)
        self._on_sidebar_category_selected("updates_available")

    def _on_force_refresh_updates_clicked(self) -> None:
        """Expire metadata through the DNF5 daemon, then reload upgrade candidates."""
        self._start_update_check(force_refresh=True, notify=False)

    def _inspector_dock_preferred_width(self) -> int:
        preferred_fn = getattr(self.inspector_panel, "preferred_dock_width", None)
        if callable(preferred_fn):
            return int(preferred_fn())
        return self.inspector_panel.minimumWidth()

    def _toggle_sidebar(self) -> None:
        """Toggle sidebar visibility or restore it if collapsed in the splitter."""
        three_pane_floor = (
            self.sidebar.minimumWidth() + 140 + self._inspector_dock_preferred_width()
        )
        if self.sidebar.isVisible():
            sizes = self.main_splitter.sizes()
            if len(sizes) == 3 and sizes[0] == 0:
                sidebar_w = min(290, max(180, sum(sizes) // 4))
                self.main_splitter.setSizes(
                    [sidebar_w, max(120, sizes[1] - sidebar_w), sizes[2]]
                )
            else:
                self._sidebar_auto_collapsed = False
                self._manual_sidebar_override = self.width() < three_pane_floor
                self.sidebar.hide()
        else:
            self._sidebar_auto_collapsed = False
            self._manual_sidebar_override = self.width() < three_pane_floor
            self.sidebar.show()
            available = max(600, self.main_splitter.width())
            sidebar_w = min(290, max(180, available // 4))
            inspector_w = max(self._inspector_dock_preferred_width(), 370)
            inspector_w = min(inspector_w, max(240, available - sidebar_w - 140))
            tree_w = max(140, available - sidebar_w - inspector_w)
            self.main_splitter.setSizes([sidebar_w, tree_w, inspector_w])

    def _toggle_updates_view(self) -> None:
        """Allow toggling between Updates view and All Packages from the header."""
        if self.proxy_model.category_filter == "updates_available":
            self._reset_to_all_packages()
        else:
            self._filter_to_updates()

    def _sync_search_scope_ui(self) -> None:
        """Keep the header search-scope chip synchronized with proxy filter state."""
        header = getattr(self, "header", None)
        proxy_model = getattr(self, "proxy_model", None)
        if header is None or proxy_model is None:
            return
        setter = getattr(header, "set_search_scope_state", None)
        if not callable(setter):
            return
        category = str(getattr(proxy_model, "category_filter", "all") or "all")
        query = str(getattr(proxy_model, "search_query", "") or "")
        search_all = bool(getattr(proxy_model, "search_all_packages", True))
        is_regular_category = (
            bool(category)
            and category != "all"
            and category not in PackageFilterProxyModel.MAINTENANCE_CATEGORIES
        )
        setter(
            visible=bool(query.strip()) and is_regular_category,
            search_all_packages=search_all,
            category_id=category,
        )

    def _update_search_scope_status_message(self, query: str) -> None:
        """Surface active search scope in the status bar without clobbering workers."""
        if (
            getattr(self, "current_file_owner_worker", None) is not None
            or getattr(self, "current_remote_search_worker", None) is not None
        ):
            return
        status_bar = getattr(self, "status_bar", None)
        proxy_model = getattr(self, "proxy_model", None)
        if status_bar is None or proxy_model is None:
            return

        clean = (query or "").strip()
        if not clean:
            last_msg = getattr(self, "_last_scope_status_message", "")
            current_fn = getattr(status_bar, "currentMessage", None)
            clear_fn = getattr(status_bar, "clearMessage", None)
            if (
                last_msg
                and callable(current_fn)
                and callable(clear_fn)
                and current_fn() == last_msg
            ):
                clear_fn()
            self._last_scope_status_message = ""
            return

        category = str(getattr(proxy_model, "category_filter", "all") or "all")
        if category == "all":
            return

        effective_scope_fn = getattr(proxy_model, "effective_search_scope_all", None)
        row_count_fn = getattr(proxy_model, "rowCount", None)
        if not callable(effective_scope_fn) or not callable(row_count_fn):
            return

        count = int(row_count_fn())
        if effective_scope_fn():
            if query_has_explicit_category_filter(clean):
                message = tr_plural(
                    "Filtering across all packages — {count} match.",
                    "Filtering across all packages — {count} matches.",
                    count,
                ).format(count=format_number(count))
            else:
                message = tr_plural(
                    "Searching all packages — {count} match for '{query}'.",
                    "Searching all packages — {count} matches for '{query}'.",
                    count,
                ).format(count=format_number(count), query=clean)
        else:
            cat_name = category_label(category, fallback=category)
            message = tr_plural(
                "Searching in '{category}' — {count} match.",
                "Searching in '{category}' — {count} matches.",
                count,
            ).format(category=cat_name, count=format_number(count))

        self._last_scope_status_message = message
        status_bar.showMessage(message, 6000)

    def _on_search_scope_toggled(self, search_all: bool) -> None:
        from dendro.ui.header import is_file_lookup_query

        self.proxy_model.set_search_all_packages(search_all)
        self._sync_search_scope_ui()
        _refresh_window_empty_state(self)
        query = self.proxy_model.search_query
        if query and not is_file_lookup_query(query):
            self._update_search_scope_status_message(query)

    def _reset_to_all_packages(self) -> None:
        """Return to the default all packages view and clear category filters."""
        self.header.search_input.clear()
        self.sidebar.select_category("all", emit=False)
        self._on_sidebar_category_selected("all")

    def _on_tree_item_double_clicked(self, proxy_index: QModelIndex) -> None:
        if not proxy_index.isValid():
            return
        source_index = self.proxy_model.mapToSource(proxy_index)
        if not source_index.isValid():
            return
        item: TreeItem | None = source_index.internalPointer()
        if item and item.is_dependency and isinstance(item.payload, DependencyNode):
            target_pkg = (item.payload.resolved_package_name or "").strip()
            if target_pkg:
                self._navigate_to_package(target_pkg)

    def _find_local_package_item(self, target: str) -> TreeItem | None:
        """Find a ``TreeItem`` matching ``target`` (``name.arch`` or ``name``)."""
        cleaned = target.strip()
        if not cleaned:
            return None
        direct = self.tree_model._package_lookup.get(cleaned)
        if direct is not None:
            return direct
        for candidate in self.tree_model.root_item.child_items:
            if (
                isinstance(candidate.payload, PackageInfo)
                and candidate.payload.name_arch == cleaned
            ):
                return candidate
        if "." in cleaned:
            base_name = cleaned.rsplit(".", 1)[0]
            return self.tree_model._package_lookup.get(base_name)
        return None

    def _navigate_to_package(self, package: PackageInfo | str) -> None:
        """Jump to an installed package, preserving a concrete RPM identity when known."""
        from dendro.ui.delegates import DendroTreeView

        if isinstance(package, PackageInfo):
            source_item = self.tree_model.item_for_package(package)
            display_name = package.full_nevra
        else:
            pkg_name = (package or "").strip()
            if not pkg_name:
                return
            source_item = self._find_local_package_item(pkg_name)
            display_name = pkg_name
        if not source_item:
            self.status_bar.showMessage(
                tr("Package '{name}' is not installed locally.").format(
                    name=display_name
                ),
                3500,
            )
            return

        source_idx = self.tree_model.createIndex(source_item.row(), 0, source_item)
        proxy_idx = self.proxy_model.mapFromSource(source_idx)

        if not proxy_idx.isValid():
            self._reset_to_all_packages()
            proxy_idx = self.proxy_model.mapFromSource(source_idx)

        if proxy_idx.isValid():
            self.tree_view.setCurrentIndex(proxy_idx)
            self.tree_view.scrollTo(
                proxy_idx, DendroTreeView.ScrollHint.PositionAtCenter
            )
            if isinstance(source_item.payload, PackageInfo):
                self._set_inspector_package_info(source_item.payload)
            if not self._inspector_panel_is_open():
                self._show_inspector_panel()

    # -------------------------------------------------------------------------
    # Batch Bar, Package Queueing & Context Menu Actions
    # -------------------------------------------------------------------------
    @pyqtSlot()
    def _on_batch_install_clicked(self) -> None:
        self._batch_queue_packages(PackageState.QUEUED_INSTALL)

    @pyqtSlot()
    def _on_batch_upgrade_clicked(self) -> None:
        self._batch_queue_packages(PackageState.QUEUED_UPGRADE)

    @pyqtSlot()
    def _on_batch_remove_clicked(self) -> None:
        self._batch_queue_packages(PackageState.QUEUED_REMOVE)

    @pyqtSlot(str)
    def _on_restart_command_copied(self, message: str) -> None:
        self.status_bar.showMessage(message, 6000)

    def _selected_package_rows(self) -> list[tuple[QModelIndex, TreeItem]]:
        """Return unique selected top-level package ``(source_index, item)`` pairs."""
        sel_model = getattr(self.tree_view, "selectionModel", lambda: None)()
        if sel_model is None:
            return []
        rows: list[tuple[QModelIndex, TreeItem]] = []
        seen_rows: set[int] = set()
        for proxy_idx in sel_model.selectedRows():
            src_idx = self.proxy_model.mapToSource(proxy_idx)
            if not src_idx.isValid():
                continue
            item: TreeItem = src_idx.internalPointer()
            if (
                item is None
                or item.is_dependency
                or not isinstance(item.payload, PackageInfo)
            ):
                continue
            row = item.row()
            if row in seen_rows:
                continue
            seen_rows.add(row)
            rows.append((src_idx, item))
        return rows

    def _sync_batch_selection_bar(self) -> None:
        """Show contextual batch controls only when 2+ top-level packages are selected."""
        bar = getattr(self, "batch_bar", None)
        if bar is None:
            return
        selected = self._selected_package_rows()
        if len(selected) < 2:
            bar.hide()
            return

        installable, upgradable, removable, queued = _selection_state_counts(selected)

        allows_mutations = _window_host_environment(self).supports_dnf5_daemon_mutations
        self.batch_summary_label.setText(
            tr_plural(
                "{count} package selected",
                "{count} packages selected",
                len(selected),
            ).format(count=format_number(len(selected)))
        )

        self.batch_install_btn.setText(
            tr("Queue Install ({count})").format(count=format_number(installable))
        )
        self.batch_install_btn.setVisible(allows_mutations and installable > 0)

        self.batch_upgrade_btn.setText(
            tr("Queue Upgrade ({count})").format(count=format_number(upgradable))
        )
        self.batch_upgrade_btn.setVisible(allows_mutations and upgradable > 0)

        self.batch_remove_btn.setText(
            tr("Queue Remove ({count})").format(count=format_number(removable))
        )
        self.batch_remove_btn.setVisible(allows_mutations and removable > 0)

        self.batch_unqueue_btn.setText(
            tr("Clear Queue ({count})").format(count=format_number(queued))
        )
        self.batch_unqueue_btn.setVisible(allows_mutations and queued > 0)

        self.batch_clear_selection_btn.setText(tr("Clear Selection"))
        bar.show()

    def _batch_queue_packages(self, target_state: PackageState) -> None:
        """Stage a uniform action across all qualifying selected packages."""
        env = _window_host_environment(self)
        if not env.supports_dnf5_daemon_mutations:
            _title, detail = env.dnf5_daemon_unavailable(tr("stage package changes"))
            self.status_bar.showMessage(detail, 6000)
            return

        selected = self._selected_package_rows()
        if not selected:
            return

        if target_state == PackageState.QUEUED_INSTALL:
            indexes = [
                idx
                for idx, it in selected
                if isinstance(it.payload, PackageInfo)
                and it.payload.state == PackageState.AVAILABLE
            ]
        elif target_state == PackageState.QUEUED_UPGRADE:
            indexes = [
                idx
                for idx, it in selected
                if isinstance(it.payload, PackageInfo)
                and it.payload.state == PackageState.INSTALLED
                and it.payload.has_update
            ]
        elif target_state == PackageState.QUEUED_REMOVE:
            candidates = [
                (idx, it)
                for idx, it in selected
                if isinstance(it.payload, PackageInfo)
                and it.payload.state == PackageState.INSTALLED
            ]
            protected = [
                it.payload.name
                for _idx, it in candidates
                if isinstance(it.payload, PackageInfo) and it.payload.is_protected
            ]
            if protected:
                persistent_candidates = [
                    QPersistentModelIndex(idx) for idx, _it in candidates
                ]
                warning_body = "\n\n".join(
                    (
                        tr(
                            "The current selection includes critical system package(s): {packages}."
                        ).format(packages=", ".join(protected[:5])),
                        tr("Queue all selected installed packages for removal?"),
                    )
                )
                reply = QMessageBox.warning(
                    cast(QWidget, self),
                    tr("Protected System Packages Selected"),
                    warning_body,
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if reply != QMessageBox.StandardButton.Yes or not is_qobject_alive(
                    self
                ):
                    return
                indexes = [
                    QModelIndex(pidx)
                    for pidx in persistent_candidates
                    if pidx.isValid()
                ]
            else:
                indexes = [idx for idx, _it in candidates]
        else:
            return

        if not indexes:
            return
        changed = self.tree_model.set_packages_queue_state_batch(indexes, target_state)
        if changed > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "Updated transaction queue for {count} selected package.",
                    "Updated transaction queue for {count} selected packages.",
                    changed,
                ).format(count=format_number(changed)),
                4000,
            )

    def _batch_clear_queued(self) -> None:
        """Restore queued selected packages back to their base installed/available states."""
        selected = self._selected_package_rows()
        if not selected:
            return
        restore_installed = [
            idx
            for idx, it in selected
            if isinstance(it.payload, PackageInfo)
            and it.payload.state in QUEUED_INSTALLED_STATES
        ]
        restore_available = [
            idx
            for idx, it in selected
            if isinstance(it.payload, PackageInfo)
            and it.payload.state == PackageState.QUEUED_INSTALL
        ]
        changed = 0
        if restore_installed:
            changed += self.tree_model.set_packages_queue_state_batch(
                restore_installed, PackageState.INSTALLED
            )
        if restore_available:
            changed += self.tree_model.set_packages_queue_state_batch(
                restore_available, PackageState.AVAILABLE
            )
        if changed > 0:
            self.status_bar.showMessage(
                tr_plural(
                    "Cleared queued state for {count} package.",
                    "Cleared queued state for {count} packages.",
                    changed,
                ).format(count=format_number(changed)),
                4000,
            )

    def _batch_copy_names(self) -> None:
        names = [
            it.payload.name
            for _idx, it in self._selected_package_rows()
            if isinstance(it.payload, PackageInfo)
        ]
        if names:
            self._copy_to_clipboard("\n".join(names))

    def _expand_dependency_subtree(
        self, source_index: QModelIndex, max_depth: int = 4
    ) -> None:
        """Resolve and visually expand multi-hop dependencies for one tree row."""
        if not source_index.isValid():
            return
        item: TreeItem | None = source_index.internalPointer()
        if item is None or not item.name:
            return
        item.is_loading_dependencies = True
        pindex = QPersistentModelIndex(source_index)
        self._on_fetch_dependencies_requested(item.name, pindex, max_depth=max_depth)
        proxy_idx = self.proxy_model.mapFromSource(source_index)
        if proxy_idx.isValid():
            self.tree_view.expandRecursively(proxy_idx, max_depth)

    def _toggle_queue_selected_row(self) -> None:
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_mutations:
            _title, detail = environment.dnf5_daemon_unavailable(
                tr("stage package changes")
            )
            self.status_bar.showMessage(detail, 6000)
            return
        sel_model = self.tree_view.selectionModel()
        if sel_model is None:
            return
        indexes = sel_model.selectedRows()
        if not indexes:
            return
        persistent_sources = [
            QPersistentModelIndex(src_idx)
            for proxy_idx in indexes
            if (src_idx := self.proxy_model.mapToSource(proxy_idx)).isValid()
        ]
        for pidx in persistent_sources:
            if pidx.isValid():
                self.tree_model.toggle_queue_state(QModelIndex(pidx))

    def _on_inspector_queue_action(self, package: object) -> None:
        if not isinstance(package, PackageInfo):
            return
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_mutations:
            if hasattr(self, "status_bar"):
                _title, detail = environment.dnf5_daemon_unavailable(
                    tr("stage package changes")
                )
                self.status_bar.showMessage(detail, 6000)
            return
        item = self.tree_model.item_for_package(package)
        if item:
            idx = self.tree_model.createIndex(item.row(), 0, item)
            self.tree_model.toggle_queue_state(idx)
            if isinstance(item.payload, PackageInfo):
                self._set_inspector_package_info(item.payload)

    def _on_inspector_reinstall_requested(self, package: object) -> None:
        if not isinstance(package, PackageInfo):
            return
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_mutations:
            if hasattr(self, "status_bar"):
                _title, detail = environment.dnf5_daemon_unavailable(
                    tr("reinstall packages")
                )
                self.status_bar.showMessage(detail, 6000)
            return
        item = self.tree_model.item_for_package(package)
        if item and isinstance(item.payload, PackageInfo):
            idx = self.tree_model.createIndex(item.row(), 0, item)
            if item.payload.state == PackageState.QUEUED_REINSTALL:
                self.tree_model.set_package_queue_state(idx, PackageState.INSTALLED)
            else:
                self.tree_model.set_package_queue_state(
                    idx, PackageState.QUEUED_REINSTALL
                )
            self._refresh_active_inspector_status()

    def _on_inspector_install_version_requested(self, package: object) -> None:
        if not isinstance(package, PackageInfo):
            return
        item = self.tree_model.item_for_package(package)
        if item and isinstance(item.payload, PackageInfo):
            idx = self.tree_model.createIndex(item.row(), 0, item)
            self._open_install_version_dialog(idx)

    def _on_discard_all_clicked(self) -> None:
        """1-click cancellation of all queued actions across the session."""
        specs = self.tree_model.get_queued_transaction_specs()
        total = specs.total_count
        if total == 0:
            return

        reply = QMessageBox.question(
            cast(QWidget, self),
            tr("Clear Transaction Queue"),
            tr_plural(
                "Remove {count} queued package action from the transaction queue?",
                "Remove all {count} queued package actions from the transaction queue?",
                total,
            ).format(count=format_number(total)),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes and is_qobject_alive(self):
            self.tree_model.clear_all_queued()

    def _sync_queue_states(self) -> None:
        specs = self.tree_model.get_queued_transaction_specs()
        total_queued = specs.total_count

        self.header.update_queue_badge(total_queued)
        current_counts = {
            "queued": total_queued,
            "orphans": len(self._orphan_cache),
        }
        self.sidebar.update_category_counts(current_counts)
        _refresh_window_empty_state(self)

        self._refresh_active_inspector_status()
        self._sync_batch_selection_bar()

    def _on_tree_context_menu(self, position: QPoint) -> None:
        if position is None:
            return
        proxy_index = self.tree_view.indexAt(position)
        if not proxy_index.isValid():
            return

        source_index = self.proxy_model.mapToSource(proxy_index)
        if not source_index.isValid():
            return

        item: TreeItem | None = source_index.internalPointer()
        if item is None:
            return

        persistent_index = QPersistentModelIndex(source_index)

        def _invoke_with_index(
            owner: Any,
            pidx: QPersistentModelIndex,
            callback: Any,
            _checked: bool = False,
        ) -> None:
            if pidx.isValid():
                resolved = QModelIndex(pidx)
                if resolved.isValid():
                    callback(owner, resolved)

        menu = QMenu(cast(QWidget, self))
        environment = _window_host_environment(self)
        allows_mutations = environment.supports_dnf5_daemon_mutations

        selected_rows = self._selected_package_rows()
        if not item.is_dependency and len(selected_rows) > 1:
            installable, upgradable, removable, queued = _selection_state_counts(
                selected_rows
            )
            if allows_mutations:
                if installable > 0:
                    act_install = QAction(
                        tr("Queue Install ({count} Selected)").format(
                            count=format_number(installable)
                        ),
                        menu,
                    )
                    act_install.setIcon(QIcon.fromTheme("list-add"))
                    act_install.triggered.connect(
                        WeakBoundSlot(
                            self,
                            lambda owner, _checked=False: owner._batch_queue_packages(
                                PackageState.QUEUED_INSTALL
                            ),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(act_install)
                if upgradable > 0:
                    act_upgrade = QAction(
                        tr("Queue Upgrade ({count} Selected)").format(
                            count=format_number(upgradable)
                        ),
                        menu,
                    )
                    act_upgrade.setIcon(QIcon.fromTheme("system-software-update"))
                    act_upgrade.triggered.connect(
                        WeakBoundSlot(
                            self,
                            lambda owner, _checked=False: owner._batch_queue_packages(
                                PackageState.QUEUED_UPGRADE
                            ),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(act_upgrade)
                if removable > 0:
                    act_remove = QAction(
                        tr("Queue Removal ({count} Selected)").format(
                            count=format_number(removable)
                        ),
                        menu,
                    )
                    act_remove.setIcon(QIcon.fromTheme("list-remove"))
                    act_remove.triggered.connect(
                        WeakBoundSlot(
                            self,
                            lambda owner, _checked=False: owner._batch_queue_packages(
                                PackageState.QUEUED_REMOVE
                            ),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(act_remove)
                if queued > 0:
                    act_clear = QAction(
                        tr("Remove {count} Selected from Queue").format(
                            count=format_number(queued)
                        ),
                        menu,
                    )
                    act_clear.setIcon(QIcon.fromTheme("edit-undo"))
                    act_clear.triggered.connect(self._batch_clear_queued)
                    menu.addAction(act_clear)
                menu.addSeparator()

            installed_specs = tuple(
                it.payload.full_nevra
                for _, it in selected_rows
                if isinstance(it.payload, PackageInfo)
                and (
                    it.payload.state == PackageState.INSTALLED
                    or it.payload.state in QUEUED_INSTALLED_STATES
                )
            )
            if installed_specs:
                mark_menu = menu.addMenu(tr("Install Reason"))
                if mark_menu is not None:
                    can_mark = (
                        environment.supports_mark_helper and is_mark_helper_installed()
                    )
                    for reason_val, label in (
                        ("user", tr("Mark as User-Installed")),
                        ("dependency", tr("Mark as Dependency")),
                        ("weak", tr("Mark as Weak Dependency")),
                    ):
                        mark_act = QAction(label, mark_menu)
                        mark_act.setEnabled(can_mark)
                        mark_act.triggered.connect(
                            WeakBoundSlot(
                                self,
                                lambda owner, specs, target_reason, _checked=False: (
                                    owner._on_mark_packages_reason_requested(
                                        specs, target_reason
                                    )
                                ),
                                installed_specs,
                                reason_val,
                                pass_owner=True,
                            )
                        )
                        mark_menu.addAction(mark_act)
                menu.addSeparator()

            act_copy_many = QAction(
                tr("Copy {count} Package Names").format(
                    count=format_number(len(selected_rows))
                ),
                menu,
            )
            act_copy_many.setIcon(QIcon.fromTheme("edit-copy"))
            act_copy_many.triggered.connect(self._batch_copy_names)
            menu.addAction(act_copy_many)
            viewport = self.tree_view.viewport()
            try:
                if viewport is not None:
                    menu.exec(viewport.mapToGlobal(position))
            finally:
                if is_qobject_alive(menu):
                    menu.deleteLater()
            return

        if not item.is_dependency:
            state = item.state
            has_up = isinstance(item.payload, PackageInfo) and item.payload.has_update
            if allows_mutations and state in (
                PackageState.INSTALLED,
                PackageState.AVAILABLE,
            ):
                if state == PackageState.INSTALLED and isinstance(
                    item.payload, PackageInfo
                ):
                    if has_up:
                        up_ver = _escape_action_text(
                            item.payload.available_update_version
                        )
                        up_text = (
                            tr("Queue Upgrade (-> {version})").format(version=up_ver)
                            if up_ver
                            else tr("Queue Upgrade")
                        )
                        up_act = QAction(up_text, menu)
                        up_act.setIcon(QIcon.fromTheme("system-software-update"))
                        up_act.triggered.connect(
                            WeakBoundSlot(
                                self,
                                _invoke_with_index,
                                persistent_index,
                                lambda owner, idx: owner.tree_model.toggle_queue_state(
                                    idx
                                ),
                                pass_owner=True,
                            )
                        )
                        menu.addAction(up_act)

                    reinstall_act = QAction(tr("Queue Reinstall"), menu)
                    reinstall_act.setIcon(theme_icon("view-refresh", "system-run"))
                    reinstall_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            _invoke_with_index,
                            persistent_index,
                            lambda owner, idx: owner._queue_package_reinstall(idx),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(reinstall_act)

                    downgrade_act = QAction(tr("Downgrade…"), menu)
                    downgrade_act.setIcon(theme_icon("go-down", "view-refresh"))
                    downgrade_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            _invoke_with_index,
                            persistent_index,
                            lambda owner, idx: owner._open_downgrade_dialog(idx),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(downgrade_act)

                    sync_act = QAction(tr("Sync to Repo Version"), menu)
                    sync_act.setIcon(theme_icon("emblem-synchronizing", "view-refresh"))
                    sync_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            _invoke_with_index,
                            persistent_index,
                            lambda owner, idx: owner._sync_package_to_repo_version(idx),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(sync_act)

                    rm_act = QAction(tr("Queue Removal"), menu)
                    rm_act.setIcon(QIcon.fromTheme("list-remove"))
                    rm_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            _invoke_with_index,
                            persistent_index,
                            lambda owner, idx: owner._force_queue_removal(idx),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(rm_act)
                else:
                    in_act = QAction(tr("Queue Installation"), menu)
                    in_act.setIcon(QIcon.fromTheme("list-add"))
                    in_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            _invoke_with_index,
                            persistent_index,
                            lambda owner, idx: owner.tree_model.toggle_queue_state(idx),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(in_act)

                    if environment.supports_dnf5_daemon_queries:
                        ver_act = QAction(tr("Select Version / Repository…"), menu)
                        ver_act.setIcon(
                            theme_icon("system-software-install", "list-add")
                        )
                        ver_act.triggered.connect(
                            WeakBoundSlot(
                                self,
                                _invoke_with_index,
                                persistent_index,
                                lambda owner, idx: owner._open_install_version_dialog(
                                    idx
                                ),
                                pass_owner=True,
                            )
                        )
                        menu.addAction(ver_act)
                menu.addSeparator()
            elif allows_mutations and (
                state == PackageState.QUEUED_INSTALL or state in QUEUED_INSTALLED_STATES
            ):
                if (
                    state == PackageState.QUEUED_INSTALL
                    and environment.supports_dnf5_daemon_queries
                ):
                    ver_act = QAction(tr("Select Version / Repository…"), menu)
                    ver_act.setIcon(theme_icon("system-software-install", "list-add"))
                    ver_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            _invoke_with_index,
                            persistent_index,
                            lambda owner, idx: owner._open_install_version_dialog(idx),
                            pass_owner=True,
                        )
                    )
                    menu.addAction(ver_act)
                cancel_act = QAction(tr("Remove from Queue"), menu)
                cancel_act.setIcon(QIcon.fromTheme("edit-undo"))
                cancel_act.triggered.connect(
                    WeakBoundSlot(
                        self,
                        _invoke_with_index,
                        persistent_index,
                        lambda owner, idx: owner.tree_model.toggle_queue_state(idx),
                        pass_owner=True,
                    )
                )
                menu.addAction(cancel_act)
                menu.addSeparator()

            if (
                state == PackageState.INSTALLED or state in QUEUED_INSTALLED_STATES
            ) and isinstance(item.payload, PackageInfo):
                rev_deps_act = QAction(
                    tr("Show Reverse Dependents (What Requires This)"), menu
                )
                rev_deps_act.setIcon(theme_icon("system-search", "edit-find"))
                rev_deps_act.triggered.connect(
                    WeakBoundSlot(
                        self,
                        lambda owner, pkg, _checked=False: (
                            owner._on_fetch_reverse_deps_requested(pkg)
                        ),
                        item.payload,
                        pass_owner=True,
                    )
                )
                menu.addAction(rev_deps_act)

                verify_label = (
                    tr("Verify File Integrity (rpm -V --nomtime)")
                    if environment.normalizes_rpm_mtimes
                    else tr("Verify File Integrity (rpm -V)")
                )
                verify_act = QAction(verify_label, menu)
                verify_act.setIcon(theme_icon("security-high", "system-run"))
                verify_act.triggered.connect(
                    WeakBoundSlot(
                        self,
                        lambda owner, pkg, _checked=False: (
                            owner._on_verify_package_files_requested(pkg)
                        ),
                        item.payload,
                        pass_owner=True,
                    )
                )
                menu.addAction(verify_act)

                drift_act = QAction(tr("Scan Config Drift (.rpmnew / .rpmsave)…"), menu)
                drift_act.setIcon(theme_icon("document-properties", "edit-find"))
                drift_act.triggered.connect(
                    WeakBoundSlot(
                        self,
                        lambda owner, pkg, _checked=False: (
                            owner._open_config_drift_dialog(pkg.name)
                        ),
                        item.payload,
                        pass_owner=True,
                    )
                )
                menu.addAction(drift_act)

            if isinstance(item.payload, PackageInfo):
                vl_menu = menu.addMenu(tr("DNF5 Versionlock"))
                if vl_menu is not None:
                    can_vl_mutate = environment.supports_versionlock_helper
                    if (item.payload.version or "").strip():
                        escaped_ver = _escape_action_text(item.payload.version)
                        vl_add_act = QAction(
                            tr("Lock Version ({version})").format(version=escaped_ver),
                            vl_menu,
                        )
                        vl_add_act.setEnabled(can_vl_mutate)
                        vl_add_act.triggered.connect(
                            WeakBoundSlot(
                                self,
                                lambda owner, pkg, _checked=False: (
                                    owner._on_versionlock_add_package(pkg)
                                ),
                                item.payload,
                                pass_owner=True,
                            )
                        )
                        vl_menu.addAction(vl_add_act)

                        vl_excl_act = QAction(
                            tr("Exclude Version ({version})").format(
                                version=escaped_ver
                            ),
                            vl_menu,
                        )
                        vl_excl_act.setEnabled(can_vl_mutate)
                        vl_excl_act.triggered.connect(
                            WeakBoundSlot(
                                self,
                                lambda owner, pkg, _checked=False: (
                                    owner._on_versionlock_exclude_package(pkg)
                                ),
                                item.payload,
                                pass_owner=True,
                            )
                        )
                        vl_menu.addAction(vl_excl_act)

                    if item.payload.is_versionlocked:
                        vl_del_act = QAction(tr("Remove Versionlock"), vl_menu)
                        vl_del_act.setEnabled(can_vl_mutate)
                        vl_del_act.triggered.connect(
                            WeakBoundSlot(
                                self,
                                lambda owner, pkg, _checked=False: (
                                    owner._on_versionlock_delete_package(pkg)
                                ),
                                item.payload,
                                pass_owner=True,
                            )
                        )
                        vl_menu.addAction(vl_del_act)

                    vl_menu.addSeparator()
                    vl_manage_act = QAction(tr("Manage Versionlocks…"), vl_menu)
                    vl_manage_act.triggered.connect(
                        WeakBoundSlot(
                            self,
                            lambda owner, pkg, _checked=False: (
                                owner._open_versionlock_dialog(pkg)
                            ),
                            item.payload,
                            pass_owner=True,
                        )
                    )
                    vl_menu.addAction(vl_manage_act)

                if state == PackageState.INSTALLED or state in QUEUED_INSTALLED_STATES:
                    mark_menu = menu.addMenu(tr("Install Reason"))
                    if mark_menu is not None:
                        can_mark = (
                            environment.supports_mark_helper
                            and is_mark_helper_installed()
                        )
                        current_reason = item.payload.install_reason or (
                            "user" if item.payload.is_user_installed else "dependency"
                        )
                        for reason_val, label in (
                            ("user", tr("Mark as User-Installed")),
                            ("dependency", tr("Mark as Dependency")),
                            ("weak", tr("Mark as Weak Dependency")),
                        ):
                            mark_act = QAction(label, mark_menu)
                            mark_act.setCheckable(True)
                            mark_act.setChecked(current_reason == reason_val)
                            mark_act.setEnabled(
                                can_mark and current_reason != reason_val
                            )
                            mark_act.triggered.connect(
                                WeakBoundSlot(
                                    self,
                                    lambda owner, specs, target_reason, _checked=False: (
                                        owner._on_mark_packages_reason_requested(
                                            specs, target_reason
                                        )
                                    ),
                                    (item.payload.full_nevra,),
                                    reason_val,
                                    pass_owner=True,
                                )
                            )
                            mark_menu.addAction(mark_act)

            copy_chain_act = QAction(tr("Copy Dependency Chain"), menu)
            copy_chain_act.setIcon(theme_icon("view-list-tree", "edit-copy"))
            copy_chain_act.triggered.connect(
                WeakBoundSlot(
                    self,
                    _invoke_with_index,
                    persistent_index,
                    lambda owner, idx: owner._copy_dependency_chain(idx),
                    pass_owner=True,
                )
            )
            menu.addAction(copy_chain_act)

            expand_subtree_act = QAction(tr("Expand Full Dependency Tree"), menu)
            expand_subtree_act.setIcon(theme_icon("view-list-tree", "go-down"))
            expand_subtree_act.triggered.connect(
                WeakBoundSlot(
                    self,
                    _invoke_with_index,
                    persistent_index,
                    lambda owner, idx: owner._expand_dependency_subtree(
                        idx, max_depth=4
                    ),
                    pass_owner=True,
                )
            )
            menu.addAction(expand_subtree_act)

            menu.addSeparator()

        copy_name_act = QAction(tr("Copy Package Name"), menu)
        copy_name_act.setIcon(QIcon.fromTheme("edit-copy"))
        copy_name_act.triggered.connect(
            WeakBoundSlot(
                self,
                lambda owner, name, _checked=False: owner._copy_to_clipboard(name),
                item.name,
                pass_owner=True,
            )
        )
        menu.addAction(copy_name_act)

        viewport = self.tree_view.viewport()
        try:
            if viewport is not None:
                menu.exec(viewport.mapToGlobal(position))
        finally:
            if is_qobject_alive(menu):
                menu.deleteLater()

    def _queue_package_reinstall(self, source_index: QModelIndex) -> None:
        if not source_index.isValid():
            return
        environment = _window_host_environment(self)
        if not environment.supports_dnf5_daemon_mutations:
            _title, detail = environment.dnf5_daemon_unavailable(
                tr("reinstall packages")
            )
            self.status_bar.showMessage(detail, 6000)
            return
        if self.tree_model.set_package_queue_state(
            source_index, PackageState.QUEUED_REINSTALL
        ):
            item: TreeItem | None = source_index.internalPointer()
            if item and isinstance(item.payload, PackageInfo):
                self.status_bar.showMessage(
                    tr("Queued {name} for reinstall.").format(name=item.payload.name),
                    4000,
                )

    def _force_queue_removal(self, source_index: QModelIndex) -> None:
        if not source_index.isValid():
            return
        if not _window_host_environment(self).supports_dnf5_daemon_mutations:
            return
        item: TreeItem | None = source_index.internalPointer()
        if (
            item is None
            or item.is_dependency
            or not isinstance(item.payload, PackageInfo)
        ):
            return
        if (
            item.payload.state != PackageState.INSTALLED
            and item.payload.state not in QUEUED_INSTALLED_STATES
        ):
            return
        self.tree_model.set_package_queue_state(
            source_index, PackageState.QUEUED_REMOVE
        )

    def _copy_dependency_chain(self, source_index: QModelIndex) -> None:
        """Format the loaded multi-hop dependency tree into indented plain text."""
        if not source_index.isValid():
            return
        item: TreeItem | None = source_index.internalPointer()
        if not item:
            return

        lines: list[str] = [f"{item.name} {item.version}"]
        visited: set[int] = {id(item)}

        def _append_children(parent_item: TreeItem, prefix: str) -> None:
            children = parent_item.child_items
            for idx, child in enumerate(children):
                is_last = idx == len(children) - 1
                branch = "└── " if is_last else "├── "
                child_id = id(child)
                is_revisited = child_id in visited
                req_note = (
                    " ("
                    + tr("requires {requirement}").format(
                        requirement=child.payload.raw_requirement
                    )
                    + ")"
                    if isinstance(child.payload, DependencyNode)
                    else ""
                )
                cycle_note = (
                    f" [{tr('Cycle')}]"
                    if is_revisited
                    or (
                        isinstance(child.payload, DependencyNode)
                        and child.payload.is_cycle
                    )
                    else ""
                )
                lines.append(
                    f"{prefix}{branch}{child.name} [{child.version}]{req_note}{cycle_note}"
                )
                if not is_revisited and child.child_items:
                    visited.add(child_id)
                    next_prefix = prefix + ("    " if is_last else "│   ")
                    _append_children(child, next_prefix)

        _append_children(item, "  ")
        self._copy_to_clipboard("\n".join(lines))

    def _show_clipboard_status(self, text: str) -> None:
        self.status_bar.showMessage(
            tr("Copied '{text}' to clipboard.").format(text=text), 2500
        )

    def _copy_to_clipboard(self, text: str) -> None:
        clipboard: QClipboard | None = QGuiApplication.clipboard()
        if clipboard:
            clipboard.setText(text)
            self._show_clipboard_status(text)


__all__ = ("MainWindowActionsMixin",)
