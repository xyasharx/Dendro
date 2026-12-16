# dendro/ui/flatpak_permissions_widget.py
"""
Flatpak sandbox permissions inspector, per-user overrides, and portal permissions UI.

Embedded inside ``FlatpakInventoryDialog`` as the "Permissions" tab.
Models static permissions (``flatpak info --show-permissions`` /
``flatpak override --user``) and dynamic XDG portal permissions
(``flatpak permission-show`` / ``permission-reset`` / ``permission-remove``).
"""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any, Final, cast

from PyQt6.QtCore import QEvent, QSignalBlocker, Qt, QThreadPool, pyqtSlot
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.flatpak_inventory import FlatpakEntry
from dendro.core.flatpak_permissions import (
    DEVICE_PERMISSIONS,
    FEATURE_PERMISSIONS,
    FILESYSTEM_WELL_KNOWN,
    SHARE_PERMISSIONS,
    SOCKET_PERMISSIONS,
    FlatpakAppPermissions,
    FlatpakPermissionActionWorker,
    FlatpakPermissionsWorker,
    FlatpakPortalPermission,
    build_override_bus_command,
    build_override_env_command,
    build_override_toggle_command,
    build_portal_remove_command,
    build_portal_reset_command,
    build_reset_overrides_command,
    run_flatpak_permission_command,
    strip_filesystem_mode,
)
from dendro.core.i18n import tr
from dendro.core.worker_lifecycle import (
    WorkerScope,
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.fonts import DETAIL_PT_DELTA, apply_labelled_fonts, scaled_font
from dendro.ui.table_rows import WholeRowFitter, configure_eliding_table

ENV_HEADERS: Final[tuple[str, ...]] = ("Variable", "Value")
BUS_HEADERS: Final[tuple[str, ...]] = ("Bus", "Well-known name", "Policy")
PORTAL_HEADERS: Final[tuple[str, ...]] = ("Table", "Object", "Permissions", "Data")


def _translated_permission_labels() -> dict[str, str]:
    """Return localized labels for known static Flatpak permission tokens."""
    return {
        # Shared subsystems
        "network": tr("Network"),
        "ipc": tr("Inter-process communications"),
        # Sockets
        "wayland": tr("Wayland windowing system"),
        "x11": tr("X11 windowing system"),
        "fallback-x11": tr("Fallback to X11 windowing system"),
        "pulseaudio": tr("PulseAudio sound server"),
        "session-bus": tr("D-Bus session bus"),
        "system-bus": tr("D-Bus system bus"),
        "ssh-auth": tr("Secure Shell agent"),
        "pcsc": tr("Smart cards"),
        "cups": tr("Printing system"),
        "gpg-agent": tr("GPG-Agent directories"),
        "inherit-wayland-socket": tr("Inherit Wayland socket"),
        # Devices
        "dri": tr("GPU acceleration"),
        "input": tr("Input devices"),
        "kvm": tr("Virtualization"),
        "shm": tr("Shared memory"),
        "usb": tr("USB devices"),
        "all": tr("All devices (e.g. webcam)"),
        # Features
        "devel": tr("Development syscalls (e.g. ptrace)"),
        "multiarch": tr("Programs of other architectures"),
        "bluetooth": tr("Bluetooth access"),
        "canbus": tr("Controller Area Network bus"),
        "per-app-dev-shm": tr("Application shared memory"),
        # Well-known filesystems
        "home": tr("All user files"),
        "host": tr("All system files"),
        "host-root": tr("All system files (read-only at /run/host/root)"),
        "host-os": tr("All system libraries, executables and static data"),
        "host-etc": tr("All system configurations"),
        "xdg-desktop": tr("Desktop folder"),
        "xdg-documents": tr("Documents folder"),
        "xdg-download": tr("Downloads folder"),
        "xdg-music": tr("Music folder"),
        "xdg-pictures": tr("Pictures folder"),
        "xdg-public-share": tr("Public folder"),
        "xdg-templates": tr("Templates folder"),
        "xdg-videos": tr("Videos folder"),
    }


class FlatpakPermissionsWidget(QWidget):
    """Inspect and manage per-user Flatpak static overrides and portal grants."""

    def __init__(
        self,
        parent_dialog: QWidget | None = None,
        *,
        thread_pool: QThreadPool | None = None,
        worker_scope: WorkerScope | None = None,
    ) -> None:
        # PyQt6 6.12 stubs annotate QWidget.__init__(parent: Self).
        super().__init__(cast(Any, parent_dialog))
        self.setObjectName("FlatpakPermissionsWidget")
        self._load_serial = 0
        self._action_serial = 0
        self._loading = False
        self._applying = False
        self._closing = False
        self._updating_ui = False
        self._apps: tuple[FlatpakEntry, ...] = ()
        self._current_perms: FlatpakAppPermissions | None = None
        self._current_scope = ""
        self._well_known_fs_keys = frozenset(k for k, _ in FILESYSTEM_WELL_KNOWN)
        self._checkboxes: dict[tuple[str, str], QCheckBox] = {}
        self._owns_thread_pool = thread_pool is None
        self._owns_worker_scope = worker_scope is None
        self._thread_pool = thread_pool or QThreadPool()
        self._worker_scope = worker_scope or WorkerScope(
            self, thread_pool=self._thread_pool if self._owns_thread_pool else None
        )

        self._init_ui()
        apply_labelled_fonts(self)
        self._update_controls()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        # ---- Top app selector & override status ----
        top_bar = QHBoxLayout()
        self.app_label = QLabel(tr("Application:"))
        self.app_label.setTextFormat(Qt.TextFormat.PlainText)

        self.app_combo = QComboBox()
        self.app_combo.setAccessibleName(tr("Flatpak application for permissions"))
        self.app_combo.currentIndexChanged.connect(self._on_app_changed)
        self.app_label.setBuddy(self.app_combo)

        self.reload_btn = QPushButton(tr("Reload"))
        self.reload_btn.setAutoDefault(False)
        self.reload_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reload_btn.clicked.connect(self.reload_current)

        self.reset_overrides_btn = QPushButton(tr("Reset Overrides…"))
        self.reset_overrides_btn.setObjectName("FlatpakUninstallButton")
        self.reset_overrides_btn.setAutoDefault(False)
        self.reset_overrides_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_overrides_btn.clicked.connect(self._on_reset_overrides_clicked)

        top_bar.addWidget(self.app_label)
        top_bar.addWidget(self.app_combo, stretch=1)
        top_bar.addWidget(self.reload_btn)
        top_bar.addWidget(self.reset_overrides_btn)
        layout.addLayout(top_bar)

        self.status_label = QLabel(
            tr(
                "Select an installed Flatpak application to inspect or override permissions."
            )
        )
        self.status_label.setObjectName("FlatpakSelectionHint")
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setFont(scaled_font(DETAIL_PT_DELTA))
        layout.addWidget(self.status_label)

        # ---- Scrollable categorized permissions editor ----
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QScrollArea.Shape.NoFrame)

        content = QWidget()
        self._content_layout = QVBoxLayout(content)
        self._content_layout.setContentsMargins(0, 0, 6, 6)
        self._content_layout.setSpacing(10)

        labels = _translated_permission_labels()

        # Toggle grids for Shared, Sockets, Devices, Features
        self.shared_group = self._build_toggle_group(
            tr("Shared Subsystems"), "shared", SHARE_PERMISSIONS, labels, cols=2
        )
        self.sockets_group = self._build_toggle_group(
            tr("Sockets"), "sockets", SOCKET_PERMISSIONS, labels, cols=3
        )
        self.devices_group = self._build_toggle_group(
            tr("Devices"), "devices", DEVICE_PERMISSIONS, labels, cols=3
        )
        self.features_group = self._build_toggle_group(
            tr("Allow Features"), "features", FEATURE_PERMISSIONS, labels, cols=3
        )
        self._content_layout.addWidget(self.shared_group)
        self._content_layout.addWidget(self.sockets_group)
        self._content_layout.addWidget(self.devices_group)
        self._content_layout.addWidget(self.features_group)

        # Filesystems & persistent directories
        self.fs_group = QGroupBox(tr("Filesystem Access"))
        fs_layout = QVBoxLayout(self.fs_group)
        fs_layout.setSpacing(8)
        fs_grid = QGridLayout()
        fs_grid.setSpacing(6)
        for idx, (key, fallback_label) in enumerate(FILESYSTEM_WELL_KNOWN):
            cb = QCheckBox(labels.get(key, fallback_label))
            cb.setProperty("perm_category", "filesystems")
            cb.setProperty("perm_token", key)
            cb.toggled.connect(self._on_checkbox_toggled)
            self._checkboxes[("filesystems", key)] = cb
            fs_grid.addWidget(cb, idx // 3, idx % 3)
        fs_layout.addLayout(fs_grid)

        self._custom_fs_label = QLabel(tr("Custom filesystem paths:"))
        self._custom_fs_label.setTextFormat(Qt.TextFormat.PlainText)
        self._custom_fs_label.setFont(scaled_font(DETAIL_PT_DELTA))
        fs_layout.addWidget(self._custom_fs_label)

        self.custom_fs_list = QListWidget()
        self.custom_fs_list.setMaximumHeight(90)
        self.custom_fs_list.itemSelectionChanged.connect(self._update_controls)
        fs_layout.addWidget(self.custom_fs_list)

        fs_add_row = QHBoxLayout()
        self.custom_fs_input = QLineEdit()
        self.custom_fs_input.setPlaceholderText(
            tr("Path or XDG folder (e.g. ~/Projects or /mnt/data:ro)")
        )
        self.add_fs_btn = QPushButton(tr("Add Path"))
        self.add_fs_btn.setAutoDefault(False)
        self.add_fs_btn.clicked.connect(self._on_add_custom_fs_clicked)
        self.remove_fs_btn = QPushButton(tr("Revoke Selected"))
        self.remove_fs_btn.setAutoDefault(False)
        self.remove_fs_btn.clicked.connect(self._on_remove_custom_fs_clicked)
        fs_add_row.addWidget(self.custom_fs_input, stretch=1)
        fs_add_row.addWidget(self.add_fs_btn)
        fs_add_row.addWidget(self.remove_fs_btn)
        fs_layout.addLayout(fs_add_row)

        persist_row = QHBoxLayout()
        self._persist_label = QLabel(tr("Persistent home paths:"))
        self._persist_label.setTextFormat(Qt.TextFormat.PlainText)
        self.persist_display = QLabel("—")
        self.persist_display.setTextFormat(Qt.TextFormat.PlainText)
        self.persist_display.setWordWrap(True)
        self.persist_input = QLineEdit()
        self.persist_input.setPlaceholderText(tr("Relative path (e.g. .config/app)"))
        self.add_persist_btn = QPushButton(tr("Add Persistent"))
        self.add_persist_btn.setAutoDefault(False)
        self.add_persist_btn.clicked.connect(self._on_add_persist_clicked)
        persist_row.addWidget(self._persist_label)
        persist_row.addWidget(self.persist_display, stretch=1)
        persist_row.addWidget(self.persist_input, stretch=1)
        persist_row.addWidget(self.add_persist_btn)
        fs_layout.addLayout(persist_row)
        self._content_layout.addWidget(self.fs_group)

        # Environment variables
        self.env_group = QGroupBox(tr("Environment Variables"))
        env_layout = QVBoxLayout(self.env_group)
        env_layout.setSpacing(6)
        self.env_table = QTableWidget(0, len(ENV_HEADERS))
        self.env_table.setHorizontalHeaderLabels([tr(h) for h in ENV_HEADERS])
        self.env_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.env_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.env_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        configure_eliding_table(self.env_table)
        if (env_vh := self.env_table.verticalHeader()) is not None:
            env_vh.setVisible(False)
        if (env_hh := self.env_table.horizontalHeader()) is not None:
            env_hh.setStretchLastSection(True)
        self.env_table.setMaximumHeight(110)
        self.env_table.itemSelectionChanged.connect(self._update_controls)
        env_layout.addWidget(self.env_table)

        env_bar = QHBoxLayout()
        self.env_key_input = QLineEdit()
        self.env_key_input.setPlaceholderText(tr("Variable name"))
        self.env_val_input = QLineEdit()
        self.env_val_input.setPlaceholderText(tr("Value"))
        self.set_env_btn = QPushButton(tr("Set Variable"))
        self.set_env_btn.setAutoDefault(False)
        self.set_env_btn.clicked.connect(self._on_set_env_clicked)
        self.unset_env_btn = QPushButton(tr("Unset Selected"))
        self.unset_env_btn.setAutoDefault(False)
        self.unset_env_btn.clicked.connect(self._on_unset_env_clicked)
        env_bar.addWidget(self.env_key_input, stretch=1)
        env_bar.addWidget(self.env_val_input, stretch=2)
        env_bar.addWidget(self.set_env_btn)
        env_bar.addWidget(self.unset_env_btn)
        env_layout.addLayout(env_bar)
        self._content_layout.addWidget(self.env_group)

        # D-Bus policies
        self.bus_group = QGroupBox(tr("D-Bus Policy (Session & System)"))
        bus_layout = QVBoxLayout(self.bus_group)
        bus_layout.setSpacing(6)
        self.bus_table = QTableWidget(0, len(BUS_HEADERS))
        self.bus_table.setHorizontalHeaderLabels([tr(h) for h in BUS_HEADERS])
        self.bus_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.bus_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.bus_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        configure_eliding_table(self.bus_table)
        if (bus_vh := self.bus_table.verticalHeader()) is not None:
            bus_vh.setVisible(False)
        if (bus_hh := self.bus_table.horizontalHeader()) is not None:
            bus_hh.setStretchLastSection(True)
        self.bus_table.setMaximumHeight(120)
        self.bus_table.itemSelectionChanged.connect(self._update_controls)
        bus_layout.addWidget(self.bus_table)

        bus_bar = QHBoxLayout()
        self.bus_scope_combo = QComboBox()
        self.bus_scope_combo.addItem(tr("Session bus"), "session")
        self.bus_scope_combo.addItem(tr("System bus"), "system")
        self.bus_policy_combo = QComboBox()
        self.bus_policy_combo.addItem("talk", "talk")
        self.bus_policy_combo.addItem("own", "own")
        self.bus_policy_combo.addItem("none", "none")
        self.bus_name_input = QLineEdit()
        self.bus_name_input.setPlaceholderText(
            tr("D-Bus name (e.g. org.freedesktop.Notifications)")
        )
        self.apply_bus_btn = QPushButton(tr("Apply Bus Rule"))
        self.apply_bus_btn.setAutoDefault(False)
        self.apply_bus_btn.clicked.connect(self._on_apply_bus_clicked)
        self.revoke_bus_btn = QPushButton(tr("Revoke Selected"))
        self.revoke_bus_btn.setAutoDefault(False)
        self.revoke_bus_btn.clicked.connect(self._on_revoke_bus_clicked)
        bus_bar.addWidget(self.bus_scope_combo)
        bus_bar.addWidget(self.bus_policy_combo)
        bus_bar.addWidget(self.bus_name_input, stretch=1)
        bus_bar.addWidget(self.apply_bus_btn)
        bus_bar.addWidget(self.revoke_bus_btn)
        bus_layout.addLayout(bus_bar)
        self._content_layout.addWidget(self.bus_group)

        # Conditional, USB filter, and generic [Policy ...] entries (Flatpak 1.17+)
        self.extra_policies_group = QGroupBox(tr("Conditional and Subsystem Policies"))
        extra_layout = QVBoxLayout(self.extra_policies_group)
        extra_layout.setSpacing(4)
        self.extra_policies_display = QLabel("")
        self.extra_policies_display.setTextFormat(Qt.TextFormat.PlainText)
        self.extra_policies_display.setWordWrap(True)
        self.extra_policies_display.setFont(scaled_font(DETAIL_PT_DELTA))
        extra_layout.addWidget(self.extra_policies_display)
        self.extra_policies_group.setVisible(False)
        self._content_layout.addWidget(self.extra_policies_group)

        # Dynamic portal permissions
        self.portal_group = QGroupBox(
            tr("Dynamic Portal Permissions (PermissionStore)")
        )
        portal_layout = QVBoxLayout(self.portal_group)
        portal_layout.setSpacing(6)
        self.portal_table = QTableWidget(0, len(PORTAL_HEADERS))
        self.portal_table.setHorizontalHeaderLabels([tr(h) for h in PORTAL_HEADERS])
        self.portal_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.portal_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.portal_table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        configure_eliding_table(self.portal_table)
        if (portal_vh := self.portal_table.verticalHeader()) is not None:
            portal_vh.setVisible(False)
        if (portal_hh := self.portal_table.horizontalHeader()) is not None:
            portal_hh.setStretchLastSection(True)
        self.portal_table.setMaximumHeight(120)
        self.portal_table.itemSelectionChanged.connect(self._update_controls)
        self._portal_row_fitter = WholeRowFitter(self.portal_table)
        portal_layout.addWidget(self.portal_table)

        portal_bar = QHBoxLayout()
        portal_bar.addStretch(1)
        self.portal_remove_btn = QPushButton(tr("Revoke Portal Entry"))
        self.portal_remove_btn.setAutoDefault(False)
        self.portal_remove_btn.clicked.connect(self._on_portal_remove_clicked)
        self.portal_reset_btn = QPushButton(tr("Reset Portal Permissions…"))
        self.portal_reset_btn.setObjectName("FlatpakUninstallButton")
        self.portal_reset_btn.setAutoDefault(False)
        self.portal_reset_btn.clicked.connect(self._on_portal_reset_clicked)
        portal_bar.addWidget(self.portal_remove_btn)
        portal_bar.addWidget(self.portal_reset_btn)
        portal_layout.addLayout(portal_bar)
        self._content_layout.addWidget(self.portal_group)

        self.scroll_area.setWidget(content)
        content.setAutoFillBackground(False)
        if (viewport := self.scroll_area.viewport()) is not None:
            viewport.setAutoFillBackground(False)
        layout.addWidget(self.scroll_area, stretch=1)

    def shutdown(self) -> None:
        """Stop accepting new work and invalidate in-flight callbacks."""
        self._closing = True
        self._load_serial += 1
        self._action_serial += 1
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
            detail_font = scaled_font(DETAIL_PT_DELTA)
            self.status_label.setFont(detail_font)
            self._custom_fs_label.setFont(detail_font)
            self.extra_policies_display.setFont(detail_font)
            self._portal_row_fitter.fit()

    def _build_toggle_group(
        self,
        title: str,
        category: str,
        items: tuple[tuple[str, str], ...],
        labels: dict[str, str],
        *,
        cols: int,
    ) -> QGroupBox:
        group = QGroupBox(title)
        grid = QGridLayout(group)
        grid.setSpacing(6)
        for idx, (key, fallback_label) in enumerate(items):
            cb = QCheckBox(labels.get(key, fallback_label))
            cb.setProperty("perm_category", category)
            cb.setProperty("perm_token", key)
            cb.toggled.connect(self._on_checkbox_toggled)
            self._checkboxes[(category, key)] = cb
            grid.addWidget(cb, idx // cols, idx % cols)
        return group

    def set_installed_entries(self, entries: tuple[FlatpakEntry, ...]) -> None:
        apps = tuple(e for e in entries if e.kind == "app")
        current_id = self.selected_app_id()
        current_scope = self.selected_app_scope()
        self._apps = apps
        with QSignalBlocker(self.app_combo):
            self.app_combo.clear()
            for entry in apps:
                label = f"{entry.name} ({entry.application_id} · {entry.installation})"
                self.app_combo.addItem(
                    label, (entry.application_id, entry.installation)
                )
            if current_id:
                fallback_idx = -1
                for idx in range(self.app_combo.count()):
                    data = self.app_combo.itemData(idx)
                    if isinstance(data, tuple) and len(data) >= 2:
                        if data[0] == current_id and data[1] == current_scope:
                            self.app_combo.setCurrentIndex(idx)
                            fallback_idx = -1
                            break
                        if data[0] == current_id and fallback_idx < 0:
                            fallback_idx = idx
                if fallback_idx >= 0:
                    self.app_combo.setCurrentIndex(fallback_idx)
        if not apps:
            self._load_serial += 1
            self._loading = False
            self._current_perms = None
            self._current_scope = ""
            self._render_permissions(None)
            self.status_label.setText(tr("No Flatpak applications are installed."))
        else:
            new_id = self.selected_app_id()
            new_scope = self.selected_app_scope()
            selection_changed = (
                self._current_perms is None
                or self._current_perms.app_id != new_id
                or (bool(self._current_scope) and self._current_scope != new_scope)
            )
            if selection_changed and not self._closing:
                self._current_perms = None
                self._current_scope = ""
                self._render_permissions(None)
                self.reload_current()
        self._update_controls()

    def select_app(self, application_id: str, *, installation: str = "") -> None:
        target_idx = -1
        for idx in range(self.app_combo.count()):
            data = self.app_combo.itemData(idx)
            if isinstance(data, tuple) and data and data[0] == application_id:
                if installation and len(data) >= 2 and data[1] == installation:
                    target_idx = idx
                    break
                if target_idx < 0:
                    target_idx = idx
        if target_idx < 0:
            return
        if self.app_combo.currentIndex() != target_idx:
            self.app_combo.setCurrentIndex(target_idx)
            return
        already_loaded = (
            self._current_perms is not None
            and self._current_perms.app_id == application_id
            and (not installation or self._current_scope == installation)
        )
        if not self._loading and not already_loaded:
            self.reload_current()

    def selected_app_id(self) -> str:
        data = self.app_combo.currentData()
        if isinstance(data, tuple) and data:
            return str(data[0])
        return ""

    def selected_app_scope(self) -> str:
        data = self.app_combo.currentData()
        if isinstance(data, tuple) and len(data) >= 2:
            return str(data[1])
        return ""

    def _on_app_changed(self, index: int) -> None:
        if index < 0 or self._closing:
            return
        self.reload_current()

    def reload_current(self) -> None:
        if self._closing:
            return
        app_id = self.selected_app_id()
        if not app_id:
            self._load_serial += 1
            self._loading = False
            self._current_perms = None
            self._current_scope = ""
            self._render_permissions(None)
            self._update_controls()
            return
        self._load_serial += 1
        serial = self._load_serial
        self._loading = True
        self.status_label.setText(
            tr("Loading sandbox permissions for {app_id}…").format(app_id=app_id)
        )
        self._update_controls()
        worker = FlatpakPermissionsWorker(
            serial, app_id, installation=self.selected_app_scope()
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.loaded,
            self._on_permissions_loaded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_permissions_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._loading = False
            self._current_perms = None
            self._current_scope = ""
            self._render_permissions(None)
            self.status_label.setText(
                tr(
                    "Could not start Flatpak permissions load: {error_type}: {error}"
                ).format(error_type=type(error).__name__, error=error)
            )
            self._update_controls()

    @pyqtSlot(int, object)
    def _on_permissions_loaded(self, serial: int, perms: object) -> None:
        if self._closing or serial != self._load_serial:
            return
        if not isinstance(perms, FlatpakAppPermissions):
            self._loading = False
            self._current_perms = None
            self._current_scope = ""
            self._render_permissions(None)
            self._update_controls()
            return
        self._loading = False
        self._current_perms = perms
        self._current_scope = self.selected_app_scope()
        self._render_permissions(perms)
        if perms.has_user_overrides:
            self.status_label.setText(
                tr(
                    "User overrides active for {app_id}. Restart the app for static changes to take effect."
                ).format(app_id=perms.app_id)
            )
        else:
            self.status_label.setText(
                tr(
                    "Showing default permissions for {app_id}. Changes are saved per user without affecting other accounts."
                ).format(app_id=perms.app_id)
            )
        self._update_controls()

    @pyqtSlot(int, str)
    def _on_permissions_failed(self, serial: int, detail: str) -> None:
        if self._closing or serial != self._load_serial:
            return
        self._loading = False
        self._current_perms = None
        self._current_scope = ""
        self._render_permissions(None)
        self.status_label.setText(detail)
        self._update_controls()

    def _render_permissions(self, perms: FlatpakAppPermissions | None) -> None:
        self._updating_ui = True
        try:
            labels = _translated_permission_labels()
            for (cat, key), cb in self._checkboxes.items():
                base_label = labels.get(key, key)
                if perms is None:
                    cb.setChecked(False)
                    cb.setText(base_label)
                    continue
                is_ovr = False
                checked = False
                suffix = ""
                if cat == "shared":
                    checked = key in perms.shared
                    is_ovr = key in perms.overridden_shared
                elif cat == "sockets":
                    checked = key in perms.sockets
                    is_ovr = key in perms.overridden_sockets
                elif cat == "devices":
                    checked = key in perms.devices
                    is_ovr = key in perms.overridden_devices
                elif cat == "features":
                    checked = key in perms.features
                    is_ovr = key in perms.overridden_features
                elif cat == "filesystems":
                    is_ovr = key in perms.overridden_filesystems
                    for tok in perms.filesystems:
                        base, mode = strip_filesystem_mode(tok)
                        if base == key:
                            checked = True
                            if mode != "rw":
                                suffix = f" ({mode})"
                            break
                if is_ovr:
                    suffix = f"{suffix} *"
                cb.setText(f"{base_label}{suffix}")
                cb.setChecked(checked)

            # Custom filesystems (anything outside well-known tokens)
            fs_sel = self.custom_fs_list.selectionModel()
            with (
                QSignalBlocker(self.custom_fs_list),
                QSignalBlocker(fs_sel) if fs_sel is not None else nullcontext(),
            ):
                self.custom_fs_list.clearSelection()
                self.custom_fs_list.clear()
                if perms is not None:
                    for tok in perms.filesystems:
                        base, _mode = strip_filesystem_mode(tok)
                        if base not in self._well_known_fs_keys:
                            item = QListWidgetItem(tok)
                            item.setData(Qt.ItemDataRole.UserRole, tok)
                            self.custom_fs_list.addItem(item)
            self.persist_display.setText(
                ", ".join(perms.persistent)
                if perms is not None and perms.persistent
                else "—"
            )

            # Environment table
            env_rows = perms.environment if perms is not None else ()
            env_sorting = self.env_table.isSortingEnabled()
            env_sel = self.env_table.selectionModel()
            with (
                QSignalBlocker(self.env_table),
                QSignalBlocker(env_sel) if env_sel is not None else nullcontext(),
            ):
                self.env_table.setSortingEnabled(False)
                try:
                    self.env_table.clearSelection()
                    self.env_table.clearContents()
                    self.env_table.setRowCount(len(env_rows))
                    for row, (key, val) in enumerate(env_rows):
                        k_item = QTableWidgetItem(key)
                        k_item.setFlags(
                            Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                        )
                        v_item = QTableWidgetItem(val)
                        v_item.setFlags(
                            Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                        )
                        self.env_table.setItem(row, 0, k_item)
                        self.env_table.setItem(row, 1, v_item)
                finally:
                    self.env_table.setSortingEnabled(env_sorting)

            # D-Bus table
            bus_rows = (
                (perms.session_bus + perms.system_bus + perms.a11y_bus)
                if perms is not None
                else ()
            )
            bus_sorting = self.bus_table.isSortingEnabled()
            bus_sel = self.bus_table.selectionModel()
            with (
                QSignalBlocker(self.bus_table),
                QSignalBlocker(bus_sel) if bus_sel is not None else nullcontext(),
            ):
                self.bus_table.setSortingEnabled(False)
                try:
                    self.bus_table.clearSelection()
                    self.bus_table.clearContents()
                    self.bus_table.setRowCount(len(bus_rows))
                    for row, rule in enumerate(bus_rows):
                        items = (
                            rule.bus,
                            rule.name,
                            f"{rule.policy} *" if rule.overridden else rule.policy,
                        )
                        for col, txt in enumerate(items):
                            it = QTableWidgetItem(txt)
                            it.setFlags(
                                Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                            )
                            if col == 0:
                                it.setData(Qt.ItemDataRole.UserRole, rule)
                            self.bus_table.setItem(row, col, it)
                finally:
                    self.bus_table.setSortingEnabled(bus_sorting)

            extra_lines: list[str] = []
            if perms is not None:
                extra_lines.extend(perms.conditional_permissions)
                if perms.usb_enumerable:
                    extra_lines.append(
                        f"USB enumerable: {'; '.join(perms.usb_enumerable)}"
                    )
                if perms.usb_hidden:
                    extra_lines.append(f"USB hidden: {'; '.join(perms.usb_hidden)}")
                for subsys, key, val in perms.generic_policies:
                    extra_lines.append(f"[Policy {subsys}] {key}={val}")
            self.extra_policies_display.setText("\n".join(extra_lines))
            self.extra_policies_group.setVisible(bool(extra_lines))

            # Portal table
            portal_rows = perms.portal_permissions if perms is not None else ()
            portal_sorting = self.portal_table.isSortingEnabled()
            portal_sel = self.portal_table.selectionModel()
            with (
                QSignalBlocker(self.portal_table),
                QSignalBlocker(portal_sel) if portal_sel is not None else nullcontext(),
            ):
                self.portal_table.setSortingEnabled(False)
                try:
                    self.portal_table.clearSelection()
                    self.portal_table.clearContents()
                    self.portal_table.setRowCount(len(portal_rows))
                    for row, entry in enumerate(portal_rows):
                        values = (
                            entry.table,
                            entry.obj_id,
                            ", ".join(entry.permissions) or "—",
                            entry.data or "—",
                        )
                        for col, txt in enumerate(values):
                            it = QTableWidgetItem(txt)
                            it.setFlags(
                                Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                            )
                            if col == 0:
                                it.setData(Qt.ItemDataRole.UserRole, entry)
                            self.portal_table.setItem(row, col, it)
                finally:
                    self.portal_table.setSortingEnabled(portal_sorting)
            self._portal_row_fitter.fit()
        finally:
            self._updating_ui = False

    def _selected_bus_rule(self) -> object | None:
        items = self.bus_table.selectedItems()
        if not items:
            return None
        col0 = self.bus_table.item(items[0].row(), 0)
        return col0.data(Qt.ItemDataRole.UserRole) if col0 is not None else None

    def _selected_portal_entry(self) -> FlatpakPortalPermission | None:
        items = self.portal_table.selectedItems()
        if not items:
            return None
        col0 = self.portal_table.item(items[0].row(), 0)
        if col0 is None:
            return None
        entry = col0.data(Qt.ItemDataRole.UserRole)
        return entry if isinstance(entry, FlatpakPortalPermission) else None

    def _update_controls(self) -> None:
        has_app = bool(self.selected_app_id())
        idle = not self._loading and not self._applying and not self._closing
        interactive = has_app and idle
        self.app_combo.setEnabled(idle and bool(self._apps))
        self.reload_btn.setEnabled(interactive)
        self.reset_overrides_btn.setEnabled(
            interactive
            and self._current_perms is not None
            and self._current_perms.has_user_overrides
        )
        self.scroll_area.setEnabled(interactive and self._current_perms is not None)
        self.remove_fs_btn.setEnabled(
            interactive and bool(self.custom_fs_list.selectedItems())
        )
        self.unset_env_btn.setEnabled(
            interactive and bool(self.env_table.selectedItems())
        )
        selected_bus_rule = self._selected_bus_rule()
        self.revoke_bus_btn.setEnabled(
            interactive
            and selected_bus_rule is not None
            and getattr(selected_bus_rule, "bus", "") in {"session", "system"}
        )
        self.portal_remove_btn.setEnabled(
            interactive and self._selected_portal_entry() is not None
        )
        self.portal_reset_btn.setEnabled(
            interactive
            and self._current_perms is not None
            and bool(self._current_perms.portal_permissions)
        )

    # ------------------------------------------------------------------
    # Applying changes via FlatpakPermissionActionWorker
    # ------------------------------------------------------------------
    def _run_permission_change(
        self,
        cmd: list[str],
        *,
        action_noun: str,
        target_name: str,
        success_message: str,
    ) -> bool:
        if self._closing or self._applying or self._loading:
            return False
        self._action_serial += 1
        serial = self._action_serial
        self._applying = True
        self.status_label.setText(tr("Applying permission override…"))
        self._update_controls()
        worker = FlatpakPermissionActionWorker(
            serial,
            action=lambda: run_flatpak_permission_command(
                cmd,
                action_noun=action_noun,
                target_name=target_name,
                success_message=success_message,
            ),
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.succeeded,
            self._on_change_succeeded,
            worker=worker,
        )
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.failed,
            self._on_change_failed,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._applying = False
            self.status_label.setText(
                tr(
                    "Could not start Flatpak permission change: {error_type}: {error}"
                ).format(error_type=type(error).__name__, error=error)
            )
            self._update_controls()
            return False
        return True

    @pyqtSlot(int, str)
    def _on_change_succeeded(self, serial: int, message: str) -> None:
        if self._closing or serial != self._action_serial:
            return
        self._applying = False
        self.status_label.setText(message)
        self._update_controls()
        self.reload_current()

    @pyqtSlot(int, str)
    def _on_change_failed(self, serial: int, detail: str) -> None:
        if self._closing or serial != self._action_serial:
            return
        self._applying = False
        self.status_label.setText(detail)
        self._update_controls()
        self.reload_current()

    @pyqtSlot(bool)
    def _on_checkbox_toggled(self, checked: bool) -> None:
        if self._updating_ui:
            return
        if self._closing or self._loading or self._applying:
            self._render_permissions(self._current_perms)
            return
        cb = self.sender()
        if not isinstance(cb, QCheckBox):
            return
        app_id = self.selected_app_id()
        if not app_id:
            return
        category = str(cb.property("perm_category") or "")
        token = str(cb.property("perm_token") or "")
        try:
            cmd = build_override_toggle_command(
                app_id, category, token, enabled=checked
            )
        except ValueError as error:
            self.status_label.setText(str(error))
            self._render_permissions(self._current_perms)
            return
        if not self._run_permission_change(
            cmd,
            action_noun="updating Flatpak permissions for",
            target_name=app_id,
            success_message=tr("Updated {category} override for {app_id}.").format(
                category=category, app_id=app_id
            ),
        ):
            self._render_permissions(self._current_perms)

    def _on_add_custom_fs_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        path = self.custom_fs_input.text().strip()
        if not app_id or not path:
            return
        try:
            cmd = build_override_toggle_command(
                app_id, "filesystems", path, enabled=True
            )
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        if self._run_permission_change(
            cmd,
            action_noun="adding filesystem permission for",
            target_name=app_id,
            success_message=tr("Added filesystem permission for {app_id}.").format(
                app_id=app_id
            ),
        ):
            self.custom_fs_input.clear()

    def _on_remove_custom_fs_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        selected = self.custom_fs_list.selectedItems()
        if not app_id or not selected:
            return
        tok = str(selected[0].data(Qt.ItemDataRole.UserRole) or "")
        try:
            cmd = build_override_toggle_command(
                app_id, "filesystems", tok, enabled=False
            )
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        self._run_permission_change(
            cmd,
            action_noun="revoking filesystem permission for",
            target_name=app_id,
            success_message=tr("Revoked filesystem path for {app_id}.").format(
                app_id=app_id
            ),
        )

    def _on_add_persist_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        rel = self.persist_input.text().strip()
        if not app_id or not rel:
            return
        try:
            cmd = build_override_toggle_command(app_id, "persistent", rel, enabled=True)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        if self._run_permission_change(
            cmd,
            action_noun="adding persistent path for",
            target_name=app_id,
            success_message=tr("Added persistent path for {app_id}.").format(
                app_id=app_id
            ),
        ):
            self.persist_input.clear()

    def _on_set_env_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        key = self.env_key_input.text().strip()
        val = self.env_val_input.text()
        if not app_id or not key:
            return
        try:
            cmd = build_override_env_command(app_id, key, val)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        if self._run_permission_change(
            cmd,
            action_noun="setting environment variable for",
            target_name=app_id,
            success_message=tr("Set environment variable for {app_id}.").format(
                app_id=app_id
            ),
        ):
            self.env_key_input.clear()
            self.env_val_input.clear()

    def _on_unset_env_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        items = self.env_table.selectedItems()
        if not app_id or not items:
            return
        env_item = self.env_table.item(items[0].row(), 0)
        if env_item is None:
            return
        key = env_item.text()
        try:
            cmd = build_override_env_command(app_id, key, None)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        self._run_permission_change(
            cmd,
            action_noun="unsetting environment variable for",
            target_name=app_id,
            success_message=tr("Unset environment variable {key}.").format(key=key),
        )

    def _on_apply_bus_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        bus = str(self.bus_scope_combo.currentData() or "session")
        policy = str(self.bus_policy_combo.currentData() or "talk")
        name = self.bus_name_input.text().strip()
        if not app_id or not name:
            return
        try:
            cmd = build_override_bus_command(app_id, bus, name, policy)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        if self._run_permission_change(
            cmd,
            action_noun="updating D-Bus policy for",
            target_name=app_id,
            success_message=tr("Updated D-Bus policy for {app_id}.").format(
                app_id=app_id
            ),
        ):
            self.bus_name_input.clear()

    def _on_revoke_bus_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        rule = self._selected_bus_rule()
        if not app_id or rule is None:
            return
        rule_bus = str(getattr(rule, "bus", ""))
        rule_name = str(getattr(rule, "name", ""))
        if not rule_bus or not rule_name:
            return
        try:
            cmd = build_override_bus_command(app_id, rule_bus, rule_name, "none")
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        self._run_permission_change(
            cmd,
            action_noun="revoking D-Bus access for",
            target_name=app_id,
            success_message=tr("Revoked D-Bus access to {name}.").format(
                name=rule_name
            ),
        )

    def _on_reset_overrides_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        if not app_id:
            return
        reply = QMessageBox.question(
            self,
            tr("Reset Flatpak Overrides"),
            tr(
                "Reset all per-user permission overrides for {app_id} back to app defaults?"
            ).format(app_id=app_id),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if (
            not is_qobject_alive(self)
            or self._closing
            or self._loading
            or self._applying
            or self.selected_app_id() != app_id
        ):
            return
        try:
            cmd = build_reset_overrides_command(app_id)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        self._run_permission_change(
            cmd,
            action_noun="resetting overrides for",
            target_name=app_id,
            success_message=tr("Reset per-user overrides for {app_id}.").format(
                app_id=app_id
            ),
        )

    def _on_portal_remove_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        entry = self._selected_portal_entry()
        if not app_id or entry is None:
            return
        try:
            cmd = build_portal_remove_command(entry.table, entry.obj_id, app_id)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        self._run_permission_change(
            cmd,
            action_noun="removing portal permission for",
            target_name=app_id,
            success_message=tr("Revoked portal permission for {table}.").format(
                table=entry.table
            ),
        )

    def _on_portal_reset_clicked(self) -> None:
        if self._closing or self._loading or self._applying:
            return
        app_id = self.selected_app_id()
        if not app_id:
            return
        reply = QMessageBox.question(
            self,
            tr("Reset Dynamic Portal Permissions"),
            tr(
                "Reset all dynamic desktop portal permissions stored for {app_id}?"
            ).format(app_id=app_id),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if (
            not is_qobject_alive(self)
            or self._closing
            or self._loading
            or self._applying
            or self.selected_app_id() != app_id
        ):
            return
        try:
            cmd = build_portal_reset_command(app_id)
        except ValueError as error:
            self.status_label.setText(str(error))
            return
        self._run_permission_change(
            cmd,
            action_noun="resetting portal permissions for",
            target_name=app_id,
            success_message=tr("Reset portal permissions for {app_id}.").format(
                app_id=app_id
            ),
        )

    def retranslate(self) -> None:
        self.app_label.setText(tr("Application:"))
        self.app_combo.setAccessibleName(tr("Flatpak application for permissions"))
        self.reload_btn.setText(tr("Reload"))
        self.reset_overrides_btn.setText(tr("Reset Overrides…"))
        self.shared_group.setTitle(tr("Shared Subsystems"))
        self.sockets_group.setTitle(tr("Sockets"))
        self.devices_group.setTitle(tr("Devices"))
        self.features_group.setTitle(tr("Allow Features"))
        self.fs_group.setTitle(tr("Filesystem Access"))
        self._custom_fs_label.setText(tr("Custom filesystem paths:"))
        self.custom_fs_input.setPlaceholderText(
            tr("Path or XDG folder (e.g. ~/Projects or /mnt/data:ro)")
        )
        self.add_fs_btn.setText(tr("Add Path"))
        self.remove_fs_btn.setText(tr("Revoke Selected"))
        self._persist_label.setText(tr("Persistent home paths:"))
        self.persist_input.setPlaceholderText(tr("Relative path (e.g. .config/app)"))
        self.add_persist_btn.setText(tr("Add Persistent"))
        self.env_group.setTitle(tr("Environment Variables"))
        self.env_key_input.setPlaceholderText(tr("Variable name"))
        self.env_val_input.setPlaceholderText(tr("Value"))
        self.set_env_btn.setText(tr("Set Variable"))
        self.unset_env_btn.setText(tr("Unset Selected"))
        self.bus_group.setTitle(tr("D-Bus Policy (Session & System)"))
        self.bus_scope_combo.setItemText(0, tr("Session bus"))
        self.bus_scope_combo.setItemText(1, tr("System bus"))
        self.bus_name_input.setPlaceholderText(
            tr("D-Bus name (e.g. org.freedesktop.Notifications)")
        )
        self.apply_bus_btn.setText(tr("Apply Bus Rule"))
        self.revoke_bus_btn.setText(tr("Revoke Selected"))
        self.extra_policies_group.setTitle(tr("Conditional and Subsystem Policies"))
        self.portal_group.setTitle(tr("Dynamic Portal Permissions (PermissionStore)"))
        self.portal_remove_btn.setText(tr("Revoke Portal Entry"))
        self.portal_reset_btn.setText(tr("Reset Portal Permissions…"))
        self.env_table.setHorizontalHeaderLabels([tr(h) for h in ENV_HEADERS])
        self.bus_table.setHorizontalHeaderLabels([tr(h) for h in BUS_HEADERS])
        self.portal_table.setHorizontalHeaderLabels([tr(h) for h in PORTAL_HEADERS])
        self._render_permissions(self._current_perms)
        self._update_controls()


__all__ = (
    "BUS_HEADERS",
    "ENV_HEADERS",
    "PORTAL_HEADERS",
    "FlatpakPermissionsWidget",
)
