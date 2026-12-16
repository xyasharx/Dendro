# dendro/ui/appimage_dialog.py
"""Isolated companion workspace dialog for user-space AppImage management.

AppImages are tracked, inspected, integrated, and updated strictly in user space
and never touch the RPM database, category tree, or DNF5 daemon transactions.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from PyQt6.QtCore import (
    QEvent,
    QSignalBlocker,
    QSize,
    Qt,
    QThreadPool,
    QTimer,
    pyqtSlot,
)
from PyQt6.QtGui import (
    QCloseEvent,
    QDragEnterEvent,
    QDragMoveEvent,
    QDropEvent,
    QResizeEvent,
    QShowEvent,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.appimage_elf import parse_user_update_source
from dendro.core.appimage_inventory import (
    AppImageEntry,
    AppImageInventory,
    ExternalAppImageTools,
    default_scan_directories,
    load_include_prereleases,
    load_scan_directories,
    save_custom_appimage_override,
    save_include_prereleases,
    save_scan_directories,
)
from dendro.core.appimage_updater import (
    AppImageError,
    AppImageUpdateCheckResult,
    install_local_appimage,
    integrate_desktop_entry,
    remove_appimage,
    remove_desktop_entry,
    set_appimage_executable,
)
from dendro.core.appimage_workers import (
    AppImageApplyUpdateWorker,
    AppImageDigestWorker,
    AppImageInventoryWorker,
    AppImageUpdateCheckWorker,
    GitHubRateLimitWorker,
)
from dendro.core.backend import format_byte_size
from dendro.core.github_api import (
    GitHubRateLimitCheckResult,
    GitHubRateLimitInfo,
    clear_github_token,
    format_rate_limit_message,
    get_cached_rate_limit,
    load_github_token,
    save_github_token,
    validate_github_token_format,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.package_icons import PackageIconRequest, build_appimage_icon_request
from dendro.core.worker_lifecycle import (
    WorkerScope,
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.design_tokens import (
    DIALOG_MARGINS,
    ICON_SIZE_HEADER_GLYPH,
    ICON_SIZE_HERO,
    ICON_SIZE_LIST_ROW,
    SPACE_MD,
    SPACE_SM,
)
from dendro.ui.external_links import open_local_folder
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import app_icon, theme_icon
from dendro.ui.package_icons import (
    PackageIconProvider,
    apply_icon_to_label,
    provider_for_parent,
    synchronous_fallback_icon,
)
from dendro.ui.segmented_tabs import SegmentedTabWidget
from dendro.ui.table_rows import (
    WholeRowFitter,
    configure_eliding_table,
    fit_table_columns,
)
from dendro.ui.window_placement import fit_size_to_available_geometry

_logger = logging.getLogger(__name__)

APPIMAGE_COLUMNS: Final[tuple[str, ...]] = (
    "Name",
    "Version",
    "Arch",
    "Format",
    "Source",
    "Update Info",
    "Desktop",
    "Size",
)
_NAME_COLUMN = APPIMAGE_COLUMNS.index("Name")
_ICON_KEY_ROLE = int(Qt.ItemDataRole.UserRole) + 1
_VERSION_COLUMN = APPIMAGE_COLUMNS.index("Version")
_UPDATE_COLUMN = APPIMAGE_COLUMNS.index("Update Info")


class _SizeItem(QTableWidgetItem):
    """Sorts AppImage sizes numerically by byte count."""

    def __init__(self, text: str, size_bytes: int) -> None:
        super().__init__(text)
        self._size_bytes = size_bytes

    def __lt__(self, other: QTableWidgetItem) -> bool:
        if isinstance(other, _SizeItem):
            return self._size_bytes < other._size_bytes
        return self.text() < other.text()


@dataclass(frozen=True)
class RemoveAppImageChoice:
    """Confirmation choice for removing a user-space AppImage."""

    remove_desktop_entry: bool


class _RemoveAppImageDialog(QDialog):
    """Confirmation dialog with Cancel as default before deleting an AppImage."""

    def __init__(self, entry: AppImageEntry, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setObjectName("RemoveAppImageDialog")
        self.setWindowTitle(tr("Remove AppImage"))
        self.setModal(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        title = QLabel(tr("Remove {name}?").format(name=entry.name))
        title.setObjectName("DialogTitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setWordWrap(True)
        layout.addWidget(title)

        detail = QLabel(
            tr(
                "This deletes the AppImage binary at:\n{path}\n\n"
                "System RPM packages and DNF5 state are not affected."
            ).format(path=entry.file_path)
        )
        detail.setTextFormat(Qt.TextFormat.PlainText)
        detail.setWordWrap(True)
        layout.addWidget(detail)

        self.desktop_box: QCheckBox | None = None
        if entry.desktop_entry_path:
            self.desktop_box = QCheckBox(
                tr("Also remove its user desktop launcher entry")
            )
            self.desktop_box.setChecked(True)
            layout.addWidget(self.desktop_box)

        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE_SM)
        buttons.addStretch(1)
        cancel_btn = QPushButton(tr("Cancel"))
        cancel_btn.setDefault(True)
        cancel_btn.clicked.connect(self.reject)
        remove_btn = QPushButton(tr("Remove"))
        remove_btn.setObjectName("DangerButton")
        remove_btn.setAutoDefault(False)
        remove_btn.clicked.connect(self.accept)
        buttons.addWidget(cancel_btn)
        buttons.addWidget(remove_btn)
        layout.addLayout(buttons)
        apply_labelled_fonts(self)

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)

    def choice(self) -> RemoveAppImageChoice:
        return RemoveAppImageChoice(
            remove_desktop_entry=(
                self.desktop_box is not None and self.desktop_box.isChecked()
            )
        )


def _describe_update_origin(entry: AppImageEntry) -> str:
    if entry.update_spec is None:
        return tr("None detected")
    origin = entry.update_spec.source_origin
    if origin == "custom":
        return tr("Custom URL (Dendro)")
    if origin == "appmanager":
        return tr("AppManager metadata")
    if origin == "desktop":
        return tr("Desktop entry (X-AppImage-UpdateURL)")
    return tr("Embedded ELF .upd_info")


class _AppImageMetadataDialog(QDialog):
    """Inspect ELF headers, full paths, custom update source, and SHA-256 digest."""

    def __init__(
        self,
        entry: AppImageEntry,
        thread_pool: QThreadPool,
        parent: QWidget | None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("AppImageMetadataDialog")
        self.setWindowTitle(tr("AppImage Details — {name}").format(name=entry.name))
        self.setModal(True)
        fit_size_to_available_geometry(self, 740, 580)
        self.setMinimumSize(min(580, self.width()), min(420, self.height()))
        self._entry = entry
        self._thread_pool = thread_pool
        self._closing = False
        # Parent owns thread_pool; avoid waiting on the shared pool on close.
        self._worker_scope = WorkerScope(self, thread_pool=None)
        shared_provider = getattr(parent, "icon_provider", None)
        self._icon_provider: PackageIconProvider | None = (
            shared_provider
            if isinstance(shared_provider, PackageIconProvider)
            and is_qobject_alive(shared_provider)
            and not shared_provider.is_shut_down
            else None
        )
        self._icon_request: PackageIconRequest = build_appimage_icon_request(entry)
        self.metadata_changed = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        title_row = QHBoxLayout()
        title_row.setSpacing(SPACE_SM)
        self.pkg_icon_label = QLabel()
        self.pkg_icon_label.setObjectName("AppImageDetailIcon")
        self.pkg_icon_label.setFixedSize(ICON_SIZE_HERO, ICON_SIZE_HERO)
        self.pkg_icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.pkg_icon_label.setVisible(False)
        title_row.addWidget(self.pkg_icon_label, alignment=Qt.AlignmentFlag.AlignTop)

        title = QLabel(entry.name)
        title.setObjectName("DialogTitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setWordWrap(True)
        title_row.addWidget(title, stretch=1)
        layout.addLayout(title_row)

        if self._icon_provider is not None:
            connect_scoped_signal(
                self._worker_scope,
                self._icon_provider.icons_ready,
                self._on_icons_ready,
                worker=None,
            )
        self._refresh_detail_icon()

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget(scroll)
        form = QFormLayout(content)
        form.setContentsMargins(0, 0, SPACE_SM, 0)
        form.setSpacing(SPACE_SM)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.DontWrapRows)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)

        def _row(label_text: str, value_text: str) -> QLabel:
            lbl = QLabel(label_text)
            lbl.setObjectName("LocalRpmFieldName")
            lbl.setTextFormat(Qt.TextFormat.PlainText)
            val = QLabel(value_text or "—")
            val.setTextFormat(Qt.TextFormat.PlainText)
            val.setWordWrap(True)
            val.setMinimumWidth(380)
            val.setSizePolicy(
                QSizePolicy.Policy.Expanding,
                QSizePolicy.Policy.Minimum,
            )
            val.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
                | Qt.TextInteractionFlag.TextSelectableByKeyboard
            )
            form.addRow(lbl, val)
            return val

        self.binary_path_label = _row(tr("Binary Path:"), entry.file_path)
        _row(tr("Version:"), entry.version)
        _row(tr("Architecture:"), entry.arch)
        _row(
            tr("Format:"),
            f"{entry.appimage_type} ({entry.payload_fs})",
        )
        _row(tr("Size:"), format_byte_size(entry.size_bytes))
        _row(
            tr("Executable:"),
            tr("Executable (+x)") if entry.executable else tr("Not executable"),
        )
        _row(
            tr("Embedded ELF Signature:"),
            tr("Present (.sha256_sig)") if entry.signed_elf else tr("None"),
        )
        _row(tr("Manager Source:"), entry.manager_source)
        self.desktop_path_label = _row(
            tr("Desktop Integration:"),
            entry.desktop_entry_path or tr("Not integrated"),
        )
        self.update_source_label = _row(
            tr("Update Source:"),
            _describe_update_origin(entry),
        )
        self.update_locator_label = _row(
            tr("Update Locator:"),
            entry.raw_update_info or tr("None embedded"),
        )
        self._digest_label = _row(tr("SHA-256 Digest:"), tr("Computing…"))

        # Editable custom update source + prerelease channel controls
        url_lbl = QLabel(tr("Custom Update URL:"))
        url_lbl.setObjectName("LocalRpmFieldName")
        url_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.custom_url_edit = QLineEdit()
        self.custom_url_edit.setObjectName("AppImageCustomUrlEdit")
        self.custom_url_edit.setPlaceholderText(
            tr(
                "https://github.com/owner/repo or https://.../app.zsync or gh-releases-zsync|…"
            )
        )
        self.custom_url_edit.setText(entry.custom_update_url)
        self.custom_url_edit.setClearButtonEnabled(True)
        url_lbl.setBuddy(self.custom_url_edit)
        form.addRow(url_lbl, self.custom_url_edit)

        channel_lbl = QLabel(tr("Update Channel:"))
        channel_lbl.setObjectName("LocalRpmFieldName")
        channel_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.channel_combo = QComboBox()
        self.channel_combo.setObjectName("AppImageChannelCombo")
        self.channel_combo.addItem(tr("Use global setting"), None)
        self.channel_combo.addItem(tr("Stable releases only"), False)
        self.channel_combo.addItem(tr("Include pre-releases (alpha, beta, RC)"), True)
        if entry.prerelease_enabled is True:
            self.channel_combo.setCurrentIndex(2)
        elif entry.prerelease_enabled is False:
            self.channel_combo.setCurrentIndex(1)
        else:
            self.channel_combo.setCurrentIndex(0)
        channel_lbl.setBuddy(self.channel_combo)
        form.addRow(channel_lbl, self.channel_combo)

        edit_btns = QHBoxLayout()
        edit_btns.setSpacing(SPACE_SM)
        self.save_source_btn = QPushButton(tr("Save Update Settings"))
        self.save_source_btn.setObjectName("AppImageSaveSourceButton")
        self.save_source_btn.setAutoDefault(False)
        self.save_source_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_source_btn.clicked.connect(self._on_save_update_settings)
        self.clear_source_btn = QPushButton(tr("Clear Custom URL"))
        self.clear_source_btn.setObjectName("AppImageClearSourceButton")
        self.clear_source_btn.setAutoDefault(False)
        self.clear_source_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_source_btn.clicked.connect(self._on_clear_custom_url)
        edit_btns.addWidget(self.save_source_btn)
        edit_btns.addWidget(self.clear_source_btn)
        edit_btns.addStretch(1)
        form.addRow("", edit_btns)

        self.source_feedback_label = QLabel("")
        self.source_feedback_label.setObjectName("AppImageSelectionHint")
        self.source_feedback_label.setTextFormat(Qt.TextFormat.PlainText)
        self.source_feedback_label.setWordWrap(True)
        self.source_feedback_label.setVisible(False)
        form.addRow("", self.source_feedback_label)

        scroll.setWidget(content)
        content.setAutoFillBackground(False)
        if (viewport := scroll.viewport()) is not None:
            viewport.setAutoFillBackground(False)
        layout.addWidget(scroll, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(SPACE_SM)
        open_folder_btn = QPushButton(tr("Open Containing Folder"))
        open_folder_btn.setAutoDefault(False)
        open_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        open_folder_btn.clicked.connect(self._on_open_folder)
        copy_path_btn = QPushButton(tr("Copy Path"))
        copy_path_btn.setAutoDefault(False)
        copy_path_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        copy_path_btn.clicked.connect(self._on_copy_path)
        close_btn = QPushButton(tr("Close"))
        close_btn.setDefault(True)
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(open_folder_btn)
        btn_row.addWidget(copy_path_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        apply_labelled_fonts(self)
        self._start_digest()

    def _reset_displayed_source_labels(self) -> None:
        if (
            self._entry.update_spec is not None
            and self._entry.update_spec.source_origin == "custom"
        ):
            self.update_source_label.setText(tr("None detected"))
            self.update_locator_label.setText(tr("None embedded"))
        else:
            self.update_source_label.setText(_describe_update_origin(self._entry))
            self.update_locator_label.setText(
                self._entry.raw_update_info or tr("None embedded")
            )

    @pyqtSlot()
    def _on_save_update_settings(self) -> None:
        raw_url = self.custom_url_edit.text().strip()
        channel_choice = self.channel_combo.currentData()
        prerelease_val: bool | None = (
            channel_choice if isinstance(channel_choice, bool) else None
        )

        if raw_url:
            parsed_spec = parse_user_update_source(raw_url, source_origin="custom")
            if parsed_spec is None or not parsed_spec.supported_builtin:
                reason = (
                    parsed_spec.reason
                    if parsed_spec is not None and parsed_spec.reason
                    else tr(
                        "Enter a valid HTTPS GitHub repository URL, .zsync URL, or gh-releases-zsync locator."
                    )
                )
                self.source_feedback_label.setText(reason)
                self.source_feedback_label.setVisible(True)
                return
            normalized_url = parsed_spec.raw_info
        else:
            normalized_url = ""

        try:
            save_custom_appimage_override(
                self._entry.file_path,
                update_url=normalized_url,
                prerelease=prerelease_val,
                update_prerelease=True,
            )
        except OSError as error:
            self.source_feedback_label.setText(str(error))
            self.source_feedback_label.setVisible(True)
            return

        if normalized_url:
            self.custom_url_edit.setText(normalized_url)
            self.update_source_label.setText(tr("Custom URL (Dendro)"))
            self.update_locator_label.setText(normalized_url)
        else:
            self._reset_displayed_source_labels()
        self.metadata_changed = True
        self.source_feedback_label.setText(
            tr("Saved update settings. Refreshing AppImage list…")
        )
        self.source_feedback_label.setVisible(True)

    @pyqtSlot()
    def _on_clear_custom_url(self) -> None:
        try:
            save_custom_appimage_override(
                self._entry.file_path,
                update_url="",
                prerelease=None,
                update_prerelease=True,
            )
        except OSError as error:
            self.source_feedback_label.setText(str(error))
            self.source_feedback_label.setVisible(True)
            return
        self.custom_url_edit.clear()
        self.channel_combo.setCurrentIndex(0)
        self.metadata_changed = True
        self._reset_displayed_source_labels()
        self.source_feedback_label.setText(tr("Cleared custom update override."))
        self.source_feedback_label.setVisible(True)

    def _start_digest(self) -> None:
        if self._closing:
            return
        worker = AppImageDigestWorker(self._entry.file_path)
        connect_scoped_signal(
            self, worker.signals.computed, self._on_digest_computed, worker=worker
        )
        connect_scoped_signal(
            self, worker.signals.failed, self._on_digest_failed, worker=worker
        )
        try:
            start_scoped_worker(self, self._thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._digest_label.setText(f"{type(error).__name__}: {error}")

    @pyqtSlot(str, str)
    def _on_digest_computed(self, file_path: str, digest: str) -> None:
        if not self._closing and file_path == self._entry.file_path:
            self._digest_label.setText(digest)

    @pyqtSlot(str)
    def _on_digest_failed(self, detail: str) -> None:
        if not self._closing:
            self._digest_label.setText(detail)

    def _on_open_folder(self) -> None:
        open_local_folder(self, Path(self._entry.file_path).parent)

    def _on_copy_path(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self._entry.file_path)
            self.source_feedback_label.setText(tr("Copied file path to clipboard."))
            self.source_feedback_label.setVisible(True)

    def _refresh_detail_icon(self) -> None:
        if self._closing or not hasattr(self, "pkg_icon_label"):
            return
        dpr = max(1.0, float(self.devicePixelRatioF()))
        provider = self._icon_provider
        if (
            provider is not None
            and is_qobject_alive(provider)
            and not provider.is_shut_down
        ):
            icon = provider.request_icon(
                self._icon_request, size_px=ICON_SIZE_HERO, dpr=dpr
            )
        else:
            icon = synchronous_fallback_icon(self._icon_request)
        apply_icon_to_label(self.pkg_icon_label, icon, ICON_SIZE_HERO)

    @pyqtSlot(object)
    def _on_icons_ready(self, ready_keys: object) -> None:
        if self._closing or not is_qobject_alive(self):
            return
        if (
            isinstance(ready_keys, frozenset)
            and self._icon_request.cache_key in ready_keys
        ):
            self._refresh_detail_icon()

    def _shutdown_workers(self) -> None:
        self._closing = True
        self._worker_scope.shutdown(wait=False, timeout_ms=2000)

    def done(self, r: int) -> None:
        self._shutdown_workers()
        super().done(r)

    def closeEvent(self, a0: QCloseEvent | None) -> None:
        self._shutdown_workers()
        if a0 is None:
            return
        a0.accept()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
        elif a0.type() == QEvent.Type.DevicePixelRatioChange:
            self._refresh_detail_icon()


class AppImageManagerDialog(QDialog):
    """Isolated companion window for inspecting, integrating, and updating AppImages."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("AppImageManagerDialog")
        self.setWindowTitle(tr("AppImage Applications"))
        fit_size_to_available_geometry(self, 1260, 760)
        self.setMinimumSize(min(860, self.width()), min(540, self.height()))
        self._request_serial = 0
        self._pending: str | None = None
        self._last_result = ""
        self._entries: tuple[AppImageEntry, ...] = ()
        self._scan_dirs: tuple[str, ...] = load_scan_directories()
        self._tools = ExternalAppImageTools()
        self._check_results: dict[str, AppImageUpdateCheckResult] = {}
        self._cancel: Callable[[], None] | None = None
        self._cancel_requested = False
        self._closing = False
        self._rate_limit_info: GitHubRateLimitInfo | None = get_cached_rate_limit()
        self._auth_error_detail = ""
        self._rate_limit_banner_dismissed = False
        self._token_backend = "none"
        self._quota_timer = QTimer(self)
        self._quota_timer.setInterval(1000)
        self._quota_timer.timeout.connect(self._on_quota_tick)
        self._thread_pool = QThreadPool()
        self._worker_scope = WorkerScope(self, thread_pool=self._thread_pool)
        self.icon_provider, self._owns_icon_provider = provider_for_parent(parent, self)
        connect_scoped_signal(
            self._worker_scope,
            self.icon_provider.icons_ready,
            self._on_icons_ready,
            worker=None,
        )

        self.setAcceptDrops(True)
        self._init_ui()
        apply_labelled_fonts(self)
        self._sync_directories_ui()
        self._sync_github_token_ui()
        self._update_rate_limit_views()
        self._update_controls()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_SM)

        header_layout = QHBoxLayout()
        header_layout.setSpacing(SPACE_SM)
        appimage_icon = app_icon("header-appimage", "application-x-executable")
        if not appimage_icon.isNull():
            icon = QLabel(self)
            icon.setPixmap(
                appimage_icon.pixmap(ICON_SIZE_HEADER_GLYPH, ICON_SIZE_HEADER_GLYPH)
            )
            header_layout.addWidget(icon)

        self.title_label = QLabel(tr("AppImage Applications"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)

        self.check_updates_btn = QPushButton(tr("Check Updates"))
        self.check_updates_btn.setObjectName("AppImageCheckButton")
        self.check_updates_btn.setAutoDefault(False)
        check_icon = theme_icon("software-update-available", "view-refresh")
        if not check_icon.isNull():
            self.check_updates_btn.setIcon(check_icon)
        self.check_updates_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check_updates_btn.setToolTip(
            tr(
                "Check embedded .upd_info and GitHub Releases / .zsync endpoints for updates"
            )
        )
        self.check_updates_btn.clicked.connect(self._on_check_updates_clicked)

        self.update_btn = QPushButton(tr("Update"))
        self.update_btn.setObjectName("AppImageUpdateButton")
        self.update_btn.setAutoDefault(False)
        if not check_icon.isNull():
            self.update_btn.setIcon(check_icon)
        self.update_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_btn.setToolTip(
            tr("Download, verify digest, and atomically replace the selected AppImage")
        )
        self.update_btn.clicked.connect(self._on_update_selected_clicked)

        self.remove_btn = QPushButton(tr("Remove…"))
        self.remove_btn.setObjectName("AppImageRemoveButton")
        self.remove_btn.setAutoDefault(False)
        remove_icon = theme_icon("edit-delete", "user-trash")
        if not remove_icon.isNull():
            self.remove_btn.setIcon(remove_icon)
        self.remove_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove_btn.setToolTip(
            tr(
                "Delete the selected user-space AppImage binary and optional launcher entry"
            )
        )
        self.remove_btn.clicked.connect(self._on_remove_clicked)

        self.cancel_btn = QPushButton(tr("Cancel"))
        self.cancel_btn.setObjectName("AppImageCancelButton")
        self.cancel_btn.setAutoDefault(False)
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._on_cancel_clicked)

        self.refresh_btn = QPushButton(tr("Refresh"))
        self.refresh_btn.setAutoDefault(False)
        refresh_icon = theme_icon("view-refresh")
        if not refresh_icon.isNull():
            self.refresh_btn.setIcon(refresh_icon)
        self.refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_btn.clicked.connect(self._on_refresh_clicked)

        header_layout.addWidget(self.title_label, stretch=1)
        header_layout.addWidget(self.check_updates_btn)
        header_layout.addWidget(self.update_btn)
        header_layout.addWidget(self.remove_btn)
        header_layout.addWidget(self.cancel_btn)
        header_layout.addWidget(self.refresh_btn)
        layout.addLayout(header_layout)

        self.notice_label = QLabel(
            tr(
                "AppImages run strictly in user space and are separate from RPM packages "
                "and DNF5 transactions. Dendro scans your configured user folders, "
                "inspects embedded Type 2 update metadata, and verifies digests before "
                "replacing binaries."
            )
        )
        self.notice_label.setObjectName("AppImageScopeNotice")
        self.notice_label.setWordWrap(True)
        self.notice_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.notice_label)

        self.status_label = QLabel("")
        self.status_label.setObjectName("AppImageStatusLabel")
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("AppImageProgressBar")
        self.progress_bar.setAccessibleName(tr("AppImage operation progress"))
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        self.progress_steps_label = QLabel("")
        self.progress_steps_label.setObjectName("AppImageProgressSteps")
        self.progress_steps_label.setWordWrap(True)
        self.progress_steps_label.setTextFormat(Qt.TextFormat.PlainText)
        self.progress_steps_label.setVisible(False)
        layout.addWidget(self.progress_steps_label)

        self.hint_label = QLabel("")
        self.hint_label.setObjectName("AppImageSelectionHint")
        self.hint_label.setWordWrap(True)
        self.hint_label.setTextFormat(Qt.TextFormat.PlainText)
        self.hint_label.setVisible(False)
        layout.addWidget(self.hint_label)

        self.rate_limit_banner = QFrame()
        self.rate_limit_banner.setObjectName("AppImageRateLimitBanner")
        self.rate_limit_banner.setAttribute(
            Qt.WidgetAttribute.WA_StyledBackground, True
        )
        self.rate_limit_banner.setVisible(False)
        banner_layout = QHBoxLayout(self.rate_limit_banner)
        banner_layout.setContentsMargins(SPACE_MD, SPACE_SM, SPACE_MD, SPACE_SM)
        banner_layout.setSpacing(SPACE_SM)

        banner_text_col = QVBoxLayout()
        banner_text_col.setContentsMargins(0, 0, 0, 0)
        banner_text_col.setSpacing(2)

        banner_title_row = QHBoxLayout()
        banner_title_row.setContentsMargins(0, 0, 0, 0)
        banner_title_row.setSpacing(SPACE_SM)

        self.rate_limit_title_label = QLabel(tr("GitHub API Rate Limit Reached"))
        self.rate_limit_title_label.setObjectName("AppImageRateLimitTitle")
        self.rate_limit_title_label.setTextFormat(Qt.TextFormat.PlainText)
        banner_title_row.addWidget(self.rate_limit_title_label)

        self.rate_limit_badge = QLabel("")
        self.rate_limit_badge.setObjectName("AppImageRateLimitBadge")
        self.rate_limit_badge.setTextFormat(Qt.TextFormat.PlainText)
        banner_title_row.addWidget(self.rate_limit_badge)
        banner_title_row.addStretch(1)
        banner_text_col.addLayout(banner_title_row)

        self.rate_limit_detail_label = QLabel("")
        self.rate_limit_detail_label.setObjectName("AppImageRateLimitDetail")
        self.rate_limit_detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rate_limit_detail_label.setWordWrap(True)
        banner_text_col.addWidget(self.rate_limit_detail_label)
        banner_layout.addLayout(banner_text_col, stretch=1)

        banner_btn_col = QHBoxLayout()
        banner_btn_col.setSpacing(SPACE_SM)
        self.rate_limit_config_btn = QPushButton(tr("Configure Token…"))
        self.rate_limit_config_btn.setObjectName("AppImageBannerConfigButton")
        self.rate_limit_config_btn.setAutoDefault(False)
        self.rate_limit_config_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rate_limit_config_btn.clicked.connect(self._on_configure_token_clicked)
        self.rate_limit_dismiss_btn = QPushButton(tr("Dismiss"))
        self.rate_limit_dismiss_btn.setObjectName("AppImageBannerDismissButton")
        self.rate_limit_dismiss_btn.setAutoDefault(False)
        self.rate_limit_dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rate_limit_dismiss_btn.clicked.connect(self._on_dismiss_rate_limit_banner)
        banner_btn_col.addWidget(self.rate_limit_config_btn)
        banner_btn_col.addWidget(self.rate_limit_dismiss_btn)
        banner_layout.addLayout(banner_btn_col)
        layout.addWidget(self.rate_limit_banner)

        self.tab_widget = SegmentedTabWidget(fill_tabs=False)
        self.tab_widget.setObjectName("AppImageWorkspaceTabs")

        # ---- Tab 0: Installed AppImages ----
        installed_tab = QWidget()
        installed_layout = QVBoxLayout(installed_tab)
        installed_layout.setContentsMargins(0, SPACE_SM, 0, 0)
        installed_layout.setSpacing(SPACE_SM)

        action_bar = QHBoxLayout()
        action_bar.setSpacing(SPACE_SM)

        self.add_appimage_btn = QPushButton(tr("Add AppImage…"))
        self.add_appimage_btn.setObjectName("AppImageAddButton")
        self.add_appimage_btn.setAutoDefault(False)
        self.add_appimage_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_appimage_btn.setToolTip(
            tr(
                "Validate and copy a local .AppImage file into your user AppImage folder"
            )
        )
        self.add_appimage_btn.clicked.connect(self._on_add_appimage_clicked)

        self.update_all_btn = QPushButton(tr("Update All"))
        self.update_all_btn.setObjectName("AppImageUpdateAllButton")
        self.update_all_btn.setAutoDefault(False)
        self.update_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_all_btn.setToolTip(
            tr("Download and verify all pending AppImage updates")
        )
        self.update_all_btn.clicked.connect(self._on_update_all_clicked)

        self.toggle_exec_btn = QPushButton(tr("Toggle Executable"))
        self.toggle_exec_btn.setObjectName("AppImageExecButton")
        self.toggle_exec_btn.setAutoDefault(False)
        self.toggle_exec_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_exec_btn.setToolTip(
            tr(
                "Enable or disable the executable (+x) permission on the selected AppImage"
            )
        )
        self.toggle_exec_btn.clicked.connect(self._on_toggle_exec_clicked)

        self.desktop_btn = QPushButton(tr("Integrate Desktop"))
        self.desktop_btn.setObjectName("AppImageDesktopButton")
        self.desktop_btn.setAutoDefault(False)
        self.desktop_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.desktop_btn.setToolTip(
            tr("Create or remove a user-space .desktop application menu launcher")
        )
        self.desktop_btn.clicked.connect(self._on_desktop_toggle_clicked)

        self.inspect_btn = QPushButton(tr("Inspect Metadata…"))
        self.inspect_btn.setObjectName("AppImageInspectButton")
        self.inspect_btn.setAutoDefault(False)
        self.inspect_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.inspect_btn.setToolTip(
            tr(
                "View ELF Type, full paths, custom update source, SHA-256 digest, and desktop integration"
            )
        )
        self.inspect_btn.clicked.connect(self._on_inspect_clicked)

        self.open_folder_btn = QPushButton(tr("Open Folder"))
        self.open_folder_btn.setObjectName("AppImageOpenFolderButton")
        self.open_folder_btn.setAutoDefault(False)
        self.open_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_folder_btn.setToolTip(
            tr("Open the folder containing the selected AppImage")
        )
        self.open_folder_btn.clicked.connect(self._on_open_selected_folder_clicked)

        self.prerelease_checkbox = QCheckBox(tr("Include pre-releases"))
        self.prerelease_checkbox.setObjectName("AppImagePrereleaseCheck")
        self.prerelease_checkbox.setChecked(load_include_prereleases())
        self.prerelease_checkbox.setToolTip(
            tr(
                "Include GitHub alpha, beta, and release-candidate builds when checking for updates"
            )
        )
        self.prerelease_checkbox.toggled.connect(self._on_prerelease_toggled)

        action_bar.addWidget(self.add_appimage_btn)
        action_bar.addWidget(self.update_all_btn)
        action_bar.addWidget(self.toggle_exec_btn)
        action_bar.addWidget(self.desktop_btn)
        action_bar.addWidget(self.inspect_btn)
        action_bar.addWidget(self.open_folder_btn)
        action_bar.addStretch(1)
        action_bar.addWidget(self.prerelease_checkbox)
        installed_layout.addLayout(action_bar)

        self.table = QTableWidget(0, len(APPIMAGE_COLUMNS))
        self.table.setObjectName("AppImageInventoryTable")
        self.table.setAccessibleName(tr("Installed AppImages"))
        self.table.setHorizontalHeaderLabels(
            [
                tr("Name"),
                tr("Version"),
                tr("Arch"),
                tr("Format"),
                tr("Source"),
                tr("Update Info"),
                tr("Desktop"),
                tr("Size"),
            ]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.setShowGrid(False)
        self.table.setIconSize(QSize(ICON_SIZE_LIST_ROW, ICON_SIZE_LIST_ROW))
        configure_eliding_table(self.table)
        self.table.setMinimumHeight(340)
        if (v_header := self.table.verticalHeader()) is not None:
            v_header.setVisible(False)
        if (h_header := self.table.horizontalHeader()) is not None:
            h_header.setStretchLastSection(False)
            h_header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self._row_fitter = WholeRowFitter(self.table)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.itemDoubleClicked.connect(self._on_table_item_double_clicked)
        installed_layout.addWidget(self.table, stretch=1)

        self.tab_widget.addTab(installed_tab, tr("Installed AppImages"))

        # ---- Tab 1: Directories & Tools ----
        config_tab = QScrollArea()
        config_tab.setObjectName("AppImageDirsScroll")
        config_tab.setWidgetResizable(True)
        config_tab.setFrameShape(QFrame.Shape.NoFrame)
        config_content = QWidget()
        config_content.setObjectName("AppImageDirsPage")
        config_layout = QVBoxLayout(config_content)
        config_layout.setContentsMargins(0, SPACE_SM, SPACE_SM, 0)
        config_layout.setSpacing(SPACE_MD)

        self.dirs_heading = QLabel(tr("User-Space Scan Directories"))
        self.dirs_heading.setObjectName("AppImageSectionTitle")
        self.dirs_heading.setTextFormat(Qt.TextFormat.PlainText)
        config_layout.addWidget(self.dirs_heading)

        self.dirs_help = QLabel(
            tr(
                "Dendro scans these user-owned folders (to depth 2) for Type 1 and Type 2 "
                "AppImage binaries. System directories (/usr, /etc, /opt) are excluded."
            )
        )
        self.dirs_help.setObjectName("AppImageScopeNotice")
        self.dirs_help.setWordWrap(True)
        self.dirs_help.setTextFormat(Qt.TextFormat.PlainText)
        config_layout.addWidget(self.dirs_help)

        self.dirs_list = QListWidget()
        self.dirs_list.setObjectName("AppImageDirsList")
        self.dirs_list.setAccessibleName(tr("Configured AppImage scan directories"))
        self.dirs_list.setMinimumHeight(130)
        self.dirs_list.itemSelectionChanged.connect(self._update_controls)
        config_layout.addWidget(self.dirs_list, stretch=1)

        dir_btns = QHBoxLayout()
        dir_btns.setSpacing(SPACE_SM)
        self.add_dir_btn = QPushButton(tr("Add Folder…"))
        self.add_dir_btn.setAutoDefault(False)
        self.add_dir_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_dir_btn.clicked.connect(self._on_add_dir_clicked)
        self.remove_dir_btn = QPushButton(tr("Remove Folder"))
        self.remove_dir_btn.setAutoDefault(False)
        self.remove_dir_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove_dir_btn.clicked.connect(self._on_remove_dir_clicked)
        self.reset_dirs_btn = QPushButton(tr("Reset Defaults"))
        self.reset_dirs_btn.setAutoDefault(False)
        self.reset_dirs_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_dirs_btn.clicked.connect(self._on_reset_dirs_clicked)
        dir_btns.addWidget(self.add_dir_btn)
        dir_btns.addWidget(self.remove_dir_btn)
        dir_btns.addWidget(self.reset_dirs_btn)
        dir_btns.addStretch(1)
        config_layout.addLayout(dir_btns)

        self.github_card = QFrame()
        self.github_card.setObjectName("AppImageGitHubCard")
        self.github_card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        github_layout = QVBoxLayout(self.github_card)
        github_layout.setContentsMargins(SPACE_MD, SPACE_SM, SPACE_MD, SPACE_SM)
        github_layout.setSpacing(SPACE_SM)

        self.github_heading = QLabel(tr("GitHub Personal Access Token (Optional)"))
        self.github_heading.setObjectName("AppImageSectionTitle")
        self.github_heading.setTextFormat(Qt.TextFormat.PlainText)
        github_layout.addWidget(self.github_heading)

        self.github_help = QLabel(
            tr(
                "Raises the GitHub API rate limit for AppImage update checks from 60 to "
                "5,000 requests per hour. A fine-grained token with public read-only "
                "access (no additional permissions) is sufficient."
            )
        )
        self.github_help.setObjectName("AppImageScopeNotice")
        self.github_help.setWordWrap(True)
        self.github_help.setTextFormat(Qt.TextFormat.PlainText)
        github_layout.addWidget(self.github_help)

        token_row = QHBoxLayout()
        token_row.setSpacing(SPACE_SM)
        self.github_token_edit = QLineEdit()
        self.github_token_edit.setObjectName("AppImageGitHubTokenEdit")
        self.github_token_edit.setAccessibleName(tr("GitHub Personal Access Token"))
        self.github_token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.github_token_edit.setPlaceholderText(
            tr("ghp_… or github_pat_… (optional, raises limit 60 → 5,000/hr)")
        )
        self.github_token_edit.textChanged.connect(self._update_controls)

        self.github_token_reveal_btn = QPushButton(tr("Show"))
        self.github_token_reveal_btn.setObjectName("AppImageTokenRevealButton")
        self.github_token_reveal_btn.setAutoDefault(False)
        self.github_token_reveal_btn.setCheckable(True)
        self.github_token_reveal_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.github_token_reveal_btn.setToolTip(
            tr("Show or hide the entered GitHub Personal Access Token")
        )
        self.github_token_reveal_btn.toggled.connect(self._on_toggle_token_visibility)

        self.github_token_save_btn = QPushButton(tr("Save Token"))
        self.github_token_save_btn.setObjectName("AppImageTokenSaveButton")
        self.github_token_save_btn.setAutoDefault(False)
        self.github_token_save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.github_token_save_btn.setToolTip(
            tr("Store the GitHub token securely in your desktop keyring")
        )
        self.github_token_save_btn.clicked.connect(self._on_save_token_clicked)

        self.github_token_test_btn = QPushButton(tr("Test Token"))
        self.github_token_test_btn.setObjectName("AppImageTokenTestButton")
        self.github_token_test_btn.setAutoDefault(False)
        self.github_token_test_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.github_token_test_btn.setToolTip(
            tr(
                "Query GitHub /rate_limit to verify the token and check remaining requests"
            )
        )
        self.github_token_test_btn.clicked.connect(self._on_test_token_clicked)

        self.github_token_clear_btn = QPushButton(tr("Clear"))
        self.github_token_clear_btn.setObjectName("AppImageTokenClearButton")
        self.github_token_clear_btn.setAutoDefault(False)
        self.github_token_clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.github_token_clear_btn.setToolTip(
            tr("Remove the stored GitHub Personal Access Token")
        )
        self.github_token_clear_btn.clicked.connect(self._on_clear_token_clicked)

        token_row.addWidget(self.github_token_edit, stretch=1)
        token_row.addWidget(self.github_token_reveal_btn)
        token_row.addWidget(self.github_token_save_btn)
        token_row.addWidget(self.github_token_test_btn)
        token_row.addWidget(self.github_token_clear_btn)
        github_layout.addLayout(token_row)

        self.github_token_status_label = QLabel("")
        self.github_token_status_label.setObjectName("AppImageScopeNotice")
        self.github_token_status_label.setWordWrap(True)
        self.github_token_status_label.setTextFormat(Qt.TextFormat.PlainText)
        github_layout.addWidget(self.github_token_status_label)

        self.github_quota_label = QLabel("")
        self.github_quota_label.setObjectName("AppImageGitHubQuotaLabel")
        self.github_quota_label.setProperty("quotaTone", "neutral")
        self.github_quota_label.setWordWrap(True)
        self.github_quota_label.setTextFormat(Qt.TextFormat.PlainText)
        github_layout.addWidget(self.github_quota_label)

        config_layout.addWidget(self.github_card)

        self.tools_heading = QLabel(
            tr("External User-Space Companion Tools (Optional)")
        )
        self.tools_heading.setObjectName("AppImageSectionTitle")
        self.tools_heading.setTextFormat(Qt.TextFormat.PlainText)
        config_layout.addWidget(self.tools_heading)

        self.tools_summary_label = QLabel("")
        self.tools_summary_label.setObjectName("AppImageScopeNotice")
        self.tools_summary_label.setWordWrap(True)
        self.tools_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        config_layout.addWidget(self.tools_summary_label)

        config_tab.setWidget(config_content)
        config_content.setAutoFillBackground(False)
        if (config_viewport := config_tab.viewport()) is not None:
            config_viewport.setAutoFillBackground(False)
        self.tab_widget.addTab(config_tab, tr("Scan Directories and Tools"))
        self.tab_widget.currentChanged.connect(self._on_tab_changed)
        layout.addWidget(self.tab_widget, stretch=1)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(SPACE_SM)
        bottom_row.addStretch(1)
        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.setDefault(True)
        self.close_btn.clicked.connect(self.accept)
        bottom_row.addWidget(self.close_btn)
        layout.addLayout(bottom_row)

    def _selected_scan_directory(self) -> str | None:
        items = self.dirs_list.selectedItems()
        if not items:
            return None
        data = items[0].data(Qt.ItemDataRole.UserRole)
        return str(data) if data else None

    def _sync_directories_ui(self) -> None:
        previous_dir = self._selected_scan_directory()
        restore_row = -1
        sel_model = self.dirs_list.selectionModel()
        with (
            QSignalBlocker(self.dirs_list),
            QSignalBlocker(sel_model) if sel_model is not None else nullcontext(),
        ):
            self.dirs_list.clearSelection()
            self.dirs_list.clear()
            for row, dir_path in enumerate(self._scan_dirs):
                item = QListWidgetItem(dir_path)
                exists_note = (
                    ""
                    if Path(dir_path).is_dir()
                    else tr(" (folder does not exist yet)")
                )
                item.setText(f"{dir_path}{exists_note}")
                item.setData(Qt.ItemDataRole.UserRole, dir_path)
                self.dirs_list.addItem(item)
                if dir_path == previous_dir:
                    restore_row = row
            if restore_row >= 0:
                self.dirs_list.setCurrentRow(restore_row)

        tool_lines = [
            tr(
                "Built-in HTTPS .zsync & GitHub Releases Engine: Active (zero external tools required)"
            ),
            f"AppManager (kem-a): {self._tools.app_manager_path or tr('Not installed')}",
            tr("AppMan (user-space mode): {path}").format(
                path=self._tools.appman_path or tr("Not installed")
            ),
            tr("appimageupdatetool (zsync delta): {path}").format(
                path=self._tools.appimageupdatetool_path or tr("Not installed")
            ),
        ]
        self.tools_summary_label.setText("\n".join(tool_lines))

    def _sync_github_token_ui(self) -> None:
        loaded = load_github_token()
        self._token_backend = loaded.backend
        with QSignalBlocker(self.github_token_edit):
            self.github_token_edit.setText(loaded.token)
        self._refresh_token_status_label()

    def _refresh_token_status_label(self) -> None:
        if self._token_backend == "keyring":
            self.github_token_status_label.setText(
                tr(
                    "Token stored securely in your desktop keyring (5,000 req/hr limit)."
                )
            )
        elif self._token_backend == "file":
            self.github_token_status_label.setText(
                tr(
                    "Token stored in private user config file (0600 permissions; "
                    "5,000 req/hr limit)."
                )
            )
        else:
            self.github_token_status_label.setText(
                tr(
                    "No token configured — GitHub limits unauthenticated checks to "
                    "60 requests/hour per IP address."
                )
            )

    def _set_quota_tone(self, tone: str) -> None:
        if self.github_quota_label.property("quotaTone") != tone:
            self.github_quota_label.setProperty("quotaTone", tone)
            if (style := self.github_quota_label.style()) is not None:
                style.unpolish(self.github_quota_label)
                style.polish(self.github_quota_label)

    def _update_rate_limit_views(self) -> None:
        if self._closing:
            if self._quota_timer.isActive():
                self._quota_timer.stop()
            return
        info = self._rate_limit_info
        needs_timer = False

        if self._auth_error_detail and not self._rate_limit_banner_dismissed:
            self.rate_limit_title_label.setText(
                tr("GitHub Personal Access Token Rejected")
            )
            self.rate_limit_badge.setText(tr("Token rejected"))
            self.rate_limit_detail_label.setText(self._auth_error_detail)
            self.rate_limit_banner.setVisible(True)
        elif (
            info is not None
            and info.rate_limited
            and not self._rate_limit_banner_dismissed
        ):
            seconds_left = info.seconds_until_reset()
            countdown = info.format_reset_countdown()
            local_time = info.format_reset_local_time()
            self.rate_limit_title_label.setText(tr("GitHub API Rate Limit Reached"))
            self.rate_limit_badge.setText(
                tr("{remaining} / {limit} left").format(
                    remaining=format_number(info.remaining),
                    limit=format_number(info.limit),
                )
            )
            if seconds_left > 0:
                needs_timer = True
                if info.secondary_limit:
                    detail = tr(
                        "GitHub temporarily throttled burst requests. Resets in {countdown}."
                    ).format(countdown=countdown)
                elif info.authenticated:
                    detail = (
                        tr(
                            "Authenticated GitHub API quota exhausted ({remaining}/{limit}). "
                            "Resets in {countdown} (at {time})."
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                            time=local_time,
                        )
                        if local_time
                        else tr(
                            "Authenticated GitHub API quota exhausted ({remaining}/{limit}). "
                            "Resets in {countdown}."
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                        )
                    )
                else:
                    detail = (
                        tr(
                            "Unauthenticated GitHub API quota exhausted ({remaining}/{limit} per hour). "
                            "Resets in {countdown} (at {time}). Add a GitHub Personal Access Token "
                            "in Scan Directories and Tools to raise the limit to 5,000 requests/hour."
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                            time=local_time,
                        )
                        if local_time
                        else tr(
                            "Unauthenticated GitHub API quota exhausted ({remaining}/{limit} per hour). "
                            "Resets in {countdown}. Add a GitHub Personal Access Token in Scan "
                            "Directories and Tools to raise the limit to 5,000 requests/hour."
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                        )
                    )
            elif (
                info.secondary_limit
                and info.retry_after_seconds is None
                and info.reset_epoch == 0
            ):
                detail = format_rate_limit_message(info)
            else:
                detail = tr(
                    "GitHub API rate-limit window has reset — you can check for updates again."
                )
            self.rate_limit_detail_label.setText(detail)
            self.rate_limit_banner.setVisible(True)
        else:
            self.rate_limit_banner.setVisible(False)

        if info is not None:
            seconds_left = info.seconds_until_reset()
            countdown = info.format_reset_countdown()
            local_time = info.format_reset_local_time()
            if info.rate_limited or info.remaining <= 0:
                self._set_quota_tone("warn")
                if seconds_left > 0:
                    needs_timer = True
                    quota_text = (
                        tr(
                            "Quota exhausted: {remaining} / {limit} remaining · Resets in {countdown} (at {time})"
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                            time=local_time,
                        )
                        if local_time
                        else tr(
                            "Quota exhausted: {remaining} / {limit} remaining · Resets in {countdown}"
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                        )
                    )
                else:
                    quota_text = tr(
                        "Quota window reset — click Test Token or Check Updates to refresh."
                    )
            else:
                self._set_quota_tone("ok")
                if seconds_left > 0:
                    needs_timer = True
                    quota_text = (
                        tr(
                            "Remaining quota: {remaining} / {limit} requests · Resets in {countdown} (at {time})"
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                            time=local_time,
                        )
                        if local_time
                        else tr(
                            "Remaining quota: {remaining} / {limit} requests · Resets in {countdown}"
                        ).format(
                            remaining=format_number(info.remaining),
                            limit=format_number(info.limit),
                            countdown=countdown,
                        )
                    )
                else:
                    quota_text = tr(
                        "Remaining quota: {remaining} / {limit} requests"
                    ).format(
                        remaining=format_number(info.remaining),
                        limit=format_number(info.limit),
                    )
            self.github_quota_label.setText(quota_text)
        else:
            self._set_quota_tone("neutral")
            self.github_quota_label.setText(
                tr("Click Test Token to check your live GitHub API rate-limit quota.")
            )

        if needs_timer:
            if not self._quota_timer.isActive():
                self._quota_timer.start()
        elif self._quota_timer.isActive():
            self._quota_timer.stop()

    @pyqtSlot()
    def _on_quota_tick(self) -> None:
        if self._closing:
            self._quota_timer.stop()
            return
        self._update_rate_limit_views()

    def _show_rate_limit_banner(self, info: GitHubRateLimitInfo) -> None:
        self._rate_limit_info = info
        self._auth_error_detail = ""
        self._rate_limit_banner_dismissed = False
        self._update_rate_limit_views()

    def _show_auth_error_banner(self, detail: str) -> None:
        self._auth_error_detail = detail
        self._rate_limit_banner_dismissed = False
        self._update_rate_limit_views()

    @pyqtSlot()
    def _on_configure_token_clicked(self) -> None:
        if self._closing:
            return
        self.tab_widget.setCurrentIndex(1)
        self.github_token_edit.setFocus()
        self.github_token_edit.selectAll()

    @pyqtSlot()
    def _on_dismiss_rate_limit_banner(self) -> None:
        if self._closing:
            return
        self._rate_limit_banner_dismissed = True
        self._update_rate_limit_views()

    @pyqtSlot(bool)
    def _on_toggle_token_visibility(self, checked: bool) -> None:
        self.github_token_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )
        self.github_token_reveal_btn.setText(tr("Hide") if checked else tr("Show"))

    @pyqtSlot()
    def _on_save_token_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        raw_token = self.github_token_edit.text()
        try:
            normalized = validate_github_token_format(raw_token)
            saved = save_github_token(normalized)
        except ValueError as err:
            self._set_quota_tone("warn")
            self.github_quota_label.setText(str(err))
            return
        except OSError as err:
            self._set_quota_tone("warn")
            self.github_quota_label.setText(
                tr("Could not save GitHub token: {detail}").format(detail=str(err))
            )
            return
        self._token_backend = saved.backend
        self._auth_error_detail = ""
        self._rate_limit_info = None
        self._rate_limit_banner_dismissed = True
        with QSignalBlocker(self.github_token_edit):
            self.github_token_edit.setText(normalized)
        self._refresh_token_status_label()
        self._update_rate_limit_views()
        self._update_controls()
        if not self._closing:
            self._on_test_token_clicked()

    @pyqtSlot()
    def _on_test_token_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        raw_token = self.github_token_edit.text().strip()
        if raw_token:
            try:
                token_to_test: str | None = validate_github_token_format(raw_token)
            except ValueError as err:
                self._set_quota_tone("warn")
                self.github_quota_label.setText(str(err))
                return
        else:
            token_to_test = ""

        self._request_serial += 1
        serial = self._request_serial
        self._pending = "test_github_token"
        self._cancel_requested = False
        self._set_quota_tone("neutral")
        self.github_quota_label.setText(tr("Checking GitHub API rate-limit status…"))

        worker = GitHubRateLimitWorker(token_to_test)
        self._cancel = worker.cancel
        connect_scoped_signal(
            self,
            worker.signals.completed,
            self._on_rate_limit_test_completed,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            self._on_rate_limit_test_failed,
            serial,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self._thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._on_rate_limit_test_failed(serial, f"{type(error).__name__}: {error}")
            return
        self._update_controls()

    @pyqtSlot(int, object)
    def _on_rate_limit_test_completed(self, serial: int, result: object) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        if not isinstance(result, GitHubRateLimitCheckResult):
            self._update_controls()
            return

        if result.rate_limit is not None:
            self._rate_limit_info = result.rate_limit
        if result.status == "invalid_token":
            self._auth_error_detail = result.detail
            self._rate_limit_banner_dismissed = False
            self._update_rate_limit_views()
            self._set_quota_tone("warn")
            self.github_quota_label.setText(result.detail)
        elif result.status == "error":
            self._set_quota_tone("warn")
            self.github_quota_label.setText(result.detail)
        else:
            self._auth_error_detail = ""
            if result.rate_limit is not None and not result.rate_limit.rate_limited:
                self._rate_limit_banner_dismissed = True
            self._update_rate_limit_views()
        self._update_controls()

    @pyqtSlot(int, str)
    def _on_rate_limit_test_failed(self, serial: int, detail: str) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        self._set_quota_tone("warn")
        self.github_quota_label.setText(detail)
        self._update_controls()

    @pyqtSlot()
    def _on_clear_token_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        try:
            clear_github_token()
        except OSError as err:
            self._set_quota_tone("warn")
            self.github_quota_label.setText(str(err))
            return
        self._token_backend = "none"
        self._auth_error_detail = ""
        self._rate_limit_info = None
        self._rate_limit_banner_dismissed = True
        with QSignalBlocker(self.github_token_edit):
            self.github_token_edit.clear()
        self._refresh_token_status_label()
        self._update_rate_limit_views()
        self._update_controls()

    def _selected_entry(self) -> AppImageEntry | None:
        items = self.table.selectedItems()
        if not items:
            return None
        item = self.table.item(items[0].row(), _NAME_COLUMN)
        if item is None:
            return None
        path = item.data(Qt.ItemDataRole.UserRole)
        for entry in self._entries:
            if entry.file_path == path:
                return entry
        return None

    def _outdated_entries(
        self,
    ) -> tuple[tuple[AppImageEntry, AppImageUpdateCheckResult], ...]:
        outdated: list[tuple[AppImageEntry, AppImageUpdateCheckResult]] = []
        for entry in self._entries:
            result = self._check_results.get(entry.file_path)
            if result is not None and result.status == "update_available":
                outdated.append((entry, result))
        return tuple(outdated)

    def _has_matching_external_tool(self, entry: AppImageEntry) -> bool:
        if entry.manager_source == "AppManager":
            return bool(self._tools.app_manager_path)
        if entry.manager_source == "AppMan":
            return bool(self._tools.appman_path)
        return False

    def _update_controls(self) -> None:
        busy = self._pending is not None
        on_installed = self.tab_widget.currentIndex() == 0
        selected = self._selected_entry()
        selected_check = (
            self._check_results.get(selected.file_path)
            if selected is not None
            else None
        )
        can_update_selected = (
            not busy
            and on_installed
            and selected is not None
            and (
                (
                    selected_check is not None
                    and selected_check.status == "update_available"
                )
                or self._has_matching_external_tool(selected)
            )
        )
        outdated_count = len(self._outdated_entries())

        self.refresh_btn.setEnabled(not busy)
        self.check_updates_btn.setEnabled(not busy and bool(self._entries))
        self.update_btn.setEnabled(can_update_selected)
        self.remove_btn.setEnabled(not busy and on_installed and selected is not None)
        self.add_appimage_btn.setEnabled(not busy and on_installed)
        self.update_all_btn.setEnabled(not busy and on_installed and outdated_count > 0)
        self.toggle_exec_btn.setEnabled(
            not busy and on_installed and selected is not None
        )
        self.desktop_btn.setEnabled(not busy and on_installed and selected is not None)
        self.inspect_btn.setEnabled(not busy and on_installed and selected is not None)
        self.open_folder_btn.setEnabled(on_installed and selected is not None)

        if selected is not None:
            self.desktop_btn.setText(
                tr("Remove Desktop Entry")
                if selected.desktop_entry_path
                else tr("Integrate Desktop")
            )
            self.toggle_exec_btn.setText(
                tr("Disable Executable")
                if selected.executable
                else tr("Make Executable")
            )
        else:
            self.desktop_btn.setText(tr("Integrate Desktop"))
            self.toggle_exec_btn.setText(tr("Toggle Executable"))

        self.cancel_btn.setVisible(busy and self._cancel is not None)
        self.cancel_btn.setEnabled(busy and not self._cancel_requested)

        self.add_dir_btn.setEnabled(not busy)
        self.remove_dir_btn.setEnabled(
            not busy
            and self._selected_scan_directory() is not None
            and len(self._scan_dirs) > 1
        )
        self.reset_dirs_btn.setEnabled(not busy)
        self.prerelease_checkbox.setEnabled(not busy)

        has_entered_token = bool(self.github_token_edit.text().strip())
        self.github_token_edit.setEnabled(not busy)
        self.github_token_reveal_btn.setEnabled(not busy)
        self.github_token_save_btn.setEnabled(not busy and has_entered_token)
        self.github_token_test_btn.setEnabled(not busy)
        self.github_token_clear_btn.setEnabled(
            not busy and (self._token_backend != "none" or has_entered_token)
        )

        was_hint_visible = self.hint_label.isVisible()
        if selected is not None and on_installed:
            if selected_check is not None and selected_check.detail:
                self.hint_label.setText(selected_check.detail)
                self.hint_label.setVisible(True)
            elif selected.update_spec is None:
                self.hint_label.setText(
                    tr(
                        "This AppImage has no embedded .upd_info locator; use Inspect Metadata… "
                        "to add a custom GitHub/update link, toggle executable, or integrate desktop."
                    )
                )
                self.hint_label.setVisible(True)
            else:
                self.hint_label.setVisible(False)
        else:
            self.hint_label.setVisible(False)
        if was_hint_visible and not self.hint_label.isVisible():
            self._row_fitter.release_cap()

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
        entries_by_path = {entry.file_path: entry for entry in self._entries}
        dpr = max(1.0, float(self.devicePixelRatioF()))
        for row in range(self.table.rowCount()):
            name_item = self.table.item(row, _NAME_COLUMN)
            if name_item is None or name_item.data(_ICON_KEY_ROLE) not in ready_keys:
                continue
            file_path = name_item.data(Qt.ItemDataRole.UserRole)
            entry = (
                entries_by_path.get(file_path) if isinstance(file_path, str) else None
            )
            if entry is None:
                continue
            req = build_appimage_icon_request(entry)
            row_icon = self.icon_provider.request_icon(
                req, size_px=ICON_SIZE_LIST_ROW, dpr=dpr, enqueue=False
            )
            if not row_icon.isNull():
                name_item.setIcon(row_icon)

    def _populate_table(self) -> None:
        previous = self._selected_entry()
        previous_path = previous.file_path if previous is not None else None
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
                self.table.setRowCount(len(self._entries))
                for row, entry in enumerate(self._entries):
                    check = self._check_results.get(entry.file_path)

                    name_item = QTableWidgetItem(entry.name)
                    name_item.setData(Qt.ItemDataRole.UserRole, entry.file_path)
                    name_item.setToolTip(entry.file_path)
                    req = build_appimage_icon_request(entry)
                    name_item.setData(_ICON_KEY_ROLE, req.cache_key)
                    row_icon = self.icon_provider.request_icon(
                        req,
                        size_px=ICON_SIZE_LIST_ROW,
                        dpr=max(1.0, float(self.devicePixelRatioF())),
                    )
                    if not row_icon.isNull():
                        name_item.setIcon(row_icon)

                    ver_text = entry.version
                    if check is not None and check.status == "update_available":
                        ver_text = f"{entry.version} → {check.available_version}"
                    ver_item = QTableWidgetItem(ver_text)

                    arch_item = QTableWidgetItem(entry.arch)
                    fmt_text = f"{entry.appimage_type} · {entry.payload_fs}"
                    if not entry.executable:
                        fmt_text += tr(" (not +x)")
                    fmt_item = QTableWidgetItem(fmt_text)

                    src_item = QTableWidgetItem(entry.manager_source)

                    if check is not None:
                        if check.status == "up_to_date":
                            upd_text = tr("Up to date")
                        elif check.status == "update_available":
                            upd_text = tr("Update ready ({ver})").format(
                                ver=check.available_version
                            )
                        elif check.status == "rate_limited":
                            upd_text = tr("Rate limited")
                        elif check.status == "error":
                            upd_text = tr("Check error")
                        else:
                            upd_text = tr("No update info")
                    elif entry.update_spec is not None:
                        upd_text = entry.update_spec.summary_label
                        if entry.prerelease_enabled is True:
                            upd_text += tr(" [pre-release]")
                    else:
                        upd_text = tr("None")
                    upd_item = QTableWidgetItem(upd_text)
                    if check is not None and check.detail:
                        upd_item.setToolTip(check.detail)
                    elif entry.raw_update_info:
                        upd_item.setToolTip(entry.raw_update_info)

                    desktop_item = QTableWidgetItem(
                        tr("Integrated") if entry.desktop_entry_path else tr("—")
                    )
                    if entry.desktop_entry_path:
                        desktop_item.setToolTip(entry.desktop_entry_path)

                    size_item = _SizeItem(
                        format_byte_size(entry.size_bytes), entry.size_bytes
                    )
                    size_item.setTextAlignment(
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
                    )

                    for col, item in enumerate(
                        (
                            name_item,
                            ver_item,
                            arch_item,
                            fmt_item,
                            src_item,
                            upd_item,
                            desktop_item,
                            size_item,
                        )
                    ):
                        self.table.setItem(row, col, item)
            finally:
                self.table.setSortingEnabled(was_sorting)
            if previous_path is not None:
                for row in range(self.table.rowCount()):
                    col0 = self.table.item(row, _NAME_COLUMN)
                    if (
                        col0 is not None
                        and col0.data(Qt.ItemDataRole.UserRole) == previous_path
                    ):
                        self.table.selectRow(row)
                        break
        self._fit_table_columns()

    def retranslate(self) -> None:
        self.setWindowTitle(tr("AppImage Applications"))
        self.title_label.setText(tr("AppImage Applications"))
        self.check_updates_btn.setText(tr("Check Updates"))
        self.update_btn.setText(tr("Update"))
        self.remove_btn.setText(tr("Remove…"))
        self.cancel_btn.setText(tr("Cancel"))
        self.refresh_btn.setText(tr("Refresh"))
        self.notice_label.setText(
            tr(
                "AppImages run strictly in user space and are separate from RPM packages "
                "and DNF5 transactions. Dendro scans your configured user folders, "
                "inspects embedded Type 2 update metadata, and verifies digests before "
                "replacing binaries."
            )
        )
        self.progress_bar.setAccessibleName(tr("AppImage operation progress"))
        self.add_appimage_btn.setText(tr("Add AppImage…"))
        self.update_all_btn.setText(tr("Update All"))
        self.inspect_btn.setText(tr("Inspect Metadata…"))
        self.open_folder_btn.setText(tr("Open Folder"))
        self.open_folder_btn.setToolTip(
            tr("Open the folder containing the selected AppImage")
        )
        self.prerelease_checkbox.setText(tr("Include pre-releases"))
        self.prerelease_checkbox.setToolTip(
            tr(
                "Include GitHub alpha, beta, and release-candidate builds when checking for updates"
            )
        )
        self.table.setAccessibleName(tr("Installed AppImages"))
        self.table.setHorizontalHeaderLabels(
            [
                tr("Name"),
                tr("Version"),
                tr("Arch"),
                tr("Format"),
                tr("Source"),
                tr("Update Info"),
                tr("Desktop"),
                tr("Size"),
            ]
        )
        self.tab_widget.setTabText(0, tr("Installed AppImages"))
        self.tab_widget.setTabText(1, tr("Scan Directories and Tools"))
        self.tab_widget.sync_tab_bar_geometry(relayout=True)
        self.dirs_heading.setText(tr("User-Space Scan Directories"))
        self.dirs_help.setText(
            tr(
                "Dendro scans these user-owned folders (to depth 2) for Type 1 and Type 2 "
                "AppImage binaries. System directories (/usr, /etc, /opt) are excluded."
            )
        )
        self.dirs_list.setAccessibleName(tr("Configured AppImage scan directories"))
        self.add_dir_btn.setText(tr("Add Folder…"))
        self.remove_dir_btn.setText(tr("Remove Folder"))
        self.reset_dirs_btn.setText(tr("Reset Defaults"))
        self.rate_limit_config_btn.setText(tr("Configure Token…"))
        self.rate_limit_dismiss_btn.setText(tr("Dismiss"))
        self.github_heading.setText(tr("GitHub Personal Access Token (Optional)"))
        self.github_help.setText(
            tr(
                "Raises the GitHub API rate limit for AppImage update checks from 60 to "
                "5,000 requests per hour. A fine-grained token with public read-only "
                "access (no additional permissions) is sufficient."
            )
        )
        self.github_token_edit.setAccessibleName(tr("GitHub Personal Access Token"))
        self.github_token_edit.setPlaceholderText(
            tr("ghp_… or github_pat_… (optional, raises limit 60 → 5,000/hr)")
        )
        self.github_token_reveal_btn.setText(
            tr("Hide") if self.github_token_reveal_btn.isChecked() else tr("Show")
        )
        self.github_token_reveal_btn.setToolTip(
            tr("Show or hide the entered GitHub Personal Access Token")
        )
        self.github_token_save_btn.setText(tr("Save Token"))
        self.github_token_save_btn.setToolTip(
            tr("Store the GitHub token securely in your desktop keyring")
        )
        self.github_token_test_btn.setText(tr("Test Token"))
        self.github_token_test_btn.setToolTip(
            tr(
                "Query GitHub /rate_limit to verify the token and check remaining requests"
            )
        )
        self.github_token_clear_btn.setText(tr("Clear"))
        self.github_token_clear_btn.setToolTip(
            tr("Remove the stored GitHub Personal Access Token")
        )
        self.tools_heading.setText(tr("External User-Space Companion Tools (Optional)"))
        self.close_btn.setText(tr("Close"))
        self._sync_directories_ui()
        self._refresh_token_status_label()
        self._update_rate_limit_views()
        if self._entries:
            self._populate_table()
        self._update_controls()

    def _fit_table_columns(self) -> None:
        fit_table_columns(
            self.table,
            expand_columns=(_UPDATE_COLUMN, _NAME_COLUMN, _VERSION_COLUMN),
            expand_weights=(45, 35, 20),
            row_fitter=self._row_fitter,
            min_expand_width=90,
        )

    def show_loading(self) -> None:
        self._pending = "refresh"
        self._cancel_requested = False
        self.status_label.setText(tr("Scanning user-space AppImage directories…"))
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)
        self._update_controls()

    def start_refresh(self) -> None:
        if self._closing or self._pending is not None:
            return
        self._request_serial += 1
        serial = self._request_serial
        self.show_loading()
        worker = AppImageInventoryWorker(self._scan_dirs)
        self._cancel = worker.cancel
        connect_scoped_signal(
            self,
            worker.signals.loaded,
            self._on_inventory_loaded,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            self._on_inventory_failed,
            serial,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self._thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._on_inventory_failed(serial, f"{type(error).__name__}: {error}")

    @pyqtSlot(int, object)
    def _on_inventory_loaded(self, serial: int, inventory: object) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        self.progress_bar.setVisible(False)
        self.progress_steps_label.setVisible(False)
        if not isinstance(inventory, AppImageInventory):
            self._update_controls()
            return

        self._entries = inventory.entries
        self._scan_dirs = inventory.scan_dirs
        self._tools = inventory.tools
        valid_paths = {entry.file_path for entry in self._entries}
        self._check_results = {
            k: v for k, v in self._check_results.items() if k in valid_paths
        }

        self._sync_directories_ui()
        self._populate_table()

        count = len(self._entries)
        count_text = tr_plural(
            "{count} AppImage found", "{count} AppImages found", count
        ).format(count=format_number(count))
        if self._last_result:
            self.status_label.setText(f"{self._last_result} — {count_text}")
        elif count == 0:
            self.status_label.setText(
                tr(
                    "No AppImages found in your configured user folders. Use Add AppImage… "
                    "or configure folders in Scan Directories and Tools."
                )
            )
        else:
            self.status_label.setText(count_text)
        self._update_controls()

    @pyqtSlot(int, str)
    def _on_inventory_failed(self, serial: int, detail: str) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        self.progress_bar.setVisible(False)
        self.progress_steps_label.setVisible(False)
        self.status_label.setText(detail)
        self._update_controls()

    @pyqtSlot()
    def _on_refresh_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        self._last_result = ""
        self.start_refresh()

    @pyqtSlot()
    def _on_check_updates_clicked(self) -> None:
        if self._closing or self._pending is not None or not self._entries:
            return
        self._request_serial += 1
        serial = self._request_serial
        self._pending = "check_updates"
        self._cancel_requested = False
        self.progress_bar.setRange(0, len(self._entries))
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.progress_steps_label.setVisible(True)
        self.progress_steps_label.setText(tr("Checking embedded update endpoints…"))
        self.status_label.setText(tr("Checking AppImages for upstream updates…"))

        worker = AppImageUpdateCheckWorker(
            self._entries,
            self._tools,
            include_prereleases=self.prerelease_checkbox.isChecked(),
        )
        self._cancel = worker.cancel
        connect_scoped_signal(
            self,
            worker.signals.progress,
            self._on_check_progress,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self, worker.signals.checked, self._on_single_checked, serial, worker=worker
        )
        connect_scoped_signal(
            self,
            worker.signals.rate_limited,
            self._on_worker_rate_limited,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.quota_updated,
            self._on_worker_quota_updated,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.finished,
            self._on_checks_finished,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            self._on_operation_failed,
            serial,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self._thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._on_operation_failed(serial, f"{type(error).__name__}: {error}")
            return
        self._update_controls()

    @pyqtSlot(int, int, int, str)
    def _on_check_progress(self, serial: int, done: int, total: int, name: str) -> None:
        if self._closing or serial != self._request_serial:
            return
        if total > 0:
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(max(0, min(total, int(done))))
        if name:
            self.progress_steps_label.setText(tr("Checking {name}…").format(name=name))

    @pyqtSlot(int, object)
    def _on_single_checked(self, serial: int, result: object) -> None:
        if (
            self._closing
            or serial != self._request_serial
            or not isinstance(result, AppImageUpdateCheckResult)
        ):
            return
        self._check_results[result.file_path] = result
        if result.status == "rate_limited" and result.rate_limit is not None:
            self._show_rate_limit_banner(result.rate_limit)
        elif result.auth_error:
            self._show_auth_error_banner(result.detail)
        self._populate_table()
        self._update_controls()

    @pyqtSlot(int, object)
    def _on_worker_rate_limited(self, serial: int, info: object) -> None:
        if (
            self._closing
            or serial != self._request_serial
            or not isinstance(info, GitHubRateLimitInfo)
        ):
            return
        self._show_rate_limit_banner(info)

    @pyqtSlot(int, object)
    def _on_worker_quota_updated(self, serial: int, info: object) -> None:
        if (
            self._closing
            or serial != self._request_serial
            or not isinstance(info, GitHubRateLimitInfo)
        ):
            return
        self._rate_limit_info = info
        if not info.rate_limited and not self._auth_error_detail:
            self._rate_limit_banner_dismissed = True
        self._update_rate_limit_views()

    @pyqtSlot(int, object)
    def _on_checks_finished(self, serial: int, _results: object) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        self.progress_bar.setVisible(False)
        self.progress_steps_label.setVisible(False)
        outdated = len(self._outdated_entries())
        rate_limited_count = sum(
            1 for res in self._check_results.values() if res.status == "rate_limited"
        )
        error_count = sum(
            1 for res in self._check_results.values() if res.status == "error"
        )
        if outdated > 0 and rate_limited_count > 0:
            self.status_label.setText(
                tr(
                    "{count} update(s) available; remaining GitHub checks were rate-limited."
                ).format(count=format_number(outdated))
            )
        elif outdated > 0:
            self.status_label.setText(
                tr_plural(
                    "{count} AppImage update available.",
                    "{count} AppImage updates available.",
                    outdated,
                ).format(count=format_number(outdated))
            )
        elif rate_limited_count > 0:
            self.status_label.setText(
                tr(
                    "GitHub API rate limit reached — add a Personal Access Token or wait for reset."
                )
            )
        elif error_count > 0:
            self.status_label.setText(
                tr(
                    "Finished checking AppImages with {count} error(s) — select a row for details."
                ).format(count=format_number(error_count))
            )
        else:
            self.status_label.setText(tr("All checked AppImages are up to date."))
        self._update_controls()

    @pyqtSlot()
    def _on_update_selected_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        selected = self._selected_entry()
        if selected is None:
            return
        check = self._check_results.get(selected.file_path)
        use_ext = (
            check is None or check.status != "update_available"
        ) and self._has_matching_external_tool(selected)
        self._start_apply_updates(((selected, check),), use_external_manager=use_ext)

    @pyqtSlot()
    def _on_update_all_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        targets = self._outdated_entries()
        if not targets:
            return
        self._start_apply_updates(targets, use_external_manager=False)

    def _start_apply_updates(
        self,
        targets: tuple[tuple[AppImageEntry, AppImageUpdateCheckResult | None], ...],
        *,
        use_external_manager: bool,
    ) -> None:
        if self._closing or self._pending is not None or not targets:
            return
        self._request_serial += 1
        serial = self._request_serial
        self._pending = "apply_update"
        self._cancel_requested = False
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)
        self.progress_steps_label.setVisible(True)
        self.progress_steps_label.setText(tr("Preparing verified AppImage update…"))
        self.status_label.setText(tr("Updating selected AppImage(s)…"))

        worker = AppImageApplyUpdateWorker(
            targets,
            self._tools,
            use_external_manager=use_external_manager,
            include_prereleases=self.prerelease_checkbox.isChecked(),
        )
        self._cancel = worker.cancel
        connect_scoped_signal(
            self,
            worker.signals.progress,
            self._on_apply_progress,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.succeeded,
            self._on_apply_succeeded,
            serial,
            worker=worker,
        )
        connect_scoped_signal(
            self,
            worker.signals.failed,
            self._on_operation_failed,
            serial,
            worker=worker,
        )
        try:
            start_scoped_worker(self, self._thread_pool, worker, raise_on_error=True)
        except Exception as error:
            self._on_operation_failed(serial, f"{type(error).__name__}: {error}")
            return
        self._update_controls()

    @pyqtSlot(int, int, int, str)
    def _on_apply_progress(
        self, serial: int, value: int, maximum: int, message: str
    ) -> None:
        if self._closing or serial != self._request_serial:
            return
        if maximum <= 0:
            self.progress_bar.setRange(0, 0)
        else:
            self.progress_bar.setRange(0, maximum)
            self.progress_bar.setValue(max(0, min(maximum, int(value))))
        if message:
            self.progress_steps_label.setText(message)

    @pyqtSlot(int, str)
    def _on_apply_succeeded(self, serial: int, summary: str) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        self.progress_steps_label.setVisible(False)
        self._last_result = summary
        self._check_results.clear()
        self._update_controls()
        self.start_refresh()

    @pyqtSlot(int, str)
    def _on_operation_failed(self, serial: int, detail: str) -> None:
        if self._closing or serial != self._request_serial:
            return
        self._pending = None
        self._cancel = None
        self._cancel_requested = False
        self.progress_bar.setVisible(False)
        self.progress_steps_label.setVisible(False)
        self.status_label.setText(detail)
        self._update_controls()

    @pyqtSlot()
    def _on_cancel_clicked(self) -> None:
        cancel_fn = self._cancel
        if cancel_fn is not None and not self._cancel_requested:
            self._cancel_requested = True
            # Invalidate the current request serial so any late-queued worker
            # signal is ignored after the user-initiated cancellation.
            self._request_serial += 1
            self._pending = None
            self._cancel = None
            try:
                cancel_fn()
            except Exception:
                _logger.debug("AppImage cancel callback raised", exc_info=True)
            self.progress_bar.setVisible(False)
            self.progress_bar.setRange(0, 1)
            self.progress_bar.setValue(0)
            self.progress_steps_label.setVisible(False)
            self.status_label.setText(tr("Cancelled AppImage operation."))
            self._update_controls()

    @pyqtSlot()
    def _on_add_appimage_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("Select AppImage File"),
            str(Path.home()),
            tr("AppImage Binaries (*.AppImage *.appimage);;All Files (*)"),
        )
        if (
            not file_path
            or not is_qobject_alive(self)
            or self._closing
            or self._pending is not None
        ):
            return
        target_dir = (
            self._scan_dirs[0] if self._scan_dirs else default_scan_directories()[0]
        )
        try:
            dest = install_local_appimage(file_path, target_dir)
        except AppImageError as error:
            QMessageBox.warning(self, tr("Invalid AppImage"), error.detail)
            return
        if not is_qobject_alive(self) or self._closing:
            return
        self._last_result = tr("Added {name} to {folder}.").format(
            name=dest.name, folder=target_dir
        )
        self.start_refresh()

    @pyqtSlot()
    def _on_toggle_exec_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        selected = self._selected_entry()
        if selected is None:
            return
        new_state = not selected.executable
        try:
            set_appimage_executable(selected.file_path, executable=new_state)
        except AppImageError as error:
            self.status_label.setText(error.detail)
            return
        self._last_result = (
            tr("Enabled executable permission on {name}.").format(name=selected.name)
            if new_state
            else tr("Disabled executable permission on {name}.").format(
                name=selected.name
            )
        )
        self.start_refresh()

    @pyqtSlot()
    def _on_desktop_toggle_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        selected = self._selected_entry()
        if selected is None:
            return
        try:
            if selected.desktop_entry_path:
                remove_desktop_entry(selected)
                self._last_result = tr("Removed desktop launcher for {name}.").format(
                    name=selected.name
                )
            else:
                integrate_desktop_entry(selected)
                self._last_result = tr(
                    "Created user desktop launcher for {name}."
                ).format(name=selected.name)
        except AppImageError as error:
            self.status_label.setText(error.detail)
            return
        self.start_refresh()

    @pyqtSlot()
    def _on_remove_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        selected = self._selected_entry()
        if selected is None:
            return
        confirm = _RemoveAppImageDialog(selected, self)
        try:
            if confirm.exec() != QDialog.DialogCode.Accepted:
                return
            choice = confirm.choice()
        finally:
            confirm.deleteLater()
        if (
            not is_qobject_alive(self)
            or self._closing
            or self._pending is not None
            or selected not in self._entries
        ):
            return
        try:
            remove_appimage(
                selected,
                remove_desktop=choice.remove_desktop_entry,
            )
        except AppImageError as error:
            QMessageBox.warning(self, tr("Remove AppImage Failed"), error.detail)
            return
        if not is_qobject_alive(self) or self._closing:
            return
        self._last_result = tr("Removed {name}.").format(name=selected.name)
        self.start_refresh()

    @pyqtSlot(bool)
    def _on_prerelease_toggled(self, checked: bool) -> None:
        if self._closing or self._pending is not None:
            with QSignalBlocker(self.prerelease_checkbox):
                self.prerelease_checkbox.setChecked(not checked)
            return
        save_include_prereleases(checked)
        self._check_results.clear()
        if self._entries:
            self._populate_table()
        self._update_controls()

    @pyqtSlot(QTableWidgetItem)
    def _on_table_item_double_clicked(self, _item: QTableWidgetItem | None) -> None:
        self._on_inspect_clicked()

    @pyqtSlot()
    def _on_inspect_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        selected = self._selected_entry()
        if selected is None:
            return
        detail_dialog = _AppImageMetadataDialog(selected, self._thread_pool, self)
        try:
            detail_dialog.exec()
            changed = detail_dialog.metadata_changed
        finally:
            detail_dialog.deleteLater()
        if not is_qobject_alive(self) or self._closing:
            return
        if changed:
            self._check_results.pop(selected.file_path, None)
            self.start_refresh()

    @pyqtSlot()
    def _on_open_selected_folder_clicked(self) -> None:
        if self._closing:
            return
        selected = self._selected_entry()
        if selected is None:
            return
        open_local_folder(self, Path(selected.file_path).parent)

    @pyqtSlot()
    def _on_add_dir_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        folder = QFileDialog.getExistingDirectory(
            self,
            tr("Select User AppImage Folder"),
            str(Path.home()),
        )
        if (
            not folder
            or not is_qobject_alive(self)
            or self._closing
            or self._pending is not None
        ):
            return
        try:
            updated = save_scan_directories([*self._scan_dirs, folder])
        except OSError as error:
            self.status_label.setText(str(error))
            return
        if updated == self._scan_dirs:
            return
        self._scan_dirs = updated
        self._sync_directories_ui()
        self._last_result = tr("Added scan directory {folder}.").format(folder=folder)
        self.start_refresh()

    @pyqtSlot()
    def _on_remove_dir_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        target = self._selected_scan_directory()
        if target is None or len(self._scan_dirs) <= 1:
            return
        remaining = [d for d in self._scan_dirs if d != target]
        try:
            self._scan_dirs = save_scan_directories(remaining)
        except OSError as error:
            self.status_label.setText(str(error))
            return
        self._sync_directories_ui()
        self._last_result = tr("Removed scan directory {folder}.").format(folder=target)
        self.start_refresh()

    @pyqtSlot()
    def _on_reset_dirs_clicked(self) -> None:
        if self._closing or self._pending is not None:
            return
        try:
            self._scan_dirs = save_scan_directories(default_scan_directories())
        except OSError as error:
            self.status_label.setText(str(error))
            return
        self._sync_directories_ui()
        self._last_result = tr("Reset scan directories to defaults.")
        self.start_refresh()

    @pyqtSlot()
    def _on_selection_changed(self) -> None:
        self._update_controls()

    @pyqtSlot(int)
    def _on_tab_changed(self, index: int) -> None:
        if index < 0 or self._closing:
            return
        self._update_controls()
        if index == 0 and self._entries:
            self._fit_table_columns()

    def _dropped_appimage_paths(
        self, event: QDragEnterEvent | QDragMoveEvent | QDropEvent
    ) -> list[str]:
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return []
        paths: list[str] = []
        seen: set[str] = set()
        for url in mime.urls():
            if not url.isLocalFile():
                continue
            local = url.toLocalFile()
            if not local or local in seen:
                continue
            if local.lower().endswith(".appimage") and not Path(local).is_dir():
                seen.add(local)
                paths.append(local)
        return paths

    def _install_dropped_appimages(self, paths: list[str]) -> None:
        if self._closing or self._pending is not None:
            return
        target_dir = (
            self._scan_dirs[0] if self._scan_dirs else default_scan_directories()[0]
        )
        added: list[str] = []
        errors: list[str] = []
        for file_path in paths:
            try:
                dest = install_local_appimage(file_path, target_dir)
            except AppImageError as error:
                errors.append(f"{Path(file_path).name}: {error.detail}")
                continue
            added.append(dest.name)

        if errors:
            QMessageBox.warning(self, tr("Invalid AppImage"), "\n".join(errors))
            if not is_qobject_alive(self) or self._closing or self._pending is not None:
                return
        if added:
            if len(added) == 1:
                self._last_result = tr("Added {name} to {folder}.").format(
                    name=added[0], folder=target_dir
                )
            else:
                self._last_result = tr("Added {count} AppImages to {folder}.").format(
                    count=format_number(len(added)), folder=target_dir
                )
            self.start_refresh()
        elif not errors:
            self.status_label.setText(tr("No AppImage files were added."))

    def dragEnterEvent(self, a0: QDragEnterEvent | None) -> None:
        if a0 is None:
            return
        if (
            not self._closing
            and self._pending is None
            and self._dropped_appimage_paths(a0)
        ):
            a0.acceptProposedAction()
            return
        a0.ignore()

    def dragMoveEvent(self, a0: QDragMoveEvent | None) -> None:
        if a0 is None:
            return
        if (
            not self._closing
            and self._pending is None
            and self._dropped_appimage_paths(a0)
        ):
            a0.acceptProposedAction()
            return
        a0.ignore()

    def dropEvent(self, a0: QDropEvent | None) -> None:
        if a0 is None:
            return
        paths = self._dropped_appimage_paths(a0)
        if not paths or self._closing or self._pending is not None:
            a0.ignore()
            return
        a0.acceptProposedAction()
        self._install_dropped_appimages(paths)

    def showEvent(self, a0: QShowEvent | None) -> None:
        if a0 is None:
            return
        super().showEvent(a0)
        if self._entries:
            self._fit_table_columns()

    def resizeEvent(self, a0: QResizeEvent | None) -> None:
        if a0 is None:
            return
        super().resizeEvent(a0)
        if hasattr(self, "tab_widget") and self.tab_widget.currentIndex() == 0:
            self._fit_table_columns()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange) and hasattr(
            self, "tab_widget"
        ):
            self.tab_widget.sync_tab_bar_geometry(relayout=True)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            if hasattr(self, "table") and self._entries:
                self._fit_table_columns()

    def _shutdown_workers(self) -> None:
        self._closing = True
        self._request_serial += 1
        if self._quota_timer.isActive():
            self._quota_timer.stop()
        cancel_fn = self._cancel
        self._cancel = None
        if cancel_fn is not None:
            try:
                cancel_fn()
            except Exception:
                _logger.debug("AppImage shutdown cancel callback raised", exc_info=True)
        self._worker_scope.shutdown(wait=True, timeout_ms=2000)
        if getattr(self, "_owns_icon_provider", False):
            provider = getattr(self, "icon_provider", None)
            if provider is not None and is_qobject_alive(provider):
                provider.shutdown(wait=True, timeout_ms=2000)

    def done(self, r: int) -> None:
        self._shutdown_workers()
        super().done(r)

    def closeEvent(self, a0: QCloseEvent | None) -> None:
        self._shutdown_workers()
        if a0 is None:
            return
        a0.accept()


def start_appimage_refresh(
    dialog: AppImageManagerDialog,
    _thread_pool: QThreadPool | None = None,
) -> None:
    """Trigger an asynchronous AppImage inventory scan for ``dialog``."""
    if getattr(dialog, "_closing", False):
        return
    dialog.start_refresh()


__all__ = (
    "APPIMAGE_COLUMNS",
    "AppImageManagerDialog",
    "RemoveAppImageChoice",
    "start_appimage_refresh",
)
