# dendro/ui/manifest_export_dialog.py
"""Reproducible System Manifest preview & export dialog (JSON, TOML, Kickstart)."""

from __future__ import annotations

from collections.abc import Sequence

from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from PyQt6.sip import isdeleted as _sip_isdeleted

from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.i18n import format_number, tr
from dendro.core.package_types import PackageInfo
from dendro.core.rpmostree_status import RpmOstreeHostStatus
from dendro.core.system_manifest import (
    ManifestExportOptions,
    SystemManifest,
    SystemManifestWorker,
    collect_system_manifest,
    default_manifest_filename,
    render_manifest,
)
from dendro.core.worker_lifecycle import (
    WorkerScope,
    connect_scoped_signal,
    start_scoped_worker,
)
from dendro.ui.design_tokens import CARD_MARGINS, DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.window_placement import fit_size_to_available_geometry


class SystemManifestDialog(QDialog):
    """Preview and export a reproducible system snapshot for backup or reinstall."""

    def __init__(
        self,
        *,
        packages: Sequence[PackageInfo] = (),
        rpmostree_status: RpmOstreeHostStatus | None = None,
        host_environment: HostEnvironment | None = None,
        initial_manifest: SystemManifest | None = None,
        thread_pool: QThreadPool | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._packages = tuple(packages)
        self._rpmostree_status = rpmostree_status
        self._host_environment = host_environment or detect_host_environment()
        self._owns_thread_pool = thread_pool is None
        self._thread_pool = thread_pool or QThreadPool()
        self._worker_scope = WorkerScope(
            self,
            thread_pool=self._thread_pool if self._owns_thread_pool else None,
        )
        self._manifest: SystemManifest = (
            initial_manifest
            if initial_manifest is not None
            else collect_system_manifest(
                packages=self._packages,
                rpmostree_status=self._rpmostree_status,
                repositories=(),
                environment=self._host_environment,
                flatpak_remotes_loader=lambda _scopes: (),
                flatpak_inventory_loader=lambda: None,
            )
        )
        self._loading_live_sources = initial_manifest is None
        self._active_worker: SystemManifestWorker | None = None

        self.setObjectName("SystemManifestDialog")
        self.setWindowTitle(tr("Export Reproducible System Manifest"))
        fit_size_to_available_geometry(self, 780, 620)
        self.setMinimumSize(540, 420)

        self._init_ui()
        apply_labelled_fonts(self)
        self._refresh_preview()

        if self._loading_live_sources:
            self._start_background_collection()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        self.title_label = QLabel(tr("Reproducible System Manifest Export"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            tr(
                "Generate a clean snapshot of explicitly installed RPMs, active "
                "third-party & COPR repositories, Fedora Atomic layered packages, "
                "and installed Flatpak apps + remotes for backup, clean installs, "
                "or bug reports."
            )
        )
        self.subtitle_label.setObjectName("SubtleHelpLabel")
        self.subtitle_label.setWordWrap(True)
        layout.addWidget(self.subtitle_label)

        controls_card = QFrame()
        controls_card.setObjectName("StatsFrame")
        controls_layout = QVBoxLayout(controls_card)
        controls_layout.setContentsMargins(*CARD_MARGINS)
        controls_layout.setSpacing(SPACE_SM)

        format_row = QHBoxLayout()
        format_row.setContentsMargins(0, 0, 0, 0)
        format_row.setSpacing(10)

        self.format_label = QLabel(tr("Export format:"))
        self.format_label.setObjectName("SectionHeadingLabel")
        format_row.addWidget(self.format_label)

        self.format_selector = QComboBox()
        self.format_selector.setObjectName("ManifestFormatSelector")
        self.format_selector.setAccessibleName(tr("Export format"))
        self.format_selector.addItem(tr("JSON (.json)"), "json")
        self.format_selector.addItem(tr("TOML (.toml)"), "toml")
        self.format_selector.addItem(tr("Fedora Kickstart (.ks)"), "kickstart")
        self.format_selector.currentIndexChanged.connect(self._refresh_preview)
        format_row.addWidget(self.format_selector, stretch=1)
        controls_layout.addLayout(format_row)

        options_row = QHBoxLayout()
        options_row.setContentsMargins(0, 0, 0, 0)
        options_row.setSpacing(14)

        self.chk_user_rpms = QCheckBox(tr("User-installed RPMs"))
        self.chk_user_rpms.setChecked(True)
        self.chk_user_rpms.toggled.connect(self._refresh_preview)
        options_row.addWidget(self.chk_user_rpms)

        self.chk_third_party_repos = QCheckBox(tr("Third-party & COPR repos"))
        self.chk_third_party_repos.setChecked(True)
        self.chk_third_party_repos.toggled.connect(self._refresh_preview)
        options_row.addWidget(self.chk_third_party_repos)

        self.chk_flatpaks = QCheckBox(tr("Flatpak apps & remotes"))
        self.chk_flatpaks.setChecked(self._host_environment.supports_flatpak_management)
        self.chk_flatpaks.toggled.connect(self._refresh_preview)
        options_row.addWidget(self.chk_flatpaks)

        has_atomic = bool(
            self._host_environment.is_atomic_ostree
            or self._rpmostree_status is not None
        )
        self.chk_rpm_ostree = QCheckBox(tr("Atomic layered RPMs"))
        self.chk_rpm_ostree.setChecked(has_atomic)
        self.chk_rpm_ostree.setVisible(has_atomic)
        self.chk_rpm_ostree.toggled.connect(self._refresh_preview)
        options_row.addWidget(self.chk_rpm_ostree)
        options_row.addStretch(1)

        controls_layout.addLayout(options_row)
        layout.addWidget(controls_card)

        self.summary_label = QLabel()
        self.summary_label.setObjectName("SubtleHelpLabel")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.preview_edit = QTextEdit()
        self.preview_edit.setObjectName("TransactionPlanText")
        self.preview_edit.setAccessibleName(tr("System manifest preview"))
        self.preview_edit.setReadOnly(True)
        self.preview_edit.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.preview_edit.setFont(scaled_fixed_font())
        layout.addWidget(self.preview_edit, stretch=1)

        self.feedback_label = QLabel()
        self.feedback_label.setObjectName("SubtleHelpLabel")
        self.feedback_label.setWordWrap(True)
        self.feedback_label.setVisible(False)
        layout.addWidget(self.feedback_label)

        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE_SM)
        self.copy_btn = QPushButton(tr("Copy to Clipboard"))
        self.copy_btn.setIcon(theme_icon("edit-copy"))
        self.copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_btn.clicked.connect(self._copy_to_clipboard)

        self.save_btn = QPushButton(tr("Save Manifest…"))
        self.save_btn.setObjectName("ApplyButton")
        self.save_btn.setIcon(theme_icon("document-save-as", "document-save"))
        self.save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_btn.clicked.connect(self._save_to_file)

        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)

        buttons.addWidget(self.copy_btn)
        buttons.addWidget(self.save_btn)
        buttons.addStretch(1)
        buttons.addWidget(self.close_btn)
        layout.addLayout(buttons)

    def current_format(self) -> str:
        return str(self.format_selector.currentData() or "json")

    def current_options(self) -> ManifestExportOptions:
        return ManifestExportOptions(
            include_user_rpms=self.chk_user_rpms.isChecked(),
            include_third_party_repos=self.chk_third_party_repos.isChecked(),
            include_rpm_ostree=self.chk_rpm_ostree.isChecked(),
            include_flatpaks=self.chk_flatpaks.isChecked(),
        )

    def _start_background_collection(self) -> None:
        worker = SystemManifestWorker(
            packages=self._packages,
            rpmostree_status=self._rpmostree_status,
            environment=self._host_environment,
        )
        self._active_worker = worker
        connect_scoped_signal(
            self._worker_scope, worker.signals.loaded, self._on_manifest_loaded
        )
        connect_scoped_signal(
            self._worker_scope, worker.signals.failed, self._on_manifest_failed
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._loading_live_sources = False
            self._active_worker = None
            self.feedback_label.setText(
                tr("Could not query host repositories or Flatpaks: {detail}").format(
                    detail=f"{type(error).__name__}: {error}"
                )
            )
            self.feedback_label.setVisible(True)
            self._refresh_preview()

    def _shutdown_workers(self) -> None:
        worker = self._active_worker
        self._active_worker = None
        if worker is not None:
            worker.cancel()
        scope = getattr(self, "_worker_scope", None)
        if scope is not None:
            scope.shutdown(wait=self._owns_thread_pool, timeout_ms=2000)

    def done(self, r: int) -> None:
        self._shutdown_workers()
        super().done(r)

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self._shutdown_workers()
        super().closeEvent(event)

    def _on_manifest_loaded(self, manifest: object) -> None:
        if _sip_isdeleted(self) or not isinstance(manifest, SystemManifest):
            return
        self._active_worker = None
        self._loading_live_sources = False
        self._manifest = manifest
        has_atomic = manifest.rpm_ostree is not None
        if has_atomic:
            self.chk_rpm_ostree.setVisible(True)
            self.chk_rpm_ostree.setChecked(True)
        self._refresh_preview()

    def _on_manifest_failed(self, detail: str) -> None:
        if _sip_isdeleted(self):
            return
        self._active_worker = None
        self._loading_live_sources = False
        self.feedback_label.setText(
            tr("Background manifest query failed: {detail}").format(detail=detail)
        )
        self.feedback_label.setVisible(True)
        self._refresh_preview()

    def _refresh_preview(self) -> None:
        opts = self.current_options()
        rendered = render_manifest(self._manifest, self.current_format(), opts)
        self.preview_edit.setPlainText(rendered)

        rpm_count = (
            len(self._manifest.user_installed_packages) if opts.include_user_rpms else 0
        )
        repo_count = (
            len(self._manifest.third_party_repos)
            if opts.include_third_party_repos
            else 0
        )
        flatpak_count = len(self._manifest.flatpak_apps) if opts.include_flatpaks else 0
        remote_count = (
            len(self._manifest.flatpak_remotes) if opts.include_flatpaks else 0
        )
        summary = tr(
            "{rpms} user RPMs · {repos} third-party/COPR repos · {apps} Flatpaks ({remotes} remotes)"
        ).format(
            rpms=format_number(rpm_count),
            repos=format_number(repo_count),
            apps=format_number(flatpak_count),
            remotes=format_number(remote_count),
        )
        if self._manifest.rpm_ostree is not None and opts.include_rpm_ostree:
            summary += " · " + tr("{layers} Atomic layered packages").format(
                layers=format_number(len(self._manifest.rpm_ostree.layered_packages))
            )
        if self._loading_live_sources:
            summary += " — " + tr("Loading repositories & Flatpaks…")
        self.summary_label.setText(summary)

    def _copy_to_clipboard(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self.preview_edit.toPlainText())
        self.feedback_label.setText(tr("Manifest copied to clipboard."))
        self.feedback_label.setVisible(True)

    def _save_to_file(self) -> None:
        fmt = self.current_format()
        if fmt == "toml":
            file_filter = tr("TOML Manifest (*.toml);;All Files (*)")
        elif fmt in {"kickstart", "ks"}:
            file_filter = tr("Kickstart File (*.ks);;All Files (*)")
        else:
            file_filter = tr("JSON Manifest (*.json);;All Files (*)")
        suggested_name = default_manifest_filename(fmt)
        path, _selected_filter = QFileDialog.getSaveFileName(
            self,
            tr("Save System Manifest"),
            suggested_name,
            file_filter,
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(self.preview_edit.toPlainText())
        except OSError as error:
            QMessageBox.critical(
                self,
                tr("Unable to Save Manifest"),
                tr("Could not write '{path}': {detail}").format(
                    path=path, detail=error.strerror or str(error)
                ),
            )
            return
        self.feedback_label.setText(tr("Saved manifest to {path}.").format(path=path))
        self.feedback_label.setVisible(True)
