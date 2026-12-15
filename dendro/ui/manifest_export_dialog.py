# dendro/ui/manifest_export_dialog.py
"""System manifest export/import-compare dialog (JSON, TOML, Kickstart export)."""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence

from PyQt6.QtCore import QObject, Qt, QThreadPool, pyqtSignal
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

from dendro.core.dnf5daemon import Dnf5DaemonClient
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.i18n import format_number, tr
from dendro.core.manifest_import import (
    ManifestComparison,
    ManifestImportError,
    compare_manifest_to_system,
    enrich_manifest_comparison_with_availability,
    load_manifest_file,
)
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
    ShutdownSafeRunnable,
    WorkerScope,
    connect_scoped_signal,
    start_scoped_worker,
)
from dendro.ui.design_tokens import CARD_MARGINS, DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.window_placement import fit_size_to_available_geometry


class ManifestCompareSignals(QObject):
    loaded = pyqtSignal(object)
    failed = pyqtSignal(str)


class ManifestCompareWorker(ShutdownSafeRunnable):
    """Load/compare an imported manifest without blocking the UI."""

    def __init__(
        self,
        *,
        manifest_path: str,
        installed_packages: Sequence[PackageInfo],
        current_repositories: Sequence[object] = (),
        current_flatpak_app_ids: Sequence[str] = (),
        current_flatpak_remote_names: Sequence[str] = (),
        dnf_client_factory: Callable[[], Dnf5DaemonClient] | None = None,
        check_availability: bool = False,
    ) -> None:
        super().__init__()
        self.signals = ManifestCompareSignals()
        self._manifest_path = manifest_path
        self._installed_packages = tuple(installed_packages)
        self._current_repositories = tuple(current_repositories)
        self._current_flatpak_app_ids = tuple(current_flatpak_app_ids)
        self._current_flatpak_remote_names = tuple(current_flatpak_remote_names)
        self._dnf_client_factory = dnf_client_factory or Dnf5DaemonClient
        self._check_availability = check_availability
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    def run(self) -> None:  # type: ignore[override]
        if self._is_cancelled.is_set():
            return
        try:
            manifest = load_manifest_file(self._manifest_path)
            comparison = compare_manifest_to_system(
                manifest,
                installed_packages=self._installed_packages,
                current_repositories=self._current_repositories,
                current_flatpak_app_ids=self._current_flatpak_app_ids,
                current_flatpak_remote_names=self._current_flatpak_remote_names,
            )
            if self._check_availability and comparison.missing_package_names:
                comparison = enrich_manifest_comparison_with_availability(
                    comparison,
                    client_factory=self._dnf_client_factory,
                    cancel_event=self._is_cancelled,
                )
        except ManifestImportError as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(str(exc))
            return
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(comparison)


class SystemManifestDialog(QDialog):
    """Preview/export a system manifest and import/compare manifests (preview-only)."""

    install_plan_requested = pyqtSignal(list)

    def __init__(
        self,
        *,
        packages: Sequence[PackageInfo] = (),
        rpmostree_status: RpmOstreeHostStatus | None = None,
        host_environment: HostEnvironment | None = None,
        initial_manifest: SystemManifest | None = None,
        thread_pool: QThreadPool | None = None,
        dnf_client_factory: Callable[[], Dnf5DaemonClient] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._packages = tuple(packages)
        self._rpmostree_status = rpmostree_status
        self._host_environment = host_environment or detect_host_environment()
        self._dnf_client_factory = dnf_client_factory or Dnf5DaemonClient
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
        self._active_compare_worker: ManifestCompareWorker | None = None
        self._comparison: ManifestComparison | None = None
        self._showing_comparison = False

        self.setObjectName("SystemManifestDialog")
        self.setWindowTitle(tr("System Manifest"))
        fit_size_to_available_geometry(self, 860, 680)
        self.setMinimumSize(560, 440)

        self._init_ui()
        apply_labelled_fonts(self)
        self._refresh_preview()

        if self._loading_live_sources:
            self.import_btn.setEnabled(False)
            self.import_btn.setToolTip(
                tr("Wait for current system state to finish loading before comparing.")
            )
            self._start_background_collection()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        self.title_label = QLabel(tr("System Manifest"))
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            tr(
                "Export a reproducible system snapshot, or import a Dendro JSON/TOML "
                "manifest to compare it with this system and build a reviewable install plan."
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
        self.format_selector.currentIndexChanged.connect(
            self._on_export_controls_changed
        )
        format_row.addWidget(self.format_selector, stretch=1)
        controls_layout.addLayout(format_row)

        options_row = QHBoxLayout()
        options_row.setContentsMargins(0, 0, 0, 0)
        options_row.setSpacing(14)

        self.chk_user_rpms = QCheckBox(tr("User-installed RPMs"))
        self.chk_user_rpms.setChecked(True)
        self.chk_user_rpms.toggled.connect(self._on_export_controls_changed)
        options_row.addWidget(self.chk_user_rpms)

        self.chk_third_party_repos = QCheckBox(tr("Third-party & COPR repos"))
        self.chk_third_party_repos.setChecked(True)
        self.chk_third_party_repos.toggled.connect(self._on_export_controls_changed)
        options_row.addWidget(self.chk_third_party_repos)

        self.chk_flatpaks = QCheckBox(tr("Flatpak apps & remotes"))
        self.chk_flatpaks.setChecked(self._host_environment.supports_flatpak_management)
        self.chk_flatpaks.toggled.connect(self._on_export_controls_changed)
        options_row.addWidget(self.chk_flatpaks)

        has_atomic = bool(
            self._host_environment.is_atomic_ostree
            or self._rpmostree_status is not None
        )
        self.chk_rpm_ostree = QCheckBox(tr("Atomic layered RPMs"))
        self.chk_rpm_ostree.setChecked(has_atomic)
        self.chk_rpm_ostree.setVisible(has_atomic)
        self.chk_rpm_ostree.toggled.connect(self._on_export_controls_changed)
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
        self.import_btn = QPushButton(tr("Import & Compare…"))
        self.import_btn.setIcon(theme_icon("document-open", "folder-open"))
        self.import_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.import_btn.clicked.connect(self._import_manifest)

        self.copy_btn = QPushButton(tr("Copy to Clipboard"))
        self.copy_btn.setIcon(theme_icon("edit-copy"))
        self.copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_btn.clicked.connect(self._copy_to_clipboard)

        self.save_btn = QPushButton(tr("Save Manifest…"))
        self.save_btn.setObjectName("ApplyButton")
        self.save_btn.setIcon(theme_icon("document-save-as", "document-save"))
        self.save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_btn.clicked.connect(self._save_to_file)

        self.build_plan_btn = QPushButton(tr("Build Install Plan…"))
        self.build_plan_btn.setIcon(theme_icon("system-software-install", "list-add"))
        self.build_plan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.build_plan_btn.clicked.connect(self._request_install_plan)
        self.build_plan_btn.setVisible(False)
        self.build_plan_btn.setEnabled(False)

        self.export_view_btn = QPushButton(tr("Show Export Preview"))
        self.export_view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_view_btn.clicked.connect(self._show_export_preview)
        self.export_view_btn.setVisible(False)

        self.close_btn = QPushButton(tr("Close"))
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.accept)

        buttons.addWidget(self.import_btn)
        buttons.addWidget(self.copy_btn)
        buttons.addWidget(self.save_btn)
        buttons.addWidget(self.build_plan_btn)
        buttons.addWidget(self.export_view_btn)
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

    def _on_export_controls_changed(self) -> None:
        if self._showing_comparison:
            self._showing_comparison = False
            self.export_view_btn.setVisible(self._comparison is not None)
        self._refresh_preview()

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
        compare_worker = self._active_compare_worker
        self._active_compare_worker = None
        if compare_worker is not None:
            compare_worker.cancel()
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
        self.import_btn.setEnabled(True)
        self.import_btn.setToolTip("")
        self._refresh_preview()

    def _on_manifest_failed(self, detail: str) -> None:
        if _sip_isdeleted(self):
            return
        self._active_worker = None
        self._loading_live_sources = False
        self.import_btn.setEnabled(True)
        self.import_btn.setToolTip("")
        self.feedback_label.setText(
            tr("Background manifest query failed: {detail}").format(detail=detail)
        )
        self.feedback_label.setVisible(True)
        self._refresh_preview()

    def _show_export_preview(self) -> None:
        self._showing_comparison = False
        self.export_view_btn.setVisible(self._comparison is not None)
        self._refresh_preview()

    def _import_manifest(self) -> None:
        path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            tr("Import System Manifest"),
            "",
            tr(
                "Dendro Manifest (*.json *.toml);;JSON Manifest (*.json);;TOML Manifest (*.toml);;All Files (*)"
            ),
        )
        if not path:
            return
        self.feedback_label.setText(tr("Comparing manifest with this system…"))
        self.feedback_label.setVisible(True)
        self.import_btn.setEnabled(False)
        self.build_plan_btn.setEnabled(False)
        self.build_plan_btn.setVisible(False)

        current_manifest = self._manifest
        worker = ManifestCompareWorker(
            manifest_path=path,
            installed_packages=self._packages,
            current_repositories=current_manifest.third_party_repos,
            current_flatpak_app_ids=[
                app.application_id for app in current_manifest.flatpak_apps
            ],
            current_flatpak_remote_names=[
                remote.name for remote in current_manifest.flatpak_remotes
            ],
            dnf_client_factory=self._dnf_client_factory,
            check_availability=bool(
                self._host_environment.supports_dnf5_daemon_queries
            ),
        )
        self._active_compare_worker = worker
        connect_scoped_signal(
            self._worker_scope, worker.signals.loaded, self._on_comparison_loaded
        )
        connect_scoped_signal(
            self._worker_scope, worker.signals.failed, self._on_comparison_failed
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception as error:
            self._active_compare_worker = None
            self.import_btn.setEnabled(True)
            self.feedback_label.setText(
                tr("Could not start manifest comparison: {detail}").format(
                    detail=f"{type(error).__name__}: {error}"
                )
            )
            self.feedback_label.setVisible(True)

    def _on_comparison_loaded(self, comparison: object) -> None:
        if _sip_isdeleted(self) or not isinstance(comparison, ManifestComparison):
            return
        self._active_compare_worker = None
        self.import_btn.setEnabled(True)
        self._comparison = comparison
        self._showing_comparison = True
        self.export_view_btn.setVisible(True)
        self._refresh_preview()
        if comparison.availability_error:
            self.feedback_label.setText(
                tr(
                    "Manifest compared. Package availability could not be fully checked: {detail}"
                ).format(detail=comparison.availability_error)
            )
            self.feedback_label.setVisible(True)
        else:
            self.feedback_label.setText(
                tr(
                    "Manifest compared. Review differences below before taking any action."
                )
            )
            self.feedback_label.setVisible(True)

    def _on_comparison_failed(self, detail: str) -> None:
        if _sip_isdeleted(self):
            return
        self._active_compare_worker = None
        self.import_btn.setEnabled(True)
        self.feedback_label.setText(
            tr("Could not import manifest: {detail}").format(detail=detail)
        )
        self.feedback_label.setVisible(True)

    def _request_install_plan(self) -> None:
        comparison = self._comparison
        if comparison is None:
            return
        if comparison.availability_checked:
            specs = list(comparison.available_missing_package_names)
        else:
            specs = list(comparison.missing_package_install_specs) or list(
                comparison.missing_package_names
            )
        specs = [str(spec).strip() for spec in specs if str(spec).strip()]
        if not specs:
            return
        if not self._host_environment.supports_dnf5_daemon_mutations:
            QMessageBox.information(
                self,
                tr("DNF5 Unavailable"),
                tr(
                    "Building a DNF5 install plan is unavailable in this host environment."
                ),
            )
            return
        reply = QMessageBox.question(
            self,
            tr("Build Install Plan"),
            tr(
                "Build a reviewable DNF5 install plan for {count} missing package(s) from this manifest?\n\n"
                "No changes will be applied until you review and explicitly confirm the transaction."
            ).format(count=format_number(len(specs))),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.install_plan_requested.emit(specs)
        self.accept()

    def _render_comparison(self, comparison: ManifestComparison) -> str:
        manifest = comparison.manifest
        lines: list[str] = []
        lines.append(tr("Manifest comparison (preview only)"))
        lines.append("=" * 40)
        lines.append(
            tr("Source: {os} ({arch}, {env})").format(
                os=manifest.host_os or tr("Unknown"),
                arch=manifest.architecture or tr("unknown"),
                env=manifest.environment_kind or tr("unknown"),
            )
        )
        if manifest.generated_at:
            lines.append(tr("Generated: {value}").format(value=manifest.generated_at))
        lines.append("")

        lines.append(tr("RPM packages"))
        lines.append("-" * 20)
        lines.append(
            tr("Already installed: {count}").format(
                count=format_number(len(comparison.installed_package_names))
            )
        )
        lines.append(
            tr("Missing from this system: {count}").format(
                count=format_number(len(comparison.missing_package_names))
            )
        )
        if comparison.availability_checked:
            lines.append(
                tr("Available in enabled repos: {count}").format(
                    count=format_number(len(comparison.available_missing_package_names))
                )
            )
            lines.append(
                tr("Unavailable in enabled repos: {count}").format(
                    count=format_number(len(comparison.unavailable_package_names))
                )
            )
        elif comparison.availability_error:
            lines.append(
                tr("Availability check failed: {detail}").format(
                    detail=comparison.availability_error
                )
            )
        else:
            lines.append(tr("Availability: not checked"))

        if comparison.missing_package_names:
            lines.append("")
            lines.append(tr("Missing packages:"))
            for name in comparison.missing_package_names:
                suffix = ""
                if comparison.availability_checked:
                    if name in comparison.available_missing_package_names:
                        suffix = " " + tr("[available]")
                    elif name in comparison.unavailable_package_names:
                        suffix = " " + tr("[unavailable]")
                lines.append(f"  - {name}{suffix}")
        lines.append("")

        lines.append(tr("Third-party / COPR repositories"))
        lines.append("-" * 20)
        lines.append(
            tr("Already configured: {count}").format(
                count=format_number(len(comparison.present_repo_ids))
            )
        )
        lines.append(
            tr("Missing on this system: {count}").format(
                count=format_number(len(comparison.missing_repos))
            )
        )
        for repo in comparison.missing_repos:
            label = repo.id
            if repo.copr_slug:
                label = f"{label} (COPR: {repo.copr_slug})"
            lines.append(f"  - {label}")
        lines.append("")

        lines.append(tr("Flatpak apps"))
        lines.append("-" * 20)
        lines.append(
            tr("Already installed: {count}").format(
                count=format_number(len(comparison.present_flatpak_apps))
            )
        )
        lines.append(
            tr("Missing on this system: {count}").format(
                count=format_number(len(comparison.missing_flatpak_apps))
            )
        )
        for app in comparison.missing_flatpak_apps:
            ref = app.application_id
            if app.branch:
                ref = f"{ref} ({app.branch})"
            lines.append(f"  - {ref}")
        lines.append("")

        lines.append(tr("Flatpak remotes"))
        lines.append("-" * 20)
        lines.append(
            tr("Already configured: {count}").format(
                count=format_number(len(comparison.present_flatpak_remotes))
            )
        )
        lines.append(
            tr("Missing on this system: {count}").format(
                count=format_number(len(comparison.missing_flatpak_remotes))
            )
        )
        lines.extend(
            f"  - {remote.name}" for remote in comparison.missing_flatpak_remotes
        )
        if comparison.notes:
            lines.append("")
            lines.append(tr("Notes"))
            lines.append("-" * 20)
            lines.extend(f"- {note}" for note in comparison.notes)
        lines.append("")
        lines.append(
            tr(
                "No changes were made. Building an install plan is optional and reviewable."
            )
        )
        return "\n".join(lines) + "\n"

    def _refresh_preview(self) -> None:
        if self._showing_comparison and self._comparison is not None:
            rendered = self._render_comparison(self._comparison)
            self.preview_edit.setPlainText(rendered)
            comparison = self._comparison
            summary = tr(
                "Manifest comparison: {missing} missing RPMs · {repos} missing repos · {apps} missing Flatpaks"
            ).format(
                missing=format_number(len(comparison.missing_package_names)),
                repos=format_number(len(comparison.missing_repos)),
                apps=format_number(len(comparison.missing_flatpak_apps)),
            )
            if comparison.availability_checked:
                summary += " · " + tr(
                    "{available} available / {unavailable} unavailable"
                ).format(
                    available=format_number(
                        len(comparison.available_missing_package_names)
                    ),
                    unavailable=format_number(
                        len(comparison.unavailable_package_names)
                    ),
                )
            self.summary_label.setText(summary)

            # Prefer available-only plan when availability was checked.
            has_plan_specs = bool(comparison.available_missing_package_names) or (
                bool(comparison.missing_package_names)
                and not comparison.availability_checked
            )
            can_build = bool(
                has_plan_specs
                and self._host_environment.supports_dnf5_daemon_mutations
                and not self._host_environment.is_atomic_ostree
            )
            self.build_plan_btn.setVisible(can_build)
            self.build_plan_btn.setEnabled(can_build)
            return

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
        self.export_view_btn.setVisible(self._comparison is not None)
        self.build_plan_btn.setVisible(False)
        self.build_plan_btn.setEnabled(False)

    def _copy_to_clipboard(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self.preview_edit.toPlainText())
        self.feedback_label.setText(tr("Copied to clipboard."))
        self.feedback_label.setVisible(True)

    def _save_to_file(self) -> None:
        if self._showing_comparison and self._comparison is not None:
            # Save comparison report as text.
            path, _selected_filter = QFileDialog.getSaveFileName(
                self,
                tr("Save Manifest Comparison"),
                "dendro-manifest-comparison.txt",
                tr("Text File (*.txt);;All Files (*)"),
            )
            if not path:
                return
            try:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(self.preview_edit.toPlainText())
            except OSError as error:
                QMessageBox.critical(
                    self,
                    tr("Unable to Save Comparison"),
                    tr("Could not write '{path}': {detail}").format(
                        path=path, detail=error.strerror or str(error)
                    ),
                )
                return
            self.feedback_label.setText(
                tr("Saved comparison to {path}.").format(path=path)
            )
            self.feedback_label.setVisible(True)
            return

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
