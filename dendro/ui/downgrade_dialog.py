"""Version & repository chooser dialogs for RPM downgrades and installs.

When a user chooses **Downgrade…** for an installed package or **Select
Version / Repository…** for an available package, these dialogs query enabled
repositories via the DNF5 daemon without collapsing multi-repo candidates and
let the user pick an exact `(NEVRA, repository)` build to stage in the queue.
"""

from __future__ import annotations

from typing import Final

from PyQt6.QtCore import QEvent, QSignalBlocker, Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.dnf5daemon import DnfPackageRecord, PackageRepoVersions
from dendro.core.i18n import format_byte_size, tr
from dendro.core.package_types import PackageInfo, PackageState
from dendro.ui.design_tokens import DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.table_rows import WholeRowFitter, configure_eliding_table
from dendro.ui.window_placement import fit_size_to_available_geometry

COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Version",
    "Architecture",
    "Repository",
    "Download Size",
)


class _BasePackageVersionDialog(QDialog):
    """Shared modal picker table for selecting a repository RPM build."""

    _dialog_object_name: str = "PackageVersionDialog"
    _table_object_name: str = "PackageVersionsTable"

    def __init__(
        self,
        package: PackageInfo,
        parent: QWidget | None = None,
        *,
        versions: PackageRepoVersions | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName(self._dialog_object_name)
        self.setModal(True)

        self.package = package
        self._versions: PackageRepoVersions | None = versions
        self._records: list[DnfPackageRecord] = []
        self._error_detail = ""
        self._loading = versions is None
        self._selected_record: DnfPackageRecord | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        self.heading = QLabel()
        self.heading.setObjectName("DialogTitleLabel")
        self.heading.setTextFormat(Qt.TextFormat.PlainText)
        self.heading.setWordWrap(True)
        layout.addWidget(self.heading)

        self.summary_label = QLabel()
        self.summary_label.setObjectName("SubtleHelpLabel")
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(8)
        self.progress_bar.setTextVisible(False)
        layout.addWidget(self.progress_bar)

        self.table = QTableWidget(0, len(COLUMN_HEADERS))
        self.table.setObjectName(self._table_object_name)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.table.setShowGrid(False)
        configure_eliding_table(self.table)
        if (vh := self.table.verticalHeader()) is not None:
            vh.setVisible(False)
        header = self.table.horizontalHeader()
        if header is not None:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._on_row_double_clicked)
        self._row_fitter = WholeRowFitter(self.table)
        layout.addWidget(self.table, stretch=1)

        self.status_label = QLabel()
        self.status_label.setObjectName("SubtleHelpLabel")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE_SM)
        buttons.addStretch(1)

        self.cancel_button = QPushButton()
        self.cancel_button.clicked.connect(self.reject)
        buttons.addWidget(self.cancel_button)

        self.queue_button = QPushButton()
        self.queue_button.setObjectName("ApplyButton")
        self.queue_button.setDefault(True)
        self.queue_button.setEnabled(False)
        self.queue_button.clicked.connect(self._accept_selected)
        buttons.addWidget(self.queue_button)

        layout.addLayout(buttons)

        self.setTabOrder(self.table, self.cancel_button)
        self.setTabOrder(self.cancel_button, self.queue_button)

        apply_labelled_fonts(self)
        fit_size_to_available_geometry(self, 660, 420)

        if versions is not None:
            self.set_versions(versions)
        else:
            self.retranslate()

    def _extract_records(self, versions: PackageRepoVersions) -> list[DnfPackageRecord]:
        raise NotImplementedError

    def _initial_selected_row(self, records: list[DnfPackageRecord]) -> int:
        return 0

    def _dialog_title(self) -> str:
        raise NotImplementedError

    def _heading_text(self) -> str:
        raise NotImplementedError

    def _summary_text(self) -> str:
        raise NotImplementedError

    def _queue_button_text(self) -> str:
        raise NotImplementedError

    def _loading_text(self) -> str:
        raise NotImplementedError

    def _empty_text(self) -> str:
        raise NotImplementedError

    def _ready_text(self) -> str:
        raise NotImplementedError

    def selected_record(self) -> DnfPackageRecord | None:
        """Return the chosen repository build, or ``None`` if nothing was chosen."""
        return self._selected_record

    def set_versions(self, versions: PackageRepoVersions) -> None:
        """Populate the table with sorted candidate builds from the daemon."""
        self._versions = versions
        self._loading = False
        self._error_detail = ""
        self._records = self._extract_records(versions)

        self.progress_bar.hide()
        sorting_enabled = self.table.isSortingEnabled()
        has_choices = bool(self._records)
        with QSignalBlocker(self.table):
            self.table.setSortingEnabled(False)
            try:
                self.table.clearSelection()
                self.table.setRowCount(0)
                self.table.setRowCount(len(self._records))
                for row, record in enumerate(self._records):
                    ver_item = QTableWidgetItem(record.evr)
                    ver_item.setData(Qt.ItemDataRole.UserRole, record)
                    arch_item = QTableWidgetItem(record.arch)
                    repo_item = QTableWidgetItem(record.repository or tr("Unknown"))
                    size_bytes = record.download_size_bytes or record.size_bytes
                    size_text = format_byte_size(size_bytes) if size_bytes > 0 else "-"
                    size_item = QTableWidgetItem(size_text)
                    size_item.setTextAlignment(
                        int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    )
                    self.table.setItem(row, 0, ver_item)
                    self.table.setItem(row, 1, arch_item)
                    self.table.setItem(row, 2, repo_item)
                    self.table.setItem(row, 3, size_item)
            finally:
                self.table.setSortingEnabled(sorting_enabled)

            self.table.setVisible(has_choices)
            if has_choices:
                target_idx = max(
                    0,
                    min(
                        self._initial_selected_row(self._records),
                        len(self._records) - 1,
                    ),
                )
                target_record = self._records[target_idx]
                target_row = target_idx
                if sorting_enabled:
                    for row in range(self.table.rowCount()):
                        if self._record_at_row(row) == target_record:
                            target_row = row
                            break
                self.table.selectRow(target_row)

        if has_choices:
            self._row_fitter.fit()
            self.table.setFocus(Qt.FocusReason.OtherFocusReason)
        # Re-sync even when target_row stayed identical across reloads so
        # _selected_record cannot point at a stale DnfPackageRecord.
        self._on_selection_changed()
        self.retranslate()

    def set_error(self, detail: str) -> None:
        """Display an error returned while querying available repository versions."""
        self._loading = False
        self._versions = None
        self._records = []
        self._selected_record = None
        self._error_detail = detail.strip() or tr("Unknown")
        self.progress_bar.hide()
        with QSignalBlocker(self.table):
            self.table.clearSelection()
            self.table.setRowCount(0)
        self.table.hide()
        self.queue_button.setEnabled(False)
        self.retranslate()

    def _record_at_row(self, row: int) -> DnfPackageRecord | None:
        if row < 0 or row >= self.table.rowCount():
            return None
        ver_item = self.table.item(row, 0)
        if ver_item is None:
            return None
        record = ver_item.data(Qt.ItemDataRole.UserRole)
        return record if isinstance(record, DnfPackageRecord) else None

    def _current_row_record(self) -> DnfPackageRecord | None:
        selection_model = self.table.selectionModel()
        if selection_model is not None:
            rows = selection_model.selectedRows()
            if not rows:
                return None
            return self._record_at_row(rows[0].row())
        return self._record_at_row(self.table.currentRow())

    def _on_selection_changed(self) -> None:
        record = self._current_row_record()
        self._selected_record = record
        self.queue_button.setEnabled(record is not None)

    def _on_row_double_clicked(self, row: int, _column: int) -> None:
        record = self._record_at_row(row)
        if record is not None:
            self.table.selectRow(row)
            self._selected_record = record
            self.accept()

    def _accept_selected(self) -> None:
        record = self._current_row_record()
        if record is None:
            return
        self._selected_record = record
        self.accept()

    def reject(self) -> None:
        self._selected_record = None
        super().reject()

    def retranslate(self) -> None:
        """Refresh all dialog labels when initialized or after a locale switch."""
        self.setWindowTitle(self._dialog_title())
        self.heading.setText(self._heading_text())
        self.summary_label.setText(self._summary_text())
        self.table.setHorizontalHeaderLabels([tr(col) for col in COLUMN_HEADERS])
        for row in range(self.table.rowCount()):
            record = self._record_at_row(row)
            repo_item = self.table.item(row, 2)
            if record is not None and repo_item is not None:
                repo_item.setText(record.repository or tr("Unknown"))
        self.cancel_button.setText(tr("Cancel"))
        self.queue_button.setText(self._queue_button_text())

        if self._loading:
            self.progress_bar.show()
            self.table.hide()
            self.status_label.setText(self._loading_text())
            self.status_label.show()
        elif self._error_detail:
            self.status_label.setText(
                tr("Could not inspect repository versions: {detail}").format(
                    detail=self._error_detail
                )
            )
            self.status_label.show()
        elif not self._records:
            self.status_label.setText(self._empty_text())
            self.status_label.show()
        else:
            self.status_label.setText(self._ready_text())
            self.status_label.show()

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
        elif event.type() == QEvent.Type.LanguageChange:
            self.retranslate()


class DowngradePackageDialog(_BasePackageVersionDialog):
    """Modal picker listing older repository versions for one installed package."""

    _dialog_object_name = "DowngradePackageDialog"
    _table_object_name = "DowngradeVersionsTable"

    def _extract_records(self, versions: PackageRepoVersions) -> list[DnfPackageRecord]:
        return list(versions.downgrades)

    def _dialog_title(self) -> str:
        return tr("Downgrade {name}").format(name=self.package.name)

    def _heading_text(self) -> str:
        return tr("Select an older version of {name}").format(name=self.package.name)

    def _summary_text(self) -> str:
        installed_version = self.package.full_version
        installed_repo = self.package.repository or tr("Unknown")
        return tr("Currently installed: {version} (from {repo})").format(
            version=installed_version,
            repo=installed_repo,
        )

    def _queue_button_text(self) -> str:
        return tr("Queue Downgrade")

    def _loading_text(self) -> str:
        return tr("Querying enabled repositories for older builds…")

    def _empty_text(self) -> str:
        return tr(
            "No older versions of {name} are available in the enabled repositories."
        ).format(name=self.package.name)

    def _ready_text(self) -> str:
        return tr(
            "Staging a downgrade records your target build in the queue; "
            "DNF5 still resolves dependencies before making system changes."
        )


class InstallVersionDialog(_BasePackageVersionDialog):
    """Modal picker listing available versions and repositories for an installable package."""

    _dialog_object_name = "InstallVersionDialog"
    _table_object_name = "InstallVersionsTable"

    def _extract_records(self, versions: PackageRepoVersions) -> list[DnfPackageRecord]:
        return list(versions.available)

    def _initial_selected_row(self, records: list[DnfPackageRecord]) -> int:
        if (
            self.package.state == PackageState.QUEUED_INSTALL
            and self.package.queued_target_spec
        ):
            target_repo = self.package.queued_target_repo
            for idx, record in enumerate(records):
                if record.full_nevra == self.package.queued_target_spec and (
                    not target_repo or record.repository == target_repo
                ):
                    return idx
        return 0

    def _dialog_title(self) -> str:
        return tr("Select Version & Repository for {name}").format(
            name=self.package.name
        )

    def _heading_text(self) -> str:
        return tr("Select version and repository for {name}").format(
            name=self.package.name
        )

    def _summary_text(self) -> str:
        if (
            self.package.state == PackageState.QUEUED_INSTALL
            and self.package.queued_target_version
        ):
            repo = (
                self.package.queued_target_repo
                or self.package.repository
                or tr("Unknown")
            )
            return tr("Currently queued: {version} (from {repo})").format(
                version=self.package.queued_target_version,
                repo=repo,
            )
        candidate_version = self.package.full_version
        candidate_repo = self.package.repository or tr("Unknown")
        return tr("Default candidate: {version} (from {repo})").format(
            version=candidate_version,
            repo=candidate_repo,
        )

    def _queue_button_text(self) -> str:
        return tr("Queue Installation")

    def _loading_text(self) -> str:
        return tr("Querying enabled repositories for available builds…")

    def _empty_text(self) -> str:
        return tr(
            "No installable builds of {name} are available in the enabled repositories."
        ).format(name=self.package.name)

    def _ready_text(self) -> str:
        return tr(
            "Choosing a build pins both its exact version and source repository in the queue; "
            "DNF5 resolves dependencies across enabled repositories."
        )


__all__ = ("COLUMN_HEADERS", "DowngradePackageDialog", "InstallVersionDialog")
