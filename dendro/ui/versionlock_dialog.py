# dendro/ui/versionlock_dialog.py
"""Dialog for inspecting and managing DNF5 /etc/dnf/versionlock.toml rules."""

from __future__ import annotations

import contextlib
from typing import Final

from PyQt6.QtCore import QEvent, QSignalBlocker, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.settings import get_app_settings
from dendro.core.versionlock import (
    DEFAULT_VERSIONLOCK_PATH,
    VersionlockRule,
    VersionlockSnapshot,
)
from dendro.core.worker_lifecycle import is_qobject_alive
from dendro.ui.design_tokens import CARD_MARGINS, DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import theme_icon
from dendro.ui.styles import get_delegate_palette
from dendro.ui.table_rows import WholeRowFitter
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.window_placement import fit_size_to_available_geometry

COLUMN_HEADERS: Final[tuple[str, ...]] = (
    "Package Pattern",
    "Rule Type",
    "Conditions",
    "Comment",
    "Status",
)

__all__ = (
    "COLUMN_HEADERS",
    "VersionlockDialog",
)


def _current_theme_choice() -> str:
    """Return the persisted theme choice without tripping INI list coercion."""
    raw = _read_theme_setting(get_app_settings())
    return raw.strip() if isinstance(raw, str) and raw.strip() else "auto"


def _set_dynamic_property(widget: QWidget, name: str, value: str) -> None:
    """Update a dynamic Qt property and repolish only when it changes."""
    if widget.property(name) == value:
        return
    widget.setProperty(name, value)
    if (st := widget.style()) is not None:
        st.unpolish(widget)
        st.polish(widget)


def _sanitized_field(line_edit: QLineEdit) -> str:
    """Return trimmed single-field text with embedded NUL bytes stripped."""
    return line_edit.text().replace("\x00", "").strip()


class VersionlockDialog(QDialog):
    """Inspect and manage DNF5 versionlock entries in ``/etc/dnf/versionlock.toml``."""

    refresh_requested = pyqtSignal()
    add_rule_requested = pyqtSignal(str, str, str, str)
    exclude_rule_requested = pyqtSignal(str, str, str, str)
    delete_rule_requested = pyqtSignal(str, int)
    clear_all_requested = pyqtSignal()
    filter_locked_requested = pyqtSignal()
    inspect_package_requested = pyqtSignal(str)

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        host_environment: HostEnvironment | None = None,
        helper_installed: bool = True,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("VersionlockDialog")
        self.setModal(False)
        self._snapshot = VersionlockSnapshot()
        self._host_environment = host_environment or detect_host_environment()
        self._helper_installed = bool(helper_installed)
        self._busy = False
        self._showing_busy_status = False
        self._theme = _current_theme_choice()
        self._init_ui()
        apply_labelled_fonts(self)
        fit_size_to_available_geometry(self, 860, 620)
        self.setMinimumSize(min(640, self.width()), min(440, self.height()))
        self.retranslate()
        self._sync_action_states()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        header_row = QHBoxLayout()
        header_row.setSpacing(SPACE_SM)
        self.title_label = QLabel()
        self.title_label.setObjectName("DialogTitleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.btn_refresh = QPushButton()
        self.btn_refresh.setObjectName("HeaderToolBtn")
        refresh_icon = theme_icon("view-refresh")
        if not refresh_icon.isNull():
            self.btn_refresh.setIcon(refresh_icon)
        self.btn_refresh.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_refresh.setAutoDefault(False)
        self.btn_refresh.setDefault(False)
        self.btn_refresh.clicked.connect(self._on_refresh_clicked)

        self.btn_filter_locked = QPushButton()
        self.btn_filter_locked.setObjectName("HeaderToolBtn")
        self.btn_filter_locked.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_filter_locked.setAutoDefault(False)
        self.btn_filter_locked.setDefault(False)
        self.btn_filter_locked.clicked.connect(self._on_filter_locked_clicked)

        header_row.addWidget(self.title_label, stretch=1)
        header_row.addWidget(self.btn_filter_locked)
        header_row.addWidget(self.btn_refresh)
        layout.addLayout(header_row)

        self.summary_label = QLabel()
        self.summary_label.setObjectName("SubtleHelpLabel")
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedHeight(8)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        self.status_label = QLabel()
        self.status_label.setObjectName("RepoOperationStatus")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setWordWrap(True)
        self.status_label.setVisible(False)
        layout.addWidget(self.status_label)

        self.table = QTableWidget(0, len(COLUMN_HEADERS))
        self.table.setObjectName("VersionlockTable")
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(True)
        if (vh := self.table.verticalHeader()) is not None:
            vh.setVisible(False)
        if (hh := self.table.horizontalHeader()) is not None:
            hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
            hh.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._sync_action_states)
        self.table.itemDoubleClicked.connect(self._on_row_double_clicked)
        self._row_fitter = WholeRowFitter(self.table)
        layout.addWidget(self.table, stretch=1)

        form_card = QFrame()
        form_card.setObjectName("StatsFrame")
        form_layout = QVBoxLayout(form_card)
        form_layout.setContentsMargins(*CARD_MARGINS)
        form_layout.setSpacing(SPACE_SM)

        self.form_title_label = QLabel()
        self.form_title_label.setObjectName("SectionHeadingLabel")
        self.form_title_label.setTextFormat(Qt.TextFormat.PlainText)
        form_layout.addWidget(self.form_title_label)

        fields_row = QHBoxLayout()
        fields_row.setSpacing(SPACE_SM)
        self.name_input = QLineEdit()
        self.evr_input = QLineEdit()
        self.arch_input = QLineEdit()
        self.comment_input = QLineEdit()
        self.name_input.textChanged.connect(self._sync_action_states)
        self.evr_input.textChanged.connect(self._sync_action_states)

        fields_row.addWidget(self.name_input, stretch=2)
        fields_row.addWidget(self.evr_input, stretch=2)
        fields_row.addWidget(self.arch_input, stretch=1)
        fields_row.addWidget(self.comment_input, stretch=2)
        form_layout.addLayout(fields_row)

        form_buttons = QHBoxLayout()
        form_buttons.setSpacing(8)
        self.btn_add_lock = QPushButton()
        self.btn_add_lock.setObjectName("HeaderToolBtn")
        self.btn_add_lock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_add_lock.clicked.connect(self._on_add_clicked)

        self.btn_exclude_ver = QPushButton()
        self.btn_exclude_ver.setObjectName("HeaderToolBtn")
        self.btn_exclude_ver.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_exclude_ver.clicked.connect(self._on_exclude_clicked)

        form_buttons.addWidget(self.btn_add_lock)
        form_buttons.addWidget(self.btn_exclude_ver)
        form_buttons.addStretch(1)
        form_layout.addLayout(form_buttons)
        layout.addWidget(form_card)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.btn_inspect_pkg = QPushButton()
        self.btn_inspect_pkg.setObjectName("HeaderToolBtn")
        self.btn_inspect_pkg.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_inspect_pkg.clicked.connect(self._on_inspect_selected)

        self.btn_delete_rule = QPushButton()
        self.btn_delete_rule.setObjectName("HeaderDangerBtn")
        self.btn_delete_rule.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_delete_rule.setAutoDefault(False)
        self.btn_delete_rule.setDefault(False)
        self.btn_delete_rule.clicked.connect(self._on_delete_selected)

        self.btn_clear_all = QPushButton()
        self.btn_clear_all.setObjectName("HeaderDangerBtn")
        self.btn_clear_all.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_all.setAutoDefault(False)
        self.btn_clear_all.setDefault(False)
        self.btn_clear_all.clicked.connect(self._on_clear_all_clicked)

        self.btn_close = QPushButton()
        self.btn_close.setObjectName("HeaderToolBtn")
        self.btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_close.setDefault(True)
        self.btn_close.clicked.connect(self.close)

        footer.addWidget(self.btn_inspect_pkg)
        footer.addWidget(self.btn_delete_rule)
        footer.addWidget(self.btn_clear_all)
        footer.addStretch(1)
        footer.addWidget(self.btn_close)
        layout.addLayout(footer)

    def retranslate(self) -> None:
        self.setWindowTitle(tr("DNF5 Versionlock Rules"))
        self.title_label.setText(tr("DNF5 Package Versionlocks"))
        self.btn_refresh.setText(tr("Refresh"))
        self.btn_filter_locked.setText(tr("Filter Locked in List"))
        self.btn_filter_locked.setToolTip(
            tr("Apply 'status:locked' filter to the main package list")
        )
        self.table.setAccessibleName(tr("Configured DNF5 versionlock rules"))
        self.table.setHorizontalHeaderLabels([tr(header) for header in COLUMN_HEADERS])
        self.form_title_label.setText(tr("Add or Exclude Versionlock Rule"))
        self.name_input.setPlaceholderText(tr("Package name (e.g. bash)"))
        self.name_input.setAccessibleName(tr("Package name"))
        self.evr_input.setPlaceholderText(tr("EVR (e.g. 0:5.2.15-5.fc44)"))
        self.evr_input.setAccessibleName(tr("Epoch-Version-Release"))
        self.arch_input.setPlaceholderText(tr("Arch (optional)"))
        self.arch_input.setAccessibleName(tr("Architecture"))
        self.comment_input.setPlaceholderText(tr("Comment (optional)"))
        self.comment_input.setAccessibleName(tr("Rule comment"))
        self.btn_add_lock.setText(tr("Lock Version (add)"))
        self.btn_exclude_ver.setText(tr("Exclude Version (exclude)"))
        self.btn_inspect_pkg.setText(tr("Inspect Package"))
        self.btn_delete_rule.setText(tr("Delete Selected Rule"))
        self.btn_clear_all.setText(tr("Clear All Locks"))
        self.btn_close.setText(tr("Close"))
        self._refresh_summary()
        if self._snapshot.rules:
            self._populate_table()
        self._sync_action_states()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        if a0.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            self._row_fitter.fit()

    def set_theme(self, theme_choice: str) -> None:
        normalized = str(theme_choice or "").strip() or "auto"
        self._theme = normalized
        self._populate_table()

    def set_host_environment(
        self, environment: HostEnvironment, *, helper_installed: bool = True
    ) -> None:
        self._host_environment = environment
        self._helper_installed = bool(helper_installed)
        self._refresh_summary()
        self._sync_action_states()

    def prefill_package(self, package_name: str, evr: str, arch: str = "") -> None:
        """Pre-fill the Add/Exclude form fields from a selected package."""
        self.name_input.setText(package_name)
        self.evr_input.setText(evr)
        self.arch_input.setText(arch)
        self._sync_action_states()

    def set_busy(self, busy: bool, message: str = "") -> None:
        self._busy = bool(busy)
        self.progress_bar.setVisible(self._busy)
        if message.strip():
            self.set_operation_status(message, tone="")
            self._showing_busy_status = self._busy
        elif not self._busy and self._showing_busy_status:
            self.set_operation_status("", tone="")
        self._sync_action_states()

    def set_operation_status(self, text: str, *, tone: str = "") -> None:
        self._showing_busy_status = False
        cleaned = text.strip()
        if not cleaned:
            self.status_label.clear()
            _set_dynamic_property(self.status_label, "statusTone", "")
            self.status_label.hide()
            return
        self.status_label.setText(cleaned)
        _set_dynamic_property(self.status_label, "statusTone", tone)
        self.status_label.show()

    def set_snapshot(self, snapshot: VersionlockSnapshot) -> None:
        self._snapshot = snapshot
        self._refresh_summary()
        self._populate_table()
        self._sync_action_states()

    def _mutations_allowed(self) -> tuple[bool, str]:
        if not self._host_environment.supports_versionlock_helper:
            _title, reason = self._host_environment.versionlock_helper_unavailable()
            return False, reason
        if not self._helper_installed:
            return (
                False,
                tr(
                    "Editing '/etc/dnf/versionlock.toml' requires Dendro's RPM-installed Polkit helper (/usr/libexec/dendro-versionlock-helper)."
                ),
            )
        return True, ""

    def _refresh_summary(self) -> None:
        snap = self._snapshot
        path = snap.path or DEFAULT_VERSIONLOCK_PATH
        if snap.unreadable:
            detail = snap.unreadable_reason or tr("Permission denied")
            self.summary_label.setText(
                tr("[UNREADABLE] {path} ({detail})").format(path=path, detail=detail)
            )
            return
        if snap.parse_error:
            self.summary_label.setText(
                tr("Could not parse {path}: {error}").format(
                    path=path, error=snap.parse_error
                )
            )
            return
        if not snap.exists or not snap.rules:
            msg = tr("No active versionlock rules found in {path}.").format(path=path)
        else:
            count = len(snap.rules)
            msg = tr_plural(
                "{count} versionlock rule loaded from {path} (schema {version}).",
                "{count} versionlock rules loaded from {path} (schema {version}).",
                count,
            ).format(
                count=format_number(count),
                path=path,
                version=snap.schema_version or "1.0",
            )
        allowed, reason = self._mutations_allowed()
        if not allowed and reason:
            msg = f"{msg} — {reason}"
        self.summary_label.setText(msg)

    @staticmethod
    def _rule_type_label(rule: VersionlockRule) -> str:
        kind = rule.rule_kind
        if kind == "exclude":
            return tr("Exclude")
        if kind == "lock":
            return tr("Lock")
        if kind == "range":
            return tr("Constraint")
        return tr("Invalid")

    def _populate_table(self) -> None:
        pal = get_delegate_palette(self._theme)
        rules = self._snapshot.rules
        previous = self._selected_rule()
        previous_key = (previous.name, previous.index) if previous is not None else None
        restore_row = -1
        selection_model = self.table.selectionModel()
        was_sorting = self.table.isSortingEnabled()
        with (
            QSignalBlocker(self.table),
            QSignalBlocker(selection_model)
            if selection_model is not None
            else contextlib.nullcontext(),
        ):
            self.table.setSortingEnabled(False)
            try:
                self.table.clearSelection()
                self.table.clearContents()
                self.table.setRowCount(len(rules))
                for row, rule in enumerate(rules):
                    name_item = QTableWidgetItem(rule.name or tr("(missing)"))
                    name_item.setData(Qt.ItemDataRole.UserRole, rule)
                    kind_item = QTableWidgetItem(self._rule_type_label(rule))
                    cond_item = QTableWidgetItem(rule.summary_text())
                    comment_item = QTableWidgetItem(rule.comment or "—")
                    status_text = (
                        tr("Valid")
                        if rule.is_valid
                        else tr("Invalid: {errors}").format(
                            errors="; ".join(rule.errors)
                        )
                    )
                    status_item = QTableWidgetItem(status_text)

                    if not rule.is_valid:
                        status_item.setForeground(pal["badge_fg_missing"])
                        kind_item.setForeground(pal["badge_fg_missing"])
                    elif rule.rule_kind == "exclude":
                        kind_item.setForeground(pal["badge_fg_queued_rm"])
                    else:
                        kind_item.setForeground(pal["badge_fg_queued_in"])

                    self.table.setItem(row, 0, name_item)
                    self.table.setItem(row, 1, kind_item)
                    self.table.setItem(row, 2, cond_item)
                    self.table.setItem(row, 3, comment_item)
                    self.table.setItem(row, 4, status_item)
                    if (
                        previous_key is not None
                        and (
                            rule.name,
                            rule.index,
                        )
                        == previous_key
                    ):
                        restore_row = row
            finally:
                self.table.setSortingEnabled(was_sorting)
            if previous_key is not None and was_sorting:
                restore_row = -1
                for row in range(self.table.rowCount()):
                    item = self.table.item(row, 0)
                    stored = (
                        item.data(Qt.ItemDataRole.UserRole)
                        if item is not None
                        else None
                    )
                    if (
                        isinstance(stored, VersionlockRule)
                        and (stored.name, stored.index) == previous_key
                    ):
                        restore_row = row
                        break
            if restore_row >= 0:
                self.table.selectRow(restore_row)
            else:
                self.table.setCurrentCell(-1, -1)
        self._row_fitter.fit()

    def _selected_rule(self) -> VersionlockRule | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        if item is None:
            return None
        rule = item.data(Qt.ItemDataRole.UserRole)
        return rule if isinstance(rule, VersionlockRule) else None

    @staticmethod
    def _is_inspectable_rule(rule: VersionlockRule | None) -> bool:
        return (
            rule is not None
            and bool(rule.name)
            and "*" not in rule.name
            and "?" not in rule.name
        )

    def _sync_action_states(self) -> None:
        allowed, reason = self._mutations_allowed()
        has_inputs = bool(
            _sanitized_field(self.name_input) and _sanitized_field(self.evr_input)
        )
        selected = self._selected_rule()
        has_rules = bool(self._snapshot.rules)
        can_mutate = allowed and not self._busy

        self.btn_refresh.setEnabled(not self._busy)
        self.btn_filter_locked.setEnabled(has_rules and not self._busy)
        self.btn_add_lock.setEnabled(can_mutate and has_inputs)
        self.btn_exclude_ver.setEnabled(can_mutate and has_inputs)
        self.btn_delete_rule.setEnabled(can_mutate and selected is not None)
        self.btn_clear_all.setEnabled(can_mutate and has_rules)
        self.btn_inspect_pkg.setEnabled(self._is_inspectable_rule(selected))

        tip = reason if not allowed else ""
        self.btn_add_lock.setToolTip(tip)
        self.btn_exclude_ver.setToolTip(tip)
        self.btn_delete_rule.setToolTip(tip)
        self.btn_clear_all.setToolTip(tip)

    def _on_refresh_clicked(self) -> None:
        if self._busy:
            return
        self.refresh_requested.emit()

    def _on_filter_locked_clicked(self) -> None:
        if self._busy or not self._snapshot.rules:
            return
        self.filter_locked_requested.emit()

    def _on_add_clicked(self) -> None:
        allowed, _reason = self._mutations_allowed()
        if self._busy or not allowed:
            return
        name = _sanitized_field(self.name_input)
        evr = _sanitized_field(self.evr_input)
        if not name or not evr:
            return
        self.add_rule_requested.emit(
            name,
            evr,
            _sanitized_field(self.arch_input),
            _sanitized_field(self.comment_input),
        )

    def _on_exclude_clicked(self) -> None:
        allowed, _reason = self._mutations_allowed()
        if self._busy or not allowed:
            return
        name = _sanitized_field(self.name_input)
        evr = _sanitized_field(self.evr_input)
        if not name or not evr:
            return
        self.exclude_rule_requested.emit(
            name,
            evr,
            _sanitized_field(self.arch_input),
            _sanitized_field(self.comment_input),
        )

    def _on_delete_selected(self) -> None:
        allowed, _reason = self._mutations_allowed()
        if self._busy or not allowed:
            return
        rule = self._selected_rule()
        if rule is None:
            return
        self.delete_rule_requested.emit(rule.name, rule.index)

    def _on_clear_all_clicked(self) -> None:
        allowed, _reason = self._mutations_allowed()
        if self._busy or not allowed or not self._snapshot.rules:
            return
        reply = QMessageBox.question(
            self,
            tr("Clear All Versionlocks"),
            tr(
                "Remove all entries from '/etc/dnf/versionlock.toml'? "
                "Polkit authentication will be requested."
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Yes or not is_qobject_alive(self):
            return
        still_allowed, _reason = self._mutations_allowed()
        if self._busy or not still_allowed or not self._snapshot.rules:
            return
        self.clear_all_requested.emit()

    def _on_inspect_selected(self) -> None:
        rule = self._selected_rule()
        if rule is not None and self._is_inspectable_rule(rule):
            self.inspect_package_requested.emit(rule.name)

    def _on_row_double_clicked(self, item: QTableWidgetItem | None) -> None:
        if item is None:
            return
        self._on_inspect_selected()
