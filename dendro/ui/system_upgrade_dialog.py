# dendro/ui/system_upgrade_dialog.py
"""Two-step wizard for Fedora major system release upgrades via DNF5 daemon."""

from __future__ import annotations

import html
from collections.abc import Callable
from datetime import date

from PyQt6.QtCore import QEvent, QSignalBlocker, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from dendro.core.dnf5daemon_types import TransactionRequest
from dendro.core.fedora_releases import (
    CurrentFedoraRelease,
    FedoraReleaseDiscoveryResult,
    FedoraSupportStatus,
    FedoraTargetRelease,
    build_local_fallback_targets,
    evaluate_current_release_support,
    merge_canonical_upgrade_targets,
    validate_target_releasever,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.release_upgrade_readiness import (
    ReadinessSeverity,
    ReleaseUpgradeReadinessReport,
)
from dendro.core.settings import get_app_settings
from dendro.ui.design_tokens import (
    COMPACT_CARD_MARGINS,
    DIALOG_MARGINS,
    SPACE_MD,
    SPACE_SM,
)
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import theme_icon
from dendro.ui.styles import get_resolved_theme_key
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.theme_palettes import THEMES_CONFIG
from dendro.ui.window_placement import fit_size_to_available_geometry


def _current_theme_choice() -> str:
    """Return the persisted theme choice without tripping INI list coercion."""
    raw = _read_theme_setting(get_app_settings())
    return raw.strip() if isinstance(raw, str) and raw.strip() else "auto"


def _set_dynamic_tone(widget: QWidget, property_name: str, tone: str) -> None:
    """Update a Qt dynamic style property and repolish only when changed."""
    if widget.property(property_name) == tone:
        return
    widget.setProperty(property_name, tone)
    if (style := widget.style()) is not None:
        style.unpolish(widget)
        style.polish(widget)


class SystemReleaseUpgradeDialog(QDialog):
    """Guided wizard collecting target releasever and DNF5 upgrade mode."""

    refresh_releases_requested = pyqtSignal()
    readiness_requested = pyqtSignal(str)

    def __init__(
        self,
        current_release: CurrentFedoraRelease,
        *,
        initial_discovery: FedoraReleaseDiscoveryResult | None = None,
        today_provider: Callable[[], date] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SystemReleaseUpgradeDialog")
        self.setModal(True)
        self.setWindowTitle(tr("Fedora System Release Upgrade"))
        fit_size_to_available_geometry(self, 640, 600)
        self.setMinimumSize(min(560, self.width()), min(520, self.height()))

        self._current_release = current_release
        self._today_provider = today_provider or date.today
        self._discovery_pending = initial_discovery is None
        self._targets: tuple[FedoraTargetRelease, ...] = ()
        self._validated_releasever = ""
        self._validation_warning = ""
        self._user_selected_target = False
        self._readiness_report: ReleaseUpgradeReadinessReport | None = None
        self._readiness_pending = False
        self._readiness_target = ""
        self._resolve_accepted = False

        self._init_ui()
        apply_labelled_fonts(self)

        if initial_discovery is not None:
            self.set_discovery_result(initial_discovery)
        else:
            self.set_discovery_loading()

    def changeEvent(self, a0: QEvent | None) -> None:
        if a0 is None:
            return
        super().changeEvent(a0)
        event_type = a0.type()
        if event_type == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
        elif (
            event_type in (QEvent.Type.PaletteChange, QEvent.Type.StyleChange)
            and self._readiness_report is not None
            and hasattr(self, "readiness_details_label")
        ):
            self.readiness_details_label.setText(
                self._format_readiness_report_html(self._readiness_report)
            )

    def current_step(self) -> int:
        """Return the active 0-based wizard page index."""
        return self.pages.currentIndex()

    def current_support_status(self) -> FedoraSupportStatus:
        """Return the evaluated support lifecycle status for the running OS."""
        return evaluate_current_release_support(
            self._current_release, today=self._today_provider()
        )

    def selected_request(self) -> TransactionRequest:
        """Return a validated offline system-upgrade ``TransactionRequest``."""
        target = self._validated_releasever
        if not target:
            normalized, error, _ = validate_target_releasever(
                self.target_input.text(), self._current_release
            )
            if error or not normalized:
                raise ValueError(error or tr("Target Fedora release is required."))
            target = normalized
        mode = "upgrade" if self.upgrade_radio.isChecked() else "distrosync"
        return TransactionRequest(
            system_upgrade_releasever=target,
            system_upgrade_mode=mode,
            allow_erasing=self.allow_erasing_checkbox.isChecked(),
        )

    def set_discovery_loading(self) -> None:
        """Show local candidates on initial open; preserve live list across refreshes."""
        self._discovery_pending = True
        self.refresh_btn.setEnabled(False)
        self.discovery_status_label.setText(
            tr("Checking available Fedora releases online…")
        )
        self._refresh_current_support_ui()
        if not self._targets:
            fallback = build_local_fallback_targets(self._current_release)
            self._populate_targets(
                fallback, preserve_user_input=self._user_selected_target
            )

    def set_discovery_result(self, result: FedoraReleaseDiscoveryResult) -> None:
        """Apply discovered target releases and status without clobbering user choice."""
        self._discovery_pending = False
        self.refresh_btn.setEnabled(True)
        self._current_release = self._current_release.with_upstream_support_info(
            support_end=result.current_support_end,
            is_archived=result.current_release_archived,
        )
        self.discovery_status_label.setText(
            result.notice or tr("Select the target Fedora release below.")
        )
        self._refresh_current_support_ui()
        targets = merge_canonical_upgrade_targets(result.targets, self._current_release)
        self._populate_targets(targets, preserve_user_input=self._user_selected_target)

    def _refresh_current_support_ui(self) -> None:
        """Render the current OS end-of-support date and lifecycle status."""
        status = self.current_support_status()
        tone = status.tone
        support_date = status.support_end or tr("Unavailable")

        if status.state == "eol":
            badge_text = tr("End of life reached")
            detail_text = tr(
                "This OS version has reached end of life and no longer receives updates "
                "or security fixes. Upgrading to a supported Fedora release is recommended."
            )
        elif status.state == "ending_soon":
            remaining = max(1, status.days_remaining or 1)
            badge_text = tr("Ending soon")
            detail_text = tr_plural(
                "Support ends in {count} day. Plan an upgrade soon to keep receiving security updates.",
                "Support ends in {count} days. Plan an upgrade soon to keep receiving security updates.",
                remaining,
            ).format(count=format_number(remaining))
        elif status.state == "supported":
            remaining = max(1, status.days_remaining or 1)
            badge_text = tr("Supported")
            detail_text = tr_plural(
                "{count} day of support remaining.",
                "{count} days of support remaining.",
                remaining,
            ).format(count=format_number(remaining))
        elif status.state == "rolling":
            support_date = tr("No fixed end date")
            badge_text = tr("Rolling release")
            detail_text = tr(
                "Fedora Rawhide is a rolling development branch with no fixed end-of-support date."
            )
        elif self._discovery_pending:
            support_date = tr("Checking…")
            badge_text = tr("Checking…")
            detail_text = tr(
                "Checking local and online Fedora metadata for the support end date."
            )
        else:
            badge_text = tr("Unknown")
            detail_text = tr(
                "End-of-support date is not listed in local system metadata or Fedora release feeds."
            )

        self.current_support_date_label.setText(support_date)
        self.current_support_badge.setText(badge_text)
        self.current_support_badge.setToolTip(detail_text)
        self.current_support_badge.setAccessibleName(badge_text)
        self.current_support_detail_label.setText(detail_text)
        _set_dynamic_tone(self.current_support_panel, "supportTone", tone)
        _set_dynamic_tone(self.current_support_badge, "supportTone", tone)
        _set_dynamic_tone(self.current_support_detail_label, "supportTone", tone)
        self.current_support_date_label.updateGeometry()
        self.current_support_detail_label.updateGeometry()
        self.current_support_panel.updateGeometry()
        self.current_card.updateGeometry()

    def _populate_targets(
        self,
        targets: tuple[FedoraTargetRelease, ...],
        *,
        preserve_user_input: bool,
    ) -> None:
        self._targets = targets
        existing_text = self.target_input.text().strip()

        current_version = self._current_release.numeric_version
        with QSignalBlocker(self.target_list):
            self.target_list.clear()
            for target in targets:
                status_badge = target.status_badge
                if (
                    current_version is not None
                    and target.releasever.isdigit()
                    and int(target.releasever) == current_version + 1
                ):
                    status_badge = f"N+1 / {status_badge}"
                text = f"{target.label}  —  {status_badge}"
                if target.eol:
                    text = f"{text} ({tr('EOL {date}').format(date=target.eol)})"
                item = QListWidgetItem(text)
                item.setData(Qt.ItemDataRole.UserRole, target)
                item.setToolTip(target.detail)
                self.target_list.addItem(item)

        self.target_list.setEnabled(bool(targets))

        chosen_row = -1
        if preserve_user_input and existing_text:
            for row, target in enumerate(targets):
                if target.releasever.casefold() == existing_text.casefold():
                    chosen_row = row
                    break
        elif targets:
            chosen_row = next(
                (idx for idx, target in enumerate(targets) if not target.is_prerelease),
                0,
            )

        if chosen_row >= 0:
            with QSignalBlocker(self.target_list):
                self.target_list.setCurrentRow(chosen_row)
            selected = targets[chosen_row]
            if not preserve_user_input or not existing_text:
                with QSignalBlocker(self.target_input):
                    self.target_input.setText(selected.releasever)

        self._validate_and_refresh()

    def _selected_target_metadata(self, releasever: str) -> FedoraTargetRelease | None:
        key = releasever.strip().casefold()
        for target in self._targets:
            if target.releasever.casefold() == key:
                return target
        return None

    def _on_refresh_releases_clicked(self) -> None:
        if self._discovery_pending:
            return
        self.refresh_releases_requested.emit()

    def _on_target_row_changed(self, row: int) -> None:
        target: FedoraTargetRelease | None = None
        if row >= 0:
            item = self.target_list.item(row)
            stored = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
            if isinstance(stored, FedoraTargetRelease):
                target = stored
            elif row < len(self._targets):
                target = self._targets[row]
        if target is not None:
            self._user_selected_target = True
            with QSignalBlocker(self.target_input):
                self.target_input.setText(target.releasever)
        self._validate_and_refresh()

    def _on_target_input_edited(self, text: str) -> None:
        self._user_selected_target = bool(text.strip())
        normalized = text.strip().casefold()
        with QSignalBlocker(self.target_list):
            matched = -1
            for row, target in enumerate(self._targets):
                if target.releasever.casefold() == normalized:
                    matched = row
                    break
            self.target_list.setCurrentRow(matched)
        self._validate_and_refresh()

    def _set_notice(self, card: QFrame, label: QLabel, text: str, tone: str) -> None:
        card.setVisible(bool(text))
        label.setText(text)
        _set_dynamic_tone(card, "noticeTone", tone)

    def _validate_and_refresh(self) -> None:
        raw_target = self.target_input.text()
        normalized, error, warning = validate_target_releasever(
            raw_target, self._current_release
        )
        self._validated_releasever = "" if error else normalized
        self._validation_warning = warning

        # Invalidate completed or in-flight readiness checks when the target changes.
        active_target = normalized or ""
        report_stale = (
            self._readiness_report is not None
            and self._readiness_report.target_releasever != active_target
        )
        pending_stale = (
            self._readiness_pending
            and bool(self._readiness_target)
            and self._readiness_target != active_target
        )
        if report_stale or pending_stale:
            self._readiness_report = None
            self._readiness_target = ""
            self._readiness_pending = False
            if hasattr(self, "readiness_status_label"):
                self.readiness_status_label.setText(
                    tr("Target changed — run checks again before resolving.")
                )
                self.readiness_details_label.setVisible(False)
                self.readiness_details_label.clear()
                self.readiness_refresh_btn.setEnabled(True)

        meta = self._selected_target_metadata(normalized or raw_target)
        if error:
            self._set_notice(
                self.step1_notice_card, self.step1_notice_label, error, "error"
            )
            self.next_button.setEnabled(False)
            self.resolve_button.setEnabled(False)
            return

        if warning:
            notice_text = warning
            tone = "warn"
        elif meta is not None and meta.is_prerelease:
            notice_text = tr(
                "Fedora {target} is currently listed as {badge}. Pre-release upgrades "
                "may encounter changing packages or mirror sync delays."
            ).format(target=meta.releasever, badge=meta.status_badge)
            tone = "warn"
        elif meta is not None:
            notice_text = meta.detail
            tone = "info"
        else:
            notice_text = tr(
                "Custom target releasever '{target}' will be passed to DNF5 daemon."
            ).format(target=normalized)
            tone = "info"

        self._set_notice(
            self.step1_notice_card, self.step1_notice_label, notice_text, tone
        )
        self.next_button.setEnabled(True)
        self.resolve_button.setEnabled(True)
        # Preserve a readiness blocker for the current target.
        report = self._readiness_report
        if (
            report is not None
            and report.has_blockers
            and report.target_releasever == (normalized or "")
        ):
            self.resolve_button.setEnabled(False)

    def _go_to_step(self, step_index: int) -> None:
        if step_index not in (0, 1):
            return
        if step_index == 1 and not self._validated_releasever:
            return
        self.pages.setCurrentIndex(step_index)
        on_step2 = step_index == 1
        self.step_badge.setText(tr("Step 2 of 2") if on_step2 else tr("Step 1 of 2"))
        self.back_button.setVisible(on_step2)
        self.next_button.setVisible(not on_step2)
        self.resolve_button.setVisible(on_step2)

        if on_step2:
            target = self._validated_releasever
            self.step2_summary_label.setText(
                tr("Upgrading from {current} to Fedora {target}").format(
                    current=self._current_release.display_label,
                    target=target,
                )
            )
            meta = self._selected_target_metadata(target)
            if self._validation_warning:
                self._set_notice(
                    self.step2_warning_card,
                    self.step2_warning_label,
                    self._validation_warning,
                    "warn",
                )
            elif meta is not None and meta.is_prerelease:
                self._set_notice(
                    self.step2_warning_card,
                    self.step2_warning_label,
                    tr(
                        "Fedora {target} is marked {badge}. Review the resolved package "
                        "changes carefully before staging."
                    ).format(target=target, badge=meta.status_badge),
                    "warn",
                )
            else:
                self._set_notice(
                    self.step2_warning_card, self.step2_warning_label, "", "info"
                )
            self._maybe_request_readiness(target)
            self.resolve_button.setDefault(True)
            focus_radio = (
                self.upgrade_radio
                if self.upgrade_radio.isChecked()
                else self.distrosync_radio
            )
            focus_radio.setFocus(Qt.FocusReason.TabFocusReason)
        else:
            self.next_button.setDefault(True)
            self.target_list.setFocus(Qt.FocusReason.TabFocusReason)

    def _on_resolve_clicked(self) -> None:
        if self._resolve_accepted:
            return
        if not self._validated_releasever:
            self._go_to_step(0)
            return
        report = self._readiness_report
        if (
            report is not None
            and report.has_blockers
            and report.target_releasever == self._validated_releasever
        ):
            return
        self._resolve_accepted = True
        self.resolve_button.setEnabled(False)
        self.accept()

    def _init_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(*DIALOG_MARGINS)
        root.setSpacing(SPACE_MD)

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(SPACE_SM)

        title_label = QLabel(tr("Fedora System Release Upgrade"))
        title_label.setObjectName("DialogTitleLabel")
        title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_row.addWidget(title_label, stretch=1)

        self.step_badge = QLabel(tr("Step 1 of 2"))
        self.step_badge.setObjectName("SystemUpgradeStepBadge")
        self.step_badge.setTextFormat(Qt.TextFormat.PlainText)
        title_row.addWidget(self.step_badge)
        root.addLayout(title_row)

        self.current_card = QFrame()
        self.current_card.setObjectName("StatsFrame")
        card_policy = self.current_card.sizePolicy()
        card_policy.setHeightForWidth(True)
        card_policy.setVerticalPolicy(QSizePolicy.Policy.Minimum)
        self.current_card.setSizePolicy(card_policy)
        current_layout = QVBoxLayout(self.current_card)
        current_layout.setContentsMargins(14, 12, 14, 12)
        current_layout.setSpacing(10)

        current_header_row = QHBoxLayout()
        current_header_row.setContentsMargins(0, 0, 0, 0)
        current_header_row.setSpacing(12)

        self.current_release_label = QLabel(
            tr("Current system: {release}").format(
                release=self._current_release.display_label
            )
        )
        self.current_release_label.setObjectName("SystemUpgradeCurrentTitle")
        self.current_release_label.setTextFormat(Qt.TextFormat.PlainText)
        self.current_release_label.setWordWrap(True)
        current_header_row.addWidget(self.current_release_label, stretch=1)

        self.refresh_btn = QPushButton(tr("Refresh"))
        refresh_icon = theme_icon("view-refresh")
        if not refresh_icon.isNull():
            self.refresh_btn.setIcon(refresh_icon)
        self.refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_btn.setToolTip(
            tr("Reload available Fedora releases from upstream")
        )
        self.refresh_btn.setAutoDefault(False)
        self.refresh_btn.setDefault(False)
        self.refresh_btn.clicked.connect(self._on_refresh_releases_clicked)
        current_header_row.addWidget(self.refresh_btn)
        current_layout.addLayout(current_header_row)

        support_divider = QFrame()
        support_divider.setObjectName("SystemUpgradeSupportDivider")
        support_divider.setFixedHeight(1)
        current_layout.addWidget(support_divider)

        self.current_support_panel = QFrame()
        self.current_support_panel.setObjectName("SystemUpgradeSupportPanel")
        self.current_support_panel.setAttribute(
            Qt.WidgetAttribute.WA_StyledBackground, True
        )
        self.current_support_panel.setProperty("supportTone", "info")
        support_panel_policy = self.current_support_panel.sizePolicy()
        support_panel_policy.setHeightForWidth(True)
        support_panel_policy.setVerticalPolicy(QSizePolicy.Policy.Minimum)
        self.current_support_panel.setSizePolicy(support_panel_policy)
        support_layout = QVBoxLayout(self.current_support_panel)
        support_layout.setContentsMargins(12, 10, 12, 10)
        support_layout.setSpacing(4)

        self.current_support_heading_label = QLabel(tr("OS support end date"))
        self.current_support_heading_label.setObjectName("SystemUpgradeSupportHeading")
        self.current_support_heading_label.setTextFormat(Qt.TextFormat.PlainText)
        self.current_support_heading_label.setWordWrap(True)
        support_layout.addWidget(self.current_support_heading_label)

        self.current_support_date_label = QLabel()
        self.current_support_date_label.setObjectName("SystemUpgradeSupportLabel")
        self.current_support_date_label.setTextFormat(Qt.TextFormat.PlainText)
        self.current_support_date_label.setWordWrap(True)

        self.current_support_badge = QLabel()
        self.current_support_badge.setObjectName("SystemUpgradeSupportBadge")
        self.current_support_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.current_support_badge.setWordWrap(True)
        self.current_support_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.current_support_badge.setProperty("supportTone", "info")
        self.current_support_badge.setAccessibleDescription(
            tr("Installed OS support status")
        )
        self.current_support_badge.setSizePolicy(
            QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred
        )

        self.current_support_summary_layout = QFormLayout()
        self.current_support_summary_layout.setContentsMargins(0, 0, 0, 0)
        self.current_support_summary_layout.setHorizontalSpacing(10)
        self.current_support_summary_layout.setVerticalSpacing(4)
        self.current_support_summary_layout.setRowWrapPolicy(
            QFormLayout.RowWrapPolicy.WrapLongRows
        )
        self.current_support_summary_layout.setLabelAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.current_support_summary_layout.setFormAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.current_support_summary_layout.addRow(
            self.current_support_date_label, self.current_support_badge
        )
        support_layout.addLayout(self.current_support_summary_layout)

        self.current_support_detail_label = QLabel()
        self.current_support_detail_label.setObjectName("SystemUpgradeSupportDetail")
        self.current_support_detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.current_support_detail_label.setProperty("supportTone", "info")
        self.current_support_detail_label.setWordWrap(True)
        self.current_support_detail_label.setSizePolicy(
            QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum
        )
        support_layout.addWidget(self.current_support_detail_label)
        current_layout.addWidget(self.current_support_panel)

        self.discovery_status_label = QLabel()
        self.discovery_status_label.setObjectName("SubtleHelpLabel")
        self.discovery_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.discovery_status_label.setWordWrap(True)
        current_layout.addWidget(self.discovery_status_label)
        root.addWidget(self.current_card)

        self.pages = QStackedWidget()
        root.addWidget(self.pages, stretch=1)

        def _wrap_page_scroll(page: QWidget) -> QScrollArea:
            scroll = QScrollArea()
            scroll.setObjectName("SystemUpgradePageScroll")
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setWidgetResizable(True)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            if (viewport := scroll.viewport()) is not None:
                viewport.setAutoFillBackground(False)
            scroll.setWidget(page)
            page.setAutoFillBackground(False)
            return scroll

        # Page 0: Target release selection
        page1 = QWidget()
        page1_layout = QVBoxLayout(page1)
        page1_layout.setContentsMargins(0, 0, 0, 0)
        page1_layout.setSpacing(10)

        target_heading = QLabel(tr("Choose target Fedora release"))
        target_heading.setObjectName("SectionHeadingLabel")
        target_heading.setTextFormat(Qt.TextFormat.PlainText)
        page1_layout.addWidget(target_heading)

        self.target_list = QListWidget()
        self.target_list.setObjectName("SystemUpgradeTargetList")
        self.target_list.setAccessibleName(tr("Available Fedora upgrade targets"))
        self.target_list.setMinimumHeight(100)
        self.target_list.currentRowChanged.connect(self._on_target_row_changed)
        page1_layout.addWidget(self.target_list, stretch=1)

        manual_row = QHBoxLayout()
        manual_row.setContentsMargins(0, 0, 0, 0)
        manual_row.setSpacing(10)

        manual_label = QLabel(tr("Target release version ($releasever):"))
        manual_label.setTextFormat(Qt.TextFormat.PlainText)
        manual_row.addWidget(manual_label)

        self.target_input = QLineEdit()
        self.target_input.setAccessibleName(tr("Target Fedora release version"))
        self.target_input.setPlaceholderText(tr("e.g. 43 or rawhide"))
        self.target_input.textEdited.connect(self._on_target_input_edited)
        manual_label.setBuddy(self.target_input)
        manual_row.addWidget(self.target_input, stretch=1)
        page1_layout.addLayout(manual_row)

        self.step1_notice_card = QFrame()
        self.step1_notice_card.setObjectName("SystemUpgradeNoticeCard")
        self.step1_notice_card.setProperty("noticeTone", "info")
        s1_notice_layout = QVBoxLayout(self.step1_notice_card)
        s1_notice_layout.setContentsMargins(*COMPACT_CARD_MARGINS)
        self.step1_notice_label = QLabel()
        self.step1_notice_label.setObjectName("SystemUpgradeNoticeText")
        self.step1_notice_label.setTextFormat(Qt.TextFormat.PlainText)
        self.step1_notice_label.setWordWrap(True)
        s1_notice_layout.addWidget(self.step1_notice_label)
        page1_layout.addWidget(self.step1_notice_card)

        self.pages.addWidget(_wrap_page_scroll(page1))

        # Page 1: Upgrade options & offline boot safety
        page2 = QWidget()
        page2_layout = QVBoxLayout(page2)
        page2_layout.setContentsMargins(0, 0, 0, 0)
        page2_layout.setSpacing(10)

        self.step2_summary_label = QLabel()
        self.step2_summary_label.setObjectName("SectionHeadingLabel")
        self.step2_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.step2_summary_label.setWordWrap(True)
        page2_layout.addWidget(self.step2_summary_label)

        mode_card = QFrame()
        mode_card.setObjectName("StatsFrame")
        mode_layout = QVBoxLayout(mode_card)
        mode_layout.setContentsMargins(14, 12, 14, 12)
        mode_layout.setSpacing(8)

        mode_heading = QLabel(tr("Upgrade resolution mode"))
        mode_heading.setObjectName("SectionHeadingLabel")
        mode_heading.setTextFormat(Qt.TextFormat.PlainText)
        mode_layout.addWidget(mode_heading)

        self.mode_group = QButtonGroup(self)
        self.distrosync_radio = QRadioButton(
            tr("Synchronize distribution packages (distrosync, recommended)")
        )
        self.distrosync_radio.setChecked(True)
        self.mode_group.addButton(self.distrosync_radio)
        mode_layout.addWidget(self.distrosync_radio)

        distrosync_help = QLabel(
            tr(
                "Aligns installed packages to the versions shipped in the target Fedora "
                "repositories, permitting downgrades where needed."
            )
        )
        distrosync_help.setObjectName("SubtleHelpLabel")
        distrosync_help.setTextFormat(Qt.TextFormat.PlainText)
        distrosync_help.setWordWrap(True)
        mode_layout.addWidget(distrosync_help)

        self.upgrade_radio = QRadioButton(tr("Upgrade packages only (upgrade)"))
        self.mode_group.addButton(self.upgrade_radio)
        mode_layout.addWidget(self.upgrade_radio)

        upgrade_help = QLabel(
            tr(
                "Upgrades installed packages toward the target Fedora release without "
                "downgrading existing packages."
            )
        )
        upgrade_help.setObjectName("SubtleHelpLabel")
        upgrade_help.setTextFormat(Qt.TextFormat.PlainText)
        upgrade_help.setWordWrap(True)
        mode_layout.addWidget(upgrade_help)
        page2_layout.addWidget(mode_card)

        conflict_card = QFrame()
        conflict_card.setObjectName("StatsFrame")
        conflict_layout = QVBoxLayout(conflict_card)
        conflict_layout.setContentsMargins(14, 10, 14, 10)
        conflict_layout.setSpacing(4)

        self.allow_erasing_checkbox = QCheckBox(
            tr("Allow erasing conflicting packages if required (--allowerasing)")
        )
        conflict_layout.addWidget(self.allow_erasing_checkbox)

        conflict_help = QLabel(
            tr(
                "Allows DNF5 to remove obsolete or conflicting third-party packages if "
                "dependency resolution fails without erasure."
            )
        )
        conflict_help.setObjectName("SubtleHelpLabel")
        conflict_help.setTextFormat(Qt.TextFormat.PlainText)
        conflict_help.setWordWrap(True)
        conflict_layout.addWidget(conflict_help)
        page2_layout.addWidget(conflict_card)

        self.step2_warning_card = QFrame()
        self.step2_warning_card.setObjectName("SystemUpgradeNoticeCard")
        self.step2_warning_card.setProperty("noticeTone", "warn")
        s2_warn_layout = QVBoxLayout(self.step2_warning_card)
        s2_warn_layout.setContentsMargins(12, 8, 12, 8)
        self.step2_warning_label = QLabel()
        self.step2_warning_label.setObjectName("SystemUpgradeNoticeText")
        self.step2_warning_label.setTextFormat(Qt.TextFormat.PlainText)
        self.step2_warning_label.setWordWrap(True)
        s2_warn_layout.addWidget(self.step2_warning_label)
        self.step2_warning_card.setVisible(False)
        page2_layout.addWidget(self.step2_warning_card)

        readiness_card = QFrame()
        readiness_card.setObjectName("StatsFrame")
        readiness_layout = QVBoxLayout(readiness_card)
        readiness_layout.setContentsMargins(14, 12, 14, 12)
        readiness_layout.setSpacing(8)

        readiness_header = QHBoxLayout()
        readiness_header.setContentsMargins(0, 0, 0, 0)
        readiness_header.setSpacing(SPACE_SM)
        readiness_heading = QLabel(tr("Readiness checks (before staging)"))
        readiness_heading.setObjectName("SectionHeadingLabel")
        readiness_heading.setTextFormat(Qt.TextFormat.PlainText)
        readiness_header.addWidget(readiness_heading, stretch=1)
        self.readiness_refresh_btn = QPushButton(tr("Run checks"))
        readiness_icon = theme_icon("view-refresh")
        if not readiness_icon.isNull():
            self.readiness_refresh_btn.setIcon(readiness_icon)
        self.readiness_refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.readiness_refresh_btn.setToolTip(
            tr("Re-run disk space, network, and repository readiness checks")
        )
        self.readiness_refresh_btn.clicked.connect(self._request_readiness_refresh)
        readiness_header.addWidget(self.readiness_refresh_btn)
        readiness_layout.addLayout(readiness_header)

        self.readiness_status_label = QLabel(tr("Readiness checks have not run yet."))
        self.readiness_status_label.setObjectName("SubtleHelpLabel")
        self.readiness_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.readiness_status_label.setWordWrap(True)
        readiness_layout.addWidget(self.readiness_status_label)

        self.readiness_details_label = QLabel()
        self.readiness_details_label.setObjectName("SystemUpgradeNoticeText")
        self.readiness_details_label.setTextFormat(Qt.TextFormat.RichText)
        self.readiness_details_label.setOpenExternalLinks(False)
        self.readiness_details_label.setWordWrap(True)
        self.readiness_details_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.readiness_details_label.setVisible(False)
        readiness_layout.addWidget(self.readiness_details_label)
        page2_layout.addWidget(readiness_card)

        safety_card = QFrame()
        safety_card.setObjectName("SystemUpgradeNoticeCard")
        safety_card.setProperty("noticeTone", "info")
        safety_layout = QVBoxLayout(safety_card)
        safety_layout.setContentsMargins(12, 8, 12, 8)
        safety_label = QLabel(
            tr(
                "Dendro resolves the full plan first, prompts before importing any new "
                "Fedora release GPG keys, downloads all packages cleanly, and stages the "
                "system upgrade strictly for your next boot. After reboot, confirm the new "
                "release and review offline logs before retrying if anything failed."
            )
        )
        safety_label.setObjectName("SystemUpgradeNoticeText")
        safety_label.setTextFormat(Qt.TextFormat.PlainText)
        safety_label.setWordWrap(True)
        safety_layout.addWidget(safety_label)
        page2_layout.addWidget(safety_card)
        page2_layout.addStretch(1)

        self.pages.addWidget(_wrap_page_scroll(page2))

        # Footer wizard buttons
        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 0, 0, 0)
        btn_row.setSpacing(SPACE_SM)

        self.cancel_button = QPushButton(tr("Cancel"))
        cancel_icon = theme_icon("process-stop")
        if not cancel_icon.isNull():
            self.cancel_button.setIcon(cancel_icon)
        self.cancel_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_button.clicked.connect(self.reject)
        btn_row.addWidget(self.cancel_button)

        btn_row.addStretch(1)

        self.back_button = QPushButton(tr("Back"))
        self.back_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.back_button.clicked.connect(self._on_back_clicked)
        self.back_button.setVisible(False)
        btn_row.addWidget(self.back_button)

        self.next_button = QPushButton(tr("Next"))
        self.next_button.setObjectName("ApplyButton")
        self.next_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.next_button.clicked.connect(self._on_next_clicked)
        self.next_button.setDefault(True)
        btn_row.addWidget(self.next_button)

        self.resolve_button = QPushButton(tr("Resolve Upgrade Plan"))
        self.resolve_button.setObjectName("ApplyButton")
        ok_icon = theme_icon("dialog-ok-apply")
        if not ok_icon.isNull():
            self.resolve_button.setIcon(ok_icon)
        self.resolve_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.resolve_button.clicked.connect(self._on_resolve_clicked)
        self.resolve_button.setVisible(False)
        btn_row.addWidget(self.resolve_button)

        root.addLayout(btn_row)

    def _on_back_clicked(self) -> None:
        self._go_to_step(0)

    def _on_next_clicked(self) -> None:
        self._go_to_step(1)

    def _request_readiness_refresh(self) -> None:
        if self._readiness_pending:
            return
        target = self._validated_releasever.strip()
        if not target:
            normalized, error, _warning = validate_target_releasever(
                self.target_input.text(), self._current_release
            )
            if error or not normalized:
                self.set_readiness_error(
                    tr("Select a target release first"),
                    error
                    or tr(
                        "Choose a valid Fedora target release before running readiness checks."
                    ),
                )
                return
            target = normalized
        self._readiness_report = None
        self._readiness_target = target
        self._readiness_pending = True
        self.readiness_refresh_btn.setEnabled(False)
        self.readiness_status_label.setText(
            tr("Checking disk space, network, and repository readiness…")
        )
        self.readiness_details_label.setVisible(False)
        self.readiness_details_label.clear()
        self.readiness_requested.emit(target)

    def _maybe_request_readiness(self, target: str) -> None:
        if not target:
            return
        if self._readiness_pending and self._readiness_target == target:
            return
        if (
            self._readiness_report is not None
            and self._readiness_report.target_releasever == target
        ):
            return
        self._request_readiness_refresh()

    def set_readiness_loading(self, target: str = "") -> None:
        self._readiness_pending = True
        if target:
            self._readiness_target = target
        self.readiness_refresh_btn.setEnabled(False)
        self.readiness_status_label.setText(
            tr("Checking disk space, network, and repository readiness…")
        )
        self.readiness_details_label.setVisible(False)
        self.readiness_details_label.clear()

    def set_readiness_error(self, title: str, detail: str, *, target: str = "") -> None:
        if (
            target
            and self._validated_releasever
            and target != self._validated_releasever
        ):
            return
        self._readiness_pending = False
        self.readiness_refresh_btn.setEnabled(True)
        self.readiness_status_label.setText(title)
        self.readiness_details_label.setText(f"<p>{html.escape(detail)}</p>")
        self.readiness_details_label.setVisible(bool(detail))

    def set_readiness_report(self, report: ReleaseUpgradeReadinessReport) -> None:
        if (
            self._validated_releasever
            and report.target_releasever
            and report.target_releasever != self._validated_releasever
        ):
            return
        self._readiness_pending = False
        self._readiness_report = report
        self._readiness_target = report.target_releasever
        self.readiness_refresh_btn.setEnabled(True)

        if report.blocker_count:
            summary = tr(
                "Readiness checks found {blockers} blocker(s) and {warnings} warning(s). Resolve the blockers before staging."
            ).format(blockers=report.blocker_count, warnings=report.warning_count)
        elif report.warning_count:
            summary = tr(
                "Readiness checks found {warnings} warning(s). Review them before staging the upgrade."
            ).format(warnings=report.warning_count)
        else:
            summary = tr(
                "Readiness checks found no blockers. Review the details below before staging."
            )
        self.readiness_status_label.setText(summary)
        self.readiness_details_label.setText(self._format_readiness_report_html(report))
        self.readiness_details_label.setVisible(True)

        # Hard blockers disable resolve.
        if report.has_blockers:
            self.resolve_button.setEnabled(False)
        else:
            # Keep existing validation state; resolve may still be enabled.
            self._validate_and_refresh()

    def _format_readiness_report_html(
        self, report: ReleaseUpgradeReadinessReport
    ) -> str:
        palette = THEMES_CONFIG[
            get_resolved_theme_key(_current_theme_choice(), allow_blocking=False)
        ]
        muted_color = html.escape(palette["text_secondary"], quote=True)
        severity_label = {
            ReadinessSeverity.BLOCKER: tr("BLOCKER"),
            ReadinessSeverity.WARNING: tr("WARNING"),
            ReadinessSeverity.INFO: tr("INFO"),
            ReadinessSeverity.OK: tr("OK"),
            ReadinessSeverity.UNAVAILABLE: tr("UNAVAILABLE"),
        }
        severity_color = {
            ReadinessSeverity.BLOCKER: palette["badge_fg_missing"],
            ReadinessSeverity.WARNING: palette["badge_fg_queued_in"],
            ReadinessSeverity.INFO: palette["badge_fg_update"],
            ReadinessSeverity.OK: palette["badge_fg_installed"],
            ReadinessSeverity.UNAVAILABLE: palette["text_secondary"],
        }
        parts: list[str] = []
        for finding in report.findings:
            label = html.escape(
                severity_label.get(finding.severity, finding.severity.value.upper())
            )
            color = html.escape(
                severity_color.get(finding.severity, palette["text_secondary"]),
                quote=True,
            )
            title = html.escape(finding.title)
            detail = html.escape(finding.detail)
            guidance = html.escape(finding.guidance)
            block = (
                f"<p style='margin:0 0 6px 0;'>"
                f"<b style='color:{color};'>[{label}]</b> <b>{title}</b><br/>"
                f"<span>{detail}</span>"
            )
            if guidance:
                block += f"<br/><span><i>{html.escape(tr('Guidance:'))} {guidance}</i></span>"
            block += "</p>"
            parts.append(block)

        # Repo summary (compact).
        enabled_third_party = report.enabled_third_party_repos
        if enabled_third_party:
            repo_items = "".join(
                f"<li><code>{html.escape(r.repo_id)}</code>"
                + (
                    f" — {html.escape(r.name)}"
                    if r.name and r.name != r.repo_id
                    else ""
                )
                + (
                    f" <span style='color:{muted_color};'>({html.escape(r.url_hint)})</span>"
                    if r.url_hint
                    else ""
                )
                + "</li>"
                for r in enabled_third_party[:12]
            )
            if len(enabled_third_party) > 12:
                more_text = tr("… and {count} more").format(
                    count=len(enabled_third_party) - 12
                )
                repo_items += f"<li>{html.escape(more_text)}</li>"
            parts.append(
                "<p style='margin:6px 0 2px 0;'><b>"
                + html.escape(tr("Enabled third-party repositories:"))
                + "</b></p><ul style='margin-top:0;'>"
                + repo_items
                + "</ul>"
            )

        return "".join(parts)


__all__ = ("SystemReleaseUpgradeDialog",)
