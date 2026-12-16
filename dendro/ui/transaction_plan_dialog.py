"""Review dialog for one structured DNF5 daemon transaction plan.

The dialog receives the in-memory ``TransactionPlan`` capability returned by
``Goal.resolve``.  It does not parse a command-line simulation or reconstruct a
transaction from display text.
"""

from __future__ import annotations

import html

from PyQt6.QtCore import QEvent, Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from dendro.core.dnf5daemon import TransactionPlan, _signed_size, format_byte_size
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.release_upgrade_readiness import (
    ReadinessFinding,
    ReadinessSeverity,
    ReleaseUpgradeReadinessReport,
    RepoRiskSummary,
    assess_release_upgrade_plan_readiness,
)
from dendro.core.restart_awareness import (
    analyze_changes_restart_impact,
    analyze_transaction_plan_restart_impact,
)
from dendro.core.settings import get_app_settings
from dendro.ui.design_tokens import DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.styles import get_delegate_palette
from dendro.ui.theme_coordinator import _read_theme_setting
from dendro.ui.window_placement import fit_size_to_available_geometry

_VALID_FINISH_ACTIONS: frozenset[str] = frozenset({"reboot", "poweroff"})


def _current_theme_choice() -> str:
    raw = _read_theme_setting(get_app_settings())
    return raw.strip() if isinstance(raw, str) and raw.strip() else "auto"


class TransactionPlanReviewDialog(QDialog):
    """Present a daemon-resolved plan and require an explicit execution choice."""

    def __init__(
        self,
        plan: TransactionPlan,
        parent: QWidget | None = None,
        *,
        readiness_report: ReleaseUpgradeReadinessReport | None = None,
    ) -> None:
        super().__init__(parent)
        self.setModal(True)
        self._plan = plan
        self._readiness_report = readiness_report
        if plan.request.is_system_upgrade:
            self.setWindowTitle(
                tr("Review Fedora {target} System Upgrade Plan").format(
                    target=plan.request.system_upgrade_releasever
                )
            )
            fit_size_to_available_geometry(self, 780, 560)
            self.setMinimumSize(min(540, self.width()), min(420, self.height()))
        else:
            self.setWindowTitle(tr("Review DNF5 Transaction Plan"))
            fit_size_to_available_geometry(self, 760, 500)
            self.setMinimumSize(min(520, self.width()), min(360, self.height()))
        self._init_ui()
        apply_labelled_fonts(self)

    def stage_for_next_boot(self) -> bool:
        """Report whether the user chose to apply or pre-stage this plan offline."""
        if self._plan.request.is_system_upgrade:
            return True
        return self.stage_checkbox.isChecked()

    def stage_download_only(self) -> bool:
        """Report whether offline staging should only pre-download packages."""
        return self.stage_for_next_boot() and self.download_only_checkbox.isChecked()

    def stage_finish_action(self) -> str:
        """Return ``'reboot'`` or ``'poweroff'`` for offline boot completion."""
        if not self.stage_for_next_boot():
            return "reboot"
        raw = self.finish_action_combo.currentData()
        return (
            raw if isinstance(raw, str) and raw in _VALID_FINISH_ACTIONS else "reboot"
        )

    def transaction_comment(self) -> str:
        """Return the optional user-entered transaction comment, stripped."""
        return self.comment_input.text().replace("\x00", "").strip()

    def _sync_offline_controls(self) -> None:
        staged = self.stage_for_next_boot()
        self.offline_options_frame.setVisible(staged)
        if (
            hasattr(self, "restart_impact_note")
            and self.restart_impact_note is not None
        ):
            self.restart_impact_note.setVisible(
                not staged and self._restart_impact.has_any_impact
            )
        if not self._plan.has_critical_system_removal:
            if not staged:
                self.execute_button.setText(tr("Execute and Authenticate"))
            elif self.download_only_checkbox.isChecked():
                self.execute_button.setText(tr("Download and Pre-Stage"))
            else:
                self.execute_button.setText(tr("Stage for Next Boot"))

    def _build_plan_readiness_report(self) -> ReleaseUpgradeReadinessReport:
        target = self._plan.request.system_upgrade_releasever
        base = self._readiness_report
        repo_summaries: tuple[RepoRiskSummary, ...] = ()
        network_available: bool | None = None
        wizard_context_available = False
        if base is not None and base.target_releasever == target:
            wizard_context_available = True
            repo_summaries = base.repo_summaries
            network_available = base.network_available

        report = assess_release_upgrade_plan_readiness(
            plan=self._plan,
            current_release=None,
            target_releasever=target,
            environment=None,
            repo_summaries=repo_summaries,
            in_flatpak=None,
        )

        # Preserve network probe result / wizard context from preflight.
        findings = list(report.findings)
        if wizard_context_available:
            if network_available is True:
                findings.insert(
                    0,
                    ReadinessFinding(
                        severity=ReadinessSeverity.OK,
                        title=tr(
                            "Network connectivity was confirmed earlier (best effort)"
                        ),
                        detail=tr(
                            "Dendro reached Fedora endpoints during preflight. Individual mirrors can still fail during download."
                        ),
                    ),
                )
            elif network_available is False:
                findings.insert(
                    0,
                    ReadinessFinding(
                        severity=ReadinessSeverity.WARNING,
                        title=tr(
                            "Network connectivity was not confirmed during preflight"
                        ),
                        detail=tr(
                            "The earlier preflight could not confirm access to Fedora endpoints. Downloading the upgrade requires working mirror access."
                        ),
                        guidance=tr("Check network/DNS/proxy access before staging."),
                    ),
                )
        else:
            if base is not None and base.target_releasever != target:
                detail = tr(
                    "The stored wizard readiness report was for Fedora {old_target}, but this plan targets Fedora {new_target}. Disk space was still checked against this plan."
                ).format(old_target=base.target_releasever, new_target=target)
            else:
                detail = tr(
                    "This plan review does not have the wizard's preflight repository/network summary. Disk space was still checked against the resolved download size when possible."
                )
            findings.insert(
                0,
                ReadinessFinding(
                    severity=ReadinessSeverity.UNAVAILABLE,
                    title=tr("Wizard readiness checks were not attached to this plan"),
                    detail=detail,
                    guidance=tr(
                        "Review enabled third-party repositories and confirm network/mirror access before staging the upgrade."
                    ),
                ),
            )
            # The plan-readiness assessor cannot distinguish "no repos found"
            # from "no wizard context"; replace its generic unavailable note.
            findings = [
                f
                for f in findings
                if f.title != tr("Repository origin summary unavailable")
            ]
        return ReleaseUpgradeReadinessReport(
            target_releasever=report.target_releasever,
            findings=tuple(findings),
            repo_summaries=report.repo_summaries,
            disk_checks=report.disk_checks,
            plan_impact=report.plan_impact,
            network_probe_url=report.network_probe_url,
            network_available=network_available if wizard_context_available else None,
        )

    def _add_release_upgrade_safeguards(self, layout: QVBoxLayout) -> None:
        report = self._build_plan_readiness_report()

        frame = QFrame()
        frame.setObjectName("StatsFrame")
        frame_layout = QVBoxLayout(frame)
        frame_layout.setContentsMargins(14, 12, 14, 12)
        frame_layout.setSpacing(6)

        heading = QLabel(tr("Release upgrade safeguards (review before staging)"))
        heading.setObjectName("SectionHeadingLabel")
        heading.setTextFormat(Qt.TextFormat.PlainText)
        frame_layout.addWidget(heading)

        intro = QLabel(
            tr(
                "This upgrade is staged as an offline transaction. Rebooting only starts the offline apply — "
                "confirm completion after boot and use recovery options if it does not finish."
            )
        )
        intro.setObjectName("SubtleHelpLabel")
        intro.setWordWrap(True)
        intro.setTextFormat(Qt.TextFormat.PlainText)
        frame_layout.addWidget(intro)

        severity_label = {
            ReadinessSeverity.BLOCKER: tr("BLOCKER"),
            ReadinessSeverity.WARNING: tr("WARNING"),
            ReadinessSeverity.INFO: tr("INFO"),
            ReadinessSeverity.OK: tr("OK"),
            ReadinessSeverity.UNAVAILABLE: tr("UNAVAILABLE"),
        }
        palette = get_delegate_palette(_current_theme_choice())
        severity_color = {
            ReadinessSeverity.BLOCKER: palette["badge_fg_missing"].name(),
            ReadinessSeverity.WARNING: palette["badge_fg_queued_in"].name(),
            ReadinessSeverity.INFO: palette["accent"].name(),
            ReadinessSeverity.OK: palette["badge_fg_installed"].name(),
            ReadinessSeverity.UNAVAILABLE: palette["text_dim"].name(),
        }
        default_color = palette["text_dim"].name()

        # Show only the most relevant findings (avoid overwhelming the dialog).
        for finding in report.findings:
            # Skip generic "host is fedora" OK in this context.
            if finding.severity is ReadinessSeverity.OK and finding.title == tr(
                "Host appears to be a Fedora RPM system"
            ):
                continue
            color = severity_color.get(finding.severity, default_color)
            label = severity_label.get(finding.severity, finding.severity.value.upper())
            text = QLabel(
                f"<p style='margin:0;'>"
                f"<b style='color:{color};'>[{html.escape(label)}]</b> "
                f"<b>{html.escape(finding.title)}</b><br/>"
                f"<span>{html.escape(finding.detail)}</span>"
                + (
                    f"<br/><span><i>{html.escape(tr('Guidance:'))} {html.escape(finding.guidance)}</i></span>"
                    if finding.guidance
                    else ""
                )
                + "</p>"
            )
            text.setTextFormat(Qt.TextFormat.RichText)
            text.setOpenExternalLinks(False)
            text.setWordWrap(True)
            text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            frame_layout.addWidget(text)

        layout.addWidget(frame)

    def _summary_cell(
        self, title: str, value: object, *, widget: bool = False
    ) -> QWidget:
        """One label/value pair in the plan summary strip."""
        cell = QWidget()
        cell_layout = QVBoxLayout(cell)
        cell_layout.setContentsMargins(0, 0, 0, 0)
        cell_layout.setSpacing(2)
        caption = QLabel(title)
        caption.setObjectName("SubtleHelpLabel")
        caption.setTextFormat(Qt.TextFormat.PlainText)
        cell_layout.addWidget(caption)
        if widget and isinstance(value, QWidget):
            cell_layout.addWidget(value)
        else:
            text = QLabel(str(value))
            text.setObjectName("StatFieldValue")
            text.setTextFormat(Qt.TextFormat.PlainText)
            cell_layout.addWidget(text)
        return cell

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        heading = QLabel(
            tr("DNF5 daemon resolved the Fedora {target} release upgrade").format(
                target=self._plan.request.system_upgrade_releasever
            )
            if self._plan.request.is_system_upgrade
            else tr("DNF5 daemon resolved the following changes")
        )
        heading.setObjectName("DialogTitleLabel")
        heading.setTextFormat(Qt.TextFormat.PlainText)
        heading.setWordWrap(True)
        layout.addWidget(heading)

        if self._plan.has_critical_system_removal:
            warning_frame = QFrame()
            warning_frame.setObjectName("PlanWarningCard")
            warning_layout = QVBoxLayout(warning_frame)
            warning_layout.setContentsMargins(14, 12, 14, 12)
            warning_layout.setSpacing(6)
            header_layout = QHBoxLayout()
            header_layout.setSpacing(SPACE_SM)
            warning_icon = theme_icon("dialog-warning")
            if not warning_icon.isNull():
                icon_label = QLabel()
                icon_label.setPixmap(warning_icon.pixmap(22, 22))
                header_layout.addWidget(icon_label)
            title = QLabel(tr("Protected package removal detected"))
            title.setObjectName("PlanWarningTitle")
            title.setTextFormat(Qt.TextFormat.PlainText)
            header_layout.addWidget(title, stretch=1)
            warning_layout.addLayout(header_layout)

            packages = ", ".join(
                html.escape(pkg, quote=True) for pkg in self._plan.critical_removals
            )
            description = QLabel(
                html.escape(
                    tr(
                        "The daemon-resolved plan removes protected packages: {packages}. "
                        "Review every package change before continuing; this may leave the "
                        "system unbootable or without a graphical session."
                    )
                ).format(packages=f"<b>{packages}</b>")
            )
            description.setTextFormat(Qt.TextFormat.RichText)
            description.setWordWrap(True)
            warning_layout.addWidget(description)
            layout.addWidget(warning_frame)
        else:
            safe_layout = QHBoxLayout()
            safe_layout.setSpacing(SPACE_SM)
            icon = theme_icon("emblem-ok-symbolic", "dialog-ok-apply")
            if not icon.isNull():
                safe_icon = QLabel()
                safe_icon.setPixmap(icon.pixmap(20, 20))
                safe_layout.addWidget(safe_icon)
            safe_label = QLabel(
                tr("No protected system package is scheduled for removal.")
            )
            safe_label.setObjectName("PlanSafeLabel")
            safe_label.setTextFormat(Qt.TextFormat.PlainText)
            safe_label.setWordWrap(True)
            safe_layout.addWidget(safe_label, stretch=1)
            layout.addLayout(safe_layout)

        summary = QFrame()
        summary.setObjectName("StatsFrame")
        delta = self._plan.install_size_delta_bytes
        disk_label = QLabel(tr("no change") if delta == 0 else _signed_size(delta))
        disk_label.setObjectName("StatFieldValue")
        disk_label.setTextFormat(Qt.TextFormat.PlainText)
        disk_label.setToolTip(
            tr(
                "Net change in installed size. Removals free the space they report, "
                "so this is the effect on your disk rather than the download size."
            )
        )

        if self._plan.request.is_system_upgrade:
            breakdown = self._plan.summary_breakdown()
            summary_grid = QGridLayout(summary)
            summary_grid.setContentsMargins(12, 10, 12, 10)
            summary_grid.setHorizontalSpacing(18)
            summary_grid.setVerticalSpacing(8)
            mode_label = self._plan.request.system_upgrade_mode or "distrosync"
            summary_grid.addWidget(
                self._summary_cell(
                    tr("Target Release"),
                    tr("Fedora {target} ({mode})").format(
                        target=self._plan.request.system_upgrade_releasever,
                        mode=mode_label,
                    ),
                ),
                0,
                0,
            )
            summary_grid.addWidget(
                self._summary_cell(tr("Upgrades"), format_number(breakdown.upgrades)),
                0,
                1,
            )
            summary_grid.addWidget(
                self._summary_cell(tr("Installs"), format_number(breakdown.installs)),
                0,
                2,
            )
            summary_grid.addWidget(
                self._summary_cell(
                    tr("Downgrades"), format_number(breakdown.downgrades)
                ),
                0,
                3,
            )
            summary_grid.addWidget(
                self._summary_cell(tr("Removals"), format_number(breakdown.removals)),
                1,
                0,
            )
            summary_grid.addWidget(
                self._summary_cell(tr("Obsoletes"), format_number(breakdown.obsoletes)),
                1,
                1,
            )
            summary_grid.addWidget(
                self._summary_cell(
                    tr("Download"),
                    format_byte_size(self._plan.download_size_total_bytes),
                ),
                1,
                2,
            )
            summary_grid.addWidget(
                self._summary_cell(tr("Disk"), disk_label, widget=True),
                1,
                3,
            )
        else:
            summary_layout = QHBoxLayout(summary)
            summary_layout.setContentsMargins(12, 8, 12, 8)
            summary_layout.setSpacing(18)

            active = [item for item in self._plan.items if not item.is_skipped]
            removals = sum(1 for item in active if item.is_removal)
            additions = sum(1 for item in active if not item.is_removal)
            summary_layout.addWidget(
                self._summary_cell(
                    tr("Changes"),
                    tr_plural(
                        "{count} package", "{count} packages", len(active)
                    ).format(count=format_number(len(active))),
                )
            )
            summary_layout.addWidget(
                self._summary_cell(
                    tr("Install / Remove"),
                    f"{format_number(additions)} / {format_number(removals)}",
                )
            )
            summary_layout.addWidget(
                self._summary_cell(
                    tr("Download"),
                    format_byte_size(self._plan.download_size_total_bytes),
                )
            )
            summary_layout.addWidget(
                self._summary_cell(tr("Disk"), disk_label, widget=True)
            )
            summary_layout.addStretch(1)
        layout.addWidget(summary)

        if self._plan.request.is_system_upgrade:
            self._add_release_upgrade_safeguards(layout)

        detail_label = QLabel(tr("Resolved package changes"))
        detail_label.setObjectName("SectionHeadingLabel")
        detail_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(detail_label)

        self.plan_text = QTextEdit()
        self.plan_text.setObjectName("TransactionPlanText")
        self.plan_text.setAccessibleName(tr("Resolved transaction plan"))
        self.plan_text.setReadOnly(True)
        self.plan_text.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.plan_text.setFont(scaled_fixed_font())
        self.plan_text.setPlainText(self._plan.preview_text())
        layout.addWidget(self.plan_text, stretch=1)

        comment_row = QHBoxLayout()
        comment_row.setContentsMargins(0, 0, 0, 0)
        comment_row.setSpacing(8)
        self.comment_label = QLabel(tr("Transaction note (optional):"))
        self.comment_label.setTextFormat(Qt.TextFormat.PlainText)
        self.comment_input = QLineEdit()
        self.comment_input.setObjectName("TransactionCommentInput")
        self.comment_input.setAccessibleName(tr("Transaction history note"))
        self.comment_input.setPlaceholderText(
            tr("Optional note recorded in DNF history (defaults to 'Dendro')")
        )
        self.comment_input.setClearButtonEnabled(True)
        self.comment_input.setMaxLength(500)
        self.comment_input.setToolTip(
            tr(
                "Saved as the DNF5 transaction comment so you can find and identify this change later in History."
            )
        )
        self.comment_label.setBuddy(self.comment_input)
        comment_row.addWidget(self.comment_label)
        comment_row.addWidget(self.comment_input, stretch=1)
        layout.addLayout(comment_row)

        # Applying at the next boot is the safer choice for a large update:
        # nothing changes in the running session and the reboot applies the
        # exact plan shown here.
        self.stage_checkbox = QCheckBox(
            tr("Apply during the next boot (required for system release upgrades)")
            if self._plan.request.is_system_upgrade
            else tr("Apply during the next boot instead of now")
        )
        self.stage_checkbox.setToolTip(
            tr(
                "Fedora system release upgrades must download packages and apply "
                "offline in the clean next-boot environment."
            )
            if self._plan.request.is_system_upgrade
            else tr(
                "Download now and install while the system starts, before the "
                "desktop loads. Use this for large updates or when the current "
                "session should not change."
            )
        )
        if self._plan.request.is_system_upgrade:
            self.stage_checkbox.setChecked(True)
            self.stage_checkbox.setEnabled(False)
        layout.addWidget(self.stage_checkbox)

        self.offline_options_frame = QFrame()
        self.offline_options_frame.setObjectName("StatsFrame")
        offline_layout = QVBoxLayout(self.offline_options_frame)
        offline_layout.setContentsMargins(12, 8, 12, 8)
        offline_layout.setSpacing(8)

        self.download_only_checkbox = QCheckBox(
            tr("Download packages only (pre-stage without scheduling next boot)")
        )
        self.download_only_checkbox.setToolTip(
            tr(
                "Download packages and run the offline test transaction without "
                "arming the next-boot trigger yet. You can schedule or clean it "
                "later from Dendro."
            )
        )
        offline_layout.addWidget(self.download_only_checkbox)

        finish_row = QHBoxLayout()
        finish_row.setContentsMargins(0, 0, 0, 0)
        finish_row.setSpacing(8)
        self.finish_action_label = QLabel(tr("After boot update completes:"))
        self.finish_action_label.setTextFormat(Qt.TextFormat.PlainText)
        finish_row.addWidget(self.finish_action_label)

        self.finish_action_combo = QComboBox()
        self.finish_action_combo.setAccessibleName(tr("After boot update completes"))
        self.finish_action_combo.addItem(tr("Restart system"), "reboot")
        self.finish_action_combo.addItem(tr("Power off system"), "poweroff")
        self.finish_action_combo.setToolTip(
            tr(
                "Choose whether the computer restarts normally or shuts down "
                "after installing offline packages at boot."
            )
        )
        finish_row.addWidget(self.finish_action_combo)
        finish_row.addStretch(1)
        offline_layout.addLayout(finish_row)

        self.offline_options_frame.setVisible(False)
        layout.addWidget(self.offline_options_frame)

        self._restart_impact = (
            analyze_changes_restart_impact(())
            if self._plan.request.is_system_upgrade
            else analyze_transaction_plan_restart_impact(self._plan)
        )
        self.restart_impact_note: QLabel | None = None
        if self._restart_impact.has_any_impact:
            self.restart_impact_note = QLabel(
                f"{self._restart_impact.headline()}. {self._restart_impact.detail_text()}"
            )
            self.restart_impact_note.setObjectName("SubtleHelpLabel")
            self.restart_impact_note.setTextFormat(Qt.TextFormat.PlainText)
            self.restart_impact_note.setWordWrap(True)
            layout.addWidget(self.restart_impact_note)

        button_layout = QHBoxLayout()
        button_layout.setSpacing(SPACE_SM)
        cancel_button = QPushButton(tr("Discard Plan"))
        cancel_icon = theme_icon("process-stop", "dialog-cancel")
        if not cancel_icon.isNull():
            cancel_button.setIcon(cancel_icon)
        cancel_button.setCursor(Qt.CursorShape.PointingHandCursor)
        cancel_button.clicked.connect(self.reject)
        self.cancel_button = cancel_button

        self.execute_button = QPushButton(tr("Execute and Authenticate"))
        self.execute_button.setObjectName("ApplyButton")
        execute_icon = theme_icon("dialog-ok-apply", "emblem-default")
        if not execute_icon.isNull():
            self.execute_button.setIcon(execute_icon)
        self.execute_button.setCursor(Qt.CursorShape.PointingHandCursor)
        if self._plan.has_critical_system_removal:
            self.execute_button.setText(tr("Execute Protected Removal"))
            # Keep the destructive action visually distinct from a routine
            # apply; the accent colour is otherwise identical to "Execute and
            # Authenticate" on a harmless plan.
            self.execute_button.setObjectName("DangerButton")
            self.execute_button.setAutoDefault(False)
            self.execute_button.setDefault(False)
            cancel_button.setDefault(True)
        self.execute_button.clicked.connect(self._on_execute_clicked)

        button_layout.addWidget(cancel_button)
        button_layout.addStretch(1)
        button_layout.addWidget(self.execute_button)
        layout.addLayout(button_layout)

        self.stage_checkbox.toggled.connect(self._sync_offline_controls)
        self.download_only_checkbox.toggled.connect(self._sync_offline_controls)
        self._sync_offline_controls()

        self.setTabOrder(self.plan_text, self.comment_input)
        self.setTabOrder(self.comment_input, self.stage_checkbox)
        self.setTabOrder(self.stage_checkbox, self.download_only_checkbox)
        self.setTabOrder(self.download_only_checkbox, self.finish_action_combo)
        self.setTabOrder(self.finish_action_combo, cancel_button)
        self.setTabOrder(cancel_button, self.execute_button)

    def _on_execute_clicked(self) -> None:
        self.execute_button.setEnabled(False)
        self.accept()

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            if hasattr(self, "plan_text"):
                self.plan_text.setFont(scaled_fixed_font())


__all__ = ("TransactionPlanReviewDialog",)
