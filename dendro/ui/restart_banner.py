# dendro/ui/restart_banner.py
"""Inline post-update restart, desktop session, and service impact banner."""

from __future__ import annotations

import shlex

from PyQt6.QtCore import QEvent, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from dendro.core.host_environment import HostEnvironment
from dendro.core.i18n import tr
from dendro.core.restart_awareness import RestartImpactReport
from dendro.core.system_reboot import RebootCapability
from dendro.ui.fonts import apply_labelled_fonts
from dendro.ui.icons import theme_icon
from dendro.ui.motion import fade_in_widget, hide_widget_instantly
from dendro.ui.offline_banner import _ActionFlowLayout


class RestartImpactBanner(QFrame):
    """Actionable post-update awareness bar for reboot, session, and services."""

    reboot_requested = pyqtSignal()
    dismissed = pyqtSignal()
    command_copied = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("RestartImpactBanner")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setProperty("restartPhase", "reboot")

        self._report: RestartImpactReport | None = None
        self._environment: HostEnvironment = HostEnvironment.traditional()
        self._reboot_capability: RebootCapability = RebootCapability.UNAVAILABLE

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 8, 14, 8)
        layout.setSpacing(6)

        info_row = QHBoxLayout()
        info_row.setContentsMargins(0, 0, 0, 0)
        info_row.setSpacing(10)

        self.icon_label = QLabel()
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        info_row.addWidget(self.icon_label, alignment=Qt.AlignmentFlag.AlignTop)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)

        headline_row = QHBoxLayout()
        headline_row.setContentsMargins(0, 0, 0, 0)
        headline_row.setSpacing(8)

        self.badge_label = QLabel()
        self.badge_label.setObjectName("RestartBannerBadge")
        self.badge_label.setTextFormat(Qt.TextFormat.PlainText)
        headline_row.addWidget(self.badge_label)

        self.title_label = QLabel()
        self.title_label.setObjectName("RestartBannerTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        headline_row.addWidget(self.title_label, stretch=1)
        text_col.addLayout(headline_row)

        self.detail_label = QLabel()
        self.detail_label.setObjectName("RestartBannerDetail")
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_label.setWordWrap(True)
        text_col.addWidget(self.detail_label)

        info_row.addLayout(text_col, stretch=1)
        layout.addLayout(info_row)

        actions_container = QWidget(self)
        actions_layout = _ActionFlowLayout(actions_container, h_spacing=8, v_spacing=6)
        actions_layout.setContentsMargins(0, 0, 0, 0)

        self.reboot_btn = QPushButton(tr("Restart Now…"))
        self.reboot_btn.setObjectName("ApplyButton")
        self.reboot_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reboot_btn.clicked.connect(self.reboot_requested.emit)
        actions_layout.addWidget(self.reboot_btn)

        self.copy_services_btn = QPushButton(tr("Copy Service Restart Command"))
        self.copy_services_btn.setObjectName("HeaderToolBtn")
        self.copy_services_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_services_btn.clicked.connect(self._copy_service_restart_command)
        actions_layout.addWidget(self.copy_services_btn)

        self.dismiss_btn = QPushButton(tr("Dismiss"))
        self.dismiss_btn.setObjectName("HeaderToolBtn")
        self.dismiss_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.dismiss_btn.clicked.connect(self._on_dismiss_clicked)
        actions_layout.addWidget(self.dismiss_btn)

        layout.addWidget(actions_container)
        apply_labelled_fonts(self)
        self.setVisible(False)

    def _service_restart_command(self) -> str:
        if self._report is None or not self._report.affected_services:
            return ""
        valid_units = [
            unit.strip()
            for unit in self._report.affected_services
            if isinstance(unit, str) and unit.strip()
        ]
        if not valid_units:
            return ""
        units = " ".join(shlex.quote(unit) for unit in valid_units)
        if any(unit.startswith("-") for unit in valid_units):
            return f"sudo systemctl restart -- {units}"
        return f"sudo systemctl restart {units}"

    def _copy_service_restart_command(self) -> None:
        command = self._service_restart_command()
        if not command:
            return
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        clipboard.setText(command)
        self.command_copied.emit(
            tr("Copied command to clipboard: {command}").format(command=command)
        )

    def _on_dismiss_clicked(self) -> None:
        self.clear_report()
        self.dismissed.emit()

    def clear_report(self) -> None:
        """Hide and reset the post-update restart banner."""
        self._report = None
        self.icon_label.clear()
        self.icon_label.setVisible(False)
        self.badge_label.clear()
        self.title_label.clear()
        self.detail_label.clear()
        self.reboot_btn.setVisible(False)
        self.reboot_btn.setToolTip("")
        self.copy_services_btn.setVisible(False)
        self.copy_services_btn.setToolTip("")
        hide_widget_instantly(self)

    def set_restart_report(
        self,
        report: RestartImpactReport | None,
        *,
        environment: HostEnvironment | None = None,
        reboot_capability: RebootCapability = RebootCapability.UNAVAILABLE,
    ) -> None:
        """Populate and show the banner when ``report`` indicates action is useful."""
        self._report = report
        if environment is not None:
            self._environment = environment
        self._reboot_capability = reboot_capability

        if report is None or not report.has_any_impact:
            self.clear_report()
            return

        phase = report.phase
        if self.property("restartPhase") != phase:
            self.setProperty("restartPhase", phase)
            if (style := self.style()) is not None:
                style.unpolish(self)
                style.polish(self)

        icon = (
            theme_icon("system-reboot", "view-refresh")
            if report.reboot_required
            else theme_icon("dialog-information", "emblem-system")
        )
        if not icon.isNull():
            self.icon_label.setPixmap(icon.pixmap(20, 20))
            self.icon_label.setVisible(True)
        else:
            self.icon_label.clear()
            self.icon_label.setVisible(False)
        self.badge_label.setText(report.badge_text())
        self.title_label.setText(report.headline())
        self.detail_label.setText(report.detail_text())

        can_reboot = (
            report.reboot_required
            and self._environment.supports_host_reboot_control
            and self._reboot_capability.can_trigger_immediately
        )
        self.reboot_btn.setVisible(can_reboot)
        self.reboot_btn.setToolTip(
            tr("Restart the computer cleanly so kernel and system updates take effect")
            if can_reboot
            else ""
        )

        restart_command = self._service_restart_command()
        has_services = bool(restart_command)
        self.copy_services_btn.setVisible(has_services)
        self.copy_services_btn.setToolTip(restart_command if has_services else "")

        if self.isHidden():
            fade_in_widget(self)
        if (layout := self.layout()) is not None:
            layout.invalidate()
        self.updateGeometry()

    def changeEvent(self, event) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange and hasattr(self, "title_label"):
            apply_labelled_fonts(self)
        if event.type() in (
            QEvent.Type.FontChange,
            QEvent.Type.StyleChange,
            QEvent.Type.LayoutDirectionChange,
        ):
            if (layout := self.layout()) is not None:
                layout.invalidate()
            self.updateGeometry()

    def retranslate(self) -> None:
        self.reboot_btn.setText(tr("Restart Now…"))
        self.copy_services_btn.setText(tr("Copy Service Restart Command"))
        self.dismiss_btn.setText(tr("Dismiss"))
        if self._report is not None and self._report.has_any_impact:
            self.set_restart_report(
                self._report,
                environment=self._environment,
                reboot_capability=self._reboot_capability,
            )


__all__ = ("RestartImpactBanner",)
