# dendro/ui/host_dialogs.py
"""Host-environment notices and standalone local RPM inspection dialog."""

from __future__ import annotations

import contextlib
import html
from typing import Final

from PyQt6.QtCore import QEvent, Qt, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from dendro.core.appstream_catalog import AppStreamCatalog
from dendro.core.backend import LocalRpmInspectionResult, RpmSignatureState
from dendro.core.desktop_entries import SystemDesktopIndex
from dendro.core.host_environment import HostEnvironment
from dendro.core.host_support import format_guidance_text, native_workflow_guidance
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.package_icons import PackageIconRequest, build_local_rpm_icon_request
from dendro.core.taxonomy import category_label, classification_evidence_label
from dendro.core.worker_lifecycle import is_qobject_alive
from dendro.ui.design_tokens import (
    CARD_MARGINS,
    DIALOG_MARGINS,
    ICON_SIZE_HERO,
    SPACE_MD,
    SPACE_SM,
)
from dendro.ui.external_links import open_external_web_url
from dendro.ui.fonts import apply_labelled_fonts, scaled_fixed_font
from dendro.ui.icons import theme_icon
from dendro.ui.package_icons import (
    PackageIconProvider,
    apply_icon_to_label,
    synchronous_fallback_icon,
)
from dendro.ui.window_placement import fit_size_to_available_geometry
from dendro.ui.window_presentation import format_byte_size as _format_byte_size


def _field_name(text: str) -> QLabel:
    """Return a form field name label.

    Field names used to be written as ``<b>Name:</b>`` at each call site, which
    lost them twice over: the extractor treats markup as non-prose, so they
    never reached a catalogue, and translators were handed a tag to reproduce.
    Plain text plus a stylesheet id keeps the emphasis and the message apart.
    """

    label = QLabel(text)
    label.setObjectName("LocalRpmFieldName")
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


_SIGNATURE_TONES: Final[dict[RpmSignatureState, str]] = {
    RpmSignatureState.TRUSTED: "verified",
    RpmSignatureState.UNTRUSTED_OR_MISSING_KEY: "warning",
    RpmSignatureState.UNSIGNED: "unsigned",
    RpmSignatureState.INVALID_OR_TAMPERED: "error",
}


class LocalRpmInstallDialog(QDialog):
    """
    Dedicated dialog for inspecting and installing a local standalone .rpm file.
    Shows package metadata, version comparison if already installed, and dependency requirements.
    """

    install_requested = pyqtSignal(str)

    def __init__(
        self,
        result: LocalRpmInspectionResult,
        parent: QWidget | None = None,
        *,
        host_environment: HostEnvironment | None = None,
        icon_provider: PackageIconProvider | None = None,
    ) -> None:
        super().__init__(parent)
        self.setModal(True)
        self.inspection_result = result
        self._host_environment = (
            host_environment
            if host_environment is not None
            else HostEnvironment.traditional()
        )
        shared_provider = (
            icon_provider
            if icon_provider is not None
            else getattr(parent, "icon_provider", None)
        )
        self._icon_provider: PackageIconProvider | None = (
            shared_provider
            if isinstance(shared_provider, PackageIconProvider)
            and is_qobject_alive(shared_provider)
            and not shared_provider.is_shut_down
            else None
        )
        self._icon_request: PackageIconRequest | None = None
        self._closing = False
        self._refresh_window_title()
        fit_size_to_available_geometry(self, 640, 470)
        self._init_ui()
        if self._icon_provider is not None:
            self._icon_provider.icons_ready.connect(self._on_icons_ready)
        apply_labelled_fonts(self)

    def _refresh_window_title(self) -> None:
        """Write this dialog's title for the current language and capability.

        The dialog is modal, so it is always built under the locale in force and
        the catalogue sweep cannot reach it while it is open: there is nothing to
        re-run. The method exists so the caption is chosen once -- the
        capability test and the message id are easy to get out of step, and its
        two captions are the difference between "install" and "inspect".
        """

        caption = (
            tr("Install Package")
            if self._host_environment.supports_dnf5_daemon_mutations
            else tr("Inspect Package")
        )
        # The package name is host metadata: translating it would be wrong.
        self.setWindowTitle(f"{caption}: {self.inspection_result.name}")

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        # Header Info Card
        header_card = QFrame()
        header_card.setObjectName("AICard")
        card_layout = QHBoxLayout(header_card)
        card_layout.setContentsMargins(*CARD_MARGINS)
        card_layout.setSpacing(SPACE_SM)

        self.pkg_icon_label = QLabel()
        self.pkg_icon_label.setObjectName("LocalRpmPkgIcon")
        self.pkg_icon_label.setFixedSize(ICON_SIZE_HERO, ICON_SIZE_HERO)
        self.pkg_icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.pkg_icon_label.setVisible(False)
        card_layout.addWidget(self.pkg_icon_label)
        self._refresh_pkg_icon()

        title_layout = QVBoxLayout()
        esc_name = html.escape(self.inspection_result.name, quote=True)
        esc_ver = html.escape(
            f"{self.inspection_result.version}-{self.inspection_result.release}",
            quote=True,
        )
        title_lbl = QLabel(f"<b>{esc_name}</b> {esc_ver}")
        title_lbl.setTextFormat(Qt.TextFormat.RichText)
        title_lbl.setWordWrap(True)
        summary_lbl = QLabel(self.inspection_result.summary or tr("Local RPM Package"))
        summary_lbl.setObjectName("LocalRpmSummaryLabel")
        summary_lbl.setTextFormat(Qt.TextFormat.PlainText)
        summary_lbl.setWordWrap(True)
        title_layout.addWidget(title_lbl)
        title_layout.addWidget(summary_lbl)
        card_layout.addLayout(title_layout, stretch=1)

        layout.addWidget(header_card)

        status_heading = html.escape(tr("Status:"))
        if self.inspection_result.is_already_installed:
            esc_installed = html.escape(
                self.inspection_result.installed_version, quote=True
            )
            status_box = QLabel(
                f"<b>{status_heading}</b> "
                + html.escape(
                    tr("Already installed (currently installed: {version}).")
                ).format(version=f"<code>{esc_installed}</code>")
            )
            status_box.setProperty("statusKind", "installed")
        else:
            status_box = QLabel(
                f"<b>{status_heading}</b> "
                + html.escape(tr("Not currently installed on this system."))
            )
            status_box.setProperty("statusKind", "available")
        status_box.setObjectName("LocalRpmStatusNotice")
        status_box.setTextFormat(Qt.TextFormat.RichText)
        status_box.setWordWrap(True)
        layout.addWidget(status_box)

        sig_report = getattr(self.inspection_result, "signature_report", None)
        if sig_report is not None:
            sig_tone = _SIGNATURE_TONES.get(sig_report.state, "neutral")

            esc_sig = html.escape(sig_report.summary, quote=True)
            self.signature_notice_label = QLabel(
                f"<b>{html.escape(tr('GPG Signature:'))}</b> {esc_sig}"
            )
            self.signature_notice_label.setObjectName("LocalRpmSignatureNotice")
            self.signature_notice_label.setProperty("sigTone", sig_tone)
            self.signature_notice_label.setTextFormat(Qt.TextFormat.RichText)
            self.signature_notice_label.setWordWrap(True)
            tooltip_parts: list[str] = []
            if sig_report.key_ids:
                tooltip_parts.append(
                    tr("Signing Keys: {keys}").format(
                        keys=", ".join(sig_report.key_ids)
                    )
                )
            if sig_report.details:
                tooltip_parts.extend(sig_report.details)
            if tooltip_parts:
                self.signature_notice_label.setToolTip("\n".join(tooltip_parts))
            layout.addWidget(self.signature_notice_label)

        # Package Details Grid
        grid = QGridLayout()
        grid.setSpacing(6)
        arch_lbl = QLabel(self.inspection_result.arch)
        arch_lbl.setTextFormat(Qt.TextFormat.PlainText)
        size_lbl = QLabel(_format_byte_size(self.inspection_result.size_bytes))
        size_lbl.setTextFormat(Qt.TextFormat.PlainText)
        license_lbl = QLabel(self.inspection_result.license or tr("Unknown"))
        license_lbl.setTextFormat(Qt.TextFormat.PlainText)
        license_lbl.setWordWrap(True)
        grid.addWidget(_field_name(tr("Architecture:")), 0, 0)
        grid.addWidget(arch_lbl, 0, 1)
        grid.addWidget(_field_name(tr("Package Size:")), 0, 2)
        grid.addWidget(size_lbl, 0, 3)
        grid.addWidget(_field_name(tr("License:")), 1, 0)
        grid.addWidget(license_lbl, 1, 1, 1, 3)
        if self.inspection_result.classification is not None:
            decision = self.inspection_result.classification
            category = QLabel(category_label(decision.primary_category))
            category.setTextFormat(Qt.TextFormat.PlainText)
            category.setToolTip("\n".join(decision.rationale))
            evidence = QLabel(classification_evidence_label(decision.evidence.value))
            evidence.setTextFormat(Qt.TextFormat.PlainText)
            grid.addWidget(_field_name(tr("Classification:")), 2, 0)
            grid.addWidget(category, 2, 1)
            grid.addWidget(_field_name(tr("Evidence:")), 2, 2)
            grid.addWidget(evidence, 2, 3)
        else:
            unavailable_lbl = QLabel(
                tr("Unavailable (package header remains inspectable)")
            )
            unavailable_lbl.setTextFormat(Qt.TextFormat.PlainText)
            unavailable_lbl.setWordWrap(True)
            grid.addWidget(_field_name(tr("Classification:")), 2, 0)
            grid.addWidget(unavailable_lbl, 2, 1, 1, 3)
        grid.addWidget(_field_name(tr("File Path:")), 3, 0)
        path_lbl = QLabel(self.inspection_result.file_path)
        path_lbl.setTextFormat(Qt.TextFormat.PlainText)
        path_lbl.setWordWrap(True)
        grid.addWidget(path_lbl, 3, 1, 1, 3)
        layout.addLayout(grid)

        req_title_row = QHBoxLayout()
        req_title = QLabel(tr("Package Dependencies (Requirements):"))
        req_title.setObjectName("SectionHeadingLabel")
        req_title.setTextFormat(Qt.TextFormat.PlainText)
        req_title_row.addWidget(req_title, stretch=1)
        caps = getattr(self.inspection_result, "capabilities", None)
        provides_count = (
            len(caps.provides)
            if caps is not None
            else len(getattr(self.inspection_result, "provides", ()) or ())
        )
        if provides_count > 0:
            self.provides_count_label = QLabel(
                tr_plural(
                    "Provides {count} capability",
                    "Provides {count} capabilities",
                    provides_count,
                ).format(count=format_number(provides_count))
            )
            self.provides_count_label.setObjectName("InspectorPackagerLabel")
            self.provides_count_label.setTextFormat(Qt.TextFormat.PlainText)
            req_title_row.addWidget(self.provides_count_label)
        layout.addLayout(req_title_row)

        self.req_box = QTextEdit()
        self.req_box.setObjectName("LocalRpmReqBox")
        self.req_box.setAccessibleName(tr("Package dependencies"))
        self.req_box.setReadOnly(True)
        self.req_box.setFont(scaled_fixed_font())
        requires = self.inspection_result.requires or ()
        self.req_box.setPlainText(
            "\n".join(requires[:40]) or tr("No explicit dependencies.")
        )
        layout.addWidget(self.req_box, stretch=1)

        allows_install = self._host_environment.supports_dnf5_daemon_mutations
        if not allows_install:
            _title, reason = self._host_environment.dnf5_daemon_unavailable(
                tr("install a local RPM file")
            )
            self.environment_notice_label = QLabel(reason)
            self.environment_notice_label.setObjectName("HostModeBannerDetail")
            self.environment_notice_label.setTextFormat(Qt.TextFormat.PlainText)
            self.environment_notice_label.setWordWrap(True)
            layout.addWidget(self.environment_notice_label)

        btn_bar = QHBoxLayout()
        btn_bar.setSpacing(SPACE_SM)
        btn_cancel = QPushButton(tr("Cancel") if allows_install else tr("Close"))
        btn_cancel.clicked.connect(self.reject)
        self.btn_cancel = btn_cancel

        file_path = self.inspection_result.file_path
        has_valid_path = isinstance(file_path, str) and bool(
            file_path and "\x00" not in file_path
        )
        self.btn_install = QPushButton(tr("Install Local Package"))
        self.btn_install.setObjectName("ApplyButton")
        self.btn_install.setIcon(
            theme_icon("system-software-install", "dialog-ok-apply")
        )
        self.btn_install.setEnabled(allows_install and has_valid_path)
        if not allows_install:
            self.btn_install.setToolTip(self.environment_notice_label.text())
        self.btn_install.clicked.connect(self._on_install_clicked)

        btn_bar.addWidget(btn_cancel)
        btn_bar.addStretch(1)
        btn_bar.addWidget(self.btn_install)
        layout.addLayout(btn_bar)
        self.setTabOrder(self.req_box, btn_cancel)
        self.setTabOrder(btn_cancel, self.btn_install)

    def _refresh_pkg_icon(self) -> None:
        if self._closing or not hasattr(self, "pkg_icon_label"):
            return
        dpr = max(1.0, float(self.devicePixelRatioF()))
        if self._icon_request is None:
            self._icon_request = build_local_rpm_icon_request(
                self.inspection_result,
                appstream=AppStreamCatalog.peek_instance(),
                desktop_index=SystemDesktopIndex.peek_instance(),
                preferred_px=max(64, round(ICON_SIZE_HERO * dpr)),
            )
        if self._icon_provider is not None and is_qobject_alive(self._icon_provider):
            icon = self._icon_provider.request_icon(
                self._icon_request, size_px=ICON_SIZE_HERO, dpr=dpr
            )
        else:
            icon = synchronous_fallback_icon(self._icon_request)
        apply_icon_to_label(self.pkg_icon_label, icon, ICON_SIZE_HERO)

    @pyqtSlot(object)
    def _on_icons_ready(self, ready_keys: object) -> None:
        if self._closing or not is_qobject_alive(self) or self._icon_request is None:
            return
        if (
            isinstance(ready_keys, frozenset)
            and self._icon_request.cache_key in ready_keys
        ):
            self._refresh_pkg_icon()

    def _disconnect_icon_provider(self) -> None:
        self._closing = True
        provider = self._icon_provider
        self._icon_provider = None
        if provider is not None and is_qobject_alive(provider):
            with contextlib.suppress(TypeError, RuntimeError):
                provider.icons_ready.disconnect(self._on_icons_ready)

    def done(self, r: int) -> None:
        self._disconnect_icon_provider()
        super().done(r)

    def closeEvent(self, event: QCloseEvent | None) -> None:
        self._disconnect_icon_provider()
        if event is None:
            return
        super().closeEvent(event)

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
            if hasattr(self, "req_box"):
                self.req_box.setFont(scaled_fixed_font())
        elif event.type() == QEvent.Type.LanguageChange:
            self._refresh_window_title()
        elif event.type() == QEvent.Type.DevicePixelRatioChange:
            self._refresh_pkg_icon()

    def _on_install_clicked(self) -> None:
        file_path = self.inspection_result.file_path
        if (
            not self._host_environment.supports_dnf5_daemon_mutations
            or not isinstance(file_path, str)
            or not file_path
            or "\x00" in file_path
        ):
            return
        self.btn_install.setEnabled(False)
        self.install_requested.emit(file_path)
        self.accept()


class HostModeBanner(QFrame):
    """Compact inline notice shown on Atomic, read-only ``/usr``, and container hosts."""

    flatpak_requested = pyqtSignal()
    appimage_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._environment: HostEnvironment | None = None
        self._deployment_summary = ""
        self.setObjectName("HostModeBanner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 7, 14, 7)
        layout.setSpacing(10)

        self.icon_label = QLabel(self)
        info_icon = theme_icon("dialog-information", "security-high")
        if not info_icon.isNull():
            self.icon_label.setPixmap(info_icon.pixmap(18, 18))
            self.icon_label.setAlignment(
                Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter
            )
            layout.addWidget(self.icon_label)
        else:
            self.icon_label.hide()

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)

        self.title_label = QLabel()
        self.title_label.setObjectName("HostModeBannerTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        text_col.addWidget(self.title_label)

        self.detail_label = QLabel()
        self.detail_label.setObjectName("HostModeBannerDetail")
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_label.setWordWrap(True)
        text_col.addWidget(self.detail_label)

        self.deployment_label = QLabel()
        self.deployment_label.setObjectName("HostModeBannerStatus")
        self.deployment_label.setTextFormat(Qt.TextFormat.PlainText)
        self.deployment_label.setWordWrap(True)
        self.deployment_label.setVisible(False)
        text_col.addWidget(self.deployment_label)

        self.guidance_label = QLabel()
        self.guidance_label.setObjectName("HostModeBannerDetail")
        self.guidance_label.setTextFormat(Qt.TextFormat.RichText)
        self.guidance_label.setOpenExternalLinks(False)
        self.guidance_label.setWordWrap(True)
        self.guidance_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
        )
        self.guidance_label.linkActivated.connect(self._open_guidance_link)
        self.guidance_label.setVisible(False)
        text_col.addWidget(self.guidance_label)

        layout.addLayout(text_col, stretch=1)

        self.flatpak_action_btn = QPushButton(tr("Manage Flatpaks"))
        self.flatpak_action_btn.setObjectName("HeaderToolBtn")
        self.flatpak_action_btn.setIcon(
            theme_icon("application-x-flatpak", "system-software-install")
        )
        self.flatpak_action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.flatpak_action_btn.setToolTip(
            tr(
                "Open installed Flatpak applications and runtimes for updates or removal"
            )
        )
        self.flatpak_action_btn.clicked.connect(self.flatpak_requested.emit)
        self.flatpak_action_btn.setVisible(False)
        layout.addWidget(
            self.flatpak_action_btn, alignment=Qt.AlignmentFlag.AlignVCenter
        )

        self.appimage_action_btn = QPushButton(tr("Manage AppImages"))
        self.appimage_action_btn.setObjectName("HeaderToolBtn")
        self.appimage_action_btn.setIcon(
            theme_icon("application-x-executable", "system-software-install")
        )
        self.appimage_action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.appimage_action_btn.setToolTip(
            tr(
                "Inspect, integrate, and update user-space AppImages independently from RPMs"
            )
        )
        self.appimage_action_btn.clicked.connect(self.appimage_requested.emit)
        self.appimage_action_btn.setVisible(False)
        layout.addWidget(
            self.appimage_action_btn, alignment=Qt.AlignmentFlag.AlignVCenter
        )

        apply_labelled_fonts(self)
        self.setVisible(False)

    def configure(self, environment: HostEnvironment) -> None:
        self._environment = environment
        banner = environment.mode_banner()
        if banner is None:
            self.title_label.clear()
            self.detail_label.clear()
            self._deployment_summary = ""
            self.deployment_label.clear()
            self.deployment_label.setVisible(False)
            self.guidance_label.clear()
            self.guidance_label.setVisible(False)
            self.guidance_label.setToolTip("")
            self.flatpak_action_btn.setVisible(False)
            self.appimage_action_btn.setVisible(False)
            self.setVisible(False)
            return
        title, detail = banner
        self.title_label.setText(title)
        self.detail_label.setText(detail)
        self._deployment_summary = ""
        self.deployment_label.clear()
        self.deployment_label.setVisible(False)

        guidance = native_workflow_guidance(environment)
        if guidance is None:
            self.guidance_label.clear()
            self.guidance_label.setVisible(False)
            self.guidance_label.setToolTip("")
        else:
            self.guidance_label.setToolTip(format_guidance_text(guidance))
            if guidance.docs_url:
                docs_label = html.escape(
                    guidance.docs_label or tr("Native workflow documentation")
                )
                docs_url = html.escape(guidance.docs_url, quote=True)
                link = f'<a href="{docs_url}">{docs_label}</a>'
                self.guidance_label.setTextFormat(Qt.TextFormat.RichText)
                self.guidance_label.setOpenExternalLinks(False)
                self.guidance_label.setTextInteractionFlags(
                    Qt.TextInteractionFlag.TextBrowserInteraction
                )
                self.guidance_label.setText(
                    html.escape(tr("Native workflow guidance: {link}")).format(
                        link=link
                    )
                )
                self.guidance_label.setVisible(True)
            elif guidance.actions:
                self.guidance_label.setTextFormat(Qt.TextFormat.PlainText)
                self.guidance_label.setTextInteractionFlags(
                    Qt.TextInteractionFlag.TextSelectableByMouse
                )
                self.guidance_label.setText(
                    tr("Recommended native workflow: {action}").format(
                        action=guidance.actions[0].label
                    )
                )
                self.guidance_label.setVisible(True)
            else:
                self.guidance_label.clear()
                self.guidance_label.setVisible(False)

        self.flatpak_action_btn.setVisible(
            environment.is_immutable_host and environment.supports_flatpak_management
        )
        self.appimage_action_btn.setVisible(
            environment.is_immutable_host and environment.supports_appimage_management
        )
        self.setVisible(True)

    def _open_guidance_link(self, url: str) -> None:
        open_external_web_url(
            self,
            url,
            link_label=tr("Native workflow documentation"),
        )

    def retranslate(self) -> None:
        self.flatpak_action_btn.setText(tr("Manage Flatpaks"))
        self.flatpak_action_btn.setToolTip(
            tr(
                "Open installed Flatpak applications and runtimes for updates or removal"
            )
        )
        self.appimage_action_btn.setText(tr("Manage AppImages"))
        self.appimage_action_btn.setToolTip(
            tr(
                "Inspect, integrate, and update user-space AppImages independently from RPMs"
            )
        )
        if self._environment is not None:
            saved_deployment = self._deployment_summary
            self.configure(self._environment)
            if saved_deployment and self._environment.mode_banner() is not None:
                self.set_deployment_summary(saved_deployment)

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)
        elif event.type() == QEvent.Type.LanguageChange:
            self.retranslate()

    def set_deployment_summary(self, summary: str) -> None:
        clean = summary.strip()
        self._deployment_summary = clean
        self.deployment_label.setText(clean)
        self.deployment_label.setVisible(bool(clean))


__all__ = (
    "HostModeBanner",
    "LocalRpmInstallDialog",
    "_field_name",
)
