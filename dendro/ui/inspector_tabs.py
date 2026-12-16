# dendro/ui/inspector_tabs.py
"""Tab initializers and data/error renderers for PackageInspectorPanel."""

from __future__ import annotations

import math
from typing import Any, Protocol, cast

from PyQt6.QtCore import Qt, QUrl, pyqtSlot
from PyQt6.QtGui import QAction, QColor, QFont, QGuiApplication, QIcon
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPushButton,
    QSizePolicy,
    QTextBrowser,
    QTextEdit,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from dendro.core.backend import (
    DependencyNode,
    PackageCapabilities,
    PackageChangelogEntry,
    PackageInfo,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.worker_lifecycle import WeakBoundSlot
from dendro.ui.fonts import DETAIL_PT_DELTA, scaled_fixed_font, style_text
from dendro.ui.icons import bundled_icon, theme_icon
from dendro.ui.inspector_renderers import (
    changelog_error_html,
    changelog_html,
    placeholder_document_html,
    scriptlets_error_html,
    scriptlets_html,
)
from dendro.ui.inspector_widgets import (
    _CAPABILITY_SECTIONS,
    ChevronTreeWidget,
    _WrappingButtonRowLayout,
)
from dendro.ui.styles import get_delegate_palette


class _InspectorTabsHost(Protocol):
    _current_package: PackageInfo | None
    _current_theme: str
    _capabilities_requested: bool
    _current_capabilities: PackageCapabilities | None
    _reverse_deps_requested: bool
    _changelog_requested: bool
    _scriptlets_requested: bool
    _current_changelog_entries: list[PackageChangelogEntry]
    _current_scriptlets: Any
    _current_reverse_deps: list[DependencyNode] | None
    _capabilities_error: str | None
    _reverse_deps_error: str | None
    _changelog_error: str | None
    _scriptlets_error: str | None
    versionlock_add_requested: Any
    versionlock_exclude_requested: Any
    versionlock_delete_requested: Any
    manage_versionlocks_requested: Any
    install_reason_change_requested: Any

    tab_overview: QWidget
    tab_capabilities: QWidget
    tab_reverse: QWidget
    tab_changelog: QWidget
    tab_scriptlets: QWidget

    safety_card: QFrame
    classification_title_label: QLabel
    taxonomy_badge: QLabel
    provenance_label: QLabel
    safety_status_badge: QLabel
    rationale_title_label: QLabel
    rationale_label: QLabel
    versionlock_card: QFrame
    versionlock_title_label: QLabel
    versionlock_status_badge: QLabel
    versionlock_rules_label: QLabel
    btn_lock_version: QPushButton
    btn_exclude_version: QPushButton
    btn_unlock_version: QPushButton
    btn_manage_versionlocks: QPushButton
    install_reason_card: QFrame
    install_reason_title_label: QLabel
    install_reason_badge: QLabel
    install_reason_detail_label: QLabel
    btn_mark_user: QPushButton
    btn_mark_dependency: QPushButton
    btn_mark_weak: QPushButton
    description_card: QFrame
    description_title_label: QLabel
    desc_text: QTextEdit
    packager_label: QLabel

    capabilities_status_label: QLabel
    capabilities_search_input: QLineEdit
    capabilities_tree: ChevronTreeWidget
    capabilities_empty_label: QLabel

    rev_status_label: QLabel
    btn_refresh_rev: QPushButton
    reverse_list: QListWidget
    reverse_empty_label: QLabel

    changelog_browser: QTextBrowser
    scriptlets_browser: QTextBrowser

    files_model: Any
    files_table: Any
    files_empty_label: QLabel

    filter_query_requested: Any
    package_navigate_requested: Any
    reverse_deps_requested: Any

    def _on_lock_version_clicked(self) -> None: ...
    def _on_exclude_version_clicked(self) -> None: ...
    def _on_unlock_version_clicked(self) -> None: ...
    def _on_mark_user_clicked(self) -> None: ...
    def _on_mark_dependency_clicked(self) -> None: ...
    def _on_mark_weak_clicked(self) -> None: ...

    text_copied: Any

    def height(self) -> int: ...
    def _open_changelog_url(self, url: QUrl) -> None: ...
    def _sync_empty_states(self) -> None: ...
    def _sync_description_height(self, *_args: object) -> None: ...
    def _description_max_height(self) -> int: ...
    def _capability_filter_target(self, entry: str) -> str: ...
    def _placeholder_document(self, message: str, colour: QColor) -> str: ...
    def _populate_capabilities_tree(self, caps: PackageCapabilities) -> None: ...
    def _filter_capabilities_tree(self, query: str) -> None: ...
    def _on_capability_item_activated(
        self, item: QTreeWidgetItem | None, _col: int
    ) -> None: ...
    def _on_capabilities_context_menu(self, position: Any) -> None: ...
    def _copy_capability_text(self, text: str) -> None: ...
    def _request_reverse_deps(self) -> None: ...
    def _on_reverse_item_activated(self, item: QListWidgetItem | None) -> None: ...
    def _render_reverse_dependencies_status(
        self, reverse_deps: list[DependencyNode]
    ) -> None: ...
    def _render_changelog(self) -> None: ...
    def _render_scriptlets(self, scripts: Any) -> None: ...


class _InspectorTabsMixin:
    """Mixin implementing Overview, Capabilities, Required By, Changelog, and Scripts."""

    _current_capabilities: PackageCapabilities | None
    _current_reverse_deps: list[DependencyNode] | None
    _capabilities_error: str | None
    _reverse_deps_error: str | None
    _changelog_error: str | None
    _scriptlets_error: str | None

    def _init_overview_tab(self: _InspectorTabsHost) -> None:
        layout = QVBoxLayout(self.tab_overview)
        layout.setContentsMargins(0, 4, 0, 2)
        layout.setSpacing(8)

        self.safety_card = QFrame()
        self.safety_card.setObjectName("AICard")
        card_policy = self.safety_card.sizePolicy()
        card_policy.setHeightForWidth(True)
        card_policy.setVerticalPolicy(QSizePolicy.Policy.Minimum)
        self.safety_card.setSizePolicy(card_policy)
        card_layout = QVBoxLayout(self.safety_card)
        card_layout.setContentsMargins(14, 12, 14, 12)
        card_layout.setSpacing(6)

        self.classification_title_label = QLabel(tr("Classification"))
        self.classification_title_label.setProperty("messageId", "Classification")
        self.classification_title_label.setObjectName("InspectorSectionTitle")
        card_layout.addWidget(self.classification_title_label)

        header_row = QHBoxLayout()
        self.taxonomy_badge = QLabel(tr("Category: Unknown"))
        self.taxonomy_badge.setProperty("messageId", "Category: Unknown")
        self.taxonomy_badge.setObjectName("AICategoryBadge")
        self.taxonomy_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.taxonomy_badge.setWordWrap(True)

        header_row.addWidget(self.taxonomy_badge, stretch=1)
        card_layout.addLayout(header_row)

        self.provenance_label = QLabel(tr("Evidence: Unknown"))
        self.provenance_label.setProperty("messageId", "Evidence: Unknown")
        self.provenance_label.setObjectName("AIProvenanceLabel")
        self.provenance_label.setTextFormat(Qt.TextFormat.PlainText)
        self.provenance_label.setWordWrap(True)
        card_layout.addWidget(self.provenance_label)

        self.safety_status_badge = QLabel(tr("Removal Risk: Assessment Pending"))
        self.safety_status_badge.setProperty(
            "messageId", "Removal Risk: Assessment Pending"
        )
        self.safety_status_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.safety_status_badge.setWordWrap(True)
        style_text(
            self.safety_status_badge,
            delta=DETAIL_PT_DELTA,
            bold=True,
            padding="2px 0px",
        )
        card_layout.addWidget(self.safety_status_badge)

        divider = QFrame()
        divider.setObjectName("InspectorCardDivider")
        divider.setFixedHeight(1)
        card_layout.addWidget(divider)

        self.rationale_title_label = QLabel(tr("Why this classification"))
        self.rationale_title_label.setProperty("messageId", "Why this classification")
        self.rationale_title_label.setObjectName("InspectorBasisLabel")
        card_layout.addWidget(self.rationale_title_label)

        self.rationale_label = QLabel(tr("Classification rationale will appear here."))
        self.rationale_label.setProperty(
            "messageId", "Classification rationale will appear here."
        )
        self.rationale_label.setObjectName("AIRationaleLabel")
        self.rationale_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rationale_label.setWordWrap(True)
        card_layout.addWidget(self.rationale_label)

        layout.addWidget(self.safety_card)

        self.versionlock_card = QFrame()
        self.versionlock_card.setObjectName("InspectorSectionCard")
        vl_layout = QVBoxLayout(self.versionlock_card)
        vl_layout.setContentsMargins(14, 12, 14, 12)
        vl_layout.setSpacing(6)

        vl_header_row = QHBoxLayout()
        vl_header_row.setSpacing(8)
        self.versionlock_title_label = QLabel(tr("DNF5 Versionlock"))
        self.versionlock_title_label.setProperty("messageId", "DNF5 Versionlock")
        self.versionlock_title_label.setObjectName("InspectorSectionTitle")
        self.versionlock_status_badge = QLabel(tr("Unlocked"))
        self.versionlock_status_badge.setProperty("messageId", "Unlocked")
        self.versionlock_status_badge.setObjectName("AIRiskBadge")
        self.versionlock_status_badge.setWordWrap(True)
        vl_header_row.addWidget(self.versionlock_title_label, stretch=1)
        vl_header_row.addWidget(self.versionlock_status_badge)
        vl_layout.addLayout(vl_header_row)

        self.versionlock_rules_label = QLabel(
            tr("No active versionlock rules match this package.")
        )
        self.versionlock_rules_label.setProperty(
            "messageId", "No active versionlock rules match this package."
        )
        self.versionlock_rules_label.setObjectName("AIRationaleLabel")
        self.versionlock_rules_label.setTextFormat(Qt.TextFormat.PlainText)
        self.versionlock_rules_label.setWordWrap(True)
        vl_layout.addWidget(self.versionlock_rules_label)

        vl_actions = _WrappingButtonRowLayout(h_spacing=6, v_spacing=6)
        self.btn_lock_version = QPushButton(tr("Lock Version"))
        self.btn_lock_version.setObjectName("HeaderToolBtn")
        self.btn_lock_version.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_lock_version.clicked.connect(self._on_lock_version_clicked)

        self.btn_exclude_version = QPushButton(tr("Exclude Version"))
        self.btn_exclude_version.setObjectName("HeaderToolBtn")
        self.btn_exclude_version.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_exclude_version.clicked.connect(self._on_exclude_version_clicked)

        self.btn_unlock_version = QPushButton(tr("Remove Lock"))
        self.btn_unlock_version.setObjectName("HeaderDangerBtn")
        self.btn_unlock_version.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_unlock_version.clicked.connect(self._on_unlock_version_clicked)

        self.btn_manage_versionlocks = QPushButton(tr("Manage Locks…"))
        self.btn_manage_versionlocks.setObjectName("HeaderToolBtn")
        self.btn_manage_versionlocks.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_manage_versionlocks.clicked.connect(
            self.manage_versionlocks_requested.emit
        )

        vl_actions.addWidget(self.btn_lock_version)
        vl_actions.addWidget(self.btn_exclude_version)
        vl_actions.addWidget(self.btn_unlock_version)
        vl_actions.addWidget(self.btn_manage_versionlocks)
        vl_layout.addLayout(vl_actions)
        layout.addWidget(self.versionlock_card)

        self.install_reason_card = QFrame()
        self.install_reason_card.setObjectName("InspectorSectionCard")
        ir_layout = QVBoxLayout(self.install_reason_card)
        ir_layout.setContentsMargins(14, 12, 14, 12)
        ir_layout.setSpacing(6)

        ir_header_row = QHBoxLayout()
        ir_header_row.setSpacing(8)
        self.install_reason_title_label = QLabel(tr("DNF5 Install Reason"))
        self.install_reason_title_label.setProperty("messageId", "DNF5 Install Reason")
        self.install_reason_title_label.setObjectName("InspectorSectionTitle")
        self.install_reason_badge = QLabel(tr("Unknown"))
        self.install_reason_badge.setProperty("messageId", "Unknown")
        self.install_reason_badge.setObjectName("AIRiskBadge")
        self.install_reason_badge.setWordWrap(True)
        ir_header_row.addWidget(self.install_reason_title_label, stretch=1)
        ir_header_row.addWidget(self.install_reason_badge)
        ir_layout.addLayout(ir_header_row)

        self.install_reason_detail_label = QLabel(
            tr(
                "Select an installed package to inspect or change its DNF5 install reason."
            )
        )
        self.install_reason_detail_label.setProperty(
            "messageId",
            "Select an installed package to inspect or change its DNF5 install reason.",
        )
        self.install_reason_detail_label.setObjectName("AIRationaleLabel")
        self.install_reason_detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.install_reason_detail_label.setWordWrap(True)
        ir_layout.addWidget(self.install_reason_detail_label)

        ir_actions = _WrappingButtonRowLayout(h_spacing=6, v_spacing=6)
        self.btn_mark_user = QPushButton(tr("Mark User"))
        self.btn_mark_user.setObjectName("HeaderToolBtn")
        self.btn_mark_user.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mark_user.clicked.connect(self._on_mark_user_clicked)

        self.btn_mark_dependency = QPushButton(tr("Mark Dependency"))
        self.btn_mark_dependency.setObjectName("HeaderToolBtn")
        self.btn_mark_dependency.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mark_dependency.clicked.connect(self._on_mark_dependency_clicked)

        self.btn_mark_weak = QPushButton(tr("Mark Weak"))
        self.btn_mark_weak.setObjectName("HeaderToolBtn")
        self.btn_mark_weak.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mark_weak.clicked.connect(self._on_mark_weak_clicked)

        ir_actions.addWidget(self.btn_mark_user)
        ir_actions.addWidget(self.btn_mark_dependency)
        ir_actions.addWidget(self.btn_mark_weak)
        ir_layout.addLayout(ir_actions)
        layout.addWidget(self.install_reason_card)

        self.description_card = QFrame()
        self.description_card.setObjectName("InspectorSectionCard")
        description_layout = QVBoxLayout(self.description_card)
        description_layout.setContentsMargins(14, 12, 14, 12)
        description_layout.setSpacing(6)

        self.description_title_label = QLabel(tr("Description"))
        self.description_title_label.setProperty("messageId", "Description")
        self.description_title_label.setObjectName("InspectorSectionTitle")
        description_layout.addWidget(self.description_title_label)

        self.desc_text = QTextEdit()
        self.desc_text.setObjectName("InspectorDescText")
        self.desc_text.setReadOnly(True)
        self.desc_text.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.desc_text.setFrameShape(QFrame.Shape.NoFrame)
        self.desc_text.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.desc_text.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        document = self.desc_text.document()
        if document is not None:
            document.setDocumentMargin(0)
            doc_layout = document.documentLayout()
            if doc_layout is not None:
                doc_layout.documentSizeChanged.connect(self._sync_description_height)
        description_layout.addWidget(self.desc_text)
        description_layout.addStretch(1)
        self.description_card.setVisible(False)
        layout.addWidget(self.description_card)

        self.packager_label = QLabel(tr("Packager: -"))
        self.packager_label.setProperty("messageId", "Packager: -")
        self.packager_label.setObjectName("InspectorPackagerLabel")
        self.packager_label.setTextFormat(Qt.TextFormat.PlainText)
        self.packager_label.setWordWrap(True)
        layout.addWidget(self.packager_label)
        layout.addStretch(1)

    def _on_lock_version_clicked(self: _InspectorTabsHost) -> None:
        if self._current_package is not None and self.btn_lock_version.isEnabled():
            self.versionlock_add_requested.emit(self._current_package)

    def _on_exclude_version_clicked(self: _InspectorTabsHost) -> None:
        if self._current_package is not None and self.btn_exclude_version.isEnabled():
            self.versionlock_exclude_requested.emit(self._current_package)

    def _on_unlock_version_clicked(self: _InspectorTabsHost) -> None:
        if self._current_package is not None and self.btn_unlock_version.isEnabled():
            self.versionlock_delete_requested.emit(self._current_package)

    def _on_mark_user_clicked(self: _InspectorTabsHost) -> None:
        if self._current_package is not None and self.btn_mark_user.isEnabled():
            self.install_reason_change_requested.emit(self._current_package, "user")

    def _on_mark_dependency_clicked(self: _InspectorTabsHost) -> None:
        if self._current_package is not None and self.btn_mark_dependency.isEnabled():
            self.install_reason_change_requested.emit(
                self._current_package, "dependency"
            )

    def _on_mark_weak_clicked(self: _InspectorTabsHost) -> None:
        if self._current_package is not None and self.btn_mark_weak.isEnabled():
            self.install_reason_change_requested.emit(self._current_package, "weak")

    def _sync_description_height(self: _InspectorTabsHost, *_args: object) -> None:
        document = self.desc_text.document()
        if document is None:
            return
        raw_height = document.size().height()
        text_height = (int(raw_height) if math.isfinite(raw_height) else 0) + 6
        ceiling = self._description_max_height()
        self.desc_text.setFixedHeight(max(30, min(text_height, ceiling)))

    def _description_max_height(self: _InspectorTabsHost) -> int:
        height = self.height() if self.height() > 0 else 720
        return max(120, int(height * 0.34))

    def _init_capabilities_tab(self: _InspectorTabsHost) -> None:
        layout = QVBoxLayout(self.tab_capabilities)
        layout.setContentsMargins(0, 4, 0, 2)
        layout.setSpacing(8)

        self.capabilities_status_label = QLabel(
            tr("Provides, requires & weak dependencies")
        )
        self.capabilities_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.capabilities_status_label.setWordWrap(True)
        layout.addWidget(self.capabilities_status_label)

        self.capabilities_search_input = QLineEdit()
        self.capabilities_search_input.setObjectName("InspectorCapabilityFilterInput")
        self.capabilities_search_input.setAccessibleName(tr("Filter capabilities"))
        self.capabilities_search_input.setPlaceholderText(
            tr("Filter capabilities (libssl, python3, /usr/bin/...)")
        )
        self.capabilities_search_input.setClearButtonEnabled(True)
        self.capabilities_search_input.setEnabled(False)
        self.capabilities_search_input.textChanged.connect(
            self._filter_capabilities_tree
        )
        layout.addWidget(self.capabilities_search_input)

        self.capabilities_tree = ChevronTreeWidget()
        self.capabilities_tree.setObjectName("InspectorCapabilitiesTree")
        self.capabilities_tree.setAccessibleName(tr("RPM capabilities"))
        self.capabilities_tree.setHeaderHidden(True)
        self.capabilities_tree.setUniformRowHeights(True)
        self.capabilities_tree.setRootIsDecorated(True)
        self.capabilities_tree.setIndentation(18)
        self.capabilities_tree.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.capabilities_tree.itemActivated.connect(self._on_capability_item_activated)
        self.capabilities_tree.customContextMenuRequested.connect(
            self._on_capabilities_context_menu
        )

        caps_container = QWidget()
        caps_stack = QVBoxLayout(caps_container)
        caps_stack.setContentsMargins(0, 0, 0, 0)
        caps_stack.setSpacing(0)
        caps_stack.addWidget(self.capabilities_tree, stretch=1)

        self.capabilities_empty_label = QLabel(
            tr("Select a package to inspect capabilities.")
        )
        self.capabilities_empty_label.setProperty(
            "messageId", "Select a package to inspect capabilities."
        )
        self.capabilities_empty_label.setObjectName("InspectorEmptyState")
        self.capabilities_empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.capabilities_empty_label.setWordWrap(True)
        caps_stack.addWidget(self.capabilities_empty_label, stretch=1)

        layout.addWidget(caps_container, stretch=1)

    @staticmethod
    def _capability_filter_target(entry: str) -> str:
        """Extract the capability token before any version comparator."""
        clean = (entry or "").strip()
        if not clean:
            return ""
        for sep in (" >= ", " <= ", " == ", " = ", " > ", " < "):
            if sep in clean:
                return clean.split(sep, 1)[0].strip()
        return clean

    def _populate_capabilities_tree(
        self: _InspectorTabsHost, caps: PackageCapabilities
    ) -> None:
        self.capabilities_tree.clear()
        total_entries = 0
        for attr_name, label, default_filter_key in _CAPABILITY_SECTIONS:
            entries = getattr(caps, attr_name, ()) or ()
            if not entries:
                continue
            section_title = tr(label)
            group_item = QTreeWidgetItem(
                [f"{section_title} ({format_number(len(entries))})"]
            )
            group_font = group_item.font(0)
            group_font.setWeight(QFont.Weight.DemiBold)
            group_item.setFont(0, group_font)
            group_item.setFlags(group_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            for entry in entries:
                child = QTreeWidgetItem([entry])
                child.setFont(0, scaled_fixed_font())
                child.setToolTip(0, entry)
                child.setData(
                    0,
                    Qt.ItemDataRole.UserRole,
                    (entry, default_filter_key),
                )
                group_item.addChild(child)
                total_entries += 1
            self.capabilities_tree.addTopLevelItem(group_item)
            group_item.setExpanded(attr_name in ("provides", "requires"))

        if total_entries > 0:
            self.capabilities_status_label.setText(
                tr_plural(
                    "Loaded {count} capability entry across {sections} group.",
                    "Loaded {count} capability entries across {sections} groups.",
                    total_entries,
                ).format(
                    count=format_number(total_entries),
                    sections=format_number(self.capabilities_tree.topLevelItemCount()),
                )
            )
            self.capabilities_status_label.setStyleSheet("")
            self.capabilities_search_input.setEnabled(True)
            self._filter_capabilities_tree(self.capabilities_search_input.text())
        else:
            self.capabilities_status_label.setText(
                tr("No explicit capabilities recorded for this package.")
            )
            self.capabilities_status_label.setStyleSheet("")
            self.capabilities_empty_label.setText(
                tr("No explicit capabilities recorded for this package.")
            )
            self.capabilities_search_input.setEnabled(False)
        self._sync_empty_states()

    def _filter_capabilities_tree(self: _InspectorTabsHost, query: str) -> None:
        term = (query or "").strip().casefold()
        for top_idx in range(self.capabilities_tree.topLevelItemCount()):
            group_item = self.capabilities_tree.topLevelItem(top_idx)
            if group_item is None:
                continue
            visible_children = 0
            for child_idx in range(group_item.childCount()):
                child = group_item.child(child_idx)
                if child is None:
                    continue
                matches = not term or term in child.text(0).casefold()
                child.setHidden(not matches)
                if matches:
                    visible_children += 1
            group_item.setHidden(visible_children == 0)
            if term and visible_children > 0:
                group_item.setExpanded(True)

    def _on_capability_item_activated(
        self: _InspectorTabsHost, item: QTreeWidgetItem | None, _col: int
    ) -> None:
        if item is None:
            return
        payload = item.data(0, Qt.ItemDataRole.UserRole)
        if not isinstance(payload, tuple) or len(payload) != 2:
            return
        entry, filter_key = payload
        target = self._capability_filter_target(entry)
        if target:
            self.filter_query_requested.emit(f"{filter_key}:{target}")

    def _on_capabilities_context_menu(self: _InspectorTabsHost, position: Any) -> None:
        if position is None:
            return
        item = self.capabilities_tree.itemAt(position)
        if item is None:
            return
        payload = item.data(0, Qt.ItemDataRole.UserRole)
        if not isinstance(payload, tuple) or len(payload) != 2:
            return
        entry, _filter_key = payload
        target = self._capability_filter_target(entry)
        if not target:
            return
        display_target = target.replace("&", "&&")
        menu = QMenu(cast(QWidget, self))
        act_provides = QAction(
            tr("Find Packages Providing '{target}'").format(target=display_target),
            menu,
        )
        act_provides.triggered.connect(
            WeakBoundSlot(
                self,
                lambda owner, _checked=False, query=f"whatprovides:{target}": (
                    owner.filter_query_requested.emit(query)
                ),
                pass_owner=True,
            )
        )
        menu.addAction(act_provides)

        act_requires = QAction(
            tr("Find Packages Requiring '{target}'").format(target=display_target),
            menu,
        )
        act_requires.triggered.connect(
            WeakBoundSlot(
                self,
                lambda owner, _checked=False, query=f"whatrequires:{target}": (
                    owner.filter_query_requested.emit(query)
                ),
                pass_owner=True,
            )
        )
        menu.addAction(act_requires)

        menu.addSeparator()
        act_copy = QAction(tr("Copy Capability"), menu)
        act_copy.triggered.connect(
            WeakBoundSlot(
                self,
                lambda owner, _checked=False, value=entry: owner._copy_capability_text(
                    value
                ),
                pass_owner=True,
            )
        )
        menu.addAction(act_copy)
        viewport = self.capabilities_tree.viewport()
        try:
            if viewport is not None:
                menu.exec(viewport.mapToGlobal(position))
        finally:
            menu.deleteLater()

    def _copy_capability_text(self: _InspectorTabsHost, text: str) -> None:
        clipboard = QGuiApplication.clipboard()
        if clipboard is None:
            return
        clipboard.setText(text)
        self.text_copied.emit(text)

    @pyqtSlot(str, object)
    def set_package_capabilities(
        self: _InspectorTabsHost, pkg_name: str, capabilities: Any
    ) -> None:
        """Render resolved RPM provides/requires/weak-dependency capabilities."""
        if not self._current_package or self._current_package.name != pkg_name:
            return
        if not isinstance(capabilities, PackageCapabilities):
            return
        self._capabilities_requested = True
        self._capabilities_error = None
        self._current_capabilities = capabilities
        self._populate_capabilities_tree(capabilities)

    @pyqtSlot(str, str)
    def set_package_capabilities_error(
        self: _InspectorTabsHost, pkg_name: str, detail: str
    ) -> None:
        """Surface capability lookup failure without claiming zero capabilities."""
        if not self._current_package or self._current_package.name != pkg_name:
            return
        self._capabilities_requested = True
        self._capabilities_error = detail or ""
        pal = get_delegate_palette(self._current_theme)
        self.capabilities_status_label.setText(
            tr("Could not inspect package capabilities.")
        )
        style_text(
            self.capabilities_status_label,
            delta=DETAIL_PT_DELTA,
            bold=True,
            color=pal["badge_fg_missing"].name(),
        )
        self.capabilities_status_label.setToolTip(self._capabilities_error)
        if self.capabilities_tree.topLevelItemCount() == 0:
            self.capabilities_empty_label.setText(
                tr("Capability information could not be loaded.")
            )
        self._sync_empty_states()

    def _init_reverse_tab(self: _InspectorTabsHost) -> None:
        layout = QVBoxLayout(self.tab_reverse)
        layout.setContentsMargins(0, 4, 0, 2)
        layout.setSpacing(8)

        btn_layout = QHBoxLayout()
        self.rev_status_label = QLabel(tr("Packages requiring this package:"))
        self.rev_status_label.setWordWrap(True)
        self.rev_status_label.setStyleSheet("")

        self.btn_refresh_rev = QPushButton(tr("Re-Scan"))
        self.btn_refresh_rev.setIcon(QIcon.fromTheme("view-refresh"))
        self.btn_refresh_rev.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_refresh_rev.clicked.connect(self._request_reverse_deps)

        btn_layout.addWidget(self.rev_status_label, stretch=1)
        btn_layout.addWidget(self.btn_refresh_rev)
        layout.addLayout(btn_layout)

        self.reverse_list = QListWidget()
        self.reverse_list.setObjectName("InspectorReverseList")
        self.reverse_list.setAccessibleName(tr("Packages requiring this package"))
        self.reverse_list.itemActivated.connect(self._on_reverse_item_activated)

        reverse_container = QWidget()
        reverse_stack = QVBoxLayout(reverse_container)
        reverse_stack.setContentsMargins(0, 0, 0, 0)
        reverse_stack.setSpacing(0)
        reverse_stack.addWidget(self.reverse_list, stretch=1)

        self.reverse_empty_label = QLabel(tr("No reverse dependencies reported yet."))
        self.reverse_empty_label.setProperty(
            "messageId", "No reverse dependencies reported yet."
        )
        self.reverse_empty_label.setObjectName("InspectorEmptyState")
        self.reverse_empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.reverse_empty_label.setWordWrap(True)
        reverse_stack.addWidget(self.reverse_empty_label, stretch=1)

        layout.addWidget(reverse_container, stretch=1)

    def _show_text_empty_states(self: _InspectorTabsHost) -> None:
        """Fill the text-browser tabs with a note while no package is selected."""
        pal = get_delegate_palette(self._current_theme)
        self.changelog_browser.setHtml(
            self._placeholder_document(
                tr("Select a package to read its changelog."), pal["text_dim"]
            )
        )
        self.scriptlets_browser.setHtml(
            self._placeholder_document(
                tr("Select a package to inspect its maintainer scriptlets."),
                pal["text_dim"],
            )
        )

    def _sync_empty_states(self: _InspectorTabsHost) -> None:
        """Show one centred note in place of an empty content surface."""
        files_empty = self.files_model.rowCount() == 0
        if files_empty:
            self.files_table.setMinimumHeight(0)
            self.files_table.setMaximumHeight(16777215)
        self.files_table.setVisible(not files_empty)
        card = getattr(self, "_files_card", None)
        if card is not None:
            if files_empty:
                card.setMinimumHeight(0)
            card.setVisible(not files_empty)
        size_view = getattr(self, "files_size_view", None)
        if size_view is not None:
            if files_empty:
                size_view.setMinimumHeight(0)
                size_view.setMaximumHeight(16777215)
            size_view.setVisible(not files_empty)
        vbar = getattr(self, "_files_vbar", None)
        if vbar is not None and files_empty:
            vbar.setMinimumHeight(0)
            vbar.setMaximumHeight(16777215)
        self.files_empty_label.setVisible(files_empty)

        reverse_empty = self.reverse_list.count() == 0
        self.reverse_list.setVisible(not reverse_empty)
        self.reverse_empty_label.setVisible(reverse_empty)

        if hasattr(self, "capabilities_tree"):
            caps_empty = self.capabilities_tree.topLevelItemCount() == 0
            self.capabilities_tree.setVisible(not caps_empty)
            self.capabilities_empty_label.setVisible(caps_empty)

    @staticmethod
    def _placeholder_document(message: str, colour: QColor) -> str:
        """Render a centred, muted message for an empty content surface."""
        return placeholder_document_html(message, colour)

    def _init_changelog_tab(self: _InspectorTabsHost) -> None:
        layout = QVBoxLayout(self.tab_changelog)
        layout.setContentsMargins(0, 4, 0, 2)
        layout.setSpacing(8)

        self.changelog_browser = QTextBrowser()
        self.changelog_browser.setObjectName("InspectorChangelogBrowser")
        self.changelog_browser.setAccessibleName(tr("Package changelog"))
        self.changelog_browser.setOpenLinks(False)
        self.changelog_browser.setOpenExternalLinks(False)
        self.changelog_browser.anchorClicked.connect(self._open_changelog_url)
        layout.addWidget(self.changelog_browser, stretch=1)

    def _init_scriptlets_tab(self: _InspectorTabsHost) -> None:
        layout = QVBoxLayout(self.tab_scriptlets)
        layout.setContentsMargins(0, 4, 0, 2)
        layout.setSpacing(8)

        self.scriptlets_browser = QTextBrowser()
        self.scriptlets_browser.setObjectName("InspectorScriptletsBrowser")
        self.scriptlets_browser.setAccessibleName(tr("RPM maintainer scripts"))
        self.scriptlets_browser.setOpenLinks(False)
        self.scriptlets_browser.setOpenExternalLinks(False)
        self.scriptlets_browser.setFont(scaled_fixed_font())
        layout.addWidget(self.scriptlets_browser, stretch=1)

    @pyqtSlot(str, object)
    def set_package_scriptlets(
        self: _InspectorTabsHost, pkg_name: str, scripts: Any
    ) -> None:
        """Displays maintainer install/uninstall scripts using active theme palette."""
        if not self._current_package or self._current_package.name != pkg_name:
            return

        self._scriptlets_requested = True
        self._scriptlets_error = None
        self._current_scriptlets = scripts
        self._render_scriptlets(scripts)

    def _render_scriptlets(self: _InspectorTabsHost, scripts: Any) -> None:
        self.scriptlets_browser.setHtml(scriptlets_html(scripts, self._current_theme))

    @pyqtSlot(str, str)
    def set_package_scriptlets_error(
        self: _InspectorTabsHost, pkg_name: str, detail: str
    ) -> None:
        """Replace the Scripts loading placeholder with a visible failure."""
        if not self._current_package or self._current_package.name != pkg_name:
            return
        self._scriptlets_requested = True
        self._scriptlets_error = detail or ""
        self._current_scriptlets = None
        self.scriptlets_browser.setHtml(
            scriptlets_error_html(self._scriptlets_error, self._current_theme)
        )

    def _on_reverse_item_activated(
        self: _InspectorTabsHost, item: QListWidgetItem | None
    ) -> None:
        if item is None:
            return
        pkg_name = item.data(Qt.ItemDataRole.UserRole)
        if isinstance(pkg_name, str) and pkg_name.strip():
            self.package_navigate_requested.emit(pkg_name.strip())

    @pyqtSlot(str, list)
    def set_package_changelog(
        self: _InspectorTabsHost, pkg_name: str, entries: list[PackageChangelogEntry]
    ) -> None:
        """Caches and renders changelog entries using active theme colors."""
        if not self._current_package or self._current_package.name != pkg_name:
            return

        self._changelog_requested = True
        self._changelog_error = None
        self._current_changelog_entries = list(entries)
        self._render_changelog()

    @pyqtSlot(str, str)
    def set_package_changelog_error(
        self: _InspectorTabsHost, pkg_name: str, detail: str
    ) -> None:
        """Replace the changelog loading placeholder with a visible failure."""
        if not self._current_package or self._current_package.name != pkg_name:
            return
        self._changelog_requested = True
        self._changelog_error = detail or ""
        self._current_changelog_entries = []
        self.changelog_browser.setHtml(
            changelog_error_html(self._changelog_error, self._current_theme)
        )

    def _render_changelog(self: _InspectorTabsHost) -> None:
        """Renders HTML changelog with palette-derived colors for active theme."""
        self.changelog_browser.setHtml(
            changelog_html(self._current_changelog_entries, self._current_theme)
        )

    def _render_reverse_dependencies_status(
        self: _InspectorTabsHost, reverse_deps: list[DependencyNode]
    ) -> None:
        if reverse_deps:
            self.reverse_empty_label.setText("")
            count = len(reverse_deps)
            self.rev_status_label.setText(
                tr_plural(
                    "Found {count} package depending on this:",
                    "Found {count} packages depending on this:",
                    count,
                ).format(count=format_number(count))
            )
        else:
            self.rev_status_label.setText(tr("No reverse dependencies were reported."))
            self.reverse_empty_label.setText(
                tr("No reverse dependencies were reported.")
                + "\n"
                + tr(
                    "This does not establish removal safety. Review the transaction plan and package purpose."
                )
            )

    @pyqtSlot(str, list)
    def set_reverse_dependencies(
        self: _InspectorTabsHost, pkg_name: str, reverse_deps: list[DependencyNode]
    ) -> None:
        if not self._current_package or self._current_package.name != pkg_name:
            return

        valid_deps = [
            dep
            for dep in reverse_deps
            if (getattr(dep, "resolved_package_name", "") or "").strip()
        ]
        self._reverse_deps_requested = True
        self._reverse_deps_error = None
        self._current_reverse_deps = valid_deps
        self.reverse_list.clear()
        self.rev_status_label.setStyleSheet("")
        self.rev_status_label.setToolTip("")
        if valid_deps:
            dep_icon = theme_icon("package-x-generic", "system-software-install")
            if dep_icon.isNull():
                dep_icon = bundled_icon("category-all")
            for dep in valid_deps:
                resolved_name = dep.resolved_package_name.strip()
                item = QListWidgetItem(f" {resolved_name}")
                item.setData(Qt.ItemDataRole.UserRole, resolved_name)
                if not dep_icon.isNull():
                    item.setIcon(dep_icon)
                self.reverse_list.addItem(item)
        self._render_reverse_dependencies_status(valid_deps)
        self._sync_empty_states()

    @pyqtSlot(str, str)
    def set_reverse_dependencies_error(
        self: _InspectorTabsHost, pkg_name: str, detail: str
    ) -> None:
        """Never present a failed reverse-dependency query as safe removal."""
        if not self._current_package or self._current_package.name != pkg_name:
            return
        self._reverse_deps_requested = True
        self._reverse_deps_error = detail or ""
        self._current_reverse_deps = None
        pal = get_delegate_palette(self._current_theme)
        self.reverse_list.clear()
        self.rev_status_label.setText(tr("Could not determine reverse dependencies."))
        style_text(
            self.rev_status_label,
            delta=DETAIL_PT_DELTA,
            bold=True,
            color=pal["badge_fg_missing"].name(),
        )
        self.rev_status_label.setToolTip(self._reverse_deps_error)
        self.reverse_list.addItem(tr("Dependency information could not be loaded."))
        self.reverse_empty_label.setText(tr("No reverse dependencies reported yet."))
        self._sync_empty_states()

    def _request_reverse_deps(self: _InspectorTabsHost) -> None:
        if self._current_package and self.btn_refresh_rev.isEnabled():
            self._reverse_deps_requested = True
            self._reverse_deps_error = None
            self.rev_status_label.setText(tr("Querying reverse dependencies..."))
            self.rev_status_label.setStyleSheet("")
            self.rev_status_label.setToolTip("")
            self.reverse_deps_requested.emit(self._current_package.name)


__all__ = ("_InspectorTabsMixin",)
