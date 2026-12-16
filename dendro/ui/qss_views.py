# dendro/ui/qss_views.py
"""QSS stylesheet fragments for banners, views, inspector cards, tables, and overlays."""

from __future__ import annotations

from collections.abc import Mapping

from dendro.ui.design_tokens import (
    CONTROL_FOCUS_V_PADDING,
    CONTROL_MIN_CONTENT_HEIGHT,
    CONTROL_V_PADDING,
    RADIUS_MD,
    SPLITTER_HANDLE_PX,
    TOOLBAR_FOCUS_H_PADDING,
    TOOLBAR_FOCUS_V_PADDING,
    TOOLBAR_H_PADDING,
    TOOLBAR_MIN_CONTENT_HEIGHT,
    TOOLBAR_V_PADDING,
)
from dendro.ui.qss_controls import QssThemeTokens


def build_banners_and_views_qss(c: Mapping[str, str], t: QssThemeTokens) -> str:
    """Emit banner, sidebar, tree view, inspector panel, and tabbed card QSS."""
    chip_update_border = (
        t["pill_border_muted"]
        if not t["is_hc"]
        else f"1px solid {c['badge_border_update']}"
    )
    return f"""
/* --------------------------------------------------------------------------
   Host Mode Safety Banner (Fedora Atomic / Read-Only /usr / Container)
   -------------------------------------------------------------------------- */
QFrame#HostModeBanner {{
    background-color: {c["bg_card"]};
    border: none;
    border-bottom: 1px solid {t["header_bottom"]};
}}

QLabel#HostModeBannerTitle {{
    background: transparent;
    color: {c["text_primary"]};
    font-weight: 700;
}}

QLabel#HostModeBannerDetail {{
    background: transparent;
    color: {c["text_secondary"]};
}}

QLabel#HostModeBannerStatus {{
    background: transparent;
    color: {c["accent"]};
    font-weight: 600;
}}

/* --------------------------------------------------------------------------
   Offline Boot Update Lifecycle Banner (org.rpm.dnf.v0.Offline)
   -------------------------------------------------------------------------- */
QFrame#OfflineUpdateBanner {{
    background-color: {c["bg_card"]};
    border: none;
    border-left: 4px solid {c["accent"]};
    border-bottom: 1px solid {t["header_bottom"]};
}}

QFrame#OfflineUpdateBanner[offlinePhase="ready"] {{
    border-left: 4px solid {c["accent"]};
}}

QFrame#OfflineUpdateBanner[offlinePhase="download-complete"] {{
    border-left: 4px solid {c["badge_fg_queued_in"]};
}}

QFrame#OfflineUpdateBanner[offlinePhase="warning"] {{
    border-left: 4px solid {c["badge_fg_missing"]};
}}

QLabel#OfflineBannerTitle {{
    background: transparent;
    color: {c["text_primary"]};
    font-weight: 700;
}}

QLabel#OfflineBannerDetail {{
    background: transparent;
    color: {c["text_secondary"]};
}}

QLabel#OfflineBannerMeta {{
    background: transparent;
    color: {c["text_dim"]};
}}

QLabel#OfflineBannerBadge {{
    background-color: {c["badge_bg_update"]};
    border: 1px solid {c["badge_border_update"]};
    border-radius: 5px;
    color: {c["badge_fg_update"]};
    font-weight: 700;
    padding: 1px 7px;
}}

QFrame#OfflineUpdateBanner[offlinePhase="download-complete"] QLabel#OfflineBannerBadge {{
    background-color: {c["badge_bg_queued_in"]};
    border: 1px solid {c["badge_border_queued_in"]};
    color: {c["badge_fg_queued_in"]};
}}

QFrame#OfflineUpdateBanner[offlinePhase="warning"] QLabel#OfflineBannerBadge {{
    background-color: {c["badge_bg_missing"]};
    border: 1px solid {c["badge_border_missing"]};
    color: {c["badge_fg_missing"]};
}}

QCheckBox#OfflineFinishPoweroffCheck {{
    background: transparent;
    color: {c["text_primary"]};
    font-weight: 600;
    padding: 2px 4px;
}}

/* --------------------------------------------------------------------------
   Post-Update Restart & Service Impact Banner
   -------------------------------------------------------------------------- */
QFrame#RestartImpactBanner {{
    background-color: {c["bg_card"]};
    border: none;
    border-left: 4px solid {c["accent"]};
    border-bottom: 1px solid {t["header_bottom"]};
}}

QFrame#RestartImpactBanner[restartPhase="reboot"] {{
    border-left: 4px solid {c["badge_fg_missing"]};
}}

QFrame#RestartImpactBanner[restartPhase="session"] {{
    border-left: 4px solid {c["badge_fg_update"]};
}}

QFrame#RestartImpactBanner[restartPhase="services"] {{
    border-left: 4px solid {c["accent"]};
}}

QLabel#RestartBannerTitle {{
    background: transparent;
    color: {c["text_primary"]};
    font-weight: 700;
}}

QLabel#RestartBannerDetail {{
    background: transparent;
    color: {c["text_secondary"]};
}}

QLabel#RestartBannerBadge {{
    background-color: {c["badge_bg_update"]};
    border: 1px solid {c["badge_border_update"]};
    border-radius: 5px;
    color: {c["badge_fg_update"]};
    font-weight: 700;
    padding: 1px 7px;
}}

QFrame#RestartImpactBanner[restartPhase="reboot"] QLabel#RestartBannerBadge {{
    background-color: {c["badge_bg_missing"]};
    border: 1px solid {c["badge_border_missing"]};
    color: {c["badge_fg_missing"]};
}}

/* --------------------------------------------------------------------------
   Sidebar Navigation
   -------------------------------------------------------------------------- */
QListWidget#SidebarList {{
    background-color: {c["bg_surface"]};
    border: 2px solid transparent;
    border-right: 1px solid {t["header_bottom"]};
    padding: 8px 6px;
    outline: none;
}}

QListWidget#SidebarList:focus {{
    border: 2px solid {c["accent"]};
    padding: 8px 6px;
}}

QListWidget#SidebarList::item {{
    border: none;
    border-radius: 6px;
}}

/* --------------------------------------------------------------------------
   Package Tree View (Explicit Viewport & Item Styling)
   -------------------------------------------------------------------------- */
QTreeView, QTreeView#PackageTreeView {{
    background-color: {c["bg_base"]};
    alternate-background-color: {c["bg_base"]};
    color: {c["text_primary"]};
    border: 2px solid transparent;
    outline: none;
    padding: 0px;
    show-decoration-selected: 1;
}}

QTreeView#PackageTreeView:focus {{
    border: 2px solid {c["accent"]};
}}

QTreeView#PackageTreeView[keyboardFocus="false"]:focus {{
    border: 2px solid transparent;
}}

QTreeView::item {{
    background-color: transparent;
    color: {c["text_primary"]};
    border: none;
    border-radius: 4px;
}}

QTreeView::item:hover {{
    background-color: {c["bg_hover"]};
    color: {c["text_primary"]};
}}

QTreeView::item:selected {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

QTreeView::branch {{
    background-color: {c["bg_base"]};
}}

QTreeView::branch:hover {{
    background-color: {c["bg_hover"]};
}}

QTreeView::branch:selected {{
    background-color: {c["bg_selected"]};
}}

QTreeView::branch:selected:!active {{
    background-color: {c["bg_hover"]};
}}

QTreeView::branch:has-children:!has-siblings:closed,
QTreeView::branch:closed:has-children:has-siblings {{
    border-image: none;
{t["branch_closed_image"]}}}

QTreeView::branch:open:has-children:!has-siblings,
QTreeView::branch:open:has-children:has-siblings {{
    border-image: none;
{t["branch_open_image"]}}}

QHeaderView::section {{
    background-color: {c["bg_surface"]};
    color: {c["text_secondary"]};
    padding: 8px 12px;
    border: none;
    border-bottom: 1px solid {t["header_bottom"]};
    border-right: {t["header_col_sep"]};
    font-weight: 700;
    letter-spacing: 0.3px;
    text-transform: uppercase;
}}

QHeaderView::section:hover {{
    background-color: {c["bg_hover"]};
    color: {c["accent"]};
}}

/* --------------------------------------------------------------------------
   Inspector Side Panel & Detail Dashboard
   -------------------------------------------------------------------------- */
QWidget#InspectorPanel {{
    background-color: {c["bg_surface"]};
    border-left: 1px solid {t["header_bottom"]};
}}

QWidget#InspectorPinnedHeader {{
    background: transparent;
    border: none;
}}

QScrollArea#AppImageDirsScroll,
QWidget#AppImageDirsPage,
QScrollArea#InspectorPanelScroll,
QScrollArea#SearchFilterHelpScroll,
QScrollArea#SettingsPageScroll,
QScrollArea#SystemUpgradePageScroll {{
    background: transparent;
    border: none;
}}

/* The transaction drawer is a plain QWidget inside the workspace splitter, so
   it is not a window and does not inherit a window surface. Without a rule of
   its own its background stayed unpainted. */
QWidget#TransactionDrawer {{
    background-color: {c["bg_surface"]};
    border-left: 1px solid {t["header_bottom"]};
}}

QLabel#InspectorPkgTitle {{
    font-weight: 800;
    color: {c["text_primary"]};
}}

/* Collapsible upper metadata disclosure header inside the details panel */
QPushButton#InspectorMetadataToggle {{
    background-color: {c["bg_card"]};
    border: {t["btn_border"]};
    border-radius: 7px;
    color: {c["text_secondary"]};
    padding: 2px 10px;
    min-height: 16px;
    text-align: left;
    font-weight: 600;
}}

QPushButton#InspectorMetadataToggle:hover {{
    background-color: {c["bg_hover"]};
    border: {t["btn_hover_border"]};
    color: {c["text_primary"]};
}}

QPushButton#InspectorMetadataToggle:pressed {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

QPushButton#InspectorMetadataToggle:focus,
QPushButton#InspectorMetadataToggle:hover:focus {{
    border: 2px solid {c["accent"]};
    padding: 1px 9px;
    color: {c["text_primary"]};
}}

/* --------------------------------------------------------------------------
   Inspector metadata card

   Three labelled groups of field/value cells. The field name is small, muted
   and uppercase; the value carries full contrast, so the card reads as a table
   rather than as one run of "Label: value" sentences.
   -------------------------------------------------------------------------- */
QFrame#StatGridCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
}}

QLabel#StatGroupTitle {{
    color: {c["text_dim"]};
    font-weight: 700;
    letter-spacing: 0.6px;
    text-transform: uppercase;
}}

QLabel#StatFieldName {{
    color: {c["text_dim"]};
    font-weight: 600;
    letter-spacing: 0.3px;
}}

QLabel#StatFieldValue {{
    color: {c["text_primary"]};
    font-weight: 600;
}}

/* A value the host did not report is muted, so an absent fact does not read as
   an emphatic one. */
QLabel#StatFieldValue[muted="true"] {{
    color: {c["text_dim"]};
    font-weight: 500;
}}

/* The update cell doubles as a status chip. The frame carries the fill and the
   outline; the text label inside it stays transparent. The chip's padding is
   layout margin in code, not stylesheet padding: padding here would not feed the
   label's size hint, so the text would measure one line and paint two. */
QFrame#StatStatusChip {{
    border: 1px solid transparent;
    border-radius: 6px;
    background: transparent;
}}

QFrame#StatStatusChip[tone="current"] {{
    background-color: {c["badge_bg_installed"]};
    border: {t["pill_border_inst"]};
}}

QFrame#StatStatusChip[tone="current"] QLabel#StatFieldValue {{
    color: {c["badge_fg_installed"]};
}}

QFrame#StatStatusChip[tone="update"] {{
    background-color: {c["badge_bg_update"]};
    border: {chip_update_border};
}}

QFrame#StatStatusChip[tone="update"] QLabel#StatFieldValue {{
    color: {c["badge_fg_update"]};
}}

/* The chip stays softly recessed on unknown state rather than boxed. */
QFrame#StatStatusChip[tone="unknown"] {{
    background-color: {c["bg_input"]};
    border: {t["pill_border_muted"]};
}}

QFrame#StatStatusChip[tone="unknown"] QLabel#StatFieldValue {{
    color: {c["text_dim"]};
}}

/* Rule between the card's groups. Matches InspectorCardDivider above: the
   subtle border is within 1.0 contrast of the card surface on dark and reads as
   nothing at all, so the regular border carries these hairlines. */
QFrame#StatSeparator {{
    background-color: {c["border"]};
    border: none;
}}

/* --------------------------------------------------------------------------
   Inspector section cards
   -------------------------------------------------------------------------- */
QFrame#InspectorSectionCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
}}

QLabel#InspectorSectionTitle {{
    color: {c["text_dim"]};
    font-weight: 700;
    letter-spacing: 0.5px;
    text-transform: uppercase;
}}

/* A hairline separator inside a card, used to set the assessment apart from
   the justification beneath it without introducing a second bold heading. */
QFrame#InspectorCardDivider {{
    background-color: {c["border"]};
    border: none;
}}

QLabel#InspectorBasisLabel {{
    color: {c["text_secondary"]};
    font-weight: 600;
}}

QLabel#InspectorPackagerLabel {{
    color: {c["text_dim"]};
}}

/* Centred note shown while a tab's content surface has nothing in it yet. */
QLabel#InspectorEmptyState {{
    color: {c["text_dim"]};
    padding: 32px 20px;
    font-weight: 600;
}}

QLabel#InspectorSummary {{
    color: {c["text_secondary"]};
    line-height: 1.4;
}}

QLabel#AIRationaleLabel {{
    color: {c["text_secondary"]};
    line-height: 1.4;
}}

/* Tabbed surfaces - segmented pill switcher over rounded 10px panes.

   All three tab widgets (InspectorTabs, SettingsTabs, HistoryTabs) share this
   same rounded segmented-pill control and concentric 10px pane radius so tabs
   never clash with the 10px cards above or below them. Each tab holds a uniform
   2px border slot across resting, hover, selected, and keyboard-focus states
   so focusing never shifts layout or splits rounded corners. */
QTabWidget#InspectorTabs::pane,
QTabWidget#SettingsTabs::pane {{
    border: {t["pane_border"]};
    border-radius: 10px;
    background-color: {c["bg_surface"]};
}}

QTabWidget#SettingsTabs::pane,
QTabWidget#HistoryTabs::pane {{
    border: {t["pane_border"]};
    border-radius: 10px;
    background-color: {c["bg_surface"]};
    margin-top: 8px;
}}

QTabWidget#InspectorTabs::pane {{
    margin-top: 4px;
    padding: {t["hc_pane_padding"]};
}}

QTabBar {{
    background-color: {t["tab_track_bg"]};
    border: {t["tab_track_border"]};
    border-radius: 10px;
    outline: none;
    font-weight: 600;
    qproperty-drawBase: 0;
}}

QTabBar::tab {{
    background-color: transparent;
    color: {c["text_secondary"]};
    padding: 5px 12px;
    border: 2px solid transparent;
    border-radius: 7px;
    margin: 3px 2px;
    outline: none;
    font-weight: 600;
    text-transform: none;
    letter-spacing: 0px;
}}

QTabBar::tab:first {{
    margin-left: 3px;
}}

QTabBar::tab:last {{
    margin-right: 3px;
}}

QTabBar::tab:only-one {{
    margin: 3px;
}}

/* The inspector is a narrow, resizable dock. Its five tabs must keep their
   complete labels at the dock's 360px minimum width instead of collapsing
   into unreadable stubs behind scroll arrows. */
/* No font-size, border, or background-color here on purpose: keeping only
   compact horizontal geometry and weight preserves measurement/paint parity
   while letting the shared :selected, :hover, and :focus rules apply cleanly
   without ID-specificity overrides. */
QTabWidget#InspectorTabs > QTabBar::tab {{
    padding: 4px 5px;
    margin: 2px 1px;
    font-weight: 600;
    text-transform: none;
    letter-spacing: 0px;
}}

QTabWidget#InspectorTabs > QTabBar::tab:first {{
    margin-left: 2px;
}}

QTabWidget#InspectorTabs > QTabBar::tab:last {{
    margin-right: 2px;
}}

QTabWidget#InspectorTabs > QTabBar::tab:only-one {{
    margin: 2px;
}}

QTabBar::tab:selected {{
    background-color: {t["tab_selected_bg"]};
    color: {t["tab_selected_fg"]};
    border: {t["tab_selected_border"]};
}}

QTabBar::tab:hover:!selected {{
    background-color: {t["tab_hover_bg"]};
    color: {c["text_primary"]};
}}

QTabBar::tab:focus,
QTabBar::tab:hover:!selected:focus {{
    background-color: {t["tab_hover_bg"]};
    color: {c["text_primary"]};
    border: 2px solid {c["accent"]};
}}

QTabBar::tab:selected:focus,
QTabBar::tab:selected:hover:focus {{
    background-color: {t["tab_selected_bg"]};
    color: {t["tab_selected_fg"]};
    border: 2px solid {c["accent"]};
}}

QTextEdit#InspectorDescText {{
    background-color: {c["bg_card"]};
    border: none;
    color: {c["text_primary"]};
    line-height: 1.5;
}}

/* Every content surface on a tab is a rounded card, so switching tabs does not
   change the visual language of the dock.

   The manifest is one card holding a scrolling path column and a pinned size
   column, plus the path column's bar, and the card draws the outline for all of
   them. The two halves used to draw their own half-frames and butt against each
   other -- the path table keeping its left, top and bottom edges, the Size view
   keeping its right edge -- and two separate frames can never produce one
   straight line: the band between them had to be filled and bordered by hand to
   hide the join. One container with one border is the same card with none of
   that bookkeeping, and it cannot come apart. */
QWidget#InspectorFilesCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
}}

QTableView#InspectorFilesTable {{
    background-color: {c["bg_card"]};
    alternate-background-color: {c["bg_surface"]};
    border: none;
    color: {c["text_primary"]};
    font-family: monospace;
    gridline-color: transparent;
}}

QTableView#InspectorFilesTable:focus {{
    border: 2px solid {c["accent"]};
}}

QTableView#InspectorFilesTable::item,
QTableView#InspectorFilesSizeView::item {{
    padding: 6px 10px;
}}

QTableView#InspectorFilesTable::item:selected,
QTableView#InspectorFilesSizeView::item:selected {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

/* The manifest's own scrollbars. The generic 6px bar is too small and too
   close to the card colour to read against this card, and the file list is the
   one place where the reader is genuinely scrolling a long list, so both axes
   get a wider track and a brighter handle.

   Both orientations are spelled out here, and with identical geometry and
   colours, because a rule that names only one axis leaves the other on the
   generic 6px/`border` styling beside it. That is what the caller saw after
   2.19.0: a wide bright bar next to a thin dim one, on the same card. Each
   orientation needs its own declaration -- `width` sizes a vertical bar and
   `height` sizes a horizontal one -- so the pair is kept symmetrical by hand
   and pinned by a test.

   Each bar is named and matched by that name. The horizontal one is laid out by
   the card's grid rather than by the table, so a `#InspectorFilesTable
   QScrollBar` descendant selector would no longer reach it at all, and the bar
   would silently fall back to the generic 6px styling. */
QScrollBar#InspectorFilesHScroll {{
    background: {c["bg_card"]};
    height: 10px;
    margin: 0px;
    border-radius: 5px;
}}

QScrollBar#InspectorFilesVScroll {{
    background: {c["bg_card"]};
    width: 10px;
    margin: 0px;
    border-radius: 5px;
}}

QScrollBar#InspectorFilesHScroll::handle,
QScrollBar#InspectorFilesVScroll::handle {{
    background-color: {c["text_dim"]};
    min-height: 28px;
    min-width: 28px;
    border-radius: 4px;
    margin: 2px;
}}

QScrollBar#InspectorFilesHScroll::handle:hover,
QScrollBar#InspectorFilesVScroll::handle:hover {{
    background-color: {c["text_secondary"]};
}}

QScrollBar#InspectorFilesVScroll::add-line,
QScrollBar#InspectorFilesVScroll::sub-line {{
    height: 0px;
}}

QScrollBar#InspectorFilesHScroll::add-line,
QScrollBar#InspectorFilesHScroll::sub-line {{
    width: 0px;
}}

QTableView#InspectorFilesSizeView {{
    background-color: {c["bg_card"]};
    alternate-background-color: {c["bg_surface"]};
    border: none;
    color: {c["text_primary"]};
    font-family: monospace;
    gridline-color: transparent;
}}

QTableView#InspectorFilesTable QTableCornerButton::section,
QTableView#InspectorFilesSizeView QTableCornerButton::section {{
    background-color: {c["bg_card"]};
    border: none;
}}

QListWidget#InspectorReverseList,
QListWidget#SystemUpgradeTargetList {{
    background-color: {c["bg_card"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 10px;
    color: {c["text_primary"]};
    padding: 4px;
}}

/* The dependent list is the whole body of its tab, so its rows need to read as
   rows: separated, padded, and highlighted on hover rather than running together
   as one block of text. */
QListWidget#InspectorReverseList::item,
QListWidget#SystemUpgradeTargetList::item {{
    border-radius: 6px;
    padding: 6px 8px;
    margin: 1px 2px;
}}

QListWidget#InspectorReverseList::item:hover,
QListWidget#SystemUpgradeTargetList::item:hover {{
    background-color: {c["bg_hover"]};
    color: {c["text_primary"]};
}}

QListWidget#InspectorReverseList::item:selected,
QListWidget#SystemUpgradeTargetList::item:selected {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

QTextBrowser#InspectorChangelogBrowser, QTextBrowser#InspectorScriptletsBrowser {{
    background-color: {c["bg_card"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 10px;
    color: {c["text_primary"]};
    font-family: monospace;
    padding: 10px;
}}

/* The advisory detail pane renders a description and a list of clickable
   references. It is its own rule rather than joining the console group below
   for two reasons: a console is monospaced and this is prose, and the anchors
   need an explicit colour. Qt's default link colour is pure #0000ff, which is
   1.71:1 against the dark card -- the same failure as text that is barely
   there. A Qt stylesheet cannot colour document anchors, so the document
   format itself sets the link colour from the theme accent (6.99:1 dark,
   5.45:1 light against the same surface) -- see
   ``SecurityAdvisoryDialog._detail_document``. */
QTextBrowser#AdvisoryDetail {{
    background-color: {c["bg_card"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 10px;
    color: {c["text_primary"]};
    padding: 10px;
    selection-background-color: {c["bg_selected"]};
    selection-color: {c["text_primary"]};
}}

/* Severity is carried by the row's text colour, which the table paints from
   the delegate palette; these rules only keep the table itself consistent with
   the other data tables in the window. */
QTableWidget#AdvisoryTable {{
    background-color: {c["bg_card"]};
    alternate-background-color: {c["bg_surface"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 10px;
    gridline-color: transparent;
}}

/* Dynamic Theme-Adaptive Consoles & Terminal Outputs */
QTextEdit#ConsoleOutput,
QTextEdit#LocalRpmReqBox,
QTextEdit#TransactionPlanText {{
    background-color: {c["bg_input"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 8px;
    color: {c["text_primary"]};
}}

QTextEdit#ConsoleOutput:focus,
QTextEdit#LocalRpmReqBox:focus,
QTextEdit#TransactionPlanText:focus,
QTextBrowser#AdvisoryDetail:focus,
QTextBrowser#InspectorChangelogBrowser:focus,
QTextBrowser#InspectorScriptletsBrowser:focus {{
    border: 2px solid {c["accent"]};
}}

/* Theme-Adaptive Dialog, Drawer, Header & Inspector Semantic Labels */
QPushButton#HeaderDangerBtn,
QPushButton#FlatpakUninstallButton,
QPushButton#AppImageRemoveButton {{
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 12px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    color: {c["badge_fg_missing"]};
    font-weight: 600;
}}

QWidget#HeaderContainer QPushButton#HeaderDangerBtn {{
    padding: {TOOLBAR_V_PADDING}px {TOOLBAR_H_PADDING}px;
    min-height: {TOOLBAR_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#HeaderDangerBtn:hover,
QPushButton#FlatpakUninstallButton:hover,
QPushButton#AppImageRemoveButton:hover {{
    background-color: {c["badge_bg_missing"]};
    border: {t["pill_border_danger"]};
    color: {c["badge_fg_missing"]};
}}

QPushButton#HeaderDangerBtn:pressed,
QPushButton#FlatpakUninstallButton:pressed,
QPushButton#AppImageRemoveButton:pressed {{
    background-color: {c["danger_bg"]};
    color: {c["danger_text"]};
}}

QPushButton#HeaderDangerBtn:disabled,
QPushButton#FlatpakUninstallButton:disabled,
QPushButton#AppImageRemoveButton:disabled {{
    background-color: transparent;
    border: 1px solid transparent;
    color: {c["text_dim"]};
}}

QPushButton#HeaderDangerBtn:focus,
QPushButton#FlatpakUninstallButton:focus,
QPushButton#AppImageRemoveButton:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 11px;
}}

QWidget#HeaderContainer QPushButton#HeaderDangerBtn:focus,
QWidget#HeaderContainer QPushButton#HeaderDangerBtn:hover:focus {{
    border: 2px solid {c["accent"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

QLabel#AboutFieldName, QLabel#SectionHeadingLabel {{
    color: {c["text_primary"]};
    font-weight: bold;
}}

QLabel#SettingsAboutTitle {{
    color: {c["text_primary"]};
    font-weight: bold;
}}

QLabel#DialogTitleLabel {{
    color: {c["accent"]};
    font-weight: bold;
}}

QLabel#DrawerTitleLabel {{
    color: {c["accent"]};
    font-weight: bold;
}}

QLabel#DrawerSummaryLabel {{
    color: {c["text_secondary"]};
}}

QLabel#SubtleHelpLabel,
QLabel#AIProvenanceLabel,
QLabel#FlatpakScopeNotice,
QLabel#FlatpakProgressSteps,
QLabel#FlatpakSelectionHint,
QLabel#AppImageScopeNotice,
QLabel#AppImageProgressSteps,
QLabel#AppImageSelectionHint,
QLabel#HistoryCapabilityLabel,
QLabel#HistoryStatusLabel {{
    color: {c["text_secondary"]};
}}

QLabel#FlatpakStatusLabel,
QLabel#AppImageStatusLabel {{
    color: {c["text_primary"]};
    font-weight: 600;
}}

QLabel#DialogErrorLabel {{
    color: {c["badge_fg_missing"]};
    font-weight: 600;
}}

QLabel#LocalRpmFieldName {{
    color: {c["text_primary"]};
    font-weight: bold;
}}

QLabel#LocalRpmSummaryLabel {{
    color: {c["text_secondary"]};
}}

QFrame#PlanWarningCard {{
    background-color: {c["badge_bg_missing"]};
    border: 2px solid {c["badge_border_missing"]};
    border-radius: 10px;
}}

QLabel#PlanWarningTitle {{
    color: {c["badge_fg_missing"]};
    font-weight: 800;
}}

QLabel#PlanSafeLabel {{
    color: {c["badge_fg_installed"]};
    font-weight: bold;
}}

QCheckBox#SettingsCardCheckbox {{
    font-weight: bold;
}}

/* System Release Upgrade Wizard */
QLabel#SystemUpgradeStepBadge {{
    background-color: {c["badge_bg_update"]};
    border: 1px solid {c["badge_border_update"]};
    border-radius: 6px;
    color: {c["badge_fg_update"]};
    font-weight: 700;
    padding: 2px 9px;
}}

QLabel#SystemUpgradeCurrentTitle {{
    color: {c["text_primary"]};
    font-weight: 700;
}}

QFrame#SystemUpgradeSupportDivider {{
    border: none;
    background-color: {t["header_bottom"]};
}}

QFrame#SystemUpgradeSupportPanel {{
    background-color: {c["bg_surface"]};
    border: {t["card_border"]};
    border-left: 4px solid {c["accent"]};
    border-radius: 8px;
}}

QFrame#SystemUpgradeSupportPanel[supportTone="ok"] {{
    border-left: 4px solid {c["badge_fg_installed"]};
}}

QFrame#SystemUpgradeSupportPanel[supportTone="warn"] {{
    border-left: 4px solid {c["badge_fg_queued_in"]};
}}

QFrame#SystemUpgradeSupportPanel[supportTone="error"] {{
    border-left: 4px solid {c["badge_fg_missing"]};
}}

QLabel#SystemUpgradeSupportHeading {{
    color: {c["text_dim"]};
}}

QLabel#SystemUpgradeSupportLabel {{
    color: {c["text_primary"]};
}}

QLabel#SystemUpgradeSupportBadge {{
    background-color: {c["badge_bg_update"]};
    border: {t["pill_border_scope"]};
    border-radius: 999px;
    color: {c["badge_fg_update"]};
    padding: 3px 10px;
}}

QLabel#SystemUpgradeSupportBadge[supportTone="ok"] {{
    background-color: {c["badge_bg_installed"]};
    border: {t["pill_border_inst"]};
    color: {c["badge_fg_installed"]};
}}

QLabel#SystemUpgradeSupportBadge[supportTone="warn"] {{
    background-color: {c["badge_bg_queued_in"]};
    border: {t["pill_border_update"]};
    color: {c["badge_fg_queued_in"]};
}}

QLabel#SystemUpgradeSupportBadge[supportTone="error"] {{
    background-color: {c["badge_bg_missing"]};
    border: {t["pill_border_danger"]};
    color: {c["badge_fg_missing"]};
}}

QLabel#SystemUpgradeSupportDetail {{
    color: {c["text_secondary"]};
}}

QLabel#SystemUpgradeSupportDetail[supportTone="warn"] {{
    color: {c["badge_fg_queued_in"]};
}}

QLabel#SystemUpgradeSupportDetail[supportTone="error"] {{
    color: {c["badge_fg_missing"]};
}}

QFrame#SystemUpgradeNoticeCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
}}

QFrame#SystemUpgradeNoticeCard[noticeTone="warn"] {{
    background-color: {c["badge_bg_update"]};
    border: 1px solid {c["badge_border_update"]};
}}

QFrame#SystemUpgradeNoticeCard[noticeTone="error"] {{
    background-color: {c["badge_bg_missing"]};
    border: 1px solid {c["badge_border_missing"]};
}}

QLabel#SystemUpgradeNoticeText {{
    color: {c["text_secondary"]};
    font-weight: 600;
}}

QFrame#SystemUpgradeNoticeCard[noticeTone="warn"] QLabel#SystemUpgradeNoticeText {{
    color: {c["badge_fg_update"]};
}}

QFrame#SystemUpgradeNoticeCard[noticeTone="error"] QLabel#SystemUpgradeNoticeText {{
    color: {c["badge_fg_missing"]};
}}

/* Fedora Comps Groups & Software Collections Browser */
QFrame#CompsGroupDetailCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
}}

QLabel#CompsGroupTitle {{
    color: {c["text_primary"]};
    font-weight: 800;
}}

QLabel#CompsGroupIdBadge {{
    background-color: {c["bg_input"]};
    border: {t["card_border"]};
    border-radius: 6px;
    color: {c["text_secondary"]};
    padding: 2px 8px;
}}

QLabel#CompsGroupStatusBadge {{
    background-color: {c["bg_hover"]};
    border: {t["card_border"]};
    border-radius: 6px;
    color: {c["text_secondary"]};
    font-weight: 700;
    padding: 2px 9px;
}}

QLabel#CompsGroupStatusBadge[statusTone="installed"] {{
    background-color: {c["badge_bg_installed"]};
    border: {t["pill_border_inst"]};
    color: {c["badge_fg_installed"]};
}}

QLabel#CompsGroupStatusBadge[statusTone="available"] {{
    background-color: {c["badge_bg_update"]};
    border: {t["pill_border_scope"]};
    color: {c["badge_fg_update"]};
}}

QLabel#CompsGroupStatusBadge[statusTone="hidden"] {{
    background-color: {c["badge_bg_queued_rm"]};
    border: {t["pill_border_rm"]};
    color: {c["badge_fg_queued_rm"]};
}}

QLabel#CompsGroupMetaLabel {{
    color: {c["text_secondary"]};
}}

QFrame#CompsGroupsNoticeCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 8px;
}}

QFrame#CompsGroupsNoticeCard[noticeTone="warn"] {{
    background-color: {c["badge_bg_update"]};
    border: 1px solid {c["badge_border_update"]};
}}

QFrame#CompsGroupsNoticeCard[noticeTone="error"] {{
    background-color: {c["badge_bg_missing"]};
    border: 1px solid {c["badge_border_missing"]};
}}

QLabel#CompsGroupsNoticeText {{
    color: {c["text_secondary"]};
    font-weight: 600;
}}

QFrame#CompsGroupsNoticeCard[noticeTone="warn"] QLabel#CompsGroupsNoticeText {{
    color: {c["badge_fg_update"]};
}}

QFrame#CompsGroupsNoticeCard[noticeTone="error"] QLabel#CompsGroupsNoticeText {{
    color: {c["badge_fg_missing"]};
}}

QLabel#LocalRpmStatusNotice[statusKind="installed"] {{
    background-color: {c["badge_bg_queued_in"]};
    border: {t["pill_border_update"]};
    color: {c["badge_fg_queued_in"]};
    border-radius: 8px;
    padding: 8px 10px;
}}

QLabel#LocalRpmStatusNotice[statusKind="available"] {{
    background-color: {c["badge_bg_installed"]};
    border: {t["pill_border_inst"]};
    color: {c["badge_fg_installed"]};
    border-radius: 8px;
    padding: 8px 10px;
}}
"""


def build_tables_and_overlays_qss(c: Mapping[str, str], t: QssThemeTokens) -> str:
    """Emit table views, scrollbars, popup menus, batch bars, and status bar QSS."""
    return f"""
/* --------------------------------------------------------------------------
   Tables (Repo Dialog, History Dialog, Files)
   -------------------------------------------------------------------------- */
QTableWidget {{
    background-color: {c["bg_card"]};
    /* Qt's default alternate-row colour is a fixed light grey. Without this,
       alternating rows of a Dark-mode table render as light grey strips with
       near-white text. */
    alternate-background-color: {c["bg_surface"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 10px;
    color: {c["text_primary"]};
    gridline-color: transparent;
}}

QTableWidget:focus,
QTableWidget#AdvisoryTable:focus,
QTreeWidget#HistoryDiffTree:focus,
QListWidget#InspectorReverseList:focus,
QListWidget#SystemUpgradeTargetList:focus {{
    border: 2px solid {c["accent"]};
}}

QTreeWidget#HistoryDiffTree {{
    background-color: {c["bg_card"]};
    alternate-background-color: {c["bg_surface"]};
    border: {t["card_focus_rest_border"]};
    border-radius: 10px;
    color: {c["text_primary"]};
}}

QLabel#HistoryScopeLabel {{
    color: {c["accent"]};
    font-weight: 600;
}}

QTableWidget QTableCornerButton::section {{
    background-color: {c["bg_surface"]};
    border: none;
}}

/* Companion inventory tables share tighter cell padding so nine Flatpak
   metadata columns and eight AppImage columns stay readable at the 1260px
   default companion width without stretching leftover space into Size. */
QTableWidget#FlatpakInventoryTable::item,
QTableWidget#AppImageInventoryTable::item {{
    padding: 6px 7px;
}}

QTableWidget#FlatpakInventoryTable QHeaderView::section,
QTableWidget#AppImageInventoryTable QHeaderView::section {{
    padding: 8px 7px;
}}

QLabel#FlatpakSectionTitle,
QLabel#AppImageSectionTitle {{
    color: {c["text_primary"]};
    font-weight: 600;
}}

QTableWidget#FlatpakRemotesTable::item,
QTableWidget#FlatpakRemoteAppsTable::item {{
    padding: 5px 8px;
}}

QTableWidget#FlatpakRemotesTable QHeaderView::section,
QTableWidget#FlatpakRemoteAppsTable QHeaderView::section {{
    padding: 7px 8px;
}}

QTabWidget#FlatpakWorkspaceTabs::pane,
QTabWidget#AppImageWorkspaceTabs::pane {{
    border: none;
    margin-top: 4px;
}}

QFrame#AppImageRateLimitBanner {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-left: 4px solid {c["badge_fg_missing"]};
    border-radius: {RADIUS_MD}px;
}}

QLabel#AppImageRateLimitTitle {{
    background: transparent;
    color: {c["text_primary"]};
    font-weight: 700;
}}

QLabel#AppImageRateLimitDetail {{
    background: transparent;
    color: {c["text_secondary"]};
}}

QLabel#AppImageRateLimitBadge {{
    background-color: {c["badge_bg_missing"]};
    border: 1px solid {c["badge_border_missing"]};
    border-radius: 5px;
    color: {c["badge_fg_missing"]};
    font-weight: 700;
    padding: 1px 7px;
}}

QFrame#AppImageGitHubCard {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: {RADIUS_MD}px;
}}

QLabel#AppImageGitHubQuotaLabel {{
    color: {c["text_secondary"]};
    font-weight: 600;
}}

QLabel#AppImageGitHubQuotaLabel[quotaTone="ok"] {{
    color: {c["badge_fg_installed"]};
}}

QLabel#AppImageGitHubQuotaLabel[quotaTone="warn"] {{
    color: {c["badge_fg_missing"]};
}}

QLabel#AppImageGitHubQuotaLabel[quotaTone="neutral"] {{
    color: {c["text_secondary"]};
}}

QTableView::indicator,
QTableWidget::indicator,
QTreeView::indicator,
QTreeWidget::indicator {{
    width: 16px;
    height: 16px;
    border: 1.5px solid {c["border_strong"]};
    border-radius: 4px;
    background-color: {c["bg_input"]};
}}

QTableView::indicator:unchecked,
QTableWidget::indicator:unchecked,
QTreeView::indicator:unchecked,
QTreeWidget::indicator:unchecked {{
    border: 1.5px solid {c["border_strong"]};
    background-color: {c["bg_input"]};
}}

QTableView::indicator:hover,
QTableView::indicator:unchecked:hover,
QTableWidget::indicator:hover,
QTableWidget::indicator:unchecked:hover,
QTreeView::indicator:hover,
QTreeView::indicator:unchecked:hover,
QTreeWidget::indicator:hover,
QTreeWidget::indicator:unchecked:hover {{
    border-color: {c["accent"]};
    background-color: {c["bg_hover"]};
}}

QTableView::indicator:checked,
QTableWidget::indicator:checked,
QTreeView::indicator:checked,
QTreeWidget::indicator:checked {{
    background-color: {c["accent"]};
    border: 1.5px solid {c["accent"]};
{t["check_image"]}}}

QTableView::indicator:checked:hover,
QTableWidget::indicator:checked:hover,
QTreeView::indicator:checked:hover,
QTreeWidget::indicator:checked:hover {{
    background-color: {c["accent_hover"]};
    border-color: {c["accent_hover"]};
{t["check_image"]}}}

QTableView::indicator:disabled,
QTableView::indicator:unchecked:disabled,
QTableWidget::indicator:disabled,
QTableWidget::indicator:unchecked:disabled,
QTreeView::indicator:disabled,
QTreeView::indicator:unchecked:disabled,
QTreeWidget::indicator:disabled,
QTreeWidget::indicator:unchecked:disabled {{
    border-color: {c["border_subtle"]};
    background-color: {c["bg_base"]};
}}

QTableView::indicator:checked:disabled,
QTableWidget::indicator:checked:disabled,
QTreeView::indicator:checked:disabled,
QTreeWidget::indicator:checked:disabled {{
    background-color: {c["bg_hover"]};
    border-color: {c["border_subtle"]};
{t["check_muted_image"]}}}

QTableWidget::item {{
    padding: 6px 10px;
}}

QTableWidget::item:selected {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

/* --------------------------------------------------------------------------
   Scrollbars (Minimal Floating Rounded Thumb)
   -------------------------------------------------------------------------- */
QScrollBar:vertical {{
    background: transparent;
    width: 6px;
    margin: 2px 0px 2px 0px;
    border-radius: 3px;
}}

QScrollBar::handle:vertical {{
    background-color: {c["border_strong"]};
    min-height: 28px;
    border-radius: 3px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {c["text_dim"]};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 6px;
    margin: 0px 2px 0px 2px;
    border-radius: 3px;
}}

QScrollBar::handle:horizontal {{
    background-color: {c["border_strong"]};
    min-width: 28px;
    border-radius: 3px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: {c["text_dim"]};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
}}

/* --------------------------------------------------------------------------
   Menus & Popup Overlays
   -------------------------------------------------------------------------- */
QMenu {{
    background-color: {c["bg_surface"]};
    border: 1px solid {c["border"]};
    border-radius: 10px;
    padding: 6px;
}}

QMenu::item {{
    padding: 7px 24px 7px 12px;
    border-radius: 6px;
}}

QMenu::item:selected {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

QMenu::item:disabled {{
    color: {c["text_dim"]};
}}

QMenu::separator {{
    height: 1px;
    background-color: {c["border"]};
    margin: 4px 8px;
}}

/* --------------------------------------------------------------------------
   Batch Multi-Selection Action Bar & Capabilities Tree
   -------------------------------------------------------------------------- */
QFrame#BatchSelectionBar {{
    background-color: {c["bg_surface"]};
    border-top: 1px solid {t["header_bottom"]};
    border-bottom: 1px solid {t["header_bottom"]};
}}

QLabel#BatchSelectionLabel {{
    color: {c["text_primary"]};
    font-weight: 600;
}}

QTreeWidget#InspectorCapabilitiesTree {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
    padding: 4px;
    outline: none;
}}

QTreeWidget#InspectorCapabilitiesTree::item {{
    padding: 3px 6px;
    border-radius: 5px;
}}

QTreeWidget#InspectorCapabilitiesTree::item:selected {{
    background-color: {c["bg_selected"]};
    color: {c["text_primary"]};
}}

QTreeWidget#InspectorCapabilitiesTree::branch,
QTreeWidget#HistoryDiffTree::branch {{
    background-color: transparent;
    border-image: none;
    image: none;
}}

QTreeWidget#InspectorCapabilitiesTree::branch:hover,
QTreeWidget#HistoryDiffTree::branch:hover {{
    background-color: {c["bg_hover"]};
}}

QTreeWidget#InspectorCapabilitiesTree::branch:selected,
QTreeWidget#HistoryDiffTree::branch:selected {{
    background-color: {c["bg_selected"]};
}}

QTreeWidget#InspectorCapabilitiesTree::branch:selected:!active,
QTreeWidget#HistoryDiffTree::branch:selected:!active {{
    background-color: {c["bg_hover"]};
}}

QLabel#LocalRpmSignatureNotice {{
    border-radius: 8px;
    padding: 7px 10px;
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    color: {c["text_primary"]};
}}

QLabel#LocalRpmSignatureNotice[sigTone="verified"] {{
    background-color: {c["badge_bg_installed"]};
    color: {c["badge_fg_installed"]};
    border: 1px solid {c["badge_fg_installed"]};
}}

QLabel#LocalRpmSignatureNotice[sigTone="warning"],
QLabel#LocalRpmSignatureNotice[sigTone="unsigned"] {{
    background-color: {c["badge_bg_update"]};
    color: {c["badge_fg_update"]};
    border: 1px solid {c["badge_fg_update"]};
}}

QLabel#LocalRpmSignatureNotice[sigTone="error"] {{
    background-color: {c["badge_bg_missing"]};
    color: {c["badge_fg_missing"]};
    border: 1px solid {c["badge_fg_missing"]};
}}

/* --------------------------------------------------------------------------
   Status Bar & Splitters
   -------------------------------------------------------------------------- */
QStatusBar {{
    background-color: {c["bg_surface"]};
    border-top: 1px solid {t["header_bottom"]};
    color: {c["text_dim"]};
    padding: 4px 10px;
}}

QSplitter::handle {{
    background-color: {c["border_subtle"]};
}}

QSplitter::handle:horizontal {{
    width: {SPLITTER_HANDLE_PX}px;
}}

QSplitter::handle:vertical {{
    height: {SPLITTER_HANDLE_PX}px;
}}

QSplitter::handle:hover {{
    background-color: {c["accent"]};
}}
"""


__all__ = (
    "build_banners_and_views_qss",
    "build_tables_and_overlays_qss",
)
