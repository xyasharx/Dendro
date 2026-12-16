# dendro/ui/qss_controls.py
"""QSS stylesheet fragments for buttons, header controls, and form widgets."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TypedDict

from dendro.ui.design_tokens import (
    CONTROL_FOCUS_H_PADDING,
    CONTROL_FOCUS_INPUT_H_PADDING,
    CONTROL_FOCUS_PRIMARY_H_PADDING,
    CONTROL_FOCUS_V_PADDING,
    CONTROL_H_PADDING,
    CONTROL_INPUT_H_PADDING,
    CONTROL_MIN_CONTENT_HEIGHT,
    CONTROL_PRIMARY_H_PADDING,
    CONTROL_V_PADDING,
    ICON_SIZE_BUTTON,
    RADIUS_LG,
    RADIUS_MD,
    RADIUS_PILL,
    TOOLBAR_FOCUS_H_PADDING,
    TOOLBAR_FOCUS_V_PADDING,
    TOOLBAR_H_PADDING,
    TOOLBAR_MIN_CONTENT_HEIGHT,
    TOOLBAR_V_PADDING,
)


class QssThemeTokens(TypedDict):
    """Precomputed border, surface, and marker declarations shared across QSS builders."""

    is_hc: bool
    btn_border: str
    btn_hover_border: str
    btn_bg: str
    btn_hover_bg: str
    btn_pressed_bg: str
    btn_disabled_border: str
    toolbar_btn_border: str
    toolbar_btn_bg: str
    input_border: str
    input_hover_border: str
    combo_sep: str
    card_border: str
    card_focus_rest_border: str
    pane_border: str
    hc_pane_padding: str
    tab_track_bg: str
    tab_track_border: str
    tab_selected_bg: str
    tab_selected_fg: str
    tab_selected_border: str
    tab_hover_bg: str
    header_col_sep: str
    header_bottom: str
    pill_border_update: str
    pill_border_scope: str
    pill_border_inst: str
    pill_border_rm: str
    pill_border_muted: str
    pill_border_danger: str
    check_image: str
    check_muted_image: str
    radio_image: str
    radio_muted_image: str
    chevron_image: str
    branch_closed_image: str
    branch_open_image: str


def build_global_header_qss(c: Mapping[str, str], t: QssThemeTokens) -> str:
    """Emit global base rules, action buttons, and top header bar QSS."""
    return f"""
/* Global Reset & Base Typography

   This rule must NOT set a background. A universal `QWidget` background makes
   Qt paint a filled rectangle behind every child label, checkbox and inline
   widget, including ones that should be transparent on a card. The result was
   text sitting on visibly darker "navy" patched rectangles wherever a card
   surface differed from the window surface. Containers opt into a background
   through their own named rules below. */
QWidget {{
    background: transparent;
    color: {c["text_primary"]};
    selection-background-color: {c["bg_selected"]};
    selection-color: {c["text_primary"]};
}}

/* Top-level surfaces paint the window colour; children stay transparent. */
QMainWindow, QDialog {{
    background-color: {c["bg_base"]};
}}

/* Dialog Windows */
QDialog {{
    background-color: {c["bg_base"]};
    color: {c["text_primary"]};
}}

/* Tooltips (Synchronized with Active Theme) */
QToolTip {{
    background-color: {c["bg_card"]};
    color: {c["text_primary"]};
    border: 1px solid {c["border"]};
    border-radius: 6px;
    padding: 6px 10px;
}}

/* --------------------------------------------------------------------------
   Global Button Sizing & Appearance (Dialogs, Drawers & Windows)
   -------------------------------------------------------------------------- */
QPushButton {{
    background-color: {t["btn_bg"]};
    border: {t["btn_border"]};
    border-radius: {RADIUS_MD}px;
    color: {c["text_primary"]};
    padding: {CONTROL_V_PADDING}px {CONTROL_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    icon-size: {ICON_SIZE_BUTTON}px;
    font-weight: 600;
}}

QPushButton:hover {{
    background-color: {t["btn_hover_bg"]};
    border: {t["btn_hover_border"]};
    color: {c["text_primary"]};
}}

/* Keyboard focus must be visible, including on the default button of a
   confirmation dialog: a user who tabs to an answer has to be able to see
   which button Enter will press. */
QPushButton:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_H_PADDING}px;
}}

QPushButton:pressed {{
    background-color: {t["btn_pressed_bg"]};
}}

QPushButton:disabled {{
    background-color: {c["bg_input"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

/* Primary Accent Action Button (Apply, Commit, Proceed, Update) */
QPushButton#ApplyButton,
QPushButton#FlatpakUpdateButton,
QPushButton#FlatpakAddRemoteButton,
QPushButton#AppImageUpdateButton,
QPushButton#AdvisoryOpenButton {{
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 {c["accent_hover"]},
        stop:1 {c["accent"]}
    );
    color: {c["accent_text"]};
    border: 1px solid {c["accent"]};
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px {CONTROL_PRIMARY_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    font-weight: 700;
}}

/* A destructive confirmation must not wear the same blue as a routine
   "apply". Used for a DNF5 plan that removes protected system packages. */
QPushButton#DangerButton {{
    background-color: {c["danger_bg"]};
    color: {c["danger_text"]};
    border: 1px solid {c["danger_bg"]};
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px {CONTROL_PRIMARY_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    font-weight: 700;
}}

QPushButton#DangerButton:hover {{
    background-color: {c["danger_hover"]};
    border-color: {c["danger_hover"]};
    color: {c["danger_text"]};
}}

QPushButton#DangerButton:pressed {{
    background-color: {c["danger_pressed"]};
    border-color: {c["danger_pressed"]};
    color: {c["danger_text"]};
}}

QPushButton#DangerButton:focus {{
    border: 2px solid {c["focus_solid_border"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_PRIMARY_H_PADDING}px;
    color: {c["danger_text"]};
}}

QPushButton#DangerButton:hover:focus {{
    background-color: {c["danger_hover"]};
    border: 2px solid {c["focus_solid_border"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_PRIMARY_H_PADDING}px;
    color: {c["danger_text"]};
}}

QPushButton#DangerButton:disabled {{
    background-color: {c["bg_hover"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

QPushButton#ApplyButton:hover,
QPushButton#FlatpakUpdateButton:hover,
QPushButton#FlatpakAddRemoteButton:hover,
QPushButton#AppImageUpdateButton:hover,
QPushButton#AdvisoryOpenButton:hover {{
    background-color: {c["accent_hover"]};
    border-color: {c["accent_hover"]};
    color: {c["accent_text"]};
}}

QPushButton#ApplyButton:pressed,
QPushButton#FlatpakUpdateButton:pressed,
QPushButton#FlatpakAddRemoteButton:pressed,
QPushButton#AppImageUpdateButton:pressed,
QPushButton#AdvisoryOpenButton:pressed {{
    background-color: {c["accent"]};
    border-color: {c["accent"]};
    color: {c["accent_text"]};
}}

QPushButton#ApplyButton:focus,
QPushButton#FlatpakUpdateButton:focus,
QPushButton#FlatpakAddRemoteButton:focus,
QPushButton#AppImageUpdateButton:focus,
QPushButton#AdvisoryOpenButton:focus {{
    border: 2px solid {c["focus_solid_border"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_PRIMARY_H_PADDING}px;
    color: {c["accent_text"]};
}}

QPushButton#ApplyButton:hover:focus,
QPushButton#FlatpakUpdateButton:hover:focus,
QPushButton#FlatpakAddRemoteButton:hover:focus,
QPushButton#AppImageUpdateButton:hover:focus,
QPushButton#AdvisoryOpenButton:hover:focus {{
    background-color: {c["accent_hover"]};
    border: 2px solid {c["focus_solid_border"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_PRIMARY_H_PADDING}px;
    color: {c["accent_text"]};
}}

QPushButton#ApplyButton:disabled,
QPushButton#FlatpakUpdateButton:disabled,
QPushButton#FlatpakAddRemoteButton:disabled,
QPushButton#AppImageUpdateButton:disabled,
QPushButton#AdvisoryOpenButton:disabled {{
    background-color: {c["bg_hover"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

/* --------------------------------------------------------------------------
   Top Header & Control Toolbar
   -------------------------------------------------------------------------- */
QWidget#HeaderContainer {{
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 {c["bg_surface"]},
        stop:1 {c["bg_base"]}
    );
    border-bottom: 1px solid {t["header_bottom"]};
    min-height: 52px;
}}

/* Compact Toolbar Sizing Specifically for Header Bar */
QWidget#HeaderContainer QPushButton {{
    min-height: {TOOLBAR_MIN_CONTENT_HEIGHT}px;
    border-radius: {RADIUS_MD}px;
    padding: {TOOLBAR_V_PADDING}px {TOOLBAR_H_PADDING}px;
    icon-size: {ICON_SIZE_BUTTON}px;
    font-weight: 600;
}}

QWidget#HeaderContainer QPushButton:focus {{
    border: 2px solid {c["accent"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

QWidget#HeaderContainer QPushButton#ApplyButton {{
    padding: {TOOLBAR_V_PADDING}px {CONTROL_H_PADDING}px;
    font-weight: 700;
}}

QWidget#HeaderContainer QPushButton#ApplyButton:focus,
QWidget#HeaderContainer QPushButton#ApplyButton:hover:focus {{
    border: 2px solid {c["focus_solid_border"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {CONTROL_FOCUS_H_PADDING}px;
}}

QWidget#HeaderContainer QPushButton#HeaderIconBtn {{
    padding: {TOOLBAR_V_PADDING}px;
}}

QWidget#HeaderContainer QPushButton#HeaderIconBtn:focus {{
    border: 2px solid {c["accent"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px;
}}

QLineEdit#SearchBar {{
    background-color: {c["bg_input"]};
    border: {t["input_border"]};
    border-radius: {RADIUS_MD}px;
    padding: {TOOLBAR_V_PADDING}px {TOOLBAR_H_PADDING}px;
    min-height: {TOOLBAR_MIN_CONTENT_HEIGHT}px;
    color: {c["text_primary"]};
    selection-background-color: {c["accent"]};
    selection-color: {c["accent_text"]};
}}

QLineEdit#SearchBar:hover {{
    border: {t["input_hover_border"]};
}}

QLineEdit#SearchBar:focus {{
    border: 2px solid {c["accent"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
    background-color: {c["bg_input"]};
}}

/* Real-Time Filter Syntax Validation Feedback */
QLineEdit#SearchBar[filterState="valid"] {{
    border: 1px solid {c["badge_fg_installed"]};
}}

QLineEdit#SearchBar[filterState="valid"]:focus {{
    border: 2px solid {c["badge_fg_installed"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

QLineEdit#SearchBar[filterState="invalid"] {{
    border: 1px solid {c["badge_fg_tag"]};
}}

QLineEdit#SearchBar[filterState="invalid"]:focus {{
    border: 2px solid {c["badge_fg_tag"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

/* Header & Dialog Secondary Tool Buttons (Borderless Tonal Cluster) */
QFrame#HeaderSeparator {{
    background-color: transparent;
    border: none;
    border-left: 1px solid {t["header_bottom"]};
}}

QPushButton#HeaderToolBtn {{
    background-color: {t["toolbar_btn_bg"]};
    border: {t["toolbar_btn_border"]};
    color: {c["text_secondary"]};
    padding: {CONTROL_V_PADDING}px 12px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    font-weight: 600;
}}

QPushButton#FlatpakPermissionsButton,
QPushButton#FlatpakCleanUnusedButton,
QPushButton#FlatpakMasksButton,
QPushButton#FlatpakHistoryButton,
QPushButton#FlatpakRepairButton,
QPushButton#FlatpakCancelButton,
QPushButton#AppImageCheckButton,
QPushButton#AppImageAddButton,
QPushButton#AppImageUpdateAllButton,
QPushButton#AppImageExecButton,
QPushButton#AppImageDesktopButton,
QPushButton#AppImageInspectButton,
QPushButton#AppImageCancelButton,
QPushButton#AppImageTokenSaveButton,
QPushButton#AppImageTokenTestButton,
QPushButton#AppImageTokenClearButton,
QPushButton#AppImageTokenRevealButton,
QPushButton#AppImageBannerConfigButton,
QPushButton#AppImageBannerDismissButton {{
    background-color: {t["btn_bg"]};
    border: {t["btn_border"]};
    border-radius: {RADIUS_MD}px;
    color: {c["text_primary"]};
    padding: {CONTROL_V_PADDING}px 12px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    font-weight: 600;
}}

QWidget#HeaderContainer QPushButton#HeaderToolBtn {{
    padding: {TOOLBAR_V_PADDING}px {TOOLBAR_H_PADDING}px;
    min-height: {TOOLBAR_MIN_CONTENT_HEIGHT}px;
}}

QWidget#HeaderContainer QToolButton#HeaderMenuBtn {{
    background-color: {t["toolbar_btn_bg"]};
    border: {t["toolbar_btn_border"]};
    border-radius: {RADIUS_MD}px;
    color: {c["text_secondary"]};
    padding: {TOOLBAR_V_PADDING}px 26px {TOOLBAR_V_PADDING}px {TOOLBAR_H_PADDING}px;
    min-height: {TOOLBAR_MIN_CONTENT_HEIGHT}px;
    icon-size: {ICON_SIZE_BUTTON}px;
    font-weight: 600;
}}

QWidget#HeaderContainer QToolButton#HeaderMenuBtn::menu-indicator {{
{t["chevron_image"]}    subcontrol-origin: padding;
    subcontrol-position: right center;
    right: 8px;
    width: 12px;
    height: 12px;
}}

QWidget#HeaderContainer QToolButton#HeaderMenuBtn:hover,
QWidget#HeaderContainer QToolButton#HeaderMenuBtn:open {{
    background-color: {c["bg_hover"]};
    border: {t["toolbar_btn_border"]};
    color: {c["text_primary"]};
}}

QWidget#HeaderContainer QToolButton#HeaderMenuBtn:focus {{
    border: 2px solid {c["accent"]};
    color: {c["text_primary"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px 25px {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

QWidget#HeaderContainer QToolButton#HeaderMenuBtn:pressed {{
    background-color: {c["bg_selected"]};
}}

/* Header Compact Icon-Only Buttons (Sidebar Toggle & Reload / RPM / Settings) */
QPushButton#HeaderIconBtn {{
    background-color: {t["toolbar_btn_bg"]};
    border: {t["toolbar_btn_border"]};
    color: {c["text_secondary"]};
    padding: {TOOLBAR_V_PADDING}px;
}}

QPushButton#HeaderToolBtn:hover,
QPushButton#HeaderIconBtn:hover,
QPushButton#FlatpakPermissionsButton:hover,
QPushButton#FlatpakCleanUnusedButton:hover,
QPushButton#FlatpakMasksButton:hover,
QPushButton#FlatpakHistoryButton:hover,
QPushButton#FlatpakRepairButton:hover,
QPushButton#FlatpakCancelButton:hover,
QPushButton#AppImageCheckButton:hover,
QPushButton#AppImageAddButton:hover,
QPushButton#AppImageUpdateAllButton:hover,
QPushButton#AppImageExecButton:hover,
QPushButton#AppImageDesktopButton:hover,
QPushButton#AppImageInspectButton:hover,
QPushButton#AppImageCancelButton:hover,
QPushButton#AppImageTokenSaveButton:hover,
QPushButton#AppImageTokenTestButton:hover,
QPushButton#AppImageTokenClearButton:hover,
QPushButton#AppImageTokenRevealButton:hover,
QPushButton#AppImageBannerConfigButton:hover,
QPushButton#AppImageBannerDismissButton:hover {{
    background-color: {c["bg_hover"]};
    border: {t["toolbar_btn_border"]};
    color: {c["text_primary"]};
}}

QPushButton#HeaderToolBtn:focus,
QPushButton#FlatpakPermissionsButton:focus,
QPushButton#FlatpakCleanUnusedButton:focus,
QPushButton#FlatpakMasksButton:focus,
QPushButton#FlatpakHistoryButton:focus,
QPushButton#FlatpakRepairButton:focus,
QPushButton#FlatpakCancelButton:focus,
QPushButton#AppImageCheckButton:focus,
QPushButton#AppImageAddButton:focus,
QPushButton#AppImageUpdateAllButton:focus,
QPushButton#AppImageExecButton:focus,
QPushButton#AppImageDesktopButton:focus,
QPushButton#AppImageInspectButton:focus,
QPushButton#AppImageCancelButton:focus,
QPushButton#AppImageTokenSaveButton:focus,
QPushButton#AppImageTokenTestButton:focus,
QPushButton#AppImageTokenClearButton:focus,
QPushButton#AppImageTokenRevealButton:focus,
QPushButton#AppImageBannerConfigButton:focus,
QPushButton#AppImageBannerDismissButton:focus {{
    border: 2px solid {c["accent"]};
    color: {c["text_primary"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 11px;
}}

QWidget#HeaderContainer QPushButton#HeaderToolBtn:focus {{
    border: 2px solid {c["accent"]};
    color: {c["text_primary"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

QPushButton#HeaderIconBtn:focus {{
    border: 2px solid {c["accent"]};
    color: {c["text_primary"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px;
}}

QPushButton#HeaderToolBtn:pressed,
QPushButton#HeaderIconBtn:pressed,
QPushButton#FlatpakPermissionsButton:pressed,
QPushButton#FlatpakCleanUnusedButton:pressed,
QPushButton#FlatpakMasksButton:pressed,
QPushButton#FlatpakHistoryButton:pressed,
QPushButton#FlatpakRepairButton:pressed,
QPushButton#FlatpakCancelButton:pressed,
QPushButton#AppImageCheckButton:pressed,
QPushButton#AppImageAddButton:pressed,
QPushButton#AppImageUpdateAllButton:pressed,
QPushButton#AppImageExecButton:pressed,
QPushButton#AppImageDesktopButton:pressed,
QPushButton#AppImageInspectButton:pressed,
QPushButton#AppImageCancelButton:pressed,
QPushButton#AppImageTokenSaveButton:pressed,
QPushButton#AppImageTokenTestButton:pressed,
QPushButton#AppImageTokenClearButton:pressed,
QPushButton#AppImageTokenRevealButton:pressed,
QPushButton#AppImageBannerConfigButton:pressed,
QPushButton#AppImageBannerDismissButton:pressed {{
    background-color: {c["bg_selected"]};
}}

QPushButton#FlatpakPermissionsButton:disabled,
QPushButton#FlatpakCleanUnusedButton:disabled,
QPushButton#FlatpakMasksButton:disabled,
QPushButton#FlatpakHistoryButton:disabled,
QPushButton#FlatpakRepairButton:disabled,
QPushButton#FlatpakCancelButton:disabled,
QPushButton#AppImageCheckButton:disabled,
QPushButton#AppImageAddButton:disabled,
QPushButton#AppImageUpdateAllButton:disabled,
QPushButton#AppImageExecButton:disabled,
QPushButton#AppImageDesktopButton:disabled,
QPushButton#AppImageInspectButton:disabled,
QPushButton#AppImageCancelButton:disabled,
QPushButton#AppImageTokenSaveButton:disabled,
QPushButton#AppImageTokenTestButton:disabled,
QPushButton#AppImageTokenClearButton:disabled,
QPushButton#AppImageTokenRevealButton:disabled,
QPushButton#AppImageBannerConfigButton:disabled,
QPushButton#AppImageBannerDismissButton:disabled {{
    background-color: {c["bg_input"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

/* Search Scope Toggle Chip (All Packages vs In Category) */
QPushButton#SearchScopeBtn,
QWidget#HeaderContainer QPushButton#SearchScopeBtn {{
    background-color: {t["toolbar_btn_bg"]};
    border: {t["toolbar_btn_border"]};
    color: {c["text_secondary"]};
    font-weight: 600;
    padding: {TOOLBAR_V_PADDING}px {TOOLBAR_H_PADDING}px;
}}

QPushButton#SearchScopeBtn:hover,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:hover {{
    background-color: {c["bg_hover"]};
    border: {t["toolbar_btn_border"]};
    color: {c["text_primary"]};
}}

QPushButton#SearchScopeBtn:checked,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:checked {{
    background-color: {c["badge_bg_update"]};
    border: {t["pill_border_scope"]};
    color: {c["badge_fg_update"]};
    font-weight: 700;
}}

QPushButton#SearchScopeBtn:checked:hover,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:checked:hover {{
    background-color: {c["bg_selected"]};
    border: 1px solid {c["accent"]};
    color: {c["text_primary"]};
}}

QPushButton#SearchScopeBtn:focus,
QPushButton#SearchScopeBtn:hover:focus,
QPushButton#SearchScopeBtn:checked:focus,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:focus,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:hover:focus,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:checked:focus {{
    border: 2px solid {c["accent"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px {TOOLBAR_FOCUS_H_PADDING}px;
}}

QPushButton#SearchScopeBtn:pressed,
QWidget#HeaderContainer QPushButton#SearchScopeBtn:pressed {{
    background-color: {c["bg_selected"]};
}}

/* Dynamic Update Indicator Button */
QPushButton#UpdatesIndicatorBtn {{
    background-color: {c["badge_bg_queued_in"]};
    border: {t["pill_border_update"]};
    color: {c["badge_fg_queued_in"]};
    font-weight: 700;
    padding: {CONTROL_V_PADDING}px {CONTROL_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#UpdatesIndicatorBtn:hover {{
    background-color: {c["badge_fg_queued_in"]};
    color: {c["bg_base"]};
}}

QWidget#HeaderContainer QPushButton#UpdatesIndicatorBtn {{
    padding: {TOOLBAR_V_PADDING}px 12px;
    min-height: {TOOLBAR_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#UpdatesIndicatorBtn:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_H_PADDING}px;
}}

QPushButton#UpdatesIndicatorBtn:hover:focus {{
    background-color: {c["badge_fg_queued_in"]};
    border: 2px solid {c["accent"]};
    color: {c["bg_base"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_H_PADDING}px;
}}

QWidget#HeaderContainer QPushButton#UpdatesIndicatorBtn:focus {{
    border: 2px solid {c["accent"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px 11px;
}}

QWidget#HeaderContainer QPushButton#UpdatesIndicatorBtn:hover:focus {{
    background-color: {c["badge_fg_queued_in"]};
    border: 2px solid {c["accent"]};
    color: {c["bg_base"]};
    padding: {TOOLBAR_FOCUS_V_PADDING}px 11px;
}}

QPushButton#UpdatesIndicatorBtn:disabled {{
    background-color: {c["bg_input"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

QPushButton#UpdatesIndicatorBtn[queued="true"]:disabled {{
    background-color: {c["badge_bg_installed"]};
    border: {t["pill_border_inst"]};
    color: {c["badge_fg_installed"]};
}}
"""


def build_form_controls_qss(c: Mapping[str, str], t: QssThemeTokens) -> str:
    """Emit form inputs, checkboxes, dropdowns, and dialog/inspector buttons QSS."""
    return f"""
/* Progress Bar */
QProgressBar {{
    background-color: {c["bg_input"]};
    border: {t["card_border"]};
    border-radius: 7px;
    text-align: center;
    color: {c["text_primary"]};
    min-height: 10px;
}}

QProgressBar::chunk {{
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:0,
        stop:0 {c["accent"]},
        stop:1 {c["accent_hover"]}
    );
    border-radius: 6px;
}}

/* Cards & Frames */
QFrame#AICard, QFrame#StatsFrame {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: 10px;
}}

/* --------------------------------------------------------------------------
   Checkboxes and radio buttons

   The native Fusion indicator is drawn from palette roles Qt still resolves
   from a light scheme, so on a dark surface the unchecked box rendered as
   almost the same colour as its background (measured 1.05:1). The indicator is
   therefore drawn explicitly: an outlined well that reads at any font size,
   with a checkmark pushed in through an inline SVG image so the checked state
   cannot be confused with the unchecked one.
   -------------------------------------------------------------------------- */
QCheckBox, QRadioButton {{
    spacing: 8px;
    color: {c["text_primary"]};
    min-height: 18px;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 0px 2px;
}}

QCheckBox:focus, QRadioButton:focus {{
    border: 1px solid {c["accent"]};
    color: {c["accent"]};
}}

QCheckBox::indicator, QRadioButton::indicator {{
    width: 16px;
    height: 16px;
    border: 1px solid {c["border_strong"]};
    background-color: {c["bg_input"]};
}}

QCheckBox::indicator {{
    border-radius: 4px;
}}

QRadioButton::indicator {{
    border-radius: 8px;
}}

QCheckBox::indicator:hover, QRadioButton::indicator:hover {{
    border-color: {c["accent"]};
    background-color: {c["bg_hover"]};
}}

QCheckBox::indicator:focus, QRadioButton::indicator:focus {{
    width: 14px;
    height: 14px;
    border: 2px solid {c["accent"]};
    background-color: {c["bg_hover"]};
}}

QCheckBox::indicator:checked {{
    background-color: {c["accent"]};
    border-color: {c["accent"]};
{t["check_image"]}}}

QCheckBox::indicator:checked:hover {{
    background-color: {c["accent_hover"]};
    border-color: {c["accent_hover"]};
}}

QCheckBox::indicator:checked:focus {{
    width: 14px;
    height: 14px;
    border: 2px solid {c["focus_solid_border"]};
    background-color: {c["accent"]};
{t["check_image"]}}}

/* A filled accent dot inside a ring, rather than a thick border which Qt
   renders as a square-cornered blob at this size. */
QRadioButton::indicator:checked {{
    border: 2px solid {c["accent"]};
    background-color: {c["bg_input"]};
{t["radio_image"]}}}

QRadioButton::indicator:checked:focus {{
    width: 14px;
    height: 14px;
    border: 2px solid {c["focus_solid_border"]};
    background-color: {c["bg_input"]};
{t["radio_image"]}}}

QCheckBox::indicator:disabled, QRadioButton::indicator:disabled {{
    border-color: {c["border_subtle"]};
    background-color: {c["bg_base"]};
}}

QCheckBox::indicator:checked:disabled {{
    background-color: {c["bg_hover"]};
    border-color: {c["border_subtle"]};
{t["check_muted_image"]}}}

QRadioButton::indicator:checked:disabled {{
    border-color: {c["text_dim"]};
    background-color: {c["bg_input"]};
{t["radio_muted_image"]}}}

QCheckBox:disabled, QRadioButton:disabled {{
    color: {c["text_dim"]};
}}

/* --------------------------------------------------------------------------
   Drop-downs

   Without explicit sizing a QComboBox collapses to the font's own height
   (~22px) while every themed button is 34px, which read as a "too short"
   control. Fixed minimum height, explicit padding and a themed chevron keep it
   consistent with the buttons and inputs around it.
   -------------------------------------------------------------------------- */
QComboBox {{
    background-color: {c["bg_input"]};
    border: {t["input_border"]};
    border-radius: {RADIUS_MD}px;
    color: {c["text_primary"]};
    padding: {CONTROL_V_PADDING}px {CONTROL_INPUT_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    min-width: 140px;
}}

QComboBox:hover {{
    border: {t["input_hover_border"]};
    background-color: {c["bg_hover"]};
}}

QComboBox:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_INPUT_H_PADDING}px;
}}

QComboBox:disabled {{
    background-color: {c["bg_base"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: center right;
    width: 26px;
    border-left: {t["combo_sep"]};
}}

QComboBox::down-arrow {{
{t["chevron_image"]}    width: 12px;
    height: 12px;
}}

QComboBox QAbstractItemView {{
    background-color: {c["bg_card"]};
    border: 1px solid {c["border"]};
    border-radius: 8px;
    color: {c["text_primary"]};
    selection-background-color: {c["bg_selected"]};
    selection-color: {c["text_primary"]};
    padding: 4px;
    outline: none;
}}

/* Text inputs and spinboxes share the standard 36px control band so a form
   or toolbar row never mixes tall and short controls. */
QLineEdit,
QSpinBox {{
    background-color: {c["bg_input"]};
    border: {t["input_border"]};
    border-radius: {RADIUS_MD}px;
    color: {c["text_primary"]};
    padding: {CONTROL_V_PADDING}px {CONTROL_INPUT_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    selection-background-color: {c["accent"]};
    selection-color: {c["accent_text"]};
}}

QLineEdit {{
    background-color: {c["bg_input"]};
    border: {t["input_border"]};
    border-radius: {RADIUS_MD}px;
    color: {c["text_primary"]};
    padding: {CONTROL_V_PADDING}px {CONTROL_INPUT_H_PADDING}px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    selection-background-color: {c["accent"]};
    selection-color: {c["accent_text"]};
}}

QLineEdit:hover,
QSpinBox:hover {{
    border: {t["input_hover_border"]};
}}

QLineEdit:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_INPUT_H_PADDING}px;
}}

QSpinBox:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_INPUT_H_PADDING}px;
}}

QLineEdit:disabled,
QSpinBox:disabled {{
    background-color: {c["bg_base"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

QSpinBox::up-button,
QSpinBox::down-button {{
    width: 18px;
    border-left: {t["combo_sep"]};
    background-color: transparent;
}}

QSpinBox::up-button:hover,
QSpinBox::down-button:hover {{
    background-color: {c["bg_hover"]};
}}

/* Repository Dialog capability and direct-configuration controls */
QFrame#CoprBox, QFrame#RepoAddBox, QFrame#RepoOperationPanel {{
    background-color: {c["bg_card"]};
    border: {t["card_border"]};
    border-radius: {RADIUS_LG}px;
}}

QLabel#RepoOperationStatus {{
    color: {c["text_primary"]};
    font-weight: 600;
}}

QLabel#RepoOperationStatus[statusTone="success"] {{
    color: {c["badge_fg_installed"]};
}}

QLabel#RepoOperationStatus[statusTone="error"] {{
    color: {c["badge_fg_missing"]};
}}

/* Repo fields share the exact standard 36px control band beside buttons. */
QLineEdit#RepoAddressInput, QLineEdit#RepoFilterInput {{
    background-color: {c["bg_input"]};
    border: {t["input_border"]};
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 12px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
    color: {c["text_primary"]};
    selection-background-color: {c["accent"]};
    selection-color: {c["accent_text"]};
}}

QLineEdit#RepoAddressInput:hover, QLineEdit#RepoFilterInput:hover {{
    border: {t["input_hover_border"]};
}}

QLineEdit#RepoAddressInput:focus, QLineEdit#RepoFilterInput:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 11px;
    background-color: {c["bg_input"]};
}}

/* Compact Close & History Header Buttons */
QPushButton#InspectorCloseBtn,
QPushButton#DrawerCloseBtn,
QPushButton#InspectorHistoryBtn {{
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    /* The generic QPushButton rule adds 14px horizontal padding and a 28px
       minimum height. Both would defeat the fixed 26-28px square these
       compact close buttons ask for, so the fallback glyph disappears. */
    padding: 0px;
    min-height: 0px;
    color: {c["text_dim"]};
    font-weight: 700;
}}

QPushButton#InspectorCloseBtn:hover,
QPushButton#DrawerCloseBtn:hover,
QPushButton#InspectorHistoryBtn:hover {{
    background-color: {c["bg_hover"]};
    border: 1px solid transparent;
    color: {c["text_primary"]};
}}

QPushButton#InspectorCloseBtn:focus, QPushButton#DrawerCloseBtn:focus,
QPushButton#InspectorHistoryBtn:focus {{
    background-color: {c["bg_hover"]};
    border: 2px solid {c["accent"]};
    color: {c["text_primary"]};
    padding: 0px;
}}

QPushButton#InspectorHistoryBtn:disabled {{
    background-color: transparent;
    border: 1px solid transparent;
    color: {c["text_dim"]};
}}

/* Dynamic Action Button in Inspector Panel */
QPushButton#InspectorQueueBtn[queueState="installed"] {{
    background-color: {c["badge_bg_queued_rm"]};
    color: {c["badge_fg_queued_rm"]};
    border: {t["pill_border_rm"]};
    font-weight: 700;
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 11px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#InspectorQueueBtn[queueState="installed"]:hover {{
    background-color: {c["danger_bg"]};
    color: {c["danger_text"]};
}}

QPushButton#InspectorQueueBtn[queueState="queued_remove"] {{
    background-color: {c["bg_selected"]};
    color: {c["badge_fg_queued_in"]};
    border: {t["pill_border_muted"]};
    font-weight: 700;
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 11px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#InspectorQueueBtn[queueState="queued_upgrade"],
QPushButton#InspectorQueueBtn[queueState="queued_reinstall"],
QPushButton#InspectorQueueBtn[queueState="queued_downgrade"],
QPushButton#InspectorQueueBtn[queueState="queued_sync"] {{
    background-color: {c["bg_selected"]};
    color: {c["badge_fg_queued_in"]};
    border: {t["pill_border_muted"]};
    font-weight: 700;
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 11px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#InspectorQueueBtn[queueState="available"] {{
    background-color: {c["badge_bg_installed"]};
    color: {c["badge_fg_installed"]};
    border: {t["pill_border_inst"]};
    font-weight: 700;
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 11px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#InspectorQueueBtn[queueState="available"]:hover {{
    background-color: {c["badge_fg_installed"]};
    color: {c["bg_surface"]};
}}

QPushButton#InspectorQueueBtn[queueState="queued_install"] {{
    background-color: {c["bg_selected"]};
    color: {c["badge_fg_queued_in"]};
    border: {t["pill_border_muted"]};
    font-weight: 700;
    border-radius: {RADIUS_MD}px;
    padding: {CONTROL_V_PADDING}px 11px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#InspectorQueueBtn[queueState="queued_remove"]:hover,
QPushButton#InspectorQueueBtn[queueState="queued_upgrade"]:hover,
QPushButton#InspectorQueueBtn[queueState="queued_reinstall"]:hover,
QPushButton#InspectorQueueBtn[queueState="queued_downgrade"]:hover,
QPushButton#InspectorQueueBtn[queueState="queued_sync"]:hover,
QPushButton#InspectorQueueBtn[queueState="queued_install"]:hover {{
    background-color: {c["bg_hover"]};
}}

QPushButton#InspectorQueueBtn:focus,
QPushButton#InspectorQueueBtn[queueState="installed"]:focus,
QPushButton#InspectorQueueBtn[queueState="installed"]:hover:focus,
QPushButton#InspectorQueueBtn[queueState="queued_remove"]:focus,
QPushButton#InspectorQueueBtn[queueState="queued_upgrade"]:focus,
QPushButton#InspectorQueueBtn[queueState="queued_reinstall"]:focus,
QPushButton#InspectorQueueBtn[queueState="queued_downgrade"]:focus,
QPushButton#InspectorQueueBtn[queueState="queued_sync"]:focus,
QPushButton#InspectorQueueBtn[queueState="available"]:focus,
QPushButton#InspectorQueueBtn[queueState="available"]:hover:focus,
QPushButton#InspectorQueueBtn[queueState="queued_install"]:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 10px;
}}

QPushButton#InspectorVerifyReinstallBtn {{
    background-color: {c["badge_bg_update"]};
    border: {t["pill_border_update"]};
    border-radius: {RADIUS_MD}px;
    color: {c["badge_fg_update"]};
    padding: {CONTROL_V_PADDING}px 10px;
    min-height: 22px;
    font-weight: 700;
}}

QPushButton#InspectorVerifyReinstallBtn:hover {{
    background-color: {c["bg_hover"]};
    border: 1px solid {c["badge_fg_update"]};
    color: {c["text_primary"]};
}}

QPushButton#InspectorVerifyReinstallBtn[queued="true"] {{
    background-color: {c["bg_selected"]};
    border: {t["pill_border_muted"]};
    color: {c["badge_fg_queued_in"]};
}}

QPushButton#InspectorVerifyReinstallBtn[queued="true"]:hover {{
    background-color: {c["bg_hover"]};
    border: 1px solid {c["accent"]};
    color: {c["text_primary"]};
}}

QPushButton#InspectorVerifyReinstallBtn:focus,
QPushButton#InspectorVerifyReinstallBtn:hover:focus,
QPushButton#InspectorVerifyReinstallBtn[queued="true"]:focus,
QPushButton#InspectorVerifyReinstallBtn[queued="true"]:hover:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 9px;
}}

QPushButton#InspectorVerifyReinstallBtn:disabled {{
    background-color: {c["bg_input"]};
    border: {t["btn_disabled_border"]};
    color: {c["text_dim"]};
}}

QPushButton#InspectorCopyBtn,
QPushButton#InspectorHomepageBtn,
QPushButton#InspectorVersionsBtn {{
    padding: {CONTROL_V_PADDING}px 10px;
    min-height: {CONTROL_MIN_CONTENT_HEIGHT}px;
}}

QPushButton#InspectorCopyBtn[copied="true"],
QPushButton#AdvisorySecondaryButton[copied="true"],
QPushButton#AdvisorySecondaryButton[queued="true"] {{
    background-color: {c["badge_bg_installed"]};
    border: {t["pill_border_inst"]};
    color: {c["badge_fg_installed"]};
    font-weight: 700;
}}

QPushButton#InspectorCopyBtn[copied="true"]:hover,
QPushButton#AdvisorySecondaryButton[copied="true"]:hover,
QPushButton#AdvisorySecondaryButton[queued="true"]:hover {{
    background-color: {c["badge_bg_installed"]};
    border: 1px solid {c["badge_fg_installed"]};
    color: {c["badge_fg_installed"]};
}}

QPushButton#InspectorCopyBtn:focus,
QPushButton#InspectorCopyBtn[copied="true"]:focus,
QPushButton#InspectorCopyBtn[copied="true"]:hover:focus,
QPushButton#InspectorHomepageBtn:focus,
QPushButton#InspectorVersionsBtn:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 9px;
}}

QPushButton#AdvisorySecondaryButton:focus,
QPushButton#AdvisorySecondaryButton[copied="true"]:focus,
QPushButton#AdvisorySecondaryButton[copied="true"]:hover:focus,
QPushButton#AdvisorySecondaryButton[queued="true"]:focus,
QPushButton#AdvisorySecondaryButton[queued="true"]:hover:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px {CONTROL_FOCUS_H_PADDING}px;
}}

QPushButton#FilterExampleChip {{
    background-color: {c["bg_card"]};
    border: {t["toolbar_btn_border"]};
    border-radius: {RADIUS_PILL}px;
    color: {c["accent"]};
    padding: {CONTROL_V_PADDING}px 10px;
    min-height: 20px;
    font-weight: 600;
}}

QPushButton#FilterExampleChip:hover {{
    background-color: {c["bg_selected"]};
    border: 1px solid {c["accent"]};
    color: {c["text_primary"]};
}}

QPushButton#FilterExampleChip:pressed {{
    background-color: {c["bg_hover"]};
}}

QPushButton#FilterExampleChip:focus,
QPushButton#FilterExampleChip:hover:focus {{
    border: 2px solid {c["accent"]};
    padding: {CONTROL_FOCUS_V_PADDING}px 9px;
}}
"""


__all__ = (
    "QssThemeTokens",
    "build_form_controls_qss",
    "build_global_header_qss",
)
