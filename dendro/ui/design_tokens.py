# dendro/ui/design_tokens.py
"""Canonical UI/UX spatial, sizing, and visual rhythm tokens for Dendro.

Follows a 4px/8px desktop grid aligned with KDE HIG (Kirigami spacing units)
and GNOME HIG (6px/12px/18px rhythm), combined with Qt 6 QSS box-model rules so
buttons, inputs, dropdowns, spinboxes, cards, and icons share consistent
proportions across themes and desktop styles.
"""

from __future__ import annotations

from typing import Final

# -----------------------------------------------------------------------------
# Spatial Scale (4px base grid)
# -----------------------------------------------------------------------------
SPACE_XXS: Final[int] = 2  # Title-to-subtitle gap, compact inline badge padding
SPACE_XS: Final[int] = 4  # Tight intra-group spacing, splitter handles, chip gaps
SPACE_SM: Final[int] = 8  # Standard control-to-control / toolbar / footer gap
SPACE_MD: Final[int] = 12  # Group/section gap inside dialogs and cards
SPACE_LG: Final[int] = 16  # Outer dialog margin and major workspace padding
SPACE_XL: Final[int] = 24  # Empty-state vertical breathing room

# Standard Layout Margins (left, top, right, bottom)
DIALOG_MARGINS: Final[tuple[int, int, int, int]] = (
    SPACE_LG,
    SPACE_LG,
    SPACE_LG,
    SPACE_LG,
)
CARD_MARGINS: Final[tuple[int, int, int, int]] = (
    SPACE_MD,
    10,
    SPACE_MD,
    10,
)
COMPACT_CARD_MARGINS: Final[tuple[int, int, int, int]] = (
    10,
    SPACE_SM,
    10,
    SPACE_SM,
)
HEADER_MARGINS: Final[tuple[int, int, int, int]] = (
    SPACE_MD,
    SPACE_SM,
    SPACE_MD,
    SPACE_SM,
)

# -----------------------------------------------------------------------------
# Concentric Corner Radii (outerRadius = innerRadius + padding)
# -----------------------------------------------------------------------------
RADIUS_SM: Final[int] = 5  # Indicators, progress chunks, subtle row highlights
RADIUS_MD: Final[int] = 9  # Buttons, line edits, combos, spinboxes, tab pills
RADIUS_LG: Final[int] = 14  # Cards, tables, menus, segmented tab tracks
RADIUS_PILL: Final[int] = 999  # Status pills, filter example chips

# -----------------------------------------------------------------------------
# Control Sizing Tiers (Qt QSS box model: height = border + padding + content)
# -----------------------------------------------------------------------------
# Standard Dialog & Form Controls: 1px border + 4px v-pad + 26px min = 36px
CONTROL_MIN_CONTENT_HEIGHT: Final[int] = 26
CONTROL_V_PADDING: Final[int] = 4
CONTROL_H_PADDING: Final[int] = 14
CONTROL_INPUT_H_PADDING: Final[int] = 10
CONTROL_PRIMARY_H_PADDING: Final[int] = 16
CONTROL_FOCUS_V_PADDING: Final[int] = 3
CONTROL_FOCUS_H_PADDING: Final[int] = 13
CONTROL_FOCUS_INPUT_H_PADDING: Final[int] = 9
CONTROL_FOCUS_PRIMARY_H_PADDING: Final[int] = 15

# Compact Header Toolbar Controls: 1px border + 3px v-pad + 26px min = 34px
TOOLBAR_MIN_CONTENT_HEIGHT: Final[int] = 26
TOOLBAR_V_PADDING: Final[int] = 3
TOOLBAR_H_PADDING: Final[int] = 6
TOOLBAR_FOCUS_V_PADDING: Final[int] = 2
TOOLBAR_FOCUS_H_PADDING: Final[int] = 5

# -----------------------------------------------------------------------------
# Iconography & Chrome Dimensions
# -----------------------------------------------------------------------------
ICON_SIZE_BUTTON: Final[int] = 16  # Icons inside buttons, menus, and inputs
ICON_SIZE_TOOLBAR: Final[int] = 16  # Header bar action and icon buttons
ICON_SIZE_HEADER_GLYPH: Final[int] = 20  # Leading icon beside dialog titles
ICON_SIZE_LIST_ROW: Final[int] = 20  # Package/app icons inside table & tree rows
ICON_SIZE_HERO: Final[int] = 36  # Package / About hero cards
SPLITTER_HANDLE_PX: Final[int] = 4  # Accessible grab handle width/height

__all__ = (
    "CARD_MARGINS",
    "COMPACT_CARD_MARGINS",
    "CONTROL_FOCUS_H_PADDING",
    "CONTROL_FOCUS_INPUT_H_PADDING",
    "CONTROL_FOCUS_PRIMARY_H_PADDING",
    "CONTROL_FOCUS_V_PADDING",
    "CONTROL_H_PADDING",
    "CONTROL_INPUT_H_PADDING",
    "CONTROL_MIN_CONTENT_HEIGHT",
    "CONTROL_PRIMARY_H_PADDING",
    "CONTROL_V_PADDING",
    "DIALOG_MARGINS",
    "HEADER_MARGINS",
    "ICON_SIZE_BUTTON",
    "ICON_SIZE_HEADER_GLYPH",
    "ICON_SIZE_HERO",
    "ICON_SIZE_LIST_ROW",
    "ICON_SIZE_TOOLBAR",
    "RADIUS_LG",
    "RADIUS_MD",
    "RADIUS_PILL",
    "RADIUS_SM",
    "SPACE_LG",
    "SPACE_MD",
    "SPACE_SM",
    "SPACE_XL",
    "SPACE_XS",
    "SPACE_XXS",
    "SPLITTER_HANDLE_PX",
    "TOOLBAR_FOCUS_H_PADDING",
    "TOOLBAR_FOCUS_V_PADDING",
    "TOOLBAR_H_PADDING",
    "TOOLBAR_MIN_CONTENT_HEIGHT",
    "TOOLBAR_V_PADDING",
)
