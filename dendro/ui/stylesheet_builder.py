# dendro/ui/stylesheet_builder.py
"""Dynamic QSS stylesheet and SVG form-indicator generator for Dendro.

Rule blocks for controls/header live in :mod:`dendro.ui.qss_controls`, and rule
blocks for banners, trees, inspector cards, tables, and overlays live in
:mod:`dendro.ui.qss_views`.
"""

from __future__ import annotations

import os
from pathlib import Path

from dendro.ui.qss_controls import (
    QssThemeTokens,
    build_form_controls_qss,
    build_global_header_qss,
)
from dendro.ui.qss_views import (
    build_banners_and_views_qss,
    build_tables_and_overlays_qss,
)

# Dynamic QSS Stylesheet Builder (Elevated Modern Desktop Theme)
# =============================================================================

_CHECK_MARKER_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" '
    'viewBox="0 0 16 16"><path d="M3.5 8.4 L6.4 11.2 L12.5 4.9" '
    'fill="none" stroke="{stroke}" stroke-width="2.1" stroke-linecap="round" '
    'stroke-linejoin="round"/></svg>'
)
_DOT_MARKER_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" '
    'viewBox="0 0 16 16"><circle cx="8" cy="8" r="3.4" fill="{stroke}"/></svg>'
)
_CHEVRON_MARKER_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" '
    'viewBox="0 0 12 12"><path d="M2.5 4.4 L6 8 L9.5 4.4" '
    'fill="none" stroke="{stroke}" stroke-width="1.8" stroke-linecap="round" '
    'stroke-linejoin="round"/></svg>'
)


def _control_assets(
    on_accent_colour: str,
    muted_colour: str,
    on_input_colour: str,
    accent_colour: str,
) -> tuple[str, str, str, str, str]:
    """Return marker paths ``(check, muted_check, radio, muted_radio, chevron)``."""
    xdg_cache = (os.environ.get("XDG_CACHE_HOME") or "").strip()
    cache_root = (
        Path(xdg_cache)
        if xdg_cache and os.path.isabs(xdg_cache)
        else Path.home() / ".cache"
    )
    base = cache_root / "dendro" / "control-assets"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        return "", "", "", "", ""
    written: list[str] = []
    for name, template, stroke_colour in (
        ("check", _CHECK_MARKER_SVG, on_accent_colour),
        ("check-muted", _CHECK_MARKER_SVG, muted_colour),
        ("radio", _DOT_MARKER_SVG, accent_colour),
        ("radio-muted", _DOT_MARKER_SVG, muted_colour),
        ("chevron", _CHEVRON_MARKER_SVG, on_input_colour),
    ):
        target = base / f"{name}-{stroke_colour.lstrip('#')}.svg"
        if not target.exists():
            temporary = target.with_suffix(".tmp")
            try:
                temporary.write_text(
                    template.format(stroke=stroke_colour), encoding="utf-8"
                )
                temporary.replace(target)
            except OSError:
                continue
        written.append(target.as_posix())
    if len(written) != 5:
        return "", "", "", "", ""
    return (written[0], written[1], written[2], written[3], written[4])


def _marker(path: str) -> str:
    """Return a complete ``image:`` declaration, or nothing at all."""
    return f"    image: url({path});\n" if path else ""


def _build_qss_tokens(c: dict[str, str]) -> QssThemeTokens:
    is_hc = "High-Contrast" in c.get("name", "")
    is_dark = c.get("is_dark") == "true"
    check_svg, check_muted_svg, radio_svg, radio_muted_svg, chevron_svg = (
        _control_assets(
            c["accent_text"], c["text_dim"], c["text_secondary"], c["accent"]
        )
    )
    return {
        "is_hc": is_hc,
        "is_dark": is_dark,
        "btn_border": (
            f"1px solid {c['border_strong']}" if is_hc else "1px solid transparent"
        ),
        "btn_hover_border": (
            f"1px solid {c['border_strong']}" if is_hc else "1px solid transparent"
        ),
        "btn_bg": c["bg_card"] if is_hc else c["bg_hover"],
        "btn_hover_bg": c["bg_hover"] if is_hc else c["bg_selected"],
        "btn_pressed_bg": (
            c["bg_selected"] if is_hc else (c["bg_card"] if is_dark else c["border"])
        ),
        "btn_disabled_border": (
            f"1px solid {c['border_subtle']}" if is_hc else "1px solid transparent"
        ),
        "toolbar_btn_border": (
            f"1px solid {c['border_strong']}" if is_hc else "1px solid transparent"
        ),
        "toolbar_btn_bg": c["bg_surface"] if is_hc else "transparent",
        "input_border": (
            f"1px solid {c['border_strong']}" if is_hc else "1px solid transparent"
        ),
        "input_hover_border": (
            f"1px solid {c['text_dim']}" if is_hc else f"1px solid {c['border']}"
        ),
        "combo_sep": f"1px solid {c['border_strong']}" if is_hc else "none",
        "card_border": f"1px solid {c['border']}" if is_hc else "none",
        "card_focus_rest_border": (
            f"1px solid {c['border']}" if is_hc else "2px solid transparent"
        ),
        "pane_border": f"1px solid {c['border']}" if is_hc else "none",
        "hc_pane_padding": "6px" if is_hc else "0px",
        "tab_track_bg": c["bg_card"] if (is_hc and not is_dark) else c["bg_input"],
        "tab_track_border": (
            f"1px solid {c['border']}" if is_hc else "1px solid transparent"
        ),
        "tab_selected_bg": c["badge_bg_update"] if is_dark else c["bg_surface"],
        "tab_selected_fg": c["badge_fg_update"] if is_dark else c["accent"],
        "tab_selected_border": (
            f"2px solid {c['badge_border_update']}"
            if is_hc
            else "2px solid transparent"
        ),
        "tab_hover_bg": (
            c["bg_card"] if is_dark else (c["bg_hover"] if is_hc else c["bg_card"])
        ),
        "header_col_sep": f"1px solid {c['border_subtle']}" if is_hc else "none",
        "header_bottom": c["border"] if is_hc else c["border_subtle"],
        "pill_border_update": (
            f"1px solid {c['badge_border_queued_in']}"
            if is_hc
            else "1px solid transparent"
        ),
        "pill_border_scope": (
            f"1px solid {c['badge_border_update']}"
            if is_hc
            else "1px solid transparent"
        ),
        "pill_border_inst": (
            f"1px solid {c['badge_border_installed']}"
            if is_hc
            else "1px solid transparent"
        ),
        "pill_border_rm": (
            f"1px solid {c['badge_border_queued_rm']}"
            if is_hc
            else "1px solid transparent"
        ),
        "pill_border_muted": (
            f"1px solid {c['border']}" if is_hc else "1px solid transparent"
        ),
        "pill_border_danger": (
            f"1px solid {c['badge_border_missing']}"
            if is_hc
            else "1px solid transparent"
        ),
        "check_image": _marker(check_svg),
        "check_muted_image": _marker(check_muted_svg),
        "radio_image": _marker(radio_svg),
        "radio_muted_image": _marker(radio_muted_svg),
        "chevron_image": _marker(chevron_svg),
    }


def build_stylesheet(c: dict[str, str]) -> str:
    """Generates the polished application-wide Qt stylesheet."""
    tokens = _build_qss_tokens(c)
    return "".join(
        (
            build_global_header_qss(c, tokens),
            build_banners_and_views_qss(c, tokens),
            build_form_controls_qss(c, tokens),
            build_tables_and_overlays_qss(c, tokens),
        )
    )


__all__ = (
    "_control_assets",
    "build_stylesheet",
)
