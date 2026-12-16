# dendro/ui/inspector_renderers.py
"""Pure HTML and text formatting helpers for the inspector detail tabs."""

from __future__ import annotations

import html
import re
from typing import Any, Final

from PyQt6.QtGui import QColor

from dendro.core.backend import FileVerificationResult, PackageChangelogEntry
from dendro.core.i18n import format_number, tr
from dendro.ui.fonts import scaled_fixed_font
from dendro.ui.styles import get_delegate_palette

# Precompiled regular expressions for changelog auto-linking
CHANGELOG_CVE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE
)
CHANGELOG_BUGZILLA_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:RHBZ|bug)\s*#?(\d{5,8})\b", re.IGNORECASE
)
_CSS_FONT_UNSAFE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"[\x00-\x1f\x7f;{}<>\"'\\]"
)


def _error_document_html(heading: str, detail: str, theme: str) -> str:
    """Render an escaped error placeholder for inspector HTML text browsers."""
    pal = get_delegate_palette(theme)
    escaped_heading = html.escape(heading or "", quote=True)
    escaped_detail = html.escape(str(detail or ""), quote=True).replace("\n", "<br>")
    return (
        f"<p style='color: {pal['badge_fg_missing'].name()}; font-weight: bold;'>"
        f"{escaped_heading}</p>"
        f"<p style='color: {pal['text_dim'].name()};'>{escaped_detail}</p>"
    )


def _sanitized_css_font_family(family: str) -> str:
    """Strip characters that could break out of a single-quoted CSS font-family."""
    return _CSS_FONT_UNSAFE_PATTERN.sub("", family or "").strip()


def placeholder_document_html(message: str, colour: QColor) -> str:
    """Render a centred, muted message for an empty content surface.

    A lone sentence in the top-left corner of a tall card reads as a broken
    page; a centred note reads as an intentional empty state.

    The note carries no font size of its own: the browser already inherits
    the application font, so leaving the size unset is what lets the note
    follow the user's font setting.
    """
    escaped_message = html.escape(message or "", quote=False)
    return (
        "<div style='text-align:center; margin-top:72px;'>"
        f"<p style='color:{colour.name()};'>{escaped_message}</p>"
        "</div>"
    )


def verification_summary(
    results: list[FileVerificationResult],
    theme: str,
    *,
    ignored_mtime: bool = False,
) -> tuple[str, str, str]:
    """Return ``(status_text, tooltip_text, color_hex)`` for an rpm -V result."""
    pal = get_delegate_palette(theme)
    mtime_tooltip = (
        tr(
            "Verified with 'rpm -V --nomtime': OSTree normalizes immutable '/usr' "
            "file modification times to Unix epoch 0, while digests, sizes, modes, "
            "owners, links, and '/etc' changes remain fully checked."
        )
        if ignored_mtime
        else ""
    )
    if not results:
        clean_text = (
            tr("Clean (No content/mode diffs; '--nomtime')")
            if ignored_mtime
            else tr("Clean (No files modified or missing)")
        )
        return clean_text, mtime_tooltip, pal["badge_fg_installed"].name()

    missing_count = sum(1 for r in results if r.is_missing)
    unreadable_count = sum(1 for r in results if r.is_unreadable and not r.is_missing)
    tampered_count = len(results) - missing_count - unreadable_count
    suffix = " ('--nomtime')" if ignored_mtime else ""
    tooltip_parts: list[str] = []
    if mtime_tooltip:
        tooltip_parts.append(mtime_tooltip)
    if unreadable_count > 0:
        tooltip_parts.append(
            tr(
                "Some root-owned or permission-restricted paths could not be "
                "inspected during unprivileged 'rpm -V' verification."
            )
        )
    tooltip_text = "\n\n".join(tooltip_parts)
    if tampered_count == 0 and missing_count == 0 and unreadable_count > 0:
        return (
            tr("Unreadable (unprivileged): {count}").format(
                count=format_number(unreadable_count)
            )
            + suffix,
            tooltip_text,
            pal["badge_fg_queued_in"].name(),
        )
    if unreadable_count > 0:
        return (
            tr(
                "Modified: {modified}, Missing: {missing}, Unreadable: {unreadable}"
            ).format(
                modified=format_number(tampered_count),
                missing=format_number(missing_count),
                unreadable=format_number(unreadable_count),
            )
            + suffix,
            tooltip_text,
            pal["badge_fg_missing"].name(),
        )
    return (
        tr("Modified: {modified}, Missing: {missing}").format(
            modified=format_number(tampered_count),
            missing=format_number(missing_count),
        )
        + suffix,
        tooltip_text,
        pal["badge_fg_missing"].name(),
    )


def scriptlets_html(scripts: Any, theme: str) -> str:
    """Render RPM maintainer scriptlets HTML for the inspector Scripts tab."""
    pal = get_delegate_palette(theme)
    empty_html = (
        f"<p style='color: {pal['text_dim'].name()};'>"
        + html.escape(tr("No maintainer scriptlets defined in this RPM."))
        + "</p>"
    )
    if not scripts or not getattr(scripts, "has_any", False):
        return empty_html

    blocks: list[str] = []
    sections = [
        (tr("Pre-Transaction Script (%pretrans)"), getattr(scripts, "pretrans", "")),
        (tr("Pre-Install Script (%pre)"), getattr(scripts, "prein", "")),
        (tr("Post-Install Script (%post)"), getattr(scripts, "postin", "")),
        (tr("Pre-Uninstall Script (%preun)"), getattr(scripts, "preun", "")),
        (tr("Post-Uninstall Script (%postun)"), getattr(scripts, "postun", "")),
        (
            tr("Post-Transaction Script (%posttrans)"),
            getattr(scripts, "posttrans", ""),
        ),
        (
            tr("Pre-Uninstall Transaction (%preuntrans)"),
            getattr(scripts, "preuntrans", ""),
        ),
        (
            tr("Post-Uninstall Transaction (%postuntrans)"),
            getattr(scripts, "postuntrans", ""),
        ),
        (tr("Verify Script (%verifyscript)"), getattr(scripts, "verify", "")),
    ]
    border_subtle = pal["border_subtle"].name()
    accent = pal["accent"].name()
    text_main = pal["text_main"].name()
    for title, code in sections:
        if code:
            esc_title = html.escape(title, quote=True)
            esc_code = html.escape(str(code), quote=True)
            blocks.append(
                f"""
                <div style="margin-bottom: 12px; border-bottom: 1px solid {border_subtle}; padding-bottom: 8px;">
                    <div style="color: {accent}; font-weight: bold; margin-bottom: 4px;">{esc_title}</div>
                    <pre style="white-space: pre-wrap; color: {text_main}; margin: 0px;">{esc_code}</pre>
                </div>
                """
            )
    return "".join(blocks) if blocks else empty_html


def scriptlets_error_html(detail: str, theme: str) -> str:
    """Render an error placeholder when RPM scriptlets fail to load."""
    return _error_document_html(tr("Could not load RPM scriptlets."), detail, theme)


def changelog_html(entries: list[PackageChangelogEntry], theme: str) -> str:
    """Render HTML changelog entries with CVE/RHBZ auto-linking."""
    pal = get_delegate_palette(theme)
    text_main = pal["text_main"].name()
    text_dim = pal["text_dim"].name()
    accent = pal["accent"].name()
    badge_author = pal["badge_fg_queued_in"].name()
    badge_missing = pal["badge_fg_missing"].name()
    divider = pal["border_subtle"].name()

    if not entries:
        return placeholder_document_html(
            tr("This package does not carry a changelog in its RPM header."),
            QColor(text_dim),
        )

    mono_family = _sanitized_css_font_family(scaled_fixed_font().family())
    font_css = f"'{mono_family}', monospace" if mono_family else "monospace"

    def _replace_cve(match: re.Match[str]) -> str:
        raw_cve = match.group(1)
        return (
            f'<a href="https://access.redhat.com/security/cve/{raw_cve.upper()}" '
            f'style="color: {badge_missing}; font-weight: bold; text-decoration: none;">'
            f"{raw_cve}</a>"
        )

    html_blocks: list[str] = []
    for entry in entries[:40]:
        date_str = str(getattr(entry, "date_str", "") or "")
        author = str(getattr(entry, "author", "") or "")
        header_text = (
            f"{date_str} — {author}"
            if date_str and date_str not in author
            else (author or date_str)
        )
        esc_header = html.escape(header_text, quote=True)
        body = html.escape(str(getattr(entry, "text", "") or ""), quote=True)

        body = CHANGELOG_CVE_PATTERN.sub(_replace_cve, body)
        body = CHANGELOG_BUGZILLA_PATTERN.sub(
            rf'<a href="https://bugzilla.redhat.com/show_bug.cgi?id=\1" style="color: {accent}; text-decoration: none;">RHBZ#\1</a>',
            body,
        )

        html_blocks.append(
            f"""
            <div style="margin-bottom: 12px; border-bottom: 1px solid {divider}; padding-bottom: 8px;">
                <div style="color: {badge_author}; font-weight: bold;">{esc_header}</div>
                <pre style="margin-top: 4px; white-space: pre-wrap; color: {text_main}; font-family: {font_css};">{body}</pre>
            </div>
            """
        )
    return "".join(html_blocks)


def changelog_error_html(detail: str, theme: str) -> str:
    """Render an error placeholder when RPM changelog lookup fails."""
    return _error_document_html(
        tr("Could not load the package changelog."), detail, theme
    )


__all__ = (
    "CHANGELOG_BUGZILLA_PATTERN",
    "CHANGELOG_CVE_PATTERN",
    "changelog_error_html",
    "changelog_html",
    "placeholder_document_html",
    "scriptlets_error_html",
    "scriptlets_html",
    "verification_summary",
)
