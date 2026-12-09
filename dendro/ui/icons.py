"""Icon helpers: Dendro's bundled SVG icons first, FreeDesktop theme icons second."""

from __future__ import annotations

import os
from pathlib import Path

from PyQt6.QtCore import QByteArray, QSize
from PyQt6.QtGui import QIcon, QImage, QPixmap

from dendro.ui.icon_data import ICON_SVGS

APPLICATION_ICON_NAME = "io.github.xyasharx.Dendro"
_APP_ICON_PNG_SIZES: tuple[int, ...] = (512, 256, 128)


def theme_icon(*names: str) -> QIcon:
    """Return the first available themed icon from ``names``.

    ``QIcon`` instances are truthy even when they are null, so Python's
    ``QIcon.fromTheme("first") or QIcon.fromTheme("fallback")`` cannot provide
    a working fallback. Check ``isNull()`` explicitly instead.
    """
    for name in names:
        icon: QIcon = QIcon.fromTheme(name)
        if not icon.isNull():
            return icon
    return QIcon()


def bundled_icon(name: str) -> QIcon:
    """Return a Dendro-bundled icon, or a null icon if the name is unknown.

    Names are looked up in ``ICON_SVGS`` only. There is no file-system lookup,
    so an arbitrary string cannot reach outside the bundled set.

    SVG is decoded through Qt's image-format plugin (provided by the Qt SVG
    library, ``qt6-qtsvg`` on Fedora). The separate ``PyQt6.QtSvg`` Python
    binding is not required, and some packaged PyQt6 builds omit it.
    """
    svg = ICON_SVGS.get(name)
    if svg is None:
        return QIcon()
    image: QImage = QImage.fromData(QByteArray(svg.encode("utf-8")), "SVG")
    if image.isNull():
        return QIcon()
    return QIcon(QPixmap.fromImage(image))


def app_icon(bundled_name: str, *theme_names: str) -> QIcon:
    """Prefer the bundled icon so every desktop shows the same glyph."""
    icon = bundled_icon(bundled_name)
    if not icon.isNull():
        return icon
    return theme_icon(*theme_names)


def _icon_from_local_files(
    png_candidates: list[tuple[int, Path]],
    svg_candidate: Path,
) -> QIcon:
    """Construct a multi-size QIcon from local files when present."""
    icon = QIcon()
    added_png = False
    for size, path in png_candidates:
        if path.is_file():
            icon.addFile(str(path), QSize(size, size))
            added_png = True
    if added_png and not icon.isNull():
        return icon
    if svg_candidate.is_file():
        svg_icon = QIcon(str(svg_candidate))
        if not svg_icon.isNull():
            return svg_icon
    return QIcon()


def resolve_application_icon(
    *,
    package_dir: Path | None = None,
    appdir: str | None = None,
) -> QIcon:
    """Resolve Dendro's application icon, preferring checkout and bundle assets.

    When running from a source checkout or an AppImage bundle, local assets
    take precedence over ``QIcon.fromTheme`` so an older system-installed RPM
    icon in ``/usr/share/icons/hicolor`` does not shadow the checkout or bundle
    icon (including in KDE StatusNotifierItem trays, which look up named theme
    icons in the shell's icon cache). Installed system packages (RPM, Flatpak,
    wheel) do not ship checkout directories beside site-packages and resolve
    via the FreeDesktop icon theme.
    """
    resolved_package_dir = (
        package_dir
        if package_dir is not None
        else Path(__file__).resolve().parent.parent
    )
    resolved_root_dir = resolved_package_dir.parent

    roots_to_try: list[tuple[list[tuple[int, Path]], Path]] = []

    resolved_appdir = (
        appdir if appdir is not None else os.environ.get("DENDRO_APPDIR", "")
    ).strip()
    if resolved_appdir:
        hicolor = Path(resolved_appdir) / "usr" / "share" / "icons" / "hicolor"
        roots_to_try.append(
            (
                [
                    (
                        sz,
                        hicolor
                        / f"{sz}x{sz}"
                        / "apps"
                        / f"{APPLICATION_ICON_NAME}.png",
                    )
                    for sz in _APP_ICON_PNG_SIZES
                ],
                hicolor / "scalable" / "apps" / f"{APPLICATION_ICON_NAME}.svg",
            )
        )

    roots_to_try.extend(
        (
            [
                (
                    sz,
                    base_dir
                    / "data"
                    / "icons"
                    / f"{sz}x{sz}"
                    / f"{APPLICATION_ICON_NAME}.png",
                )
                for sz in _APP_ICON_PNG_SIZES
            ],
            base_dir / f"{APPLICATION_ICON_NAME}.svg",
        )
        for base_dir in (resolved_root_dir, resolved_package_dir)
    )

    for png_candidates, svg_candidate in roots_to_try:
        local_icon = _icon_from_local_files(png_candidates, svg_candidate)
        if not local_icon.isNull():
            return local_icon

    themed: QIcon = QIcon.fromTheme(APPLICATION_ICON_NAME)
    if not themed.isNull() and themed.availableSizes():
        return themed

    return _icon_from_local_files(
        [
            (
                sz,
                Path("/usr/share/icons/hicolor")
                / f"{sz}x{sz}"
                / "apps"
                / f"{APPLICATION_ICON_NAME}.png",
            )
            for sz in _APP_ICON_PNG_SIZES
        ],
        Path("/usr/share/icons/hicolor/scalable/apps") / f"{APPLICATION_ICON_NAME}.svg",
    )
