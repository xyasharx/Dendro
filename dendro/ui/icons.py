"""Icon helpers: Dendro's bundled SVG icons first, FreeDesktop theme icons second."""

from __future__ import annotations

import contextlib
import importlib.util
import logging
import os
from pathlib import Path
from typing import Any, Final

from PyQt6.QtCore import QByteArray, QSize
from PyQt6.QtGui import QIcon, QImage, QPixmap

from dendro.core.process_utils import is_running_in_flatpak
from dendro.core.settings import ICON_CACHE_REFRESH_VERSION_KEY, get_app_settings
from dendro.ui.icon_data import ICON_SVGS

LOGGER = logging.getLogger(__name__)

APPLICATION_ICON_NAME: Final[str] = "io.github.xyasharx.Dendro"
DESKTOP_ICON_NAME: Final[str] = "dendro"
_APP_ICON_PNG_SIZES: Final[tuple[int, ...]] = (512, 256, 128)
_HEADLESS_QT_PLATFORMS: Final[frozenset[str]] = frozenset({"offscreen", "minimal"})
_KDE_ICON_NOTIFY_TIMEOUT_S: Final[float] = 0.5
_SYSTEM_HICOLOR_DIRS: Final[tuple[Path, ...]] = (
    Path("/app/share/icons/hicolor"),
    Path("/usr/local/share/icons/hicolor"),
    Path("/usr/share/icons/hicolor"),
)


def _is_file_safe(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def theme_icon(*names: str) -> QIcon:
    """Return the first available themed icon from ``names``.

    ``QIcon`` instances are truthy even when they are null, so Python's
    ``QIcon.fromTheme("first") or QIcon.fromTheme("fallback")`` cannot provide
    a working fallback. Check ``isNull()`` explicitly instead.
    """
    for name in names:
        if not name:
            continue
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
        if _is_file_safe(path):
            icon.addFile(str(path), QSize(size, size))
            added_png = True
    if added_png and not icon.isNull():
        return icon
    if _is_file_safe(svg_candidate):
        svg_icon = QIcon(str(svg_candidate))
        if not svg_icon.isNull():
            return svg_icon
    return QIcon()


def _hicolor_candidates(
    hicolor_dir: Path,
    *icon_names: str,
) -> list[tuple[list[tuple[int, Path]], Path]]:
    """Build PNG and scalable SVG candidate paths for a hicolor icon directory."""
    return [
        (
            [
                (
                    sz,
                    hicolor_dir / f"{sz}x{sz}" / "apps" / f"{icon_name}.png",
                )
                for sz in _APP_ICON_PNG_SIZES
            ],
            hicolor_dir / "scalable" / "apps" / f"{icon_name}.svg",
        )
        for icon_name in icon_names
    ]


def resolve_application_icon(
    *,
    package_dir: Path | None = None,
    appdir: str | None = None,
    system_icon_dirs: tuple[Path, ...] | None = None,
) -> QIcon:
    """Resolve Dendro's application icon from bundle, checkout, or system assets.

    Loading icon files directly produces an unnamed multi-size ``QIcon`` so Qt
    passes raw ``IconPixmap`` data to system trays (StatusNotifierItem) and
    Wayland ``xdg-toplevel-icon-v1`` rather than an ``IconName`` that stale
    shell caches (such as ``~/.cache/icon-cache.kcache``) or leftover user
    overrides under ``~/.local/share/icons/`` can shadow. Falls back to
    ``QIcon.fromTheme`` only when no installed hicolor files exist (for example
    inside an isolated virtual environment).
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
        roots_to_try.extend(
            _hicolor_candidates(
                Path(resolved_appdir) / "usr" / "share" / "icons" / "hicolor",
                APPLICATION_ICON_NAME,
                DESKTOP_ICON_NAME,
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

    effective_system_dirs = (
        _SYSTEM_HICOLOR_DIRS if system_icon_dirs is None else system_icon_dirs
    )
    for hicolor_dir in effective_system_dirs:
        roots_to_try.extend(
            _hicolor_candidates(hicolor_dir, APPLICATION_ICON_NAME, DESKTOP_ICON_NAME)
        )

    for png_candidates, svg_candidate in roots_to_try:
        local_icon = _icon_from_local_files(png_candidates, svg_candidate)
        if not local_icon.isNull():
            return local_icon

    return theme_icon(APPLICATION_ICON_NAME, DESKTOP_ICON_NAME)


def _emit_kde_icon_changed() -> bool:
    """Broadcast KDE's KIconLoader refresh signal on the session bus."""
    if importlib.util.find_spec("jeepney") is None:
        return False

    from jeepney import DBusAddress, new_signal
    from jeepney.io.blocking import open_dbus_connection

    emitter = DBusAddress("/KIconLoader", interface="org.kde.KIconLoader")
    signal_msg = new_signal(emitter, "iconChanged", signature="i", body=(0,))
    with open_dbus_connection(
        bus="SESSION", auth_timeout=_KDE_ICON_NOTIFY_TIMEOUT_S
    ) as conn:
        sock = getattr(conn, "sock", None)
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.settimeout(_KDE_ICON_NOTIFY_TIMEOUT_S)
        conn.send(signal_msg)
    return True


def notify_desktop_icon_cache_if_upgraded(
    version: str,
    *,
    settings_factory: Any = None,
    emitter: Any = None,
) -> bool:
    """Notify a running Plasma session once per version upgrade to reload icons.

    Running KDE Plasma ``KIconLoader`` instances cache icon lookups for the life
    of the desktop session. Emitting ``org.kde.KIconLoader.iconChanged(0)``
    once after upgrading Dendro prompts active panels and trays to re-read the
    updated hicolor directory without requiring a logout or shell restart.
    """
    if not isinstance(version, str):
        return False
    normalized_version = version.strip()
    if not normalized_version or normalized_version == "unknown":
        return False

    qpa_platform = os.environ.get("QT_QPA_PLATFORM", "").strip().lower()
    if qpa_platform in _HEADLESS_QT_PLATFORMS:
        return False

    if is_running_in_flatpak():
        return False

    try:
        settings = (
            get_app_settings()
            if settings_factory is None
            else get_app_settings(settings_factory)
        )
        previous_version = str(
            settings.value(ICON_CACHE_REFRESH_VERSION_KEY, "", type=str) or ""
        ).strip()
    except (OSError, RuntimeError, TypeError, ValueError):
        LOGGER.debug("Unable to read icon-cache refresh marker", exc_info=True)
        return False

    if previous_version == normalized_version:
        return False

    sent = False
    try:
        send_signal = _emit_kde_icon_changed if emitter is None else emitter
        sent = bool(send_signal())
    except (OSError, TimeoutError, KeyError, ValueError, RuntimeError):
        LOGGER.debug(
            "Best-effort KIconLoader.iconChanged broadcast skipped",
            exc_info=True,
        )

    try:
        settings.setValue(ICON_CACHE_REFRESH_VERSION_KEY, normalized_version)
        settings.sync()
    except (OSError, RuntimeError, TypeError, ValueError):
        LOGGER.debug("Unable to persist icon-cache refresh marker", exc_info=True)

    return sent


__all__ = (
    "APPLICATION_ICON_NAME",
    "DESKTOP_ICON_NAME",
    "app_icon",
    "bundled_icon",
    "notify_desktop_icon_cache_if_upgraded",
    "resolve_application_icon",
    "theme_icon",
)
