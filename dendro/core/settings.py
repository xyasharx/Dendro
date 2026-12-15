# dendro/core/settings.py
"""Shared Qt settings factory for Dendro preferences and window state."""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

from PyQt6.QtCore import QSettings

SETTINGS_ORGANIZATION: Final[str] = "FedoraCommunity"
SETTINGS_APPLICATION: Final[str] = "Dendro"
CLOSE_TO_TRAY_PREFERENCE: Final[str] = "close_to_tray"
ICON_CACHE_REFRESH_VERSION_KEY: Final[str] = "ui/icon_cache_refresh_version"


def get_app_settings(
    settings_factory: Callable[[str, str], QSettings] = QSettings,
) -> QSettings:
    """Return Dendro's persistent :class:`QSettings` instance.

    ``QSettings`` is reentrant (distinct instances are safe to use across
    threads) and defaults to ``NativeFormat`` in ``UserScope`` with system-wide
    fallbacks enabled. Pass a custom ``(organization, application)`` factory
    only for callers that expose a monkeypatchable ``QSettings`` binding.
    """
    return settings_factory(SETTINGS_ORGANIZATION, SETTINGS_APPLICATION)


__all__ = (
    "CLOSE_TO_TRAY_PREFERENCE",
    "ICON_CACHE_REFRESH_VERSION_KEY",
    "SETTINGS_APPLICATION",
    "SETTINGS_ORGANIZATION",
    "get_app_settings",
)
