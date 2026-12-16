"""Shared pytest fixtures."""

from __future__ import annotations

import importlib.util
import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from dendro.core.flatpak_common import FLATPAK_BINARY


@pytest.fixture
def flatpak_binary_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the Flatpak binary look installed, whatever this machine has.

    Some code paths check the binary before the rule under test. Without this
    fixture, those tests depend on whether Flatpak is installed on the machine
    (for example, a CI image without it).
    """
    real_isfile = os.path.isfile
    real_access = os.access

    def isfile(path):
        return True if path == FLATPAK_BINARY else real_isfile(path)

    def access(path, mode, *args, **kwargs):
        if path == FLATPAK_BINARY:
            return True
        return real_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(os.path, "isfile", isfile)
    monkeypatch.setattr(os, "access", access)


@pytest.fixture(autouse=True)
def _isolate_qt_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Give every test isolated XDG config/cache and Qt settings directories.

    Qt caches the first resolved ``XDG_CONFIG_HOME`` inside ``QSettings`` per
    process, so changing ``os.environ['XDG_CONFIG_HOME']`` alone is ignored by
    later tests in a single-process pytest run. Updating ``QSettings.setPath``
    and isolating ``XDG_CACHE_HOME`` keeps persisted settings and SQLite caches
    (such as ``capabilities_v6.db``) isolated even when running plain ``pytest``.
    """
    config_dir = tmp_path / "xdg-config"
    config_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_dir))

    cache_dir = tmp_path / "xdg-cache"
    cache_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))

    # PyQt6 is a declared dependency, but allow minimal non-Qt test runs where
    # it is genuinely absent. Checking find_spec before importing ensures a
    # broken or partial PyQt6 installation fails loudly instead of silently
    # skipping isolation.
    if "PyQt6" not in sys.modules and importlib.util.find_spec("PyQt6") is None:
        return

    from PyQt6.QtCore import QSettings

    QSettings.setPath(
        QSettings.Format.NativeFormat,
        QSettings.Scope.UserScope,
        str(config_dir),
    )
    QSettings.setPath(
        QSettings.Format.IniFormat,
        QSettings.Scope.UserScope,
        str(config_dir),
    )


@pytest.fixture(autouse=True)
def _restore_active_locale() -> Iterator[None]:
    """Restore ``dendro.core.i18n`` active locale after each test without eager import."""
    i18n_mod = sys.modules.get("dendro.core.i18n")
    previous: str = (
        i18n_mod.active_locale()
        if i18n_mod is not None and hasattr(i18n_mod, "active_locale")
        else "en"
    )
    try:
        yield
    finally:
        ui_mod = sys.modules.get("dendro.ui.i18n")
        cancel_fn = getattr(ui_mod, "cancel_pending_sweep", None)
        if callable(cancel_fn):
            cancel_fn()
        current_mod = sys.modules.get("dendro.core.i18n")
        if (
            current_mod is not None
            and hasattr(current_mod, "active_locale")
            and hasattr(current_mod, "set_active_locale")
            and current_mod.active_locale() != previous
        ):
            current_mod.set_active_locale(previous)
