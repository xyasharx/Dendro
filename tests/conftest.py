"""Shared pytest fixtures."""

from __future__ import annotations

import os

import pytest

from dendro.core.flatpak_common import FLATPAK_BINARY


@pytest.fixture
def flatpak_binary_installed(monkeypatch):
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
def _isolate_qt_settings(tmp_path, monkeypatch):
    """Give every test an isolated Qt settings directory across shared runs.

    Qt caches the first resolved ``XDG_CONFIG_HOME`` inside ``QSettings`` per
    process, so changing ``os.environ['XDG_CONFIG_HOME']`` alone is ignored by
    later tests in a single-process pytest run. Updating ``QSettings.setPath``
    per test keeps persisted state isolated without separate subprocesses.
    """
    config_dir = tmp_path / "xdg-config"
    config_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_dir))
    try:
        from PyQt6.QtCore import QSettings
    except ModuleNotFoundError as exc:
        # PyQt6 is a declared dependency, but allow non-Qt test environments
        # that do not have it installed at all. A broken/partial PyQt6 install
        # must fail loudly instead of being silently skipped.
        if exc.name != "PyQt6":
            raise
        yield
        return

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
    yield
