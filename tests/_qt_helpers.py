"""Shared native-library guards for headless PyQt6 tests.

These helpers distinguish "PyQt6 is installed, but the minimal sandbox omits a
native shared library such as ``libxkbcommon.so.0`` or ``libdbus-1.so.3``" from
genuine broken imports (missing submodules, renamed symbols, or syntax errors).
Only the former triggers a skip; every other ``ImportError`` re-raises loudly.
"""

from __future__ import annotations

from typing import NoReturn

import pytest

MISSING_QT_GUI_LIBS: tuple[str, ...] = ("libxkbcommon", "libGL", "libEGL")
MISSING_QT_DBUS_LIBS: tuple[str, ...] = ("libdbus-1",)


def is_missing_qt_native_lib(
    exc: ImportError,
    *,
    markers: tuple[str, ...] = MISSING_QT_GUI_LIBS,
) -> bool:
    """Return True only when ``exc`` reports a missing native Qt shared library."""
    if isinstance(exc, ModuleNotFoundError):
        return False
    msg = str(exc)
    return "cannot open shared object file" in msg and any(
        marker in msg for marker in markers
    )


def skip_if_missing_qt_native_lib(
    exc: ImportError,
    *,
    markers: tuple[str, ...] = MISSING_QT_GUI_LIBS,
) -> NoReturn:
    """Skip the current test for a missing native Qt library, else re-raise."""
    if is_missing_qt_native_lib(exc, markers=markers):
        pytest.skip(f"Headless host lacks native Qt library: {exc}")
    raise exc
