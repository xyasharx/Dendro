"""Regression tests for the bounded GUI-thread desktop-portal colour-scheme query.

The fake bus mirrors PyQt6's ``QDBusConnection.call`` signature. Passing the
timeout as the second positional argument raises ``TypeError`` there, so the
tests check the actual argument shape rather than only the returned theme.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from PyQt6.QtCore import Qt
from PyQt6.QtDBus import QDBus, QDBusMessage

from ui import styles

PORTAL_PATH = "/org/freedesktop/portal/desktop"
SETTINGS_INTERFACE = "org.freedesktop.portal.Settings"


class _Reply:
    def __init__(self, values=None, error_name: str = "") -> None:
        self._values = list(values or [])
        self._error_name = error_name

    def type(self):
        if self._error_name:
            return QDBusMessage.MessageType.ErrorMessage
        return QDBusMessage.MessageType.ReplyMessage

    def arguments(self):
        return list(self._values)

    def errorName(self) -> str:
        return self._error_name

    def errorMessage(self) -> str:
        return self._error_name


class _Bus:
    def __init__(self, responder) -> None:
        self._responder = responder
        self.calls: list[tuple[str, str, str, int]] = []

    def isConnected(self) -> bool:
        return True

    def call(self, message, *args, timeout: int = -1):
        if args and not isinstance(args[0], QDBus.CallMode):
            raise TypeError("argument 2 has unexpected type 'int'")
        method = message.member()
        self.calls.append((message.interface(), method, message.path(), timeout))
        return self._responder(method)


@pytest.fixture(autouse=True)
def _clear_gnome_color_scheme_cache():
    styles.invalidate_gnome_color_scheme_cache()
    yield
    styles.invalidate_gnome_color_scheme_cache()


@pytest.fixture
def isolated_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove environment and process fallbacks so only the portal answers."""
    monkeypatch.delenv("GTK_THEME", raising=False)
    for variable in (
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_DESKTOP",
        "DESKTOP_SESSION",
        "GDMSESSION",
    ):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(
        styles,
        "QGuiApplication",
        SimpleNamespace(instance=lambda: None),
    )
    monkeypatch.setattr(
        styles.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("no gsettings")),
    )
    monkeypatch.setattr(styles.os.path, "isfile", lambda _path: False)


def _install_bus(monkeypatch: pytest.MonkeyPatch, bus: _Bus) -> None:
    monkeypatch.setattr(styles, "HAS_QTDBUS", True)
    monkeypatch.setattr(
        styles,
        "QDBusConnection",
        SimpleNamespace(sessionBus=lambda: bus),
    )


def test_portal_timeout_is_short_enough_for_a_gui_thread_query() -> None:
    assert 0 < styles.PORTAL_SETTINGS_TIMEOUT_MS <= 2000


def test_dark_answer_from_read_one_is_used_without_a_second_query(
    monkeypatch: pytest.MonkeyPatch, isolated_fallbacks: None
) -> None:
    bus = _Bus(lambda method: _Reply(values=[1]))
    _install_bus(monkeypatch, bus)

    assert styles.is_system_dark_mode() is True
    assert bus.calls == [
        (SETTINGS_INTERFACE, "ReadOne", PORTAL_PATH, styles.PORTAL_SETTINGS_TIMEOUT_MS)
    ]


def test_light_answer_falls_back_to_read_after_a_read_one_error(
    monkeypatch: pytest.MonkeyPatch, isolated_fallbacks: None
) -> None:
    def responder(method: str) -> _Reply:
        if method == "ReadOne":
            return _Reply(error_name="org.freedesktop.DBus.Error.UnknownMethod")
        return _Reply(values=[2])

    bus = _Bus(responder)
    _install_bus(monkeypatch, bus)

    assert styles.is_system_dark_mode() is False
    assert [call[1] for call in bus.calls] == ["ReadOne", "Read"]
    assert all(call[3] == styles.PORTAL_SETTINGS_TIMEOUT_MS for call in bus.calls)


def test_unanswered_portal_does_not_retry_a_deprecated_call_after_timeout(
    monkeypatch: pytest.MonkeyPatch, isolated_fallbacks: None
) -> None:
    """A portal timeout must not trigger a second synchronous D-Bus request."""
    bus = _Bus(
        lambda _method: _Reply(
            error_name="org.freedesktop.DBus.Error.NoReply",
        )
    )
    _install_bus(monkeypatch, bus)

    assert styles.is_system_dark_mode() is False
    assert [call[1] for call in bus.calls] == ["ReadOne"]
    assert all(call[3] == styles.PORTAL_SETTINGS_TIMEOUT_MS for call in bus.calls)


@pytest.mark.parametrize(
    ("gnome_preference", "qt_scheme", "expected_dark"),
    [
        ("prefer-dark", Qt.ColorScheme.Light, True),
        ("prefer-light", Qt.ColorScheme.Dark, False),
    ],
)
def test_explicit_gnome_preference_wins_when_portal_has_no_preference(
    monkeypatch: pytest.MonkeyPatch,
    gnome_preference: str,
    qt_scheme: Qt.ColorScheme,
    expected_dark: bool,
) -> None:
    """GNOME's explicit setting must not be overruled by a stale Qt hint."""
    monkeypatch.delenv("GTK_THEME", raising=False)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "GNOME")

    bus = _Bus(lambda _method: _Reply(values=[0]))
    _install_bus(monkeypatch, bus)

    qt_reads: list[bool] = []

    def read_qt_scheme() -> Qt.ColorScheme:
        qt_reads.append(True)
        return qt_scheme

    hints = SimpleNamespace(colorScheme=read_qt_scheme)
    qt_app = SimpleNamespace(styleHints=lambda: hints)
    monkeypatch.setattr(
        styles,
        "QGuiApplication",
        SimpleNamespace(instance=lambda: qt_app),
    )

    gsettings_calls: list[list[str]] = []

    def read_gsettings(command: list[str], **_kwargs: object) -> SimpleNamespace:
        gsettings_calls.append(command)
        return SimpleNamespace(returncode=0, stdout=f"'{gnome_preference}'\n")

    monkeypatch.setattr(styles.subprocess, "run", read_gsettings)

    assert styles.is_system_dark_mode() is expected_dark
    assert [call[1] for call in bus.calls] == ["ReadOne"]
    assert qt_reads == []
    assert gsettings_calls == [
        ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"]
    ]


def test_gnome_default_preference_leaves_qt_as_the_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GTK_THEME", raising=False)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "GNOME")

    bus = _Bus(lambda _method: _Reply(values=[0]))
    _install_bus(monkeypatch, bus)

    qt_reads: list[bool] = []

    def read_qt_scheme() -> Qt.ColorScheme:
        qt_reads.append(True)
        return Qt.ColorScheme.Dark

    hints = SimpleNamespace(colorScheme=read_qt_scheme)
    qt_app = SimpleNamespace(styleHints=lambda: hints)
    monkeypatch.setattr(
        styles,
        "QGuiApplication",
        SimpleNamespace(instance=lambda: qt_app),
    )

    gsettings_calls: list[list[str]] = []

    def read_gsettings(command: list[str], **_kwargs: object) -> SimpleNamespace:
        gsettings_calls.append(command)
        value = "default" if command[-1] == "color-scheme" else "Adwaita"
        return SimpleNamespace(returncode=0, stdout=f"'{value}'\n")

    monkeypatch.setattr(styles.subprocess, "run", read_gsettings)

    assert styles.is_system_dark_mode() is True
    assert qt_reads == [True]
    assert [command[-1] for command in gsettings_calls] == [
        "color-scheme",
        "gtk-theme",
    ]


def test_gnome_color_scheme_cache_can_be_invalidated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    preferences = iter(("prefer-dark", "prefer-light"))
    calls = 0

    def read_gsettings(_command: list[str], **_kwargs: object) -> SimpleNamespace:
        nonlocal calls
        calls += 1
        return SimpleNamespace(returncode=0, stdout=f"'{next(preferences)}'\n")

    monkeypatch.setattr(styles.subprocess, "run", read_gsettings)

    assert styles._read_gnome_color_scheme() is True
    assert styles._read_gnome_color_scheme() is True
    assert calls == 1

    styles.invalidate_gnome_color_scheme_cache()
    assert styles._read_gnome_color_scheme() is False
    assert calls == 2
