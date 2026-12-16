"""Hardening and regression tests for Component 20 UI foundation modules.

Pure-Python and real ``jeepney`` wire-protocol tests run without a display
server or ``libxkbcommon``. Real ``PyQt6.QtGui`` / ``PyQt6.QtWidgets`` tests
run whenever Qt GUI libraries are available (such as Fedora CI) and exercise
the actual module contracts without broad module mocks.
"""

from __future__ import annotations

import ast
import importlib.util
import math
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, ClassVar

import pytest
from defusedxml import ElementTree as DefusedET
from jeepney import DBusAddress, HeaderFields, Message, MessageType, new_signal
from jeepney.io.blocking import open_dbus_connection

from dendro.core.host_environment import HostEnvironment
from dendro.ui.icon_data import ICON_SVGS
from dendro.ui.window_presentation import (
    describe_empty_category_view,
    icon_theme_installed,
    refresh_window_empty_state,
)
from tests._dbus_wire_harness import FakeDBusDaemon, _ServerWireConnection
from tests._qt_helpers import skip_if_missing_qt_native_lib

_REPO_ROOT = Path(__file__).resolve().parents[1]


class _SignalRecordingDBusDaemon(FakeDBusDaemon):
    """``FakeDBusDaemon`` subclass that also records client-emitted signals."""

    def __init__(self, socket_path: Path) -> None:
        super().__init__(socket_path)
        self.signals: list[Message] = []
        self.signal_received = threading.Event()

    def __enter__(self) -> _SignalRecordingDBusDaemon:
        self._accept_thread.start()
        return self

    def _serve_client(self, sock: socket.socket) -> None:
        try:
            if not self._perform_sasl(sock):
                sock.close()
                return
        except OSError:
            sock.close()
            return

        with self._lock:
            self._client_counter += 1
            client_name = f":1.{self._client_counter}"
            conn = _ServerWireConnection(sock, enable_fds=True)
            self._connections.append(conn)

        try:
            while not self._stop.is_set():
                try:
                    msg = conn.receive(timeout=0.05)
                except TimeoutError:
                    continue
                except (OSError, ConnectionResetError):
                    return
                if msg.header.message_type == MessageType.signal:
                    with self._lock:
                        self.signals.append(msg)
                        self.signal_received.set()
                    continue
                if msg.header.message_type != MessageType.method_call:
                    continue
                if (
                    str(msg.header.fields.get(HeaderFields.interface, "") or "")
                    == "org.freedesktop.DBus"
                ):
                    reply = self._dispatch_call(msg, client_name)
                    if reply is not None:
                        conn.send_message(reply)
        finally:
            conn.close()


class _StallingDBusSocket:
    """Unix socket that accepts connections and never answers SASL auth."""

    def __init__(self, socket_path: Path) -> None:
        self.address = f"unix:path={socket_path}"
        self._stop = threading.Event()
        self._accepted: list[socket.socket] = []
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(socket_path))
        self._server.listen(4)
        self._server.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self._accepted.append(client)

    def __enter__(self) -> _StallingDBusSocket:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._server.close()
        for client in self._accepted:
            client.close()
        self._thread.join(timeout=1.0)


def _require_qt_widgets() -> Any:
    try:
        from PyQt6 import QtWidgets
    except ImportError as exc:
        skip_if_missing_qt_native_lib(exc)
    return QtWidgets


def _ensure_qapp() -> Any:
    qt_widgets = _require_qt_widgets()
    app = qt_widgets.QApplication.instance()
    if app is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = qt_widgets.QApplication([])
    return app


# ---------------------------------------------------------------------------
# Headless checks (no QtGui/QtWidgets required)
# ---------------------------------------------------------------------------


def test_window_presentation_imports_without_qtgui() -> None:
    """Importing ``window_presentation`` stays free of ``PyQt6.QtGui``."""
    code = (
        "import sys; "
        "import dendro.ui.window_presentation; "
        "assert 'PyQt6.QtGui' not in sys.modules"
    )
    completed = subprocess.run(
        [sys.executable, "-c", code],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize(
    "bad_name",
    ["", "   ", ".", "..", "../etc", "foo/bar", "foo\\bar", "breeze\x00dark"],
)
def test_icon_theme_installed_rejects_traversal_and_blank_names(
    bad_name: str,
) -> None:
    """Invalid or path-traversal theme names are rejected before touching Qt."""
    assert icon_theme_installed(bad_name) is False


def test_empty_state_helpers_tolerate_none_fields() -> None:
    """``None`` category/search/error fields never raise ``AttributeError``."""
    title, detail = describe_empty_category_view(
        None,  # type: ignore[arg-type]
        search_query=None,  # type: ignore[arg-type]
        catalog_loaded=True,
        catalog_error=None,  # type: ignore[arg-type]
        environment=HostEnvironment.traditional(),
    )
    assert (title, detail) == ("", "")

    recorded: list[tuple[str, str]] = []
    window = SimpleNamespace(
        tree_view=SimpleNamespace(set_empty_state=lambda t, d: recorded.append((t, d))),
        proxy_model=SimpleNamespace(category_filter=None, search_query=None),
        _catalog_loaded=False,
        _catalog_error=None,
    )
    refresh_window_empty_state(window)
    assert len(recorded) == 1
    assert recorded[0][0] == "Loading Packages"


def test_bundled_icon_svgs_parse_cleanly_without_external_refs() -> None:
    """Every bundled SVG is well-formed XML with no scripts or external hrefs."""
    assert len(ICON_SVGS) >= 80
    for name, svg in ICON_SVGS.items():
        root = DefusedET.fromstring(svg)
        assert root.tag.endswith("svg"), name
        for elem in root.iter():
            assert not elem.tag.lower().endswith("script"), name
            for attr, value in elem.attrib.items():
                if attr.lower().endswith("href"):
                    assert (
                        not value.strip()
                        .lower()
                        .startswith(("http:", "https:", "file:", "//"))
                    ), (name, attr, value)


def test_icons_module_reuses_shared_flatpak_helper() -> None:
    """``dendro.ui.icons`` delegates Flatpak detection to ``process_utils``."""
    source = (_REPO_ROOT / "dendro" / "ui" / "icons.py").read_text(encoding="utf-8")
    assert "/.flatpak-info" not in source
    tree = ast.parse(source)
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and node.module == "dendro.core.process_utils"
        for alias in node.names
    }
    assert "is_running_in_flatpak" in imported


def test_kde_icon_changed_signal_wire_contract(tmp_path: Path) -> None:
    """Real ``jeepney`` wire roundtrip matches ``KIconLoader.iconChanged(0)``."""
    sock_path = tmp_path / "session.sock"
    with _SignalRecordingDBusDaemon(sock_path) as daemon:
        emitter = DBusAddress("/KIconLoader", interface="org.kde.KIconLoader")
        msg = new_signal(emitter, "iconChanged", signature="i", body=(0,))
        with open_dbus_connection(bus=daemon.address, auth_timeout=1.0) as conn:
            conn.sock.settimeout(1.0)
            conn.send(msg)
        assert daemon.signal_received.wait(timeout=2.0)
        assert len(daemon.signals) == 1
        received = daemon.signals[0]
        assert received.header.fields[HeaderFields.path] == "/KIconLoader"
        assert received.header.fields[HeaderFields.interface] == "org.kde.KIconLoader"
        assert received.header.fields[HeaderFields.member] == "iconChanged"
        assert received.header.fields[HeaderFields.signature] == "i"
        assert received.body == (0,)


# ---------------------------------------------------------------------------
# Real PyQt6 / QtWidgets hardening tests (executed when Qt GUI libs exist)
# ---------------------------------------------------------------------------


def test_icons_emit_kde_icon_changed_over_real_wire_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``icons._emit_kde_icon_changed`` transmits the signal and bounds stalls."""
    _require_qt_widgets()
    from dendro.ui import icons

    sock_path = tmp_path / "kicon.sock"
    with _SignalRecordingDBusDaemon(sock_path) as daemon:
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", daemon.address)
        assert icons._emit_kde_icon_changed() is True
        assert daemon.signal_received.wait(timeout=2.0)
        assert daemon.signals[0].body == (0,)
        assert (
            daemon.signals[0].header.fields[HeaderFields.interface]
            == "org.kde.KIconLoader"
        )

    stall_path = tmp_path / "stall.sock"
    monkeypatch.setattr(icons, "_KDE_ICON_NOTIFY_TIMEOUT_S", 0.1)
    with _StallingDBusSocket(stall_path) as stall:
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", stall.address)
        with pytest.raises((TimeoutError, OSError)):
            icons._emit_kde_icon_changed()


def test_icons_notify_propagates_import_bugs_and_respects_flatpak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rule 2: setup/import bugs surface; runtime bus errors and Flatpak skip."""
    _require_qt_widgets()
    from dendro.ui import icons

    class _MemSettings:
        def __init__(self) -> None:
            self.store: dict[str, Any] = {}

        def value(self, key: str, default: Any = "", **_kwargs: Any) -> Any:
            return self.store.get(key, default)

        def setValue(self, key: str, val: Any) -> None:
            self.store[key] = val

        def sync(self) -> None:
            return None

    monkeypatch.setenv("QT_QPA_PLATFORM", "wayland")
    monkeypatch.setattr(icons, "is_running_in_flatpak", lambda: True)
    assert (
        icons.notify_desktop_icon_cache_if_upgraded(
            "3.0.0",
            settings_factory=lambda _o, _a: _MemSettings(),
            emitter=lambda: pytest.fail("must not emit inside Flatpak"),
        )
        is False
    )

    monkeypatch.setattr(icons, "is_running_in_flatpak", lambda: False)
    assert icons.notify_desktop_icon_cache_if_upgraded("unknown") is False
    assert (
        icons.notify_desktop_icon_cache_if_upgraded(None) is False  # type: ignore[arg-type]
    )

    with pytest.raises(AttributeError):
        icons.notify_desktop_icon_cache_if_upgraded(
            "3.0.1",
            settings_factory=lambda _o, _a: _MemSettings(),
            emitter=lambda: (_ for _ in ()).throw(AttributeError("broken binding")),
        )

    mem = _MemSettings()
    assert (
        icons.notify_desktop_icon_cache_if_upgraded(
            "3.0.2",
            settings_factory=lambda _o, _a: mem,
            emitter=lambda: (_ for _ in ()).throw(TimeoutError("bus stalled")),
        )
        is False
    )
    assert mem.store

    # Missing jeepney returns False cleanly.
    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        icons.importlib.util,
        "find_spec",
        lambda name, *a, **kw: (
            None if name == "jeepney" else real_find_spec(name, *a, **kw)
        ),
    )
    assert icons._emit_kde_icon_changed() is False


def test_external_links_gio_rule2_and_local_folder_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Broken transitive imports and AttributeError propagate; folder paths stay safe."""
    _require_qt_widgets()
    from PyQt6.QtCore import QUrl

    from dendro.ui import external_links

    assert external_links.normalized_web_url("https://@example.test/x") is None
    assert external_links.normalized_web_url(r"https://example.test\@evil.com") is None
    assert (
        external_links.normalized_web_url(None) is None  # type: ignore[arg-type]
    )

    monkeypatch.setattr(external_links.sys, "platform", "linux")

    # Broken transitive dependency inside gi.repository must propagate loudly.
    fake_gi = ModuleType("gi")
    fake_gi.require_version = lambda _ns, _ver: None  # type: ignore[attr-defined]
    fake_repo = ModuleType("gi.repository")

    def _broken_getattr(name: str) -> Any:
        if name == "Gio":
            raise ModuleNotFoundError("No module named 'broken_dep'", name="broken_dep")
        raise AttributeError(name)

    fake_repo.__getattr__ = _broken_getattr  # type: ignore[method-assign]
    monkeypatch.setitem(sys.modules, "gi", fake_gi)
    monkeypatch.setitem(sys.modules, "gi.repository", fake_repo)
    with pytest.raises(ModuleNotFoundError, match="broken_dep"):
        external_links._load_gio_backend()

    # AttributeError inside launch_default_for_uri propagates; GLib.Error returns False.
    class _FakeGLibError(Exception):
        pass

    class _BuggyAppInfo:
        @staticmethod
        def launch_default_for_uri(_uri: str, _ctx: object) -> bool:
            raise AttributeError("typo")

    class _GLibFailAppInfo:
        seen: ClassVar[list[str]] = []

        @classmethod
        def launch_default_for_uri(cls, uri: str, _ctx: object) -> bool:
            cls.seen.append(uri)
            raise _FakeGLibError("no handler")

    ok_repo = ModuleType("gi.repository")
    ok_repo.Gio = SimpleNamespace(AppInfo=_BuggyAppInfo)  # type: ignore[attr-defined]
    ok_repo.GLib = SimpleNamespace(Error=_FakeGLibError)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gi.repository", ok_repo)
    with pytest.raises(AttributeError, match="typo"):
        external_links._launch_uri_through_gio(QUrl("https://example.test"))

    ok_repo.Gio = SimpleNamespace(AppInfo=_GLibFailAppInfo)  # type: ignore[attr-defined]
    spaced = tmp_path / "my folder"
    spaced.mkdir()
    assert (
        external_links._launch_uri_through_gio(QUrl.fromLocalFile(str(spaced))) is False
    )
    assert _GLibFailAppInfo.seen[-1].endswith("/my%20folder")

    # open_local_folder rejects blank/NUL paths and resolves relative paths to file:///.
    warnings: list[str] = []
    opened_urls: list[str] = []
    monkeypatch.setattr(
        external_links.QMessageBox,
        "warning",
        lambda _p, _t, text: warnings.append(text),
    )

    def _record_open(url: QUrl) -> bool:
        opened_urls.append(url.toString())
        return True

    monkeypatch.setattr(external_links, "_open_uri", _record_open)
    assert external_links.open_local_folder(None, "") is False
    assert external_links.open_local_folder(None, "   ") is False
    assert external_links.open_local_folder(None, "bad\x00path") is False
    assert opened_urls == []
    assert len(warnings) == 3

    monkeypatch.chdir(tmp_path)
    assert external_links.open_local_folder(None, "my folder") is True
    assert opened_urls == [QUrl.fromLocalFile(os.path.abspath(spaced)).toString()]


def test_fonts_and_qss_declaration_hardening(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``fonts`` guards bare ``QCoreApplication``, non-finite spacing, and QSS."""
    _ensure_qapp()
    from PyQt6.QtGui import QFont

    from dendro.ui import fonts

    monkeypatch.setattr(
        fonts, "QApplication", SimpleNamespace(instance=lambda: object())
    )
    assert isinstance(fonts.application_font_base(), QFont)

    base = QFont()
    base.setPointSizeF(10.0)
    f = fonts.scaled_font(0, letter_spacing=math.nan, base=base)
    assert f.letterSpacing() == 0.0

    assert fonts._safe_qss_declaration("color", " #112233 ") == "color: #112233;"
    assert fonts._safe_qss_declaration("padding", "2px 0px") == "padding: 2px 0px;"
    for bad in ("", "red; background: url(x)", "red}", "red\ncolor: blue", "red\x00"):
        with pytest.raises(ValueError, match="Unsafe QSS value"):
            fonts._safe_qss_declaration("color", bad)


def test_i18n_cancel_pending_sweep_blocks_stale_callback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A queued sweep callback firing after ``cancel_pending_sweep`` is ignored."""
    _require_qt_widgets()
    import dendro.ui.i18n as ui_i18n

    manager = ui_i18n.LocaleManager()
    called: list[str] = []
    monkeypatch.setattr(manager, "retranslate_all", lambda: called.append("ran"))
    monkeypatch.setattr(
        ui_i18n,
        "QApplication",
        SimpleNamespace(instance=lambda: SimpleNamespace(closingDown=lambda: False)),
    )
    manager._sweep_queued = True
    manager.cancel_pending_sweep()
    manager._run_queued_sweep()
    assert called == []


def test_i18n_retranslate_skips_closing_windows_and_children(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deferred sweeps must skip closing top-level windows and their children."""
    _require_qt_widgets()
    import dendro.ui.i18n as ui_i18n

    manager = ui_i18n.LocaleManager()
    called: list[str] = []

    closing_window = SimpleNamespace(
        _is_closing=True, retranslate=lambda: called.append("closing_window")
    )
    closing_child = SimpleNamespace(
        window=lambda: closing_window,
        retranslate=lambda: called.append("closing_child"),
    )
    live_window = SimpleNamespace(
        _is_closing=False, retranslate=lambda: called.append("live_window")
    )
    live_child = SimpleNamespace(
        window=lambda: live_window,
        retranslate=lambda: called.append("live_child"),
    )

    monkeypatch.setattr(
        manager,
        "live_widgets",
        lambda: [closing_window, closing_child, live_window, live_child],
    )
    manager.retranslate_all()
    assert called == ["live_window", "live_child"]

    ui_i18n._manager._sweep_queued = True
    ui_i18n.cancel_pending_sweep()
    assert ui_i18n._manager._sweep_queued is False


def test_motion_interrupted_fade_out_cannot_hide_widget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stale fade-out completion slot cannot hide a widget after fade-in."""
    _require_qt_widgets()
    from dendro.ui import motion

    assert motion._clamp_opacity(math.nan, default=0.0) == 0.0
    assert motion._clamp_opacity(math.inf, default=0.0) == 0.0
    assert motion._clamp_opacity(-0.5, default=0.0) == 0.0
    assert motion._clamp_opacity(2.0, default=0.0) == 1.0

    class _FakeSignal:
        def __init__(self) -> None:
            self.slots: list[Any] = []

        def connect(self, fn: Any) -> None:
            self.slots.append(fn)

        def disconnect(self) -> None:
            self.slots.clear()

    class _FakeAnim:
        class DeletionPolicy:
            DeleteWhenStopped = 1

        def __init__(self, *_args: Any) -> None:
            self.finished = _FakeSignal()
            self.stopped = False
            self.deleted = False

        def setDuration(self, _ms: int) -> None:
            pass

        def setStartValue(self, _v: float) -> None:
            pass

        def setEndValue(self, _v: float) -> None:
            pass

        def setEasingCurve(self, _c: Any) -> None:
            pass

        def start(self, _policy: Any = None) -> None:
            pass

        def stop(self) -> None:
            self.stopped = True

        def deleteLater(self) -> None:
            self.deleted = True

    class _FakeEffect:
        def __init__(self, _parent: Any) -> None:
            self.opacity = 1.0

        def setOpacity(self, value: float) -> None:
            self.opacity = value

        def deleteLater(self) -> None:
            pass

    class _FakeWidget:
        def __init__(self) -> None:
            self.visible = True
            self._effect: Any = None

        def isVisible(self) -> bool:
            return self.visible

        def setVisible(self, value: bool) -> None:
            self.visible = value

        def graphicsEffect(self) -> Any:
            return self._effect

        def setGraphicsEffect(self, effect: Any) -> None:
            self._effect = effect

    created_anims: list[_FakeAnim] = []

    class _TrackedAnim(_FakeAnim):
        def __init__(self, *args: Any) -> None:
            super().__init__(*args)
            created_anims.append(self)

    monkeypatch.setattr(motion, "animations_enabled", lambda: True)
    monkeypatch.setattr(motion, "QPropertyAnimation", _TrackedAnim)
    monkeypatch.setattr(motion, "QGraphicsOpacityEffect", _FakeEffect)
    monkeypatch.setattr(motion, "is_qobject_alive", lambda _obj: True)

    widget = _FakeWidget()
    stale_callbacks: list[bool] = []
    motion.fade_out_widget(
        widget,  # type: ignore[arg-type]
        hide_on_finish=True,
        on_finished=lambda: stale_callbacks.append(True),
    )
    stale_slot = created_anims[0].finished.slots[0]

    # Supersede the fade-out with a fade-in, then invoke the stale slot as if
    # it had already been queued on the event loop.
    motion.fade_in_widget(widget)  # type: ignore[arg-type]
    assert created_anims[0].stopped is True
    stale_slot()
    assert widget.visible is True
    assert stale_callbacks == []

    # Completing the active fade-in clears and prunes its tracking state.
    created_anims[1].finished.slots[0]()
    assert motion._FADE_STATES.get(widget) is None  # type: ignore[call-overload]


def test_window_placement_and_table_rows_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Degenerate screens preserve window size; negative chrome and weights clamp."""
    _require_qt_widgets()
    from dendro.ui import window_placement
    from dendro.ui.table_rows import fit_table_columns

    class _Rect:
        def __init__(self, w: int, h: int) -> None:
            self._w = w
            self._h = h

        def width(self) -> int:
            return self._w

        def height(self) -> int:
            return self._h

    class _Win:
        def __init__(
            self, w: int, h: int, avail: tuple[int, int], frame: tuple[int, int]
        ) -> None:
            self._w = w
            self._h = h
            self._avail = avail
            self._frame = frame
            self.resizes: list[tuple[int, int]] = []

        def isMaximized(self) -> bool:
            return False

        def isFullScreen(self) -> bool:
            return False

        def screen(self) -> Any:
            return SimpleNamespace(availableGeometry=lambda: _Rect(*self._avail))

        def width(self) -> int:
            return self._w

        def height(self) -> int:
            return self._h

        def frameGeometry(self) -> _Rect:
            return _Rect(*self._frame)

        def resize(self, w: int, h: int) -> None:
            self._w = w
            self._h = h
            self.resizes.append((w, h))

    # Zero-height screen does not collapse the window to 1px tall.
    degenerate = _Win(1200, 800, (1920, 0), (1200, 800))
    assert window_placement.fit_to_available_geometry(degenerate) is False  # type: ignore[arg-type]
    assert degenerate.resizes == []

    # Negative frame chrome (empty unshown frameGeometry) never inflates budget,
    # and horizontal chrome is subtracted when present.
    neg_chrome = _Win(1000, 1200, (800, 600), (0, 0))
    assert window_placement.fit_to_available_geometry(neg_chrome) is True  # type: ignore[arg-type]
    assert neg_chrome.resizes == [(800, 600)]

    horiz_chrome = _Win(900, 500, (800, 600), (920, 540))
    assert window_placement.fit_to_available_geometry(horiz_chrome) is True  # type: ignore[arg-type]
    assert horiz_chrome.resizes == [(780, 500)]

    # Initial sizing clamps degenerate screen / non-positive requests to >= 1.
    monkeypatch.setattr(
        window_placement,
        "QApplication",
        SimpleNamespace(primaryScreen=lambda: None),
    )
    window_placement.fit_size_to_available_geometry(degenerate, 0, -20)  # type: ignore[arg-type]
    assert degenerate.resizes == [(1, 1)]

    # fit_table_columns handles negative weights, duplicate columns, and hidden sort indicator.
    _ensure_qapp()
    from PyQt6.QtCore import QSize
    from PyQt6.QtGui import QFont

    resized: dict[int, int] = {}
    header = SimpleNamespace(
        font=QFont,
        sortIndicatorSection=lambda: 0,
        isSortIndicatorShown=lambda: False,
        resizeSection=lambda col, w: resized.__setitem__(col, w),
    )
    table = SimpleNamespace(
        horizontalHeader=lambda: header,
        font=QFont,
        iconSize=lambda: QSize(16, 16),
        columnCount=lambda: 2,
        rowCount=lambda: 0,
        item=lambda _r, _c: None,
        horizontalHeaderItem=lambda _c: None,
        viewport=lambda: SimpleNamespace(width=lambda: 400),
    )
    fit_table_columns(
        table,  # type: ignore[arg-type]
        expand_columns=(0, 0, 1),
        expand_weights=(-5, 99, 1),
    )
    assert resized[0] >= 22
    assert resized[1] > resized[0]
    assert resized[0] + resized[1] == 400

    # Empty table (0 columns) succeeds without resizing any section.
    empty_resized: list[tuple[int, int]] = []
    empty_table = SimpleNamespace(
        horizontalHeader=lambda: SimpleNamespace(
            font=QFont,
            sortIndicatorSection=lambda: -1,
            isSortIndicatorShown=lambda: False,
            resizeSection=lambda c, w: empty_resized.append((c, w)),
        ),
        font=QFont,
        iconSize=lambda: QSize(16, 16),
        columnCount=lambda: 0,
        rowCount=lambda: 0,
        item=lambda _r, _c: None,
        horizontalHeaderItem=lambda _c: None,
        viewport=lambda: None,
    )
    fit_table_columns(empty_table)  # type: ignore[arg-type]
    assert empty_resized == []


def test_segmented_tab_widget_ignores_none_change_event() -> None:
    """``SegmentedTabWidget.changeEvent(None)`` exits cleanly without raising."""
    app = _ensure_qapp()
    from dendro.ui.segmented_tabs import SegmentedTabWidget

    widget = SegmentedTabWidget()
    try:
        widget.changeEvent(None)
    finally:
        widget.deleteLater()
        app.processEvents()
