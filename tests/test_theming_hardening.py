"""Hardening tests for Dendro UI design tokens, palettes, stylesheets, and theming.

Covers Component 19:
- ``dendro.ui.design_tokens``
- ``dendro.ui.theme_palettes``
- ``dendro.ui.stylesheet_builder``
- ``dendro.ui.qss_controls``
- ``dendro.ui.qss_views``
- ``dendro.ui.styles``
- ``dendro.ui.theme_coordinator``

Pure-Python and QtCore-backed checks always run (including on headless hosts
without ``libxkbcommon``/``libdbus-1``). When ``PyQt6.QtGui``, ``QtWidgets``,
and ``QtDBus`` are loadable (as in Fedora CI), integration tests exercise the
real imported modules and ``QDBusVariant``/``QColor`` types directly.
"""

from __future__ import annotations

import concurrent.futures
import importlib.util
import os
import re
import subprocess
import sys
import types
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from dendro.ui import (
    design_tokens,
    qss_controls,
    qss_views,
    stylesheet_builder,
    theme_palettes,
)
from tests._qt_helpers import MISSING_QT_DBUS_LIBS, is_missing_qt_native_lib

_RealQColor: Any = None
try:
    from PyQt6.QtGui import QColor as _QColor
    from PyQt6.QtWidgets import QApplication as _QApplication

    _RealQColor = _QColor
    _HAS_REAL_QTGUI = _QApplication is not None
except ImportError as exc:
    if not is_missing_qt_native_lib(exc):
        raise
    _HAS_REAL_QTGUI = False

_RealQDBusVariant: Any = None
try:
    from PyQt6.QtDBus import QDBusVariant as _QDBusVariant

    _RealQDBusVariant = _QDBusVariant
    _HAS_REAL_QTDBUS = True
except ImportError as exc:
    if not is_missing_qt_native_lib(exc, markers=MISSING_QT_DBUS_LIBS):
        raise
    _HAS_REAL_QTDBUS = False


_HEX_RE = re.compile(r"\A#[0-9a-fA-F]{6}\Z", re.ASCII)


def _load_theme_modules_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Any, Any]:
    """Return ``(styles, theme_coordinator)`` using real QtGui when available.

    When running in a minimal sandbox missing ``libxkbcommon``/``libdbus-1``,
    loads both modules into throwaway module names backed by the *real*
    ``PyQt6.QtCore`` and ``dendro.core.worker_lifecycle`` plus minimal stubs
    for the unloadable GUI/DBus shared libraries, without mutating
    ``sys.modules`` permanently.
    """
    if _HAS_REAL_QTGUI:
        from dendro.ui import styles as real_styles
        from dendro.ui import theme_coordinator as real_tc

        return real_styles, real_tc

    repo_root = Path(__file__).resolve().parent.parent

    fake_qtgui: Any = types.ModuleType("PyQt6.QtGui")
    fake_qtgui.QColor = lambda value: value
    fake_qtgui.QGuiApplication = SimpleNamespace(instance=lambda: None)
    fake_qtgui.QIcon = SimpleNamespace(
        themeName=lambda: "", setThemeName=lambda _n: None
    )

    class _FakePalette:
        class ColorRole:
            Window = 0
            WindowText = 1
            Base = 2
            Text = 3
            Button = 4
            ButtonText = 5
            Highlight = 6
            HighlightedText = 7
            AlternateBase = 8

        def __init__(self) -> None:
            self.colors: dict[int, object] = {}

        def setColor(self, role: int, color: object) -> None:
            self.colors[role] = color

    fake_qtgui.QPalette = _FakePalette

    fake_qtwidgets: Any = types.ModuleType("PyQt6.QtWidgets")
    fake_qtwidgets.QApplication = SimpleNamespace(instance=lambda: None)

    fake_qtdbus: Any = types.ModuleType("PyQt6.QtDBus")

    class _StubDBusMessage:
        class MessageType:
            InvalidMessage = 0
            MethodCallMessage = 1
            ReplyMessage = 2
            ErrorMessage = 3
            SignalMessage = 4

        def __init__(
            self,
            *,
            msg_type: int = 1,
            service: str = "",
            path: str = "",
            interface: str = "",
            member: str = "",
            args: list[object] | None = None,
            error_name: str = "",
        ) -> None:
            self._type = msg_type
            self._service = service
            self._path = path
            self._interface = interface
            self._member = member
            self._args = list(args or [])
            self._error_name = error_name

        @classmethod
        def createMethodCall(cls, service: str, path: str, interface: str, method: str):
            return cls(
                msg_type=cls.MessageType.MethodCallMessage,
                service=service,
                path=path,
                interface=interface,
                member=method,
            )

        def setArguments(self, args: list[object]) -> None:
            self._args = list(args)

        def arguments(self) -> list[object]:
            return list(self._args)

        def type(self) -> int:
            return self._type

        def path(self) -> str:
            return self._path

        def interface(self) -> str:
            return self._interface

        def member(self) -> str:
            return self._member

        def errorName(self) -> str:
            return self._error_name

    fake_qtdbus.QDBusConnection = SimpleNamespace(
        sessionBus=lambda: SimpleNamespace(isConnected=lambda: False)
    )
    fake_qtdbus.QDBusMessage = _StubDBusMessage
    fake_qtdbus.QDBusPendingCallWatcher = type("_StubWatcher", (), {})
    fake_qtdbus.QDBusPendingReply = lambda watcher: watcher

    fake_wp: Any = types.ModuleType("dendro.ui.window_presentation")
    fake_wp.select_matching_icon_theme = lambda _name, *, is_dark: ""

    monkeypatch.setitem(sys.modules, "PyQt6.QtGui", fake_qtgui)
    monkeypatch.setitem(sys.modules, "PyQt6.QtWidgets", fake_qtwidgets)
    monkeypatch.setitem(sys.modules, "PyQt6.QtDBus", fake_qtdbus)
    monkeypatch.setitem(sys.modules, "dendro.ui.window_presentation", fake_wp)
    monkeypatch.delitem(sys.modules, "dendro.ui.styles", raising=False)
    monkeypatch.delitem(sys.modules, "dendro.ui.theme_coordinator", raising=False)

    def _exec(mod_name: str, rel_path: str) -> Any:
        spec = importlib.util.spec_from_file_location(mod_name, repo_root / rel_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, mod_name, module)
        spec.loader.exec_module(module)
        return module

    styles_mod = _exec("dendro.ui.styles", "dendro/ui/styles.py")
    tc_mod = _exec("dendro.ui.theme_coordinator", "dendro/ui/theme_coordinator.py")
    return styles_mod, tc_mod


def _reset_styles_caches(styles_mod: Any) -> None:
    styles_mod._set_portal_color_scheme_cache(None)
    styles_mod._set_portal_contrast_cache(None)
    styles_mod._set_portal_reduced_motion_cache(None)
    styles_mod._set_gsettings_dark_mode_cache(None)


# ---------------------------------------------------------------------------
# Pure-Python design tokens, palettes, stylesheet builder & QSS contracts
# ---------------------------------------------------------------------------


def test_design_tokens_and_palettes_invariants() -> None:
    for symbol in design_tokens.__all__:
        assert hasattr(design_tokens, symbol)
    assert design_tokens.SPACE_XS < design_tokens.SPACE_SM < design_tokens.SPACE_MD
    assert design_tokens.SPACE_MD < design_tokens.SPACE_LG < design_tokens.SPACE_XL
    assert (
        design_tokens.RADIUS_SM
        < design_tokens.RADIUS_MD
        < design_tokens.RADIUS_LG
        < design_tokens.RADIUS_PILL
    )
    assert design_tokens.CONTROL_FOCUS_V_PADDING == design_tokens.CONTROL_V_PADDING - 1
    assert design_tokens.CONTROL_FOCUS_H_PADDING == design_tokens.CONTROL_H_PADDING - 1
    assert design_tokens.TOOLBAR_FOCUS_V_PADDING == design_tokens.TOOLBAR_V_PADDING - 1
    assert design_tokens.TOOLBAR_FOCUS_H_PADDING == design_tokens.TOOLBAR_H_PADDING - 1

    assert set(theme_palettes.THEMES_CONFIG) == {"dark", "light", "dark_hc", "light_hc"}
    expected_keys = set(theme_palettes.THEMES_CONFIG["dark"])
    for key, palette in theme_palettes.THEMES_CONFIG.items():
        assert set(palette) == expected_keys, key
        assert palette["is_dark"] in {"true", "false"}
        for field_name, value in palette.items():
            if field_name in {"name", "is_dark"}:
                assert value
            else:
                assert _HEX_RE.match(value), f"{key}.{field_name}={value!r}"

    assert [k for k, _ in theme_palettes.THEME_DISPLAY_OPTIONS] == [
        "auto",
        "dark",
        "light",
    ]
    delegate_keys = set(theme_palettes._DELEGATE_COLOR_KEYS) | {
        alias for alias, _ in theme_palettes._DELEGATE_COLOR_ALIASES
    }
    assert len(delegate_keys) == 33
    for k in theme_palettes._DELEGATE_COLOR_KEYS:
        assert k in expected_keys
    for _alias, source in theme_palettes._DELEGATE_COLOR_ALIASES:
        assert source in expected_keys


def test_qss_exports_and_tokens_have_no_dead_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for mod in (qss_controls, qss_views, stylesheet_builder, theme_palettes):
        for symbol in mod.__all__:
            assert hasattr(mod, symbol)

    assert "is_dark" not in qss_controls.QssThemeTokens.__annotations__
    for key, palette in theme_palettes.THEMES_CONFIG.items():
        readonly = MappingProxyType(dict(palette))
        tokens = stylesheet_builder._build_qss_tokens(readonly)
        assert set(tokens) == set(qss_controls.QssThemeTokens.__annotations__), key
        qss = stylesheet_builder.build_stylesheet(readonly)
        assert qss.count("{") == qss.count("}")
        assert qss.count("/*") == qss.count("*/")
        assert "url()" not in qss
        assert "nosec" not in qss


def test_marker_quotes_and_escapes_special_paths_and_rejects_control_chars() -> None:
    assert stylesheet_builder._marker("") == ""
    assert stylesheet_builder._marker("/tmp/bad\nline.svg") == ""
    assert stylesheet_builder._marker("/tmp/bad\rline.svg") == ""
    assert stylesheet_builder._marker("/tmp/bad\0null.svg") == ""

    tricky = '/tmp/user (1)/a"b\\c.svg'
    decl = stylesheet_builder._marker(tricky)
    assert decl == '    image: url("/tmp/user (1)/a\\"b\\\\c.svg");\n'


def test_write_svg_asset_validates_regenerates_and_cleans_up_temp_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    base = tmp_path / "assets"
    base.mkdir()
    tmpl = stylesheet_builder._CHECK_MARKER_SVG

    for bad_name in ("", "../evil", "a/b", "Check", "check_1"):
        assert (
            stylesheet_builder._write_svg_asset(base, bad_name, tmpl, "#112233") == ""
        )
    for bad_color in ("", "red", "#12", "#12345", "#gggggg", '#fff"/><script>'):
        assert stylesheet_builder._write_svg_asset(base, "check", tmpl, bad_color) == ""
    assert list(base.iterdir()) == []

    # 0-byte truncated file must be regenerated rather than reused.
    truncated = base / "check-aabbcc.svg"
    truncated.write_text("", encoding="utf-8")
    written = stylesheet_builder._write_svg_asset(base, "check", tmpl, "#AABBCC")
    assert written == truncated.as_posix()
    assert "#aabbcc" in truncated.read_text(encoding="utf-8")

    # Failed atomic replace must not leak .tmp sibling files.
    monkeypatch.setattr(
        stylesheet_builder.os,
        "replace",
        lambda _src, _dst: (_ for _ in ()).throw(OSError("disk full")),
    )
    assert stylesheet_builder._write_svg_asset(base, "check", tmpl, "#445566") == ""
    assert [p.name for p in base.glob("*.tmp")] == []


def test_write_svg_asset_is_safe_under_concurrent_writers(tmp_path: Path) -> None:
    base = tmp_path / "concurrent"
    base.mkdir()
    tmpl = stylesheet_builder._DOT_MARKER_SVG

    def _write_once(idx: int) -> str:
        colour = f"#{idx % 3}{idx % 3}{idx % 3}abc"
        return stylesheet_builder._write_svg_asset(base, "radio", tmpl, colour)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_write_once, range(40)))

    assert all(results)
    assert all(Path(p).is_file() and Path(p).stat().st_size > 0 for p in results)
    assert list(base.glob("*.tmp")) == []


def test_control_assets_dir_handles_relative_xdg_unwritable_and_missing_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Relative XDG_CACHE_HOME must be ignored in favor of ~/.cache.
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", "relative/cache")
    monkeypatch.setattr(
        stylesheet_builder.Path, "home", classmethod(lambda _cls: fake_home)
    )
    resolved = stylesheet_builder._control_assets_dir()
    assert resolved == fake_home / ".cache" / "dendro" / "control-assets"

    # Path.home() raising RuntimeError must return None cleanly.
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(
        stylesheet_builder.Path,
        "home",
        classmethod(lambda _cls: (_ for _ in ()).throw(RuntimeError("no home"))),
    )
    assert stylesheet_builder._control_assets_dir() is None
    assert stylesheet_builder._control_assets("#fff", "#fff", "#fff", "#fff") == (
        "",
        "",
        "",
        "",
        "",
    )
    assert stylesheet_builder._tree_branch_assets("#fff") == ("", "")

    # _build_qss_tokens resolves _control_assets_dir only once per build.
    valid_cache = tmp_path / "valid-cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(valid_cache))
    calls = 0
    real_dir = stylesheet_builder._control_assets_dir

    def _counting_dir() -> Path | None:
        nonlocal calls
        calls += 1
        return real_dir()

    monkeypatch.setattr(stylesheet_builder, "_control_assets_dir", _counting_dir)
    stylesheet_builder._build_qss_tokens(theme_palettes.THEMES_CONFIG["dark"])
    assert calls == 1

    # Partial failure inside _control_assets / _tree_branch_assets yields all empty.
    monkeypatch.setattr(
        stylesheet_builder,
        "_write_svg_asset",
        lambda _b, name, _t, _c: "" if "radio" in name or "open" in name else "/ok.svg",
    )
    assert stylesheet_builder._control_assets("#fff", "#fff", "#fff", "#fff") == (
        "",
        "",
        "",
        "",
        "",
    )
    assert stylesheet_builder._tree_branch_assets("#fff") == ("", "")


# ---------------------------------------------------------------------------
# Rule 2: Optional PyQt6.QtDBus import guard vs broken-install propagation
# ---------------------------------------------------------------------------


def test_optional_qtdbus_import_guard_distinguishes_missing_from_broken() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    script = r"""
import importlib.abc
import importlib.util
import sys
import types
from pathlib import Path

mode = sys.argv[1]
repo_root = Path(sys.argv[2])

class _Blocker(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname == "PyQt6.QtDBus":
            if mode == "missing":
                exc = ModuleNotFoundError("No module named 'PyQt6.QtDBus'", name="PyQt6.QtDBus")
                raise exc
            if mode == "broken":
                exc = ModuleNotFoundError("No module named 'broken_internal_dep'", name="broken_internal_dep")
                raise exc
        return None

sys.meta_path.insert(0, _Blocker())
fake_gui = types.ModuleType("PyQt6.QtGui")
fake_gui.QColor = lambda v: v
fake_gui.QGuiApplication = types.SimpleNamespace(instance=lambda: None)
fake_gui.QIcon = types.SimpleNamespace()
fake_gui.QPalette = types.SimpleNamespace()
fake_widgets = types.ModuleType("PyQt6.QtWidgets")
fake_widgets.QApplication = types.SimpleNamespace(instance=lambda: None)
fake_wp = types.ModuleType("dendro.ui.window_presentation")
fake_wp.select_matching_icon_theme = lambda _n, *, is_dark: ""
sys.modules["PyQt6.QtGui"] = fake_gui
sys.modules["PyQt6.QtWidgets"] = fake_widgets
sys.modules["dendro.ui.window_presentation"] = fake_wp
sys.path.insert(0, str(repo_root))

import dendro.ui.styles as styles
import dendro.ui.theme_coordinator as tc

assert styles.HAS_QTDBUS is False
assert styles.QDBusConnection is None
assert styles.QDBusMessage is None
assert tc.HAS_QTDBUS is False
assert tc.QDBusConnection is None
assert tc.QDBusMessage is None
assert tc.QDBusPendingCallWatcher is None
assert tc.QDBusPendingReply is None
assert styles._current_session_bus_identity() is None
assert styles._query_portal_appearance_setting("color-scheme") is None
print("OK")
"""
    missing_res = subprocess.run(
        [sys.executable, "-c", script, "missing", str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert missing_res.returncode == 0, missing_res.stderr
    assert "OK" in missing_res.stdout

    broken_res = subprocess.run(
        [sys.executable, "-c", script, "broken", str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert broken_res.returncode != 0
    assert "broken_internal_dep" in broken_res.stderr


@pytest.mark.skipif(not _HAS_REAL_QTGUI, reason="PyQt6.QtGui unavailable in sandbox")
def test_real_qtgui_and_qtdbus_integration() -> None:
    from dendro.ui import styles, theme_coordinator

    palette = theme_palettes.build_delegate_palette("dark_hc")
    assert _RealQColor is not None
    assert len(palette) == 33
    assert isinstance(palette["accent"], _RealQColor)
    assert palette is not theme_palettes.build_delegate_palette("dark_hc")
    with pytest.raises(KeyError):
        theme_palettes.build_delegate_palette("unknown_theme")

    if _HAS_REAL_QTDBUS and _RealQDBusVariant is not None:
        assert styles.HAS_QTDBUS is True
        assert theme_coordinator.HAS_QTDBUS is True
        assert styles.portal_color_scheme_to_theme_key(_RealQDBusVariant(1)) == "dark"
        assert (
            styles.portal_color_scheme_to_theme_key(
                _RealQDBusVariant(_RealQDBusVariant(2))
            )
            == "light"
        )
        assert styles.portal_contrast_to_bool(_RealQDBusVariant(1)) is True
        assert styles.portal_reduced_motion_to_bool(_RealQDBusVariant(0)) is False


# ---------------------------------------------------------------------------
# Rule 3: styles.py parsing, XDG, cache identity & fallback paths
# ---------------------------------------------------------------------------


def test_styles_portal_parsers_and_theme_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    styles, _ = _load_theme_modules_isolated(monkeypatch)
    for symbol in styles.__all__:
        assert hasattr(styles, symbol)
    assert "has_non_gsettings_color_scheme" in styles.__all__
    assert "PORTAL_APPEARANCE_NAMESPACE" in styles.__all__

    # color-scheme must reject bools and floats (spec defines uint32).
    assert styles.portal_color_scheme_to_theme_key(True) is None
    assert styles.portal_color_scheme_to_theme_key(False) is None
    assert styles.portal_color_scheme_to_theme_key(1.0) is None
    assert styles.portal_color_scheme_to_theme_key(1.9) is None
    assert styles.portal_color_scheme_to_theme_key(float("nan")) is None
    assert styles.portal_color_scheme_to_theme_key(1) == "dark"
    assert styles.portal_color_scheme_to_theme_key(2) == "light"
    assert styles.portal_color_scheme_to_theme_key(0) is None
    assert styles.portal_color_scheme_to_theme_key(99) is None

    # contrast / reduced-motion accept bool and 0/1, reject floats and out-of-range.
    for parser in (
        styles.portal_contrast_to_bool,
        styles.portal_reduced_motion_to_bool,
    ):
        assert parser(True) is True
        assert parser(False) is False
        assert parser(1) is True
        assert parser(0) is False
        assert parser(1.0) is None
        assert parser(1.5) is None
        assert parser(float("inf")) is None
        assert parser(2) is None
        assert parser(-1) is None
        assert parser("bogus") is None

    # resolve_theme_key / get_resolved_theme_key normalization & legacy aliases.
    assert styles.resolve_theme_key("  MOCHA ", system_dark=False) == "dark"
    assert styles.resolve_theme_key("latte", system_dark=True) == "light"
    assert (
        styles.resolve_theme_key("dark", system_dark=False, high_contrast=True)
        == "dark_hc"
    )
    assert (
        styles.resolve_theme_key("light_hc", system_dark=True, high_contrast=False)
        == "light_hc"
    )
    assert styles.resolve_theme_key(None, system_dark=True) == "dark"  # type: ignore[arg-type]
    assert styles.get_resolved_theme_key("dark_hc", high_contrast=False) == "dark_hc"
    assert styles.get_resolved_theme_key("  nord ", high_contrast=True) == "dark_hc"
    assert (
        styles.get_resolved_theme_key("solarized_light", high_contrast=False) == "light"
    )


def test_styles_xdg_ini_and_kde_non_finite_factors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    styles, _ = _load_theme_modules_isolated(monkeypatch)

    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/path")
    assert styles._config_home_dir() == os.path.expanduser("~/.config")

    cfg = tmp_path / "cfg"
    monkeypatch.setenv("XDG_CONFIG_HOME", f"  {cfg}  ")
    assert styles._config_home_dir() == str(cfg)

    kde = cfg / "kdeglobals"
    kde.parent.mkdir(parents=True)
    for raw, expected in (
        ("nan", None),
        ("inf", None),
        ("-inf", None),
        ("not-a-float", None),
        ("0", True),
        ("-0.5", True),
        ("0.25", False),
    ):
        kde.write_text(f"[KDE]\nAnimationDurationFactor={raw}\n", encoding="utf-8")
        assert styles._read_kde_reduced_motion() is expected, raw

    gtk_ini = cfg / "gtk-3.0" / "settings.ini"
    gtk_ini.parent.mkdir(parents=True)
    gtk_ini.write_text(
        "[Settings]\ngtk-application-prefer-dark-theme =  TRUE \n",
        encoding="utf-8",
    )
    assert styles._read_gtk3_dark_mode() is True

    # Malformed INI fails closed without raising.
    gtk_ini.write_text("[Settings\nbroken", encoding="utf-8")
    monkeypatch.setattr(
        styles.os.path,
        "isfile",
        lambda p, _orig=os.path.isfile: os.fspath(p).startswith(str(cfg)) and _orig(p),
    )
    assert styles._read_gtk3_dark_mode() is None


def test_styles_bus_identity_prefers_base_service_and_invalidates_on_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    styles, _ = _load_theme_modules_isolated(monkeypatch)
    _reset_styles_caches(styles)
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/same-addr")
    current_service = [":1.10"]

    class _RestartableBus:
        def isConnected(self) -> bool:
            return True

        def name(self) -> str:
            return "qt_default_session_bus"

        def baseService(self) -> str:
            return current_service[0]

    monkeypatch.setattr(styles, "HAS_QTDBUS", True)
    monkeypatch.setattr(
        styles,
        "QDBusConnection",
        SimpleNamespace(sessionBus=lambda: _RestartableBus()),
    )
    try:
        assert styles._current_session_bus_identity() == (
            ":1.10",
            "unix:path=/tmp/same-addr",
        )
        styles._set_portal_color_scheme_cache(True)
        assert styles._read_portal_cache(styles._portal_color_scheme_cache) is True

        # Bus restarted: same Qt connection name, new unique D-Bus baseService.
        current_service[0] = ":1.99"
        assert styles._read_portal_cache(styles._portal_color_scheme_cache) is None

        # Bus without baseService() falls back to name().
        monkeypatch.setattr(
            styles,
            "QDBusConnection",
            SimpleNamespace(
                sessionBus=lambda: SimpleNamespace(
                    isConnected=lambda: True, name=lambda: ":1.legacy"
                )
            ),
        )
        assert styles._current_session_bus_identity() == (
            ":1.legacy",
            "unix:path=/tmp/same-addr",
        )
    finally:
        _reset_styles_caches(styles)


def test_styles_gsettings_uses_resolved_binary_and_semicolon_desktop_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    styles, _ = _load_theme_modules_isolated(monkeypatch)
    monkeypatch.setattr(styles, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(styles.shutil, "which", lambda _n: "/usr/bin/gsettings")
    monkeypatch.delenv("DESKTOP_SESSION", raising=False)
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "KDE;plasma")
    assert styles._should_query_gsettings() is False
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "ubuntu;GNOME")
    assert styles._should_query_gsettings() is True

    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        seen_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="'prefer-dark'\n")

    monkeypatch.setattr(styles.subprocess, "run", _fake_run)
    assert styles._query_gsettings_dark_mode() is True
    assert seen_cmds[-1][0] == "/usr/bin/gsettings"

    monkeypatch.setattr(styles.shutil, "which", lambda _n: None)
    assert styles._query_gsettings_dark_mode() is True
    assert seen_cmds[-1][0] == "gsettings"


# ---------------------------------------------------------------------------
# Rule 3: theme_coordinator lifecycle, stale replies, worker & shutdown
# ---------------------------------------------------------------------------


def test_theme_coordinator_settings_repair_and_apply_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    styles, tc = _load_theme_modules_isolated(monkeypatch)
    for symbol in tc.__all__:
        assert hasattr(tc, symbol)
    assert tc.PORTAL_INTERFACE == styles.PORTAL_SETTINGS_INTERFACE

    class _BadSettings:
        def __init__(self) -> None:
            self.writes: list[tuple[str, object]] = []

        def value(
            self, _key: str, _default: object = None, **_kwargs: object
        ) -> object:
            raise TypeError("corrupt QSettings entry")

        def setValue(self, key: str, value: object) -> None:
            self.writes.append((key, value))

    bad_settings = _BadSettings()
    coord = tc.ThemeCoordinator()
    coord.init_theme_state(bad_settings)
    assert coord.current_theme == "auto"
    assert bad_settings.writes == [("theme", "auto")]

    # _apply_theme must NOT persist an unsupported theme_choice to QSettings.
    persisted: dict[str, object] = {"theme": "auto"}
    dummy_settings = SimpleNamespace(setValue=lambda k, v: persisted.__setitem__(k, v))
    dummy_vp = SimpleNamespace(setPalette=lambda _p: None, update=lambda: None)
    coord.settings = dummy_settings
    coord.tree_view = SimpleNamespace(
        set_chevron_color=lambda _c: None,
        set_empty_state_colors=lambda _a, _b: None,
        palette=lambda: SimpleNamespace(setColor=lambda *_a: None),
        setPalette=lambda _p: None,
        viewport=lambda: dummy_vp,
    )
    coord.tree_delegate = SimpleNamespace(set_theme=lambda _k: None)
    coord.sidebar = SimpleNamespace(
        set_theme=lambda _k: None, viewport=lambda: dummy_vp
    )
    coord.inspector_panel = SimpleNamespace(set_theme=lambda _k: None)
    coord.setStyleSheet = lambda _s: None  # type: ignore[attr-defined]
    monkeypatch.setattr(tc, "QApplication", SimpleNamespace(instance=lambda: None))
    monkeypatch.setattr(tc, "QGuiApplication", SimpleNamespace(instance=lambda: None))
    monkeypatch.setattr(
        tc, "QIcon", SimpleNamespace(themeName=lambda: "", setThemeName=lambda _n: None)
    )
    monkeypatch.setattr(tc, "select_matching_icon_theme", lambda _n, *, is_dark: "")
    monkeypatch.setattr(tc, "get_theme_stylesheet", lambda _k: "")
    monkeypatch.setattr(
        tc,
        "get_delegate_palette",
        lambda _k: {
            "accent": "#1",
            "text_secondary": "#2",
            "text_dim": "#3",
            "bg_base": "#4",
            "text_main": "#5",
            "bg_card": "#6",
        },
    )

    coord._apply_theme("system", resolved_key="dark")
    assert persisted["theme"] == "auto"
    assert coord._theme_state.applying is False

    coord._apply_theme("dark", resolved_key="dark")
    assert persisted.get("theme") == "dark"

    # _set_theme_choice ignores unsupported values.
    coord._set_theme_choice("midnight")
    assert coord.current_theme == "dark"


def test_theme_coordinator_async_portal_stale_reply_and_connect_error_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    styles, tc = _load_theme_modules_isolated(monkeypatch)
    _reset_styles_caches(styles)

    class _FakeSignal:
        def __init__(self, *, fail_connect: bool = False) -> None:
            self.fail_connect = fail_connect
            self.slots: list[object] = []
            self.disconnected_all = 0
            self.disconnected_slots: list[object] = []

        def connect(self, slot: object) -> object:
            if self.fail_connect:
                raise RuntimeError("connect failed")
            self.slots.append(slot)
            return ("conn", slot)

        def disconnect(self, *args: object) -> None:
            if not args:
                self.disconnected_all += 1
                self.slots.clear()
            else:
                self.disconnected_slots.append(args[0])
                self.slots = [s for s in self.slots if s is not args[0]]

    created_watchers: list[_FakeWatcher] = []
    fail_next_connect = [False]

    class _FakeWatcher:
        def __init__(self, pending: object, _parent: object = None) -> None:
            self.pending = pending
            self.props: dict[str, object] = {}
            self.finished = _FakeSignal(fail_connect=fail_next_connect[0])
            fail_next_connect[0] = False
            self.deleted = False
            created_watchers.append(self)

        def setProperty(self, name: str, value: object) -> None:
            self.props[name] = value

        def property(self, name: str) -> object:
            return self.props.get(name)

        def deleteLater(self) -> None:
            self.deleted = True

    class _FakeBus:
        def isConnected(self) -> bool:
            return True

        def asyncCall(self, message: object, timeout: int = -1) -> object:
            assert timeout == styles.PORTAL_SETTINGS_TIMEOUT_MS
            return message

    monkeypatch.setattr(tc, "HAS_QTDBUS", True)
    monkeypatch.setattr(tc, "QGuiApplication", SimpleNamespace(instance=lambda: None))
    monkeypatch.setattr(
        tc, "QDBusConnection", SimpleNamespace(sessionBus=lambda: _FakeBus())
    )
    monkeypatch.setattr(tc, "QDBusPendingCallWatcher", _FakeWatcher)

    coord = tc.ThemeCoordinator()
    coord.init_theme_state(
        SimpleNamespace(value=lambda *_a, **_kw: "auto", setValue=lambda *_a: None)
    )
    fallback_calls: list[bool] = []
    queued: list[str | None] = []
    coord._maybe_start_async_gsettings_fallback = lambda: fallback_calls.append(True)  # type: ignore[method-assign]
    coord._queue_system_theme_update = lambda k=None: queued.append(k)  # type: ignore[method-assign]

    # Cycle 1 dispatches 3 watchers (color-scheme, contrast, reduced-motion).
    coord._start_async_portal_sync()
    assert len(created_watchers) == 3
    cycle1_color = created_watchers[0]
    assert cycle1_color in coord._portal_watchers

    # Cycle 2 supersedes cycle 1: cycle 1 watchers are disconnected & deleted.
    coord._start_async_portal_sync()
    assert all(
        w.deleted and w.finished.disconnected_all == 1 for w in created_watchers[:3]
    )
    assert len(coord._portal_watchers) == 3

    # Late delivery of cycle 1 watcher must be completely ignored (no fallback, no queue).
    monkeypatch.setattr(
        tc,
        "QDBusPendingReply",
        lambda _w: (_ for _ in ()).throw(
            AssertionError("stale watcher must not be read")
        ),
    )
    coord._on_async_portal_reply(cycle1_color, "color-scheme", "ReadOne")
    assert fallback_calls == []
    assert queued == []

    # Connect failure must remove and dispose the watcher and trigger gsettings fallback.
    fail_next_connect[0] = True
    before_count = len(coord._portal_watchers)
    coord._query_portal_setting_async("color-scheme")
    failed_watcher = created_watchers[-1]
    assert failed_watcher not in coord._portal_watchers
    assert failed_watcher.deleted is True
    assert len(coord._portal_watchers) == before_count
    assert fallback_calls == [True]

    # HAS_QTDBUS=False triggers fallback immediately without touching bus.
    monkeypatch.setattr(tc, "HAS_QTDBUS", False)
    coord._query_portal_setting_async("color-scheme")
    assert fallback_calls == [True, True]


def test_theme_coordinator_worker_start_failure_and_deleted_qobject_emit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, tc = _load_theme_modules_isolated(monkeypatch)

    # Deleted QObject during worker emit must be swallowed cleanly.
    worker = tc._AsyncGsettingsDarkModeWorker(1, loader=lambda: True)
    worker.signals = SimpleNamespace(
        resolved=SimpleNamespace(
            emit=lambda *_a: (_ for _ in ()).throw(
                RuntimeError(
                    "wrapped C/C++ object of type _AsyncDarkModeSignals has been deleted"
                )
            )
        )
    )
    worker.run()

    # Non-deleted RuntimeError must propagate.
    worker_bad = tc._AsyncGsettingsDarkModeWorker(2, loader=lambda: True)
    worker_bad.signals = SimpleNamespace(
        resolved=SimpleNamespace(
            emit=lambda *_a: (_ for _ in ()).throw(RuntimeError("unexpected failure"))
        )
    )
    with pytest.raises(RuntimeError, match="unexpected failure"):
        worker_bad.run()

    # Cancelled worker skips emit.
    emitted: list[object] = []
    worker_cancel = tc._AsyncGsettingsDarkModeWorker(3, loader=lambda: True)
    worker_cancel.signals = SimpleNamespace(
        resolved=SimpleNamespace(emit=emitted.append)
    )
    worker_cancel.cancel()
    worker_cancel.run()
    assert emitted == []

    # Failed start_scoped_worker must reset _gsettings_theme_worker back to None.
    coord = tc.ThemeCoordinator()
    coord.init_theme_state(
        SimpleNamespace(value=lambda *_a, **_kw: "auto", setValue=lambda *_a: None)
    )
    monkeypatch.setattr(tc, "has_non_gsettings_color_scheme", lambda: False)
    monkeypatch.setattr(tc, "_should_query_gsettings", lambda: True)
    monkeypatch.setattr(tc, "connect_scoped_signal", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        tc,
        "start_scoped_worker",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("pool unavailable")),
    )
    with pytest.raises(RuntimeError, match="pool unavailable"):
        coord._maybe_start_async_gsettings_fallback()
    assert coord._gsettings_theme_worker is None


def test_theme_coordinator_shutdown_preserves_bystander_slots_and_blocks_late_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, tc = _load_theme_modules_isolated(monkeypatch)

    class _SharedSignal:
        def __init__(self) -> None:
            self.slots: list[object] = []
            self.bare_disconnects = 0

        def connect(self, slot: object) -> object:
            self.slots.append(slot)
            return ("not-a-qmetaobject-connection", slot)

        def disconnect(self, *args: object) -> None:
            if not args:
                self.bare_disconnects += 1
                self.slots.clear()
            else:
                self.slots = [s for s in self.slots if s != args[0]]

    shared_sig = _SharedSignal()
    bystander = lambda *_a: None  # noqa: E731
    shared_sig.connect(bystander)

    bus_calls: list[tuple[str, tuple[object, ...]]] = []

    class _Bus:
        def isConnected(self) -> bool:
            return True

        def connect(self, *args: object) -> bool:
            bus_calls.append(("connect", args))
            return True

        def disconnect(self, *args: object) -> bool:
            bus_calls.append(("disconnect", args))
            return True

    fake_hints = SimpleNamespace(
        colorSchemeChanged=shared_sig,
        accessibility=lambda: None,
    )
    monkeypatch.setattr(tc, "HAS_QTDBUS", True)
    monkeypatch.setattr(
        tc, "QDBusConnection", SimpleNamespace(sessionBus=lambda: _Bus())
    )
    monkeypatch.setattr(
        tc,
        "QGuiApplication",
        SimpleNamespace(
            instance=lambda: SimpleNamespace(styleHints=lambda: fake_hints)
        ),
    )

    coord = tc.ThemeCoordinator()
    coord.init_theme_state(
        SimpleNamespace(value=lambda *_a, **_kw: "auto", setValue=lambda *_a: None)
    )
    applied: list[object] = []
    coord._apply_theme = lambda *a, **kw: applied.append((a, kw))  # type: ignore[method-assign]
    coord._start_async_portal_sync = lambda: None  # type: ignore[method-assign]
    coord._init_theming()

    # Duplicate subscribe must not add a second D-Bus subscription.
    coord._subscribe_to_portal_color_scheme_changes()
    assert len([c for c in bus_calls if c[0] == "connect"]) == 1
    assert len(shared_sig.slots) == 2

    # Shutdown removes only coordinator's slot, preserving bystander & avoiding bare disconnect.
    applied.clear()
    coord._shutdown_theme_coordinator()
    assert shared_sig.bare_disconnects == 0
    assert shared_sig.slots == [bystander]
    assert len([c for c in bus_calls if c[0] == "disconnect"]) == 1

    # Idempotent second shutdown does not double-disconnect.
    coord._shutdown_theme_coordinator()
    assert len([c for c in bus_calls if c[0] == "disconnect"]) == 1

    # Late events after shutdown must all be ignored.
    coord._theme_state.queue("dark")
    coord._apply_queued_system_theme()
    coord._on_portal_setting_changed("org.freedesktop.appearance", "color-scheme", 1)
    coord._on_system_color_scheme_changed(0)
    coord._on_system_contrast_changed(1)
    coord._on_system_motion_changed(1)
    coord._on_async_gsettings_dark_mode_result(coord._gsettings_request_serial, True)
    coord._subscribe_to_portal_color_scheme_changes()
    assert applied == []
    assert len([c for c in bus_calls if c[0] == "connect"]) == 1

    # Fresh coordinator: _apply_queued_system_theme with queued=False is a no-op.
    fresh = tc.ThemeCoordinator()
    fresh.init_theme_state(
        SimpleNamespace(value=lambda *_a, **_kw: "auto", setValue=lambda *_a: None)
    )
    fresh_applied: list[object] = []
    fresh._apply_theme = lambda *a, **kw: fresh_applied.append((a, kw))  # type: ignore[method-assign]
    fresh._apply_queued_system_theme()
    assert fresh_applied == []
