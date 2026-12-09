"""Bundled Dendro icon set: coverage, SVG validity, lookup safety, fallback."""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from dendro.core import taxonomy
from dendro.ui import icons
from dendro.ui.icon_data import ICON_SVGS
from dendro.ui.icons import (
    APPLICATION_ICON_NAME,
    DESKTOP_ICON_NAME,
    app_icon,
    bundled_icon,
    notify_desktop_icon_cache_if_upgraded,
    resolve_application_icon,
)

ROOT = Path(__file__).parents[1]
HEADER_SOURCE = ROOT / "dendro" / "ui" / "header.py"
SVG_NS = "{http://www.w3.org/2000/svg}"


def _visible_category_tags() -> list[str]:
    return [str(row.tag) for row in taxonomy.sidebar_rows() if not row.is_header]


def _header_icon_names() -> set[str]:
    source = HEADER_SOURCE.read_text(encoding="utf-8")
    return set(re.findall(r'app_icon\(\s*"(header-[a-z_]+)"', source))


def test_every_visible_category_has_a_bundled_icon() -> None:
    tags = _visible_category_tags()
    assert tags, "sidebar must expose at least one category"
    missing = [tag for tag in tags if f"category-{tag}" not in ICON_SVGS]
    assert missing == []


def test_every_header_icon_used_by_header_has_a_bundled_icon() -> None:
    names = _header_icon_names()
    assert len(names) >= 10, "header.py should reference its bundled icons via app_icon"
    missing = [name for name in sorted(names) if name not in ICON_SVGS]
    assert missing == []


def test_no_unused_header_icons_are_bundled() -> None:
    shipped = {name for name in ICON_SVGS if name.startswith("header-")}
    assert shipped == _header_icon_names()


def test_no_unused_category_icons_are_bundled() -> None:
    shipped = {name for name in ICON_SVGS if name.startswith("category-")}
    expected = {f"category-{tag}" for tag in _visible_category_tags()}
    assert shipped == expected


@pytest.mark.parametrize("name", sorted(ICON_SVGS))
def test_bundled_svg_is_well_formed_and_self_contained(name: str) -> None:
    svg = ICON_SVGS[name]
    root = ET.fromstring(svg)
    assert root.tag == f"{SVG_NS}svg"
    assert root.get("viewBox") == "0 0 48 48"
    assert root.get("width") == "48"
    assert root.get("height") == "48"
    # Icons must not load external resources or run scripts.
    assert "href" not in svg
    assert "<script" not in svg


def test_bundled_icons_are_non_null_qicons(qapp) -> None:
    for name in sorted(ICON_SVGS):
        icon = bundled_icon(name)
        assert not icon.isNull(), name
        assert icon.availableSizes(), name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "../icons",
        "header-search/../../x",
        "/etc/passwd",
        "Header-Search",
        "header search",
    ],
)
def test_bundled_icon_refuses_unknown_or_unsafe_names(qapp, name: str) -> None:
    assert bundled_icon(name).isNull()


def test_bundled_icon_missing_name_is_null(qapp) -> None:
    assert bundled_icon("header-does-not-exist").isNull()


def test_app_icon_prefers_bundled_and_skips_theme_lookup(qapp, monkeypatch) -> None:
    calls: list[tuple[str, ...]] = []

    def spy(*names: str):
        calls.append(names)
        return icons.QIcon()

    monkeypatch.setattr(icons, "theme_icon", spy)
    assert not app_icon("header-search", "system-search").isNull()
    assert calls == []


def test_app_icon_falls_back_to_theme_when_bundle_is_missing(monkeypatch) -> None:
    received: list[tuple[str, ...]] = []
    sentinel = object()

    def fake_theme_icon(*names: str):
        received.append(names)
        return sentinel

    monkeypatch.setattr(icons, "theme_icon", fake_theme_icon)
    assert app_icon("header-missing", "first", "second") is sentinel
    assert received == [("first", "second")]


def test_bundled_icons_load_without_qtsvg_python_binding(qapp, monkeypatch) -> None:
    """CI's Fedora image ships qt6-qtsvg but not the PyQt6.QtSvg binding."""
    monkeypatch.setitem(sys.modules, "PyQt6.QtSvg", None)
    for name in sorted(ICON_SVGS):
        assert not bundled_icon(name).isNull(), name


def test_bundled_icon_with_broken_svg_is_null(qapp, monkeypatch) -> None:
    monkeypatch.setitem(ICON_SVGS, "header-broken", "<svg this is not valid")
    assert bundled_icon("header-broken").isNull()


def test_resolve_application_icon_prefers_checkout_assets_over_theme(
    qapp, monkeypatch
) -> None:
    """Running from a source checkout must ignore stale installed theme icons."""
    theme_calls: list[str] = []

    def fail_if_theme_checked(name: str):
        theme_calls.append(name)
        raise AssertionError("checkout icon should take precedence over theme")

    monkeypatch.setattr(icons.QIcon, "fromTheme", staticmethod(fail_if_theme_checked))
    resolved = resolve_application_icon(appdir="")
    assert not resolved.isNull()
    assert resolved.name() == ""
    assert {size.width() for size in resolved.availableSizes()} >= {128, 256, 512}
    assert theme_calls == []


def test_resolve_application_icon_prefers_appdir_bundle_over_theme(
    qapp, tmp_path: Path, monkeypatch
) -> None:
    """Running from an AppImage must use its bundled hicolor icons over host theme."""
    import shutil

    appdir = tmp_path / "AppDir"
    target = appdir / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    target.mkdir(parents=True)
    shutil.copy2(
        ROOT / "data" / "icons" / "256x256" / f"{APPLICATION_ICON_NAME}.png",
        target / f"{APPLICATION_ICON_NAME}.png",
    )
    fake_site_pkg = tmp_path / "site-packages" / "dendro"
    fake_site_pkg.mkdir(parents=True)

    monkeypatch.setattr(
        icons.QIcon,
        "fromTheme",
        staticmethod(lambda _name: (_ for _ in ()).throw(AssertionError("unexpected"))),
    )
    resolved = resolve_application_icon(package_dir=fake_site_pkg, appdir=str(appdir))
    assert not resolved.isNull()
    assert resolved.name() == ""
    assert any(size.width() == 256 for size in resolved.availableSizes())


def test_resolve_application_icon_prefers_installed_hicolor_over_theme(
    qapp, tmp_path: Path, monkeypatch
) -> None:
    """Installed system packages should load hicolor pixmaps directly over theme."""
    import shutil

    sys_hicolor = tmp_path / "usr" / "share" / "icons" / "hicolor"
    target = sys_hicolor / "128x128" / "apps"
    target.mkdir(parents=True)
    shutil.copy2(
        ROOT / "data" / "icons" / "128x128" / f"{APPLICATION_ICON_NAME}.png",
        target / f"{DESKTOP_ICON_NAME}.png",
    )
    fake_site_pkg = tmp_path / "site-packages" / "dendro"
    fake_site_pkg.mkdir(parents=True)

    monkeypatch.setattr(
        icons.QIcon,
        "fromTheme",
        staticmethod(lambda _name: (_ for _ in ()).throw(AssertionError("unexpected"))),
    )
    resolved = resolve_application_icon(
        package_dir=fake_site_pkg,
        appdir="",
        system_icon_dirs=(sys_hicolor,),
    )
    assert not resolved.isNull()
    assert resolved.name() == ""
    assert any(size.width() == 128 for size in resolved.availableSizes())


def test_resolve_application_icon_falls_back_to_theme_when_installed(
    qapp, tmp_path: Path, monkeypatch
) -> None:
    """Installed packages without checkout or system hicolor assets fall back to theme."""
    fake_site_pkg = tmp_path / "site-packages" / "dendro"
    fake_site_pkg.mkdir(parents=True)
    themed_icon = bundled_icon("header-search")
    seen: list[str] = []

    def fake_from_theme(name: str):
        seen.append(name)
        return themed_icon

    monkeypatch.setattr(icons.QIcon, "fromTheme", staticmethod(fake_from_theme))
    resolved = resolve_application_icon(
        package_dir=fake_site_pkg,
        appdir="",
        system_icon_dirs=(),
    )
    assert seen == [APPLICATION_ICON_NAME]
    assert resolved is themed_icon


def test_notify_desktop_icon_cache_if_upgraded_emits_once_per_version(
    monkeypatch,
) -> None:
    """KIconLoader refresh fires once per version upgrade in non-headless sessions."""

    class _FakeSettings:
        def __init__(self) -> None:
            self.store: dict[str, str] = {}
            self.synced = False

        def value(self, key: str, default: str = "", **_kwargs: object) -> str:
            return self.store.get(key, default)

        def setValue(self, key: str, val: str) -> None:
            self.store[key] = val

        def sync(self) -> None:
            self.synced = True

    fake_settings = _FakeSettings()
    calls: list[bool] = []
    monkeypatch.setenv("QT_QPA_PLATFORM", "wayland")

    assert (
        notify_desktop_icon_cache_if_upgraded(
            "2.26.1",
            settings_factory=lambda _org, _app: fake_settings,
            emitter=lambda: calls.append(True) or True,
        )
        is True
    )
    assert calls == [True]
    assert fake_settings.synced is True

    # Subsequent launches on the same version skip D-Bus notification.
    assert (
        notify_desktop_icon_cache_if_upgraded(
            "2.26.1",
            settings_factory=lambda _org, _app: fake_settings,
            emitter=lambda: calls.append(True) or True,
        )
        is False
    )
    assert calls == [True]

    # Headless sessions never broadcast or mutate settings.
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    assert (
        notify_desktop_icon_cache_if_upgraded(
            "2.27.0",
            settings_factory=lambda _org, _app: fake_settings,
            emitter=lambda: calls.append(True) or True,
        )
        is False
    )
    assert calls == [True]
