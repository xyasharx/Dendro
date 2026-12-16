"""Tests for offline package icon resolution, caching, safety, and UI provider."""

from __future__ import annotations

import builtins
import gzip
import os
import stat
import struct
import sys
import threading
import types
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from dendro.core import package_icons as core_icons
from dendro.core import taxonomy
from dendro.core.appimage_elf import (
    _detect_payload_fs_and_offset,
    _parse_desktop_entry_fields,
)
from dendro.core.appstream_catalog import AppStreamCatalog, AppStreamIcon
from dendro.core.desktop_entries import DesktopEntryMetadata, SystemDesktopIndex
from dendro.core.package_metadata import AppStreamIcon as FacadeAppStreamIcon
from dendro.core.package_types import (
    LocalRpmInspectionResult,
    PackageInfo,
    PackageState,
)
from dendro.ui.icon_data import ICON_SVGS
from tests._qt_helpers import skip_if_missing_qt_native_lib


def _make_png(
    width: int = 8,
    height: int = 8,
    color: tuple[int, int, int, int] = (20, 140, 220, 255),
) -> bytes:
    """Build a minimal valid RGBA PNG byte string without external libraries."""

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    row = b"\x00" + bytes(color) * width
    idat = zlib.compress(row * height)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _make_oversized_png_header(width: int = 9000, height: int = 9000) -> bytes:
    """Build a tiny PNG declaring oversized dimensions in IHDR (bomb guard test)."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    crc = zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    return (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", len(ihdr))
        + b"IHDR"
        + ihdr
        + struct.pack(">I", crc)
        + struct.pack(">I", 0)
        + b"IEND"
        + struct.pack(">I", iend_crc)
    )


_VALID_SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>'


# =============================================================================
# Desktop entry & AppStream icon extraction
# =============================================================================


def test_desktop_entry_icon_parsing_and_selection(tmp_path: Path) -> None:
    apps_dir = tmp_path / "applications"
    apps_dir.mkdir()
    (apps_dir / "hidden.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/bin/true\nIcon=hidden-icon\nNoDisplay=true\n",
        encoding="utf-8",
    )
    (apps_dir / "generic.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Gen\nExec=/bin/true\nIcon=application-x-executable\n",
        encoding="utf-8",
    )
    (apps_dir / "main.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Main\nExec=/bin/true\nIcon=org.example.Main\n",
        encoding="utf-8",
    )

    meta = DesktopEntryMetadata(
        str(apps_dir / "main.desktop"), desktop_id="main.desktop"
    )
    assert meta.icon == "org.example.Main"

    SystemDesktopIndex.reset_instance()
    assert SystemDesktopIndex.peek_instance() is None

    index = SystemDesktopIndex(data_dirs=(str(tmp_path),))
    assert (
        index.icon_for_desktop_ids(
            ("hidden.desktop", "generic.desktop", "main.desktop")
        )
        == "org.example.Main"
    )
    assert (
        index.icon_for_desktop_ids(("generic.desktop",)) == "application-x-executable"
    )
    assert index.icon_for_desktop_ids(("hidden.desktop",)) == "hidden-icon"
    assert index.icon_for_desktop_ids(("missing.desktop",)) == ""


def test_appstream_xml_yaml_icons_and_cache_v4_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert FacadeAppStreamIcon is AppStreamIcon

    catalog_root = tmp_path / "swcatalog"
    xml_dir = catalog_root / "xml"
    yaml_dir = catalog_root / "yaml"
    xml_dir.mkdir(parents=True)
    yaml_dir.mkdir(parents=True)

    (xml_dir / "fedora.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<components version="1.0" origin="fedora" architecture="x86_64">
  <component type="desktop-application">
    <id>org.example.Browser</id>
    <pkgname>example-browser</pkgname>
    <icon type="stock">example-browser</icon>
    <icon type="cached" width="64" height="64">browser.png</icon>
    <icon type="cached" width="64" height="64" scale="2">browser.png</icon>
    <icon type="cached" width="64" height="64">../escape.png</icon>
    <icon type="cached" width="64" height="64">sub/bad.png</icon>
    <icon type="local">/usr/share/pixmaps/browser.svg</icon>
    <icon type="local">relative/ignored.png</icon>
    <icon type="remote">https://example.invalid/logo.png</icon>
  </component>
</components>
""",
        encoding="utf-8",
    )
    (yaml_dir / "dep11.yml").write_text(
        """---
File: DEP-11
Version: '0.14'
Origin: fedora-extra
---
Type: desktop-application
ID: org.example.Editor
Package: example-editor
Icon:
  stock: example-editor
  cached:
    - name: editor.png
      width: 128
      height: 128
    - name: ../bad.png
      width: 64
      height: 64
  local:
    - name: /usr/share/pixmaps/editor.png
      width: 48
      height: 48
  remote:
    - url: https://example.invalid/editor.png
""",
        encoding="utf-8",
    )

    cache_home = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    AppStreamCatalog.reset_instance()
    assert AppStreamCatalog.peek_instance() is None

    # Ensure indexing does NOT stat icon files on disk.
    orig_stat = os.stat
    statted_icons: list[str] = []

    def _spy_stat(path: Any, *args: Any, **kwargs: Any) -> Any:
        text = os.fspath(path) if isinstance(path, (str, bytes, os.PathLike)) else ""
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="ignore")
        if "/icons/" in text or "pixmaps" in text:
            statted_icons.append(text)
        return orig_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", _spy_stat)
    monkeypatch.setattr(
        AppStreamCatalog,
        "_default_catalog_dirs",
        lambda self: (str(xml_dir), str(yaml_dir)),
    )
    monkeypatch.setattr(
        AppStreamCatalog,
        "_default_metainfo_dirs",
        lambda self: (),
    )
    cat = AppStreamCatalog(use_native_pool=False)
    assert statted_icons == []

    browser = cat.components_for_package("example-browser")[0]
    assert AppStreamIcon("stock", "example-browser") in browser.icons
    assert (
        AppStreamIcon(
            "cached", str(catalog_root / "icons/fedora/64x64/browser.png"), 64, 64, 1
        )
        in browser.icons
    )
    assert (
        AppStreamIcon(
            "cached", str(catalog_root / "icons/fedora/64x64@2/browser.png"), 64, 64, 2
        )
        in browser.icons
    )
    assert AppStreamIcon("local", "/usr/share/pixmaps/browser.svg") in browser.icons
    assert all(
        "escape" not in ic.value and "sub/bad" not in ic.value for ic in browser.icons
    )
    assert all(ic.kind != "remote" for ic in browser.icons)

    editor_comps = cat.components_for_package("example-editor")
    if editor_comps:
        editor = editor_comps[0]
        assert AppStreamIcon("stock", "example-editor") in editor.icons
        assert (
            AppStreamIcon(
                "cached",
                str(catalog_root / "icons/fedora-extra/128x128/editor.png"),
                128,
                128,
                1,
            )
            in editor.icons
        )
        assert all("bad" not in ic.value for ic in editor.icons)

    # Roundtrip via v4 cache file without reparsing source files.
    cache_file = cache_home / "dendro" / "appstream-index-v1.json"
    assert cache_file.is_file()
    monkeypatch.setattr(
        AppStreamCatalog,
        "_parse_appstream_file",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("unexpected reparse")),
    )
    cat2 = AppStreamCatalog(use_native_pool=False)
    assert cat2.components_for_package("example-browser")[0].icons == browser.icons

    # Corrupt icon entries & stale v3 cache must be rejected cleanly.
    import json

    payload = json.loads(cache_file.read_text(encoding="utf-8"))
    assert payload["version"] == 4
    fp = payload["fingerprint"]
    for bad_icon in (
        ["remote", "https://example.invalid/x.png", 0, 0, 1],
        ["stock", "ok", True, 0, 1],
        ["stock", "ok", 0, 0, 0],
        ["stock", "bad\x00name", 0, 0, 1],
        ["stock", "short"],
    ):
        mutated = json.loads(json.dumps(payload))
        mutated["components"][0]["icons"] = [bad_icon]
        cache_file.write_text(json.dumps(mutated), encoding="utf-8")
        assert AppStreamCatalog(load_catalog=False)._load_from_json_cache(fp) is False

    stale = json.loads(json.dumps(payload))
    stale["version"] = 3
    cache_file.write_text(json.dumps(stale), encoding="utf-8")
    assert AppStreamCatalog(load_catalog=False)._load_from_json_cache(fp) is False


def test_appstream_gi_icons_and_transitive_import_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeIcon:
        def __init__(
            self,
            kind: str,
            name: str = "",
            filename: str = "",
            w: int = 0,
            h: int = 0,
            scale: int = 1,
        ) -> None:
            self._kind = kind
            self._name = name
            self._filename = filename
            self._w = w
            self._h = h
            self._scale = scale

        def get_kind(self) -> str:
            return self._kind

        def get_name(self) -> str:
            return self._name

        def get_filename(self) -> str:
            return self._filename

        def get_width(self) -> int:
            return self._w

        def get_height(self) -> int:
            return self._h

        def get_scale(self) -> int:
            return self._scale

    class _FakeIconKind:
        STOCK = "stock"
        CACHED = "cached"
        LOCAL = "local"
        REMOTE = "remote"

    fake_mod = types.SimpleNamespace(IconKind=_FakeIconKind)

    class _FakeCpt:
        def get_icons(self) -> list[_FakeIcon]:
            return [
                _FakeIcon("stock", name="firefox"),
                _FakeIcon(
                    "cached",
                    filename="/var/cache/swcatalog/icons/fedora/64x64/ff.png",
                    w=64,
                    h=64,
                    scale=2,
                ),
                _FakeIcon("local", filename="relative.png"),
                _FakeIcon("remote", name="https://example.invalid/ff.png"),
            ]

    icons = AppStreamCatalog._gi_icon_values(fake_mod, _FakeCpt())
    assert icons == (
        AppStreamIcon("stock", "firefox"),
        AppStreamIcon(
            "cached", "/var/cache/swcatalog/icons/fedora/64x64/ff.png", 64, 64, 2
        ),
    )
    # Test-fake components without get_icons() remain compatible.
    assert AppStreamCatalog._gi_icon_values(fake_mod, object()) == ()

    # Broken transitive ModuleNotFoundError inside gi must propagate.
    real_import = builtins.__import__

    def _broken_gi_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "gi":
            err = ModuleNotFoundError("No module named 'gi._gi_missing'")
            err.name = "gi._gi_missing"
            raise err
        return real_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "gi", raising=False)
    monkeypatch.setattr(builtins, "__import__", _broken_gi_import)
    cat = AppStreamCatalog(load_catalog=False)
    with pytest.raises(ModuleNotFoundError, match="_gi_missing"):
        cat._load_via_gi_appstream()


# =============================================================================
# Validators, SVG safety, bounded reader, ranking, RPM/DNF
# =============================================================================


def test_validators_and_svg_safety() -> None:
    assert (
        core_icons.validate_icon_theme_name("org.mozilla.firefox")
        == "org.mozilla.firefox"
    )
    assert core_icons.validate_icon_theme_name("../evil") == ""
    assert core_icons.validate_icon_theme_name("a/b") == ""
    assert core_icons.validate_icon_theme_name("bad\x00name") == ""
    assert core_icons.validate_icon_theme_name("bidi\u202ename") == ""

    assert (
        core_icons.validate_local_icon_path("/usr/share/pixmaps/app.png")
        == "/usr/share/pixmaps/app.png"
    )
    assert core_icons.validate_local_icon_path("relative/app.png") == ""
    assert core_icons.validate_local_icon_path("/usr/share/pixmaps/app.sh") == ""

    assert core_icons.sniff_icon_format(_make_png()) == "PNG"
    assert core_icons.sniff_icon_format(_VALID_SVG) == "SVG"
    assert core_icons.sniff_icon_format(b"RIFF\x00\x00\x00\x00WEBP") == "WEBP"
    assert core_icons.sniff_icon_format(b"<html>not an icon</html>") is None

    for unsafe in (
        b'<!DOCTYPE svg [<!ENTITY x "y">]><svg/>',
        b"<svg><script>alert(1)</script></svg>",
        b"<svg><foreignObject/></svg>",
        b'<svg><image href="https://evil.example/x.png"/></svg>',
        b'<svg><image xlink:href="file:///etc/passwd"/></svg>',
        b'<svg><image href="/etc/passwd"/></svg>',
    ):
        assert core_icons.is_safe_svg_bytes(unsafe) is False
        assert core_icons.sniff_icon_format(unsafe) is None


def test_read_bounded_icon_file_symlink_fifo_svgz_and_cap(tmp_path: Path) -> None:
    real_png = tmp_path / "real.png"
    png_bytes = _make_png()
    real_png.write_bytes(png_bytes)
    link_png = tmp_path / "link.png"
    link_png.symlink_to(real_png)

    assert core_icons.read_bounded_icon_file(str(link_png)) == (png_bytes, "PNG")
    assert core_icons.read_bounded_icon_file(str(real_png), max_bytes=16) is None

    svgz = tmp_path / "icon.svgz"
    svgz.write_bytes(gzip.compress(_VALID_SVG))
    assert core_icons.read_bounded_icon_file(str(svgz)) == (_VALID_SVG, "SVG")

    # FIFO must return None immediately without blocking.
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "hang.png"
        os.mkfifo(fifo)
        assert core_icons.read_bounded_icon_file(str(fifo)) is None


def test_rank_and_resolve_rpm_candidates_and_origin_scoping(tmp_path: Path) -> None:
    ranked = core_icons.rank_appstream_icons(
        (
            AppStreamIcon("local", "/usr/share/pixmaps/a.png", 64, 64, 1),
            AppStreamIcon(
                "cached", "/usr/share/swcatalog/icons/f/48x48/a.png", 48, 48, 1
            ),
            AppStreamIcon(
                "cached", "/usr/share/swcatalog/icons/f/128x128/a.png", 128, 128, 1
            ),
            AppStreamIcon(
                "cached", "/usr/share/swcatalog/icons/f/64x64/a.png", 64, 64, 1
            ),
            AppStreamIcon("cached", "/usr/share/swcatalog/icons/f/scalable/a.svg"),
            AppStreamIcon("stock", "a-stock"),
            AppStreamIcon("stock", "application-x-executable"),
        ),
        preferred_px=64,
    )
    assert [c.value for c in ranked] == [
        "a-stock",
        "/usr/share/swcatalog/icons/f/scalable/a.svg",
        "/usr/share/swcatalog/icons/f/64x64/a.png",
        "/usr/share/swcatalog/icons/f/128x128/a.png",
        "/usr/share/swcatalog/icons/f/48x48/a.png",
        "/usr/share/pixmaps/a.png",
    ]

    extracted = core_icons.extract_rpm_header_icon_names(
        (
            "/usr/share/doc/foo/icon.png",
            "/usr/share/icons/hicolor/symbolic/apps/foo-symbolic.svg",
            "/usr/share/icons/hicolor/scalable/apps/foo.svg",
            "/usr/share/pixmaps/bar.png",
            "/usr/share/pixmaps/application-x-executable.png",
        )
    )
    assert extracted == ("foo", "bar", "foo-symbolic")

    # Remote package must NOT receive icons from a different repository origin.
    root = tmp_path / "sw"
    xml_dir = root / "xml"
    xml_dir.mkdir(parents=True)
    (xml_dir / "other.xml").write_text(
        """<components version="1.0" origin="other-repo">
  <component type="desktop-application">
    <id>org.example.Foo</id>
    <pkgname>foo</pkgname>
    <icon type="stock">spoofed-icon</icon>
  </component>
</components>""",
        encoding="utf-8",
    )
    cat = AppStreamCatalog(
        catalog_dirs=(str(xml_dir),), metainfo_dirs=(), use_native_pool=False
    )
    assert (
        core_icons.resolve_rpm_icon_candidates(
            "foo", repository="fedora", is_installed=False, appstream=cat
        )
        == ()
    )
    assert core_icons.resolve_rpm_icon_candidates(
        "foo", repository="other-repo", is_installed=False, appstream=cat
    ) == (core_icons.IconCandidate("theme", "spoofed-icon"),)


def test_category_fallbacks_align_with_bundled_icon_svgs() -> None:
    for row in taxonomy.sidebar_rows():
        if row.is_header:
            continue
        svg_name, _themes = core_icons.fallback_icon_for_category(
            sub_category=str(row.tag)
        )
        assert svg_name in ICON_SVGS, f"{svg_name} missing from ICON_SVGS"
    assert core_icons.fallback_icon_for_flatpak("runtime")[0] == "category-pillar_libs"
    assert core_icons.fallback_icon_for_flatpak("app")[0] == "header-flatpak"
    assert core_icons.fallback_icon_for_appimage()[0] == "header-appimage"


# =============================================================================
# Flatpak & XDG lookup
# =============================================================================


def test_find_xdg_and_flatpak_icon_index(tmp_path: Path) -> None:
    xdg = tmp_path / "share"
    (xdg / "icons/hicolor/48x48/apps").mkdir(parents=True)
    (xdg / "icons/hicolor/scalable/apps").mkdir(parents=True)
    (xdg / "icons/hicolor/48x48/apps/demo.png").write_bytes(_make_png())
    svg_path = xdg / "icons/hicolor/scalable/apps/demo.svg"
    svg_path.write_bytes(_VALID_SVG)
    assert core_icons.find_xdg_icon_file("demo", data_dirs=(str(xdg),)) == str(svg_path)

    fp_root = tmp_path / "flatpak"
    icons_48 = fp_root / "appstream/flathub/x86_64/active/icons/48x48"
    icons_128 = fp_root / "appstream/flathub/x86_64/active/icons/128x128"
    icons_48.mkdir(parents=True)
    icons_128.mkdir(parents=True)
    (icons_48 / "org.demo.App.png").write_bytes(_make_png())
    hi_png = icons_128 / "org.demo.App.desktop.png"
    hi_png.write_bytes(_make_png())

    idx = core_icons.FlatpakIconIndex(ttl_seconds=60.0)
    assert idx.lookup_appstream_icon(
        str(fp_root), "flathub", "x86_64", "org.demo.App"
    ) == str(icons_48 / "org.demo.App.png") or idx.lookup_appstream_icon(
        str(fp_root), "flathub", "x86_64", "org.demo.App"
    ) == str(hi_png)
    # Exact 128x128 beats 48x48 when same stem.
    exact_hi = icons_128 / "org.demo.App.png"
    exact_hi.write_bytes(_make_png())
    idx.reset()
    assert idx.lookup_appstream_icon(
        str(fp_root), "flathub", "x86_64", "org.demo.App"
    ) == str(exact_hi)
    # Traversal rejected.
    assert (
        idx.lookup_appstream_icon(str(fp_root), "../evil", "x86_64", "org.demo.App")
        is None
    )

    # Runtime returns no candidates.
    assert (
        core_icons.resolve_flatpak_icon_candidates(
            "org.freedesktop.Platform", kind="runtime"
        )
        == ()
    )

    # Exported icon lookup for installed app.
    export_svg = fp_root / "exports/share/icons/hicolor/scalable/apps/org.demo.App.svg"
    export_svg.parent.mkdir(parents=True)
    export_svg.write_bytes(_VALID_SVG)
    cands = core_icons.resolve_flatpak_icon_candidates(
        "org.demo.App",
        origin="flathub",
        arch="x86_64",
        roots=(str(fp_root),),
        index=idx,
        include_exported_lookup=True,
    )
    assert core_icons.IconCandidate("file", str(export_svg)) in cands
    remote_cands = core_icons.resolve_flatpak_icon_candidates(
        "org.demo.App",
        origin="flathub",
        arch="x86_64",
        roots=(str(fp_root),),
        index=idx,
        include_exported_lookup=False,
    )
    assert core_icons.IconCandidate("file", str(export_svg)) not in remote_cands
    assert core_icons.IconCandidate("file", str(exact_hi)) in remote_cands


# =============================================================================
# AppImage ELF offset, virtual symlink resolution, extraction & cache
# =============================================================================


def test_appimage_payload_offset_and_long_icon_field(tmp_path: Path) -> None:
    blob = tmp_path / "sample.AppImage"
    data = bytearray(8192)
    data[4096:4100] = b"hsqs"
    blob.write_bytes(data)
    with blob.open("rb") as fh:
        fs_name, offset = _detect_payload_fs_and_offset(fh.fileno(), 123, len(data))
    assert (fs_name, offset) == ("SquashFS", 4096)

    long_icon = "/home/user/.local/share/icons/" + "a" * 240 + ".png"
    desktop_file = tmp_path / "demo.desktop"
    desktop_file.write_text(
        f"[Desktop Entry]\nType=Application\nName=Demo\nExec=demo\nIcon={long_icon}\n",
        encoding="utf-8",
    )
    parsed = _parse_desktop_entry_fields(desktop_file)
    assert parsed is not None
    assert parsed.icon == long_icon


def test_squashfs_lls_and_virtual_symlink_containment() -> None:
    link = core_icons.parse_unsquashfs_lls_line(
        "lrwxrwxrwx root/root 12 2026-01-01 00:00 /.DirIcon -> usr/share/icons/app.png"
    )
    assert link is not None
    assert (link.entry_type, link.path, link.link_target) == (
        "l",
        ".DirIcon",
        "usr/share/icons/app.png",
    )

    assert core_icons.resolve_squashfs_virtual_link(
        ".DirIcon", "usr/share/app.png"
    ) == ("usr/share/app.png",)
    assert (
        core_icons.resolve_squashfs_virtual_link("usr/.DirIcon", "../../etc/passwd")
        == ()
    )
    assert core_icons.resolve_squashfs_virtual_link(
        ".DirIcon", "/build/out/app.png"
    ) == (
        "build/out/app.png",
        "app.png",
    )


def test_extract_appimage_icon_caching_symlinks_and_errors(tmp_path: Path) -> None:
    appimage = tmp_path / "Demo.AppImage"
    appimage.write_bytes(b"\x00" * 4096)
    cache_dir = tmp_path / "icon-cache"
    png_bytes = _make_png()
    calls: list[tuple[str, ...]] = []

    def _runner_symlink(
        argv: Sequence[str], _max_bytes: int, _timeout: float
    ) -> tuple[int, bytes]:
        calls.append(tuple(argv))
        if "-lls" in argv:
            member = argv[-1]
            if member == ".DirIcon":
                return 0, b"lrwxrwxrwx 0/0 7 2026-01-01 00:00 /.DirIcon -> app.png\n"
            if member == "app.png":
                return (
                    0,
                    f"-rw-r--r-- 0/0 {len(png_bytes)} 2026-01-01 00:00 /app.png\n".encode(),
                )
        if "-cat" in argv and argv[-1] == "app.png":
            return 0, png_bytes
        return 1, b""

    out1 = core_icons.extract_appimage_icon(
        str(appimage),
        payload_fs="SquashFS",
        payload_offset=512,
        cache_dir=cache_dir,
        unsquashfs_path="/usr/bin/unsquashfs",
        runner=_runner_symlink,
    )
    assert out1 is not None and out1.endswith(".png")
    assert Path(out1).read_bytes() == png_bytes
    assert stat.S_IMODE(os.stat(out1).st_mode) == 0o600
    assert len(calls) == 3

    # Second call hits disk cache without invoking runner.
    out2 = core_icons.extract_appimage_icon(
        str(appimage),
        payload_fs="SquashFS",
        payload_offset=512,
        cache_dir=cache_dir,
        unsquashfs_path="/usr/bin/unsquashfs",
        runner=_runner_symlink,
    )
    assert out2 == out1
    assert len(calls) == 3

    # Transient tool timeout/error (returns None) must NOT write .none marker.
    app2 = tmp_path / "Transient.AppImage"
    app2.write_bytes(b"\x00" * 4096)
    assert (
        core_icons.extract_appimage_icon(
            str(app2),
            payload_fs="SquashFS",
            payload_offset=512,
            cache_dir=cache_dir,
            unsquashfs_path="/usr/bin/unsquashfs",
            runner=lambda *_a: None,
        )
        is None
    )
    assert not list(cache_dir.glob("*.none"))

    # Definitive miss writes .none negative cache and skips subsequent calls.
    miss_calls = 0

    def _runner_miss(argv: Sequence[str], _m: int, _t: float) -> tuple[int, bytes]:
        nonlocal miss_calls
        miss_calls += 1
        return 0, b""

    assert (
        core_icons.extract_appimage_icon(
            str(app2),
            payload_fs="SquashFS",
            payload_offset=512,
            cache_dir=cache_dir,
            unsquashfs_path="/usr/bin/unsquashfs",
            runner=_runner_miss,
        )
        is None
    )
    assert len(list(cache_dir.glob("*.none"))) == 1
    first_count = miss_calls
    assert (
        core_icons.extract_appimage_icon(
            str(app2),
            payload_fs="SquashFS",
            payload_offset=512,
            cache_dir=cache_dir,
            unsquashfs_path="/usr/bin/unsquashfs",
            runner=_runner_miss,
        )
        is None
    )
    assert miss_calls == first_count


def test_run_bounded_command_overflow_and_cancel() -> None:
    res = core_icons._run_bounded_command(
        (sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 50000)"),
        max_bytes=1024,
        timeout=5.0,
    )
    assert res is None

    cancel = threading.Event()
    cancel.set()
    assert (
        core_icons._run_bounded_command(
            (sys.executable, "-c", "print('hi')"),
            max_bytes=1024,
            timeout=5.0,
            cancel_event=cancel,
        )
        is None
    )


# =============================================================================
# Qt 6 provider & widget tests (skipped cleanly when headless lacks QtGui libs)
# =============================================================================


_QT_APP: Any = None


def _require_qt() -> Any:
    global _QT_APP
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    try:
        from PyQt6.QtWidgets import QApplication
    except ImportError as exc:
        skip_if_missing_qt_native_lib(exc)
    app: Any = QApplication.instance()
    if app is None:
        app = QApplication([])
        _QT_APP = app
    return app


def test_ui_package_icons_uses_unparented_thread_pool() -> None:
    """Prevent Qt ~QObject() from calling waitForDone() on a parented pool under GIL."""
    import ast

    source = Path("dendro/ui/package_icons.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="dendro/ui/package_icons.py")
    pool_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "QThreadPool"
    ]
    assert pool_calls
    assert all(not call.args and not call.keywords for call in pool_calls)


def test_qt_decode_and_provider_lifecycle(tmp_path: Path) -> None:
    app = _require_qt()
    from PyQt6.QtGui import QImage

    from dendro.ui.package_icons import (
        PackageIconProvider,
        decode_icon_file_to_qimage,
        provider_for_parent,
    )

    good = tmp_path / "good.png"
    good.write_bytes(_make_png(64, 64))
    img = decode_icon_file_to_qimage(str(good), 20)
    assert img is not None
    assert img.width() == 20 and img.height() == 20
    assert img.format() == QImage.Format.Format_ARGB32_Premultiplied

    bomb = tmp_path / "bomb.png"
    bomb.write_bytes(_make_oversized_png_header(9000, 9000))
    assert decode_icon_file_to_qimage(str(bomb), 20) is None

    provider = PackageIconProvider()
    assert provider._thread_pool.parent() is None
    received: list[frozenset[str]] = []
    provider.icons_ready.connect(lambda keys: received.append(keys))
    try:
        req = core_icons.PackageIconRequest(
            cache_key="rpm:demo:inst:all",
            ecosystem="rpm",
            fallback_icon="category-all",
            candidates=(core_icons.IconCandidate("file", str(good)),),
            needs_deferred_lookup=True,
        )
        # Dedup: two identical requests share one pending slot.
        provider.request_icon(req, size_px=20, dpr=1.0)
        provider.request_icon(req, size_px=20, dpr=1.0)
        assert len(provider._pending) <= 1

        # Wait up to 3s for worker + 16ms coalesce timer.
        import time

        deadline = time.monotonic() + 3.0
        while not received and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        assert any("rpm:demo:inst:all" in batch for batch in received)
        assert ("rpm:demo:inst:all", 20) in provider._resolved_icons

        # Stale worker result is dropped after theme invalidation.
        stale_gen = provider._generation
        provider.invalidate_theme_icons()
        provider._on_worker_finished(stale_gen, "rpm:stale", 20, (), img)
        assert ("rpm:stale", 20) not in provider._resolved_icons

        # provider_for_parent reuses live provider.
        parent = types.SimpleNamespace(icon_provider=provider)
        reused, owns = provider_for_parent(parent, provider)
        assert reused is provider and owns is False
    finally:
        provider.shutdown(wait=True, timeout_ms=2000)
        assert provider.is_shut_down is True


def test_qt_widget_smoke_and_remote_lazy_window() -> None:
    app = _require_qt()
    from dendro.core.flatpak_remotes import FlatpakRemoteApp
    from dendro.ui.delegates import PackageTreeItemDelegate
    from dendro.ui.flatpak_remotes_widget import FlatpakRemotesWidget
    from dendro.ui.host_dialogs import LocalRpmInstallDialog
    from dendro.ui.inspector_panel import PackageInspectorPanel
    from dendro.ui.package_icons import PackageIconProvider

    provider = PackageIconProvider()
    try:
        delegate = PackageTreeItemDelegate(icon_provider=provider)
        assert delegate.row_height == 34

        inspector = PackageInspectorPanel()
        inspector.set_icon_provider(provider)
        pkg = PackageInfo(
            name="demo-app",
            version="1.0",
            release="1",
            arch="x86_64",
            state=PackageState.INSTALLED,
        )
        inspector.set_package_info(pkg)
        assert inspector.pkg_icon_label.objectName() == "InspectorPkgIcon"
        inspector.clear()
        assert inspector.pkg_icon_label.isHidden()

        local_info = LocalRpmInspectionResult(
            file_path="/tmp/demo.rpm",
            name="demo",
            version="1.0",
            release="1",
            arch="x86_64",
            summary="Demo",
            description="Demo",
            license="MIT",
            url="",
            size_bytes=1234,
        )
        dlg = LocalRpmInstallDialog(local_info, icon_provider=provider)
        assert dlg.pkg_icon_label.objectName() == "LocalRpmPkgIcon"
        dlg.done(0)
        assert dlg._icon_provider is None

        # Remote Flatpak table with 400 rows must NOT enqueue all 400 icons on populate.
        remotes = FlatpakRemotesWidget(icon_provider=provider)
        try:
            remotes.resize(800, 400)
            apps = tuple(
                FlatpakRemoteApp(
                    name=f"App {i}",
                    description="Desc",
                    application_id=f"org.demo.App{i}",
                    version="1.0",
                    branch="stable",
                    arch="x86_64",
                    origin="flathub",
                    ref=f"app/org.demo.App{i}/x86_64/stable",
                    installed_size_bytes=0,
                    download_size_bytes=0,
                    installed_size_text="",
                    download_size_text="",
                )
                for i in range(400)
            )
            remotes._populate_apps_table(apps)
            assert len(provider._pending) == 0
            remotes._load_visible_app_icons()
            assert len(provider._pending) < 100
        finally:
            remotes.shutdown()
            remotes.close()
        inspector.set_icon_provider(None)
        inspector.close()
        app.processEvents()
    finally:
        provider.shutdown(wait=True, timeout_ms=2000)
        app.processEvents()
