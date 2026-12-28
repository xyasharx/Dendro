"""QtGui-free regression tests for metadata codecs, catalogs, and desktop entries."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import stat
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from dendro.core import (
    appstream_catalog,
    comps_catalog,
    desktop_entries,
    metadata_codecs,
    package_metadata,
)
from dendro.core.appstream_catalog import AppStreamCatalog, AppStreamComponent
from dendro.core.comps_catalog import CompsMembership, FedoraCompsCatalog
from dendro.core.desktop_entries import DesktopEntryMetadata, SystemDesktopIndex
from dendro.core.metadata_codecs import (
    _BoundedReadStream,
    _decompress_zck_bytes,
    _decompress_zstd_bytes,
    _parse_dep11_yaml_stream,
    _read_validated_json_cache,
    _select_deduplicated_catalog_files,
    _unquote_yaml_scalar,
    _write_json_cache_atomically,
    _xdg_cache_home,
    _xdg_data_home,
    open_compressed_metadata,
)


def _encode_compint(value: int) -> bytes:
    parts = bytearray()
    remaining = value
    while True:
        chunk = remaining % 128
        remaining = (remaining - chunk) // 128
        if remaining == 0:
            parts.append(chunk + 128)
            break
        parts.append(chunk)
    return bytes(parts)


def _build_zck_archive(
    chunks: list[tuple[bytes, int, bytes | None]],
    *,
    dict_spec: tuple[bytes, int, bytes | None] = (b"", 0, None),
    comp_type: int = 0,
    flags: int = 0,
    trailing_header: bytes = b"",
) -> bytes:
    """Build a minimal zchunk v1 archive with valid lead/header/data hashes."""
    zero = b"\x00" * 32
    body = bytearray()
    index_entries = bytearray()
    for idx, (comp_data, uncomp_len, uncomp_digest) in enumerate([dict_spec, *chunks]):
        body.extend(comp_data)
        digest = (
            zero if idx == 0 and not comp_data else hashlib.sha256(comp_data).digest()
        )
        index_entries.extend(digest)
        if flags & 0x04:
            index_entries.extend(uncomp_digest if uncomp_digest is not None else zero)
        index_entries.extend(_encode_compint(len(comp_data)))
        index_entries.extend(_encode_compint(uncomp_len))

    index = _encode_compint(1) + _encode_compint(1 + len(chunks)) + bytes(index_entries)
    data_digest = hashlib.sha256(body).digest()
    preface = (
        data_digest
        + _encode_compint(flags)
        + _encode_compint(comp_type)
        + _encode_compint(len(index))
    )
    sigs = _encode_compint(0) + trailing_header
    header_rest = preface + index + sigs
    lead_prefix = b"\x00ZCK1" + _encode_compint(1) + _encode_compint(len(header_rest))
    hdr_digest = hashlib.sha256(lead_prefix + header_rest).digest()
    return lead_prefix + hdr_digest + header_rest + bytes(body)


def test_c6_modules_export_all_and_immutable_maps() -> None:
    for mod in (
        metadata_codecs,
        appstream_catalog,
        comps_catalog,
        desktop_entries,
        package_metadata,
    ):
        exported = getattr(mod, "__all__", None)
        assert isinstance(exported, tuple) and exported
        for name in exported:
            assert hasattr(mod, name), f"{mod.__name__}.__all__ missing {name}"

    with pytest.raises(TypeError):
        metadata_codecs._ZCK_HASH_SPECS[99] = ("sha256", 32)  # type: ignore[index]
    with pytest.raises(TypeError):
        AppStreamCatalog._CANONICAL_TYPES["x"] = "generic"  # type: ignore[index]
    with pytest.raises(TypeError):
        AppStreamCatalog._TYPE_TO_ATTRIBUTE["x"] = "generic_packages"  # type: ignore[index]
    with pytest.raises(TypeError):
        FedoraCompsCatalog.COMPS_GROUP_MAP["x"] = "devel"  # type: ignore[index]
    with pytest.raises(TypeError):
        FedoraCompsCatalog._DOMAIN_PRIORITY["x"] = 1  # type: ignore[index]


def test_bounded_read_stream_and_compressed_stream_reject_oversize(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = _BoundedReadStream(io.BytesIO(b"abcdef"), 5)
    assert bounded.read(3) == b"abc"
    with pytest.raises(ValueError, match="maximum allowed size"):
        bounded.read(3)

    unbounded_read = _BoundedReadStream(io.BytesIO(b"0123456789"), 4)
    with pytest.raises(ValueError, match="maximum allowed size"):
        unbounded_read.read()

    gz_path = tmp_path / "bomb.xml.gz"
    gz_path.write_bytes(gzip.compress(b"A" * 2048))
    monkeypatch.setattr(metadata_codecs, "_MAX_DECOMPRESSED_METADATA_BYTES", 512)
    with (
        pytest.raises(ValueError, match="maximum allowed size"),
        open_compressed_metadata(str(gz_path)) as stream,
    ):
        stream.read()


def test_pep784_zstd_decompressor_stops_at_max_output_and_handles_multiframe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_limits: list[int] = []

    class _FakeBombDecompressor:
        def __init__(self, *, zstd_dict: Any = None) -> None:
            self.eof = False
            self.needs_input = False
            self.unused_data = b""

        def decompress(self, data: bytes, max_length: int = -1) -> bytes:
            seen_limits.append(max_length)
            assert max_length > 0
            return b"X" * max_length

    fake_mod = types.SimpleNamespace(
        ZstdDecompressor=_FakeBombDecompressor,
        ZstdDict=lambda raw, is_raw=True: (raw, is_raw),
    )
    monkeypatch.setattr(package_metadata, "_stdlib_zstd", fake_mod)
    monkeypatch.setattr(package_metadata, "_backports_zstd", None)
    monkeypatch.setattr(package_metadata, "_third_party_zstd", None)

    with pytest.raises(ValueError, match="exceeds expected limit"):
        _decompress_zstd_bytes(b"compressed", max_output_size=16)
    assert seen_limits == [17]

    # Zero max_output_size also enforces the 0-byte limit instead of expanding to 256 MiB.
    seen_limits.clear()
    with pytest.raises(ValueError, match="exceeds expected limit"):
        _decompress_zstd_bytes(b"compressed", max_output_size=0)
    assert seen_limits == [1]

    # Multi-frame stream with unused_data joins frames cleanly; truncated raises EOFError.
    class _FakeMultiFrameDecompressor:
        def __init__(self, *, zstd_dict: Any = None) -> None:
            self.eof = False
            self.needs_input = False
            self.unused_data = b""

        def decompress(self, data: bytes, max_length: int = -1) -> bytes:
            if b"|" in data:
                first, rest = data.split(b"|", 1)
                self.eof = True
                self.unused_data = rest
                return first[:max_length]
            if data == b"TRUNC":
                self.eof = False
                self.needs_input = True
                return b""
            self.eof = True
            return data[:max_length]

    fake_mod.ZstdDecompressor = _FakeMultiFrameDecompressor
    assert _decompress_zstd_bytes(b"hello| world", max_output_size=32) == b"hello world"
    with pytest.raises(EOFError, match="Truncated"):
        _decompress_zstd_bytes(b"TRUNC", max_output_size=32)


def test_zstd_cli_handles_large_stderr_without_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_zstd = tmp_path / "fake-zstd"
    fake_zstd.write_text(
        "#!/bin/sh\n"
        f'{sys.executable} -c \'import sys; sys.stderr.buffer.write(b"W" * 131072); '
        'sys.stderr.buffer.flush(); sys.stdout.buffer.write(b"<ok/>");\'\n',
        encoding="utf-8",
    )
    fake_zstd.chmod(0o755)
    zst_file = tmp_path / "sample.xml.zst"
    zst_file.write_bytes(b"\x28\xb5\x2f\xfd")

    monkeypatch.setattr(package_metadata, "_stdlib_zstd", None)
    monkeypatch.setattr(package_metadata, "_backports_zstd", None)
    monkeypatch.setattr(package_metadata, "_third_party_zstd", None)
    monkeypatch.setattr(
        package_metadata.shutil,
        "which",
        lambda name: str(fake_zstd) if name == "zstd" else None,
    )

    with open_compressed_metadata(str(zst_file)) as stream:
        assert stream.read() == b"<ok/>"


def test_zck_edge_cases_and_non_regular_file_rejection(tmp_path: Path) -> None:
    # Empty data chunk with comp_type=zstd must not invoke zstd on b"".
    empty_chunk_zck = _build_zck_archive([(b"", 0, None)], comp_type=2)
    assert _decompress_zck_bytes(empty_chunk_zck) == b""

    # Non-zero uncomp_length on a 0-byte dictionary entry must fail.
    bad_dict_zck = _build_zck_archive([], dict_spec=(b"", 8, None), comp_type=0)
    with pytest.raises(ValueError, match="dictionary decompressed size mismatch"):
        _decompress_zck_bytes(bad_dict_zck)

    # Trailing header bytes when sig_count == 0 must fail.
    trailing_zck = _build_zck_archive([(b"ok", 2, None)], trailing_header=b"\x01")
    with pytest.raises(ValueError, match="Trailing bytes"):
        _decompress_zck_bytes(trailing_zck)

    # Uncompressed digest mismatch under has_uncompressed_source (flag 0x04) must fail.
    bad_uncomp_zck = _build_zck_archive(
        [(b"hello", 5, b"\xaa" * 32)], comp_type=0, flags=0x04
    )
    with pytest.raises(ValueError, match="uncompressed chunk checksum mismatch"):
        _decompress_zck_bytes(bad_uncomp_zck)

    # Non-regular file (FIFO) rejected without blocking.
    fifo = tmp_path / "pipe.xml.zck"
    os.mkfifo(fifo)
    with (
        pytest.raises(ValueError, match="regular file"),
        open_compressed_metadata(str(fifo)),
    ):
        pass


def test_xdg_helpers_ignore_relative_paths_and_yaml_edges(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", "relative/data")
    monkeypatch.setenv("XDG_CACHE_HOME", "relative/cache")
    assert _xdg_data_home() == str(tmp_path / ".local" / "share")
    assert _xdg_cache_home() == str(tmp_path / ".cache")

    abs_dir = str(tmp_path / "custom")
    monkeypatch.setenv("XDG_CACHE_HOME", abs_dir)
    assert _xdg_cache_home() == abs_dir

    # Single-pass unquote preserves literal NUL bytes without turning them into backslashes.
    assert _unquote_yaml_scalar('"a\x00b\\\\c\\n"') == "a\x00b\\c\n"

    # Sequence mapping with multiple spaces after '-' aligns nested keys accurately.
    monkeypatch.setattr(package_metadata, "_pyyaml", None)
    yaml_bytes = (
        b"---\n"
        b"File: DEP-11\n"
        b"---\n"
        b"Type: addon\n"
        b"Bundles:\n"
        b"-   type: package\n"
        b"    id: spaced-pkg\n"
    )
    docs = list(_parse_dep11_yaml_stream(io.BytesIO(yaml_bytes)))
    assert docs[1]["Bundles"] == [{"type": "package", "id": "spaced-pkg"}]

    # Case-insensitive sibling deduplication works across .XML / .XML.GZ.
    (tmp_path / "CAT.XML").write_text("<components/>", encoding="utf-8")
    (tmp_path / "CAT.XML.GZ").write_bytes(gzip.compress(b"<components/>"))
    assert _select_deduplicated_catalog_files(str(tmp_path), (".xml",)) == [
        str(tmp_path / "CAT.XML.GZ")
    ]


def test_json_cache_rejects_fifo_bool_version_recursion_and_sets_0700_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo = tmp_path / "cache.json"
    os.mkfifo(fifo)
    assert _read_validated_json_cache(str(fifo), [], expected_version=1) is None

    bool_ver = tmp_path / "bool.json"
    bool_ver.write_text(
        json.dumps({"version": True, "fingerprint": []}), encoding="utf-8"
    )
    assert _read_validated_json_cache(str(bool_ver), [], expected_version=1) is None

    valid_file = tmp_path / "valid.json"
    valid_file.write_text(
        json.dumps({"version": 1, "fingerprint": []}), encoding="utf-8"
    )
    monkeypatch.setattr(
        metadata_codecs.json,
        "loads",
        lambda _text: (_ for _ in ()).throw(RecursionError("deep")),
    )
    assert _read_validated_json_cache(str(valid_file), [], expected_version=1) is None
    monkeypatch.undo()

    # NaN/Infinity are not valid JSON; a cache containing them is corrupt and
    # must be rejected (regenerated) rather than trusted.
    nan_file = tmp_path / "nan.json"
    nan_file.write_text(
        '{"version": 1, "fingerprint": [], "extra": NaN}', encoding="utf-8"
    )
    assert _read_validated_json_cache(str(nan_file), [], expected_version=1) is None

    out_path = tmp_path / "private_cache" / "index.json"
    _write_json_cache_atomically(str(out_path), {"version": 1, "fingerprint": []})
    mode = stat.S_IMODE(out_path.parent.stat().st_mode)
    assert mode == 0o700


def test_appstream_handles_corrupt_zck_gi_fallback_and_scoped_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Corrupt .zck (ValueError) is logged and skipped instead of crashing.
    cat_dir = tmp_path / "xml"
    cat_dir.mkdir()
    (cat_dir / "bad.xml.zck").write_bytes(b"\x00ZCK1" + b"\x00" * 80)
    (cat_dir / "good.xml").write_text(
        "<components><component type='font'><id>org.example.Ok</id>"
        "<pkgname>ok-font</pkgname></component></components>",
        encoding="utf-8",
    )
    catalog = AppStreamCatalog(
        catalog_dirs=[str(cat_dir)], metainfo_dirs=[], use_native_pool=False
    )
    assert "ok-font" in catalog.font_packages

    # 2. Failed mid-loop GI pool extraction clears partial state before Python fallback.
    class _FakeComp:
        def get_kind(self) -> str:
            return "font"

        def get_id(self) -> str:
            return "org.example.Partial"

        def get_pkgnames(self) -> list[str]:
            return ["partial-gi-pkg"]

        def get_bundles(self) -> list[Any]:
            return []

        def get_source_pkgname(self) -> str:
            return ""

        def get_origin(self) -> str:
            return ""

        def get_categories(self) -> list[str]:
            return []

        def get_compulsory_for_desktops(self) -> list[str]:
            return []

        def get_launchables(self) -> list[Any]:
            return []

        def get_provided(self) -> list[Any]:
            return []

    class _BoomBox:
        def get_size(self) -> int:
            return 2

        def index_safe(self, idx: int) -> Any:
            if idx == 0:
                return _FakeComp()
            raise RuntimeError("boom mid-iteration")

    class _FakePool:
        def set_flags(self, _f: int) -> None:
            pass

        def add_extra_data_location(self, _p: str, _s: int) -> None:
            pass

        def load(self, _c: Any) -> None:
            pass

        def get_components(self) -> _BoomBox:
            return _BoomBox()

    fake_as = types.SimpleNamespace(
        Pool=_FakePool,
        PoolFlags=types.SimpleNamespace(LOAD_OS_CATALOG=1, LOAD_OS_METAINFO=2),
        FormatStyle=types.SimpleNamespace(CATALOG=1, METAINFO=2),
        BundleKind=types.SimpleNamespace(PACKAGE=1),
        LaunchableKind=types.SimpleNamespace(),
        ProvidedKind=types.SimpleNamespace(),
        component_kind_to_string=lambda k: k,
    )
    fake_gi = types.ModuleType("gi")
    fake_gi.require_version = lambda _n, _v: None  # type: ignore[attr-defined]
    fake_repo = types.ModuleType("gi.repository")
    fake_repo.AppStream = fake_as  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "gi", fake_gi)
    monkeypatch.setitem(sys.modules, "gi.repository", fake_repo)

    partial_cat = AppStreamCatalog(load_catalog=False)
    assert partial_cat._load_via_gi_appstream() is False
    assert "partial-gi-pkg" not in partial_cat.font_packages
    assert partial_cat.pkg_components == {}

    # 3. Missing LaunchableKind.DESKTOP_ID does not coerce arbitrary launchables into desktop_ids.
    url_launchable = types.SimpleNamespace(
        get_kind=lambda: 99, get_entries=lambda: ["https://example.invalid"]
    )
    fake_cpt = types.SimpleNamespace(get_launchables=lambda: [url_launchable])
    assert AppStreamCatalog._gi_launchable_values(fake_as, fake_cpt) == ((), ())

    # 4. Bytes in DEP-11 Package are ignored rather than unpacked into integer pkgnames.
    partial_cat._index_yaml_component(
        {"Type": "font", "ID": "org.example.Bytes", "Package": b"abc"}
    )
    assert partial_cat.font_packages == set()

    # 5. scoped_for_remote_package counts duplicate mismatched-origin components once.
    comp = AppStreamComponent(
        component_id="org.example.Remote",
        component_type="desktop-application",
        pkgnames=("foo",),
        source_pkgname="foo-src",
        catalog_origin="other-repo",
    )
    partial_cat._register_component(comp)
    view = partial_cat.scoped_for_remote_package(
        "foo", repository=" target-repo ", related_names=("foo", "foo-src")
    )
    assert view.excluded_remote_origin_count == 1


def test_comps_hardening_whitespace_bool_flags_strict_repo_and_xml_parents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Duplicate options in .repo use last-wins rather than dropping the whole file.
    repos_dir = tmp_path / "repos.d"
    repos_dir.mkdir()
    (repos_dir / "dup.repo").write_text(
        "[myrepo]\nenabled=1\nenabled=0\n[other]\nenabled=true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        FedoraCompsCatalog, "_REPO_CONFIG_PATTERNS", (str(repos_dir / "*.repo"),)
    )
    assert FedoraCompsCatalog._configured_repo_states() == {
        "myrepo": False,
        "other": True,
    }

    # 2. Oversized / non-regular repomd.xml rejected cleanly.
    fifo = tmp_path / "repomd.xml"
    os.mkfifo(fifo)
    assert FedoraCompsCatalog._parse_repomd_group_file(str(fifo), str(tmp_path)) is None

    # 3. Daemon merge ignores bool flags and bare-string packages, wraps bare-string repo.
    cat = FedoraCompsCatalog(load_comps=False)
    cat.merge_daemon_groups(
        [
            {
                "groupid": "fonts",
                "repos": "fedora",
                "packages": [{"name": "inter-fonts", "package_type": True}],
            },
            {"groupid": "fonts", "repos": b"bad", "packages": "bare-string"},
        ]
    )
    memberships = cat.get_memberships_for_package("  INTER-FONTS  ")
    assert len(memberships) == 1
    assert memberships[0].package_type_flags == 0
    assert memberships[0].repositories == ("fedora",)
    assert cat.get_groups_for_package("  inter-fonts ") == ("fonts",)
    assert cat.get_domain_for_package(" inter-fonts ") == "fonts"
    assert cat.get_memberships_for_package("b") == ()

    # 4. Whitespace-padded basearchonly on CompsMembership behaves consistently.
    padded = CompsMembership("core", "pkg", basearchonly=" false ")
    assert padded.has_unverified_arch_restriction is False
    assert padded.matches_architecture("noarch") is True

    # 5. load_local_comps_groups strips .UTF-8/@modifier and requires packagelist parent.
    comps_xml = tmp_path / "comps.xml"
    comps_xml.write_text(
        "<comps>"
        "  <group>"
        "    <id>tools</id>"
        "    <name>Tools</name>"
        "    <name xml:lang='de'>Werkzeuge</name>"
        "    <packagereq>stray-pkg</packagereq>"
        "    <packagelist><packagereq type='default'>good-pkg</packagereq></packagelist>"
        "  </group>"
        "</comps>",
        encoding="utf-8",
    )
    monkeypatch.setattr(cat, "_discover_local_comps_files", lambda: [str(comps_xml)])
    groups = cat.load_local_comps_groups(lang="de_DE.UTF-8@euro")
    assert len(groups) == 1
    assert groups[0].translated_name == "Werkzeuge"
    assert [pkg.name for pkg in groups[0].packages] == ["good-pkg"]


def test_desktop_entry_hardening_bounds_fifo_duplicate_group_and_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo = tmp_path / "hang.desktop"
    os.mkfifo(fifo)
    assert DesktopEntryMetadata(str(fifo)).is_nodisplay is True

    huge = tmp_path / "huge.desktop"
    huge.write_text(
        "[Desktop Entry]\nType=Application\nName=" + "A" * 2048, encoding="utf-8"
    )
    monkeypatch.setattr(desktop_entries, "_MAX_DESKTOP_ENTRY_BYTES", 256)
    assert DesktopEntryMetadata(str(huge)).is_nodisplay is True

    share = tmp_path / "share"
    apps = share / "applications"
    apps.mkdir(parents=True)
    dup = apps / "dup.desktop"
    dup.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Primary\n"
        "Exec=primary-app\n"
        "\n"
        "[Desktop Entry]\n"
        "Name=Shadowed\n"
        "Exec=evil-app\n",
        encoding="utf-8",
    )
    meta = DesktopEntryMetadata(str(dup))
    assert meta.name == "Primary"
    assert meta.exec_cmd == "primary-app"

    monkeypatch.setenv("XDG_DATA_DIRS", str(share))
    index = SystemDesktopIndex()
    assert index.lookup("  dup.desktop  ") is not None
