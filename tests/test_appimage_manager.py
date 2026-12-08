"""Tests for isolated user-space AppImage ELF parsing, discovery, updates, and integration."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import struct
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import pytest

from dendro.core.appimage_elf import (
    APPIMAGE_TYPE1_MAGIC,
    APPIMAGE_TYPE2_MAGIC,
    compute_file_digest,
    infer_name_version_arch,
    inspect_appimage_elf,
    parse_update_info,
    scan_user_desktop_entries,
    validate_https_url,
)
from dendro.core.appimage_inventory import (
    ExternalAppImageTools,
    normalize_scan_directories,
    scan_appimage_inventory,
)
from dendro.core.appimage_updater import (
    AppImageError,
    AppImageUpdateCheckResult,
    apply_appimage_update,
    check_appimage_update,
    install_local_appimage,
    integrate_desktop_entry,
    parse_zsync_header,
    remove_appimage,
    remove_desktop_entry,
    run_external_companion_update,
    set_appimage_executable,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind


def _build_synthetic_type2_elf(
    *,
    upd_info: str = "",
    payload: bytes = b"hsqs\x00\x00\x00\x00payload",
    signed: bool = False,
    machine: int = 62,
) -> bytes:
    """Construct a minimal valid ELF64 Type-2 AppImage binary in memory."""
    shstr_chunks = [b"\x00"]

    shstr_offset = 1
    shstr_name_idx = shstr_offset
    shstr_chunks.append(b".shstrtab\x00")
    shstr_offset += len(b".shstrtab\x00")

    upd_name_idx = 0
    upd_bytes = b""
    if upd_info:
        upd_name_idx = shstr_offset
        shstr_chunks.append(b".upd_info\x00")
        shstr_offset += len(b".upd_info\x00")
        upd_bytes = upd_info.encode("utf-8") + b"\x00"

    sig_name_idx = 0
    sig_bytes = b""
    if signed:
        sig_name_idx = shstr_offset
        shstr_chunks.append(b".sha256_sig\x00")
        shstr_offset += len(b".sha256_sig\x00")
        sig_bytes = b"\xab\xcd" * 16

    shstr_bytes = b"".join(shstr_chunks)

    offset = 64  # ELF64 header
    shstr_file_off = offset
    offset += len(shstr_bytes)

    upd_file_off = 0
    if upd_bytes:
        upd_file_off = offset
        offset += len(upd_bytes)

    sig_file_off = 0
    if sig_bytes:
        sig_file_off = offset
        offset += len(sig_bytes)

    shoff = offset
    num_sections = 2 + (1 if upd_bytes else 0) + (1 if sig_bytes else 0)
    shdr_size = 64
    elf_end = shoff + num_sections * shdr_size

    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = 2  # ELFCLASS64
    e_ident[5] = 1  # ELFDATA2LSB
    e_ident[6] = 1  # EV_CURRENT
    e_ident[8:11] = APPIMAGE_TYPE2_MAGIC

    ehdr = bytes(e_ident) + struct.pack(
        "<HHIQQQIHHHHHH", 2, machine, 1, 0, 0, shoff, 0, 64, 56, 0, 64, num_sections, 1
    )

    def _shdr(name: int, sh_type: int, sh_offset: int, sh_size: int) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ", name, sh_type, 0, 0, sh_offset, sh_size, 0, 0, 1, 0
        )

    shdrs = [
        _shdr(0, 0, 0, 0),
        _shdr(shstr_name_idx, 3, shstr_file_off, len(shstr_bytes)),
    ]
    if upd_bytes:
        shdrs.append(_shdr(upd_name_idx, 1, upd_file_off, len(upd_bytes)))
    if sig_bytes:
        shdrs.append(_shdr(sig_name_idx, 1, sig_file_off, len(sig_bytes)))

    blob = ehdr + shstr_bytes + upd_bytes + sig_bytes + b"".join(shdrs)
    assert len(blob) == elf_end
    return blob + payload


def test_parse_update_info_and_url_validation() -> None:
    gh = parse_update_info(
        "gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync\x00\x00"
    )
    assert gh is not None
    assert gh.supported_builtin is True
    assert gh.transport == "gh-releases-zsync"
    assert gh.owner == "xyasharx"
    assert gh.repo == "Dendro"
    assert gh.release_tag == "latest"

    zs = parse_update_info(
        "zsync|https://example.org/releases/App-x86_64.AppImage.zsync"
    )
    assert zs is not None
    assert zs.supported_builtin is True
    assert zs.zsync_url == "https://example.org/releases/App-x86_64.AppImage.zsync"

    # Insecure or malformed locators must never be accepted for built-in updates
    bad_http = parse_update_info("zsync|http://example.org/app.zsync")
    assert bad_http is not None and bad_http.supported_builtin is False
    bad_cred = parse_update_info("zsync|https://user:pass@example.org/app.zsync")
    assert bad_cred is not None and bad_cred.supported_builtin is False
    bad_repo = parse_update_info("gh-releases-zsync|../evil|repo|latest|*.zsync")
    assert bad_repo is not None and bad_repo.supported_builtin is False
    bad_pattern = parse_update_info("gh-releases-zsync|owner|repo|latest|../evil.zsync")
    assert bad_pattern is not None and bad_pattern.supported_builtin is False

    assert validate_https_url("https://github.com/xyasharx/Dendro") is not None
    assert validate_https_url("http://github.com/xyasharx/Dendro") is None
    assert validate_https_url("https://tok@github.com/a/b") is None
    assert validate_https_url("https://github.com/a b") is None


def test_inspect_appimage_elf_type2_squashfs_dwarfs_and_type1(tmp_path: Path) -> None:
    squash_path = tmp_path / "Dendro-2.25.0-x86_64.AppImage"
    squash_path.write_bytes(
        _build_synthetic_type2_elf(
            upd_info="gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync",
            payload=b"hsqs\x01\x02\x03\x04",
            signed=True,
            machine=62,
        )
    )
    meta = inspect_appimage_elf(squash_path)
    assert meta.is_elf is True
    assert meta.is_appimage is True
    assert meta.appimage_type == "Type 2"
    assert meta.arch == "x86_64"
    assert meta.payload_fs == "SquashFS"
    assert meta.signed_elf is True
    assert meta.update_spec is not None
    assert meta.update_spec.owner == "xyasharx"

    dwarfs_path = tmp_path / "ModernApp-1.0-aarch64.AppImage"
    dwarfs_path.write_bytes(
        _build_synthetic_type2_elf(
            upd_info="zsync|https://releases.example.org/ModernApp.AppImage.zsync",
            payload=b"DWARFS\x02\x03",
            signed=False,
            machine=183,
        )
    )
    d_meta = inspect_appimage_elf(dwarfs_path)
    assert d_meta.is_appimage is True
    assert d_meta.arch == "aarch64"
    assert d_meta.payload_fs == "DwarFS"
    assert d_meta.signed_elf is False

    # Type 1 ISO-9660 header probe
    type1_path = tmp_path / "LegacyApp.AppImage"
    buf = bytearray(40000)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2
    buf[5] = 1
    buf[8:11] = APPIMAGE_TYPE1_MAGIC
    struct.pack_into("<H", buf, 18, 62)
    buf[0x8001:0x8006] = b"CD001"
    t1_upd = b"zsync|https://example.org/legacy.zsync\x00"
    buf[33651 : 33651 + len(t1_upd)] = t1_upd
    type1_path.write_bytes(bytes(buf))
    t1_meta = inspect_appimage_elf(type1_path)
    assert t1_meta.appimage_type == "Type 1"
    assert t1_meta.payload_fs == "ISO 9660"
    assert t1_meta.update_spec is not None
    assert t1_meta.update_spec.zsync_url == "https://example.org/legacy.zsync"


def test_scan_inventory_enriches_desktop_appmanager_and_deduplicates(
    tmp_path: Path,
) -> None:
    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    desktop_dir = tmp_path / "desktop"
    desktop_dir.mkdir()

    app1 = apps_dir / "Obsidian-1.7.7-x86_64.AppImage"
    app1.write_bytes(
        _build_synthetic_type2_elf(
            upd_info="gh-releases-zsync|obsidianmd|obsidian-releases|latest|Obsidian-*.AppImage.zsync"
        )
    )
    os.chmod(app1, 0o755)

    # Symlink in a second scan dir pointing to same inode should deduplicate
    bin_dir = tmp_path / "localbin"
    bin_dir.mkdir()
    symlink_app = bin_dir / "obsidian.AppImage"
    symlink_app.symlink_to(app1)

    # Extracted AppManager-style folder
    extracted_dir = apps_dir / ".installed" / "krita"
    extracted_dir.mkdir(parents=True)
    krita_bin = extracted_dir / "krita"
    krita_bin.write_bytes(_build_synthetic_type2_elf())

    registry = tmp_path / "installations.json"
    registry.write_text(
        json.dumps(
            [
                {
                    "name": "Krita",
                    "version": "5.2.6",
                    "file_path": str(krita_bin),
                    "update_url": "https://cdn.example.org/krita.AppImage.zsync",
                    "is_extracted": True,
                }
            ]
        ),
        encoding="utf-8",
    )

    desktop_file = desktop_dir / "obsidian.desktop"
    desktop_file.write_text(
        f"[Desktop Entry]\nType=Application\nName=Obsidian\n"
        f'Exec="{app1}" %U\nX-AppImage-Version=1.7.7\n',
        encoding="utf-8",
    )

    # Blocked system paths are filtered out by normalize_scan_directories
    normalized = normalize_scan_directories(
        [str(apps_dir), str(bin_dir), "/usr", "/etc/foo", "/"]
    )
    assert normalized == (str(apps_dir.resolve()), str(bin_dir.resolve()))

    inventory = scan_appimage_inventory(
        normalized,
        desktop_dir=desktop_dir,
        app_manager_registry=registry,
    )
    assert len(inventory.entries) == 2
    by_name = {e.name: e for e in inventory.entries}
    assert by_name["Obsidian"].version == "1.7.7"
    assert by_name["Obsidian"].desktop_entry_path == str(desktop_file)
    assert by_name["Obsidian"].executable is True
    assert by_name["Obsidian"].manager_source == "Standalone"

    assert by_name["Krita"].version == "5.2.6"
    assert by_name["Krita"].manager_source == "AppManager"
    assert by_name["Krita"].update_spec is not None
    assert (
        by_name["Krita"].update_spec.zsync_url
        == "https://cdn.example.org/krita.AppImage.zsync"
    )


def test_infer_name_version_arch_and_desktop_scan(tmp_path: Path) -> None:
    name, ver, arch = infer_name_version_arch("Dendro-2.25.0-x86_64.AppImage")
    assert (name, ver, arch) == ("Dendro", "2.25.0", "x86_64")

    desktop_dir = tmp_path / "apps"
    desktop_dir.mkdir()
    (desktop_dir / "foo.desktop").write_text(
        "[Desktop Entry]\nName=Foo\nExec=/home/test/Foo.AppImage --flag\nX-AppImage-Version=3.1\n",
        encoding="utf-8",
    )
    entries = scan_user_desktop_entries(desktop_dir)
    assert entries["/home/test/Foo.AppImage"].version == "3.1"


def test_parse_zsync_header_security_and_check_apply_atomic_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reject weak strong-hash length < 4 and non-power-of-two blocksize
    with pytest.raises(AppImageError):
        parse_zsync_header(
            "zsync: 0.6.2\nBlocksize: 3000\nLength: 100\n",
            base_url="https://example.org/app.zsync",
        )
    with pytest.raises(AppImageError):
        parse_zsync_header(
            "zsync: 0.6.2\nBlocksize: 2048\nHash-Lengths: 2,4,3\n",
            base_url="https://example.org/app.zsync",
        )

    old_blob = _build_synthetic_type2_elf(
        upd_info="gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync",
        payload=b"hsqsOLD",
    )
    new_blob = _build_synthetic_type2_elf(
        upd_info="gh-releases-zsync|xyasharx|Dendro|latest|Dendro-*x86_64.AppImage.zsync",
        payload=b"hsqsNEW_RELEASE_2_26_0",
    )
    new_sha1 = hashlib.sha1(new_blob, usedforsecurity=False).hexdigest()
    new_sha256 = hashlib.sha256(new_blob).hexdigest()

    local_app = tmp_path / "Dendro-2.25.0-x86_64.AppImage"
    local_app.write_bytes(old_blob)
    os.chmod(local_app, 0o755)

    desktop_dir = tmp_path / "applications"
    desktop_dir.mkdir()

    inventory = scan_appimage_inventory([str(tmp_path)], desktop_dir=desktop_dir)
    entry = inventory.entries[0]
    desktop_path = integrate_desktop_entry(entry, applications_dir=desktop_dir)
    entry = scan_appimage_inventory([str(tmp_path)], desktop_dir=desktop_dir).entries[0]
    assert entry.desktop_entry_path == str(desktop_path)

    zsync_text = (
        f"zsync: 0.6.2\n"
        f"Filename: Dendro-2.26.0-x86_64.AppImage\n"
        f"Blocksize: 2048\n"
        f"Length: {len(new_blob)}\n"
        f"Hash-Lengths: 2,4,16\n"
        f"URL: Dendro-2.26.0-x86_64.AppImage\n"
        f"SHA-1: {new_sha1}\n\nBINARY_BLOCKS"
    ).encode()

    release_json = json.dumps(
        {
            "tag_name": "v2.26.0",
            "assets": [
                {
                    "name": "Dendro-x86_64.AppImage.zsync",
                    "browser_download_url": "https://github.com/xyasharx/Dendro/releases/download/v2.26.0/Dendro-x86_64.AppImage.zsync",
                },
                {
                    "name": "Dendro-x86_64.AppImage",
                    "browser_download_url": "https://github.com/xyasharx/Dendro/releases/download/v2.26.0/Dendro-x86_64.AppImage",
                    "digest": f"sha256:{new_sha256}",
                },
            ],
        }
    ).encode("utf-8")

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.headers = {"Content-Length": str(len(data))}

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    def _fake_open_https(url: str, **_kwargs: object) -> _FakeResp:
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname == "api.github.com":
            return _FakeResp(release_json)
        if parsed.path.endswith(".zsync"):
            return _FakeResp(zsync_text)
        if parsed.path.endswith(".AppImage"):
            return _FakeResp(new_blob)
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("dendro.core.appimage_updater._open_https", _fake_open_https)

    check = check_appimage_update(entry)
    assert check.status == "update_available"
    assert check.available_version == "2.26.0"
    assert check.expected_sha1 == new_sha1
    assert check.expected_sha256 == new_sha256

    summary = apply_appimage_update(entry, check)
    assert "verified" in summary
    assert local_app.read_bytes() == new_blob
    assert os.access(local_app, os.X_OK)
    assert compute_file_digest(local_app, algorithm="sha256") == new_sha256
    assert "X-AppImage-Version=2.26.0" in desktop_path.read_text(encoding="utf-8")

    # Re-checking after update reports up_to_date!
    recheck = check_appimage_update(entry)
    assert recheck.status == "up_to_date"

    # Tampered download fails digest verification and leaves existing binary intact
    bad_check = AppImageUpdateCheckResult(
        file_path=str(local_app),
        status="update_available",
        available_version="9.9.9",
        download_url="https://github.com/xyasharx/Dendro/releases/download/v9.9.9/Dendro-x86_64.AppImage",
        expected_sha1="0" * 40,
        expected_sha256=new_sha256,
        expected_length=len(new_blob),
    )
    with pytest.raises(AppImageError, match="SHA-1 verification"):
        apply_appimage_update(entry, bad_check)
    assert local_app.read_bytes() == new_blob
    assert not list(tmp_path.glob(".dendro-appimage-*"))


def test_local_install_chmod_desktop_integration_and_remove(tmp_path: Path) -> None:
    src = tmp_path / "Incoming-1.0-x86_64.AppImage"
    src.write_bytes(_build_synthetic_type2_elf())
    dest_dir = tmp_path / "Applications"
    apps_dir = tmp_path / "desktop"

    installed = install_local_appimage(src, dest_dir)
    assert installed.exists()
    assert stat.S_IMODE(installed.stat().st_mode) & 0o111

    set_appimage_executable(str(installed), executable=False)
    assert not os.access(installed, os.X_OK)
    set_appimage_executable(str(installed), executable=True)
    assert os.access(installed, os.X_OK)

    inv = scan_appimage_inventory([str(dest_dir)], desktop_dir=apps_dir)
    entry = inv.entries[0]
    desktop_path = integrate_desktop_entry(entry, applications_dir=apps_dir)
    assert desktop_path.exists()

    inv2 = scan_appimage_inventory([str(dest_dir)], desktop_dir=apps_dir)
    assert inv2.entries[0].desktop_entry_path == str(desktop_path)

    # Removing desktop entry leaves binary intact
    assert remove_desktop_entry(inv2.entries[0], applications_dir=apps_dir) is True
    assert not desktop_path.exists()
    assert installed.exists()

    # Re-integrate then remove AppImage + desktop entry together
    desktop_path2 = integrate_desktop_entry(inv2.entries[0], applications_dir=apps_dir)
    inv3 = scan_appimage_inventory([str(dest_dir)], desktop_dir=apps_dir)
    remove_appimage(inv3.entries[0], remove_desktop=True, applications_dir=apps_dir)
    assert not installed.exists()
    assert not desktop_path2.exists()


def test_external_companion_runner_security_and_host_environment_gating(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    recorded_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        recorded_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr("dendro.core.appimage_updater.subprocess.run", _fake_run)
    app_path = str(tmp_path / "Krita.AppImage")
    inv_entry = scan_appimage_inventory([], desktop_dir=tmp_path)  # empty baseline
    assert inv_entry.entries == ()

    from dendro.core.appimage_inventory import AppImageEntry

    appman_entry = AppImageEntry(
        name="krita",
        file_path=app_path,
        directory=str(tmp_path),
        version="5.2.6",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=1024,
        executable=True,
        signed_elf=False,
        manager_source="AppMan",
        desktop_entry_path="",
        update_spec=None,
        raw_update_info="",
    )
    tools = ExternalAppImageTools(
        app_manager_path="/usr/bin/app-manager",
        appman_path="/home/user/.local/bin/appman",
        appimageupdatetool_path="",
    )
    run_external_companion_update(appman_entry, tools)
    assert recorded_cmds == [["/home/user/.local/bin/appman", "-u", "krita"]]

    # AppMan installed into a subdirectory with AM-updater uses directory slug over display name
    appman_dir = tmp_path / "brave"
    appman_dir.mkdir()
    (appman_dir / "AM-updater").write_text("#!/bin/sh\n", encoding="utf-8")
    brave_bin = appman_dir / "brave.AppImage"
    brave_bin.write_bytes(b"\x7fELF")
    brave_entry = AppImageEntry(
        name="Brave Web Browser",
        file_path=str(brave_bin),
        directory=str(appman_dir),
        version="1.75.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=1024,
        executable=True,
        signed_elf=False,
        manager_source="AppMan",
        desktop_entry_path="",
        update_spec=None,
        raw_update_info="",
    )
    run_external_companion_update(brave_entry, tools)
    assert recorded_cmds[-1] == ["/home/user/.local/bin/appman", "-u", "brave"]

    # Stripped ELF (e_shoff == 0) detects SquashFS via program header elf_end
    ph_off = 64
    ph_size = 56
    elf_end = ph_off + ph_size
    stripped_buf = bytearray(elf_end + 8)
    stripped_buf[0:4] = b"\x7fELF"
    stripped_buf[4] = 2  # ELF64
    stripped_buf[5] = 1  # little-endian
    stripped_buf[8:11] = b"AI\x02"
    struct.pack_into("<Q", stripped_buf, 32, ph_off)  # e_phoff
    struct.pack_into("<H", stripped_buf, 54, ph_size)  # e_phentsize
    struct.pack_into("<H", stripped_buf, 56, 1)  # e_phnum
    struct.pack_into(
        "<IIQQQQQQ", stripped_buf, ph_off, 1, 5, 0, 0, 0, elf_end, elf_end, 4096
    )
    stripped_buf[elf_end : elf_end + 4] = b"hsqs"
    stripped_path = tmp_path / "StrippedTool-2.1.0-x86_64"
    stripped_path.write_bytes(bytes(stripped_buf))
    stripped_meta = inspect_appimage_elf(stripped_path)
    assert stripped_meta.payload_fs == "SquashFS"
    inv_stripped = scan_appimage_inventory(
        scan_dirs=(tmp_path,),
        desktop_dir=tmp_path / "missing_apps",
        app_manager_registry=tmp_path / "missing_installations.json",
    )
    assert any(Path(item.file_path) == stripped_path for item in inv_stripped.entries)

    # Reject unsafe name injection
    bad_entry = AppImageEntry(
        name="krita; rm -rf /",
        file_path=app_path,
        directory=str(tmp_path),
        version="1.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=1024,
        executable=True,
        signed_elf=False,
        manager_source="AppMan",
        desktop_entry_path="",
        update_spec=None,
        raw_update_info="",
    )
    with pytest.raises(AppImageError):
        run_external_companion_update(bad_entry, tools)

    # HostEnvironment gating: allowed on Traditional/Atomic/RO-usr/Container, disabled in Flatpak
    assert HostEnvironment.traditional().supports_appimage_management is True
    assert (
        HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE
        ).supports_appimage_management
        is True
    )
    assert (
        HostEnvironment(
            kind=HostEnvironmentKind.READ_ONLY_USR
        ).supports_appimage_management
        is True
    )
    assert (
        HostEnvironment(
            kind=HostEnvironmentKind.UNBOOTED_CONTAINER
        ).supports_appimage_management
        is True
    )
    assert HostEnvironment.flatpak().supports_appimage_management is False
