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
    parse_user_update_source,
    scan_user_desktop_entries,
    validate_https_url,
)
from dendro.core.appimage_inventory import (
    AppImageEntry,
    ExternalAppImageTools,
    normalize_scan_directories,
    scan_appimage_inventory,
)
from dendro.core.appimage_updater import (
    AppImageError,
    AppImageUpdateCheckResult,
    apply_appimage_update,
    check_appimage_update,
    compare_appimage_versions,
    install_local_appimage,
    integrate_desktop_entry,
    is_prerelease_version,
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


def test_read_app_manager_installations_custom_json_and_desktop_update_url(
    tmp_path: Path,
) -> None:
    apps_dir = tmp_path / "Applications"
    apps_dir.mkdir()
    desktop_dir = tmp_path / "desktop"
    desktop_dir.mkdir()
    am_dir = tmp_path / "app-manager"
    am_dir.mkdir()

    # App 1: Managed by kem-a/AppManager with no embedded .upd_info, sandboxed desktop file,
    # and custom_update_link + prerelease_enabled in custom.json.
    am_bin = apps_dir / "AppManager-v4.0.0-beta7-x86_64.AppImage"
    am_bin.write_bytes(_build_synthetic_type2_elf())
    am_desktop = desktop_dir / "com.github.AppManager.desktop"
    am_desktop.write_text(
        "[Desktop Entry]\nName=AppManager\nExec=bwrap --ro-bind / / app-manager\n",
        encoding="utf-8",
    )

    # App 2: Standalone app with X-AppImage-UpdateURL in its .desktop file.
    standalone_bin = apps_dir / "NoteApp-1.2.0-x86_64.AppImage"
    standalone_bin.write_bytes(_build_synthetic_type2_elf())
    standalone_desktop = desktop_dir / "noteapp.desktop"
    standalone_desktop.write_text(
        f"[Desktop Entry]\nName=NoteApp\nExec={standalone_bin}\n"
        "X-AppImage-UpdateURL=https://github.com/example/noteapp\n",
        encoding="utf-8",
    )

    registry = am_dir / "installations.json"
    registry.write_text(
        json.dumps(
            {
                "installations": [
                    {
                        "id": "am-1",
                        "name": "AppManager",
                        "original_name": "AppManager",
                        "mode": "portable",
                        "installed_path": str(am_bin),
                        "desktop_file": str(am_desktop),
                        "version": "4.0.0-beta7",
                        "last_release_tag": "v4.0.0-beta7",
                        "original_update_link": "https://github.com/kem-a/AppManager",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (am_dir / "custom.json").write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "name": "appmanager",
                        "prerelease_enabled": True,
                        "custom_update_link": "https://github.com/kem-a/AppManager/releases",
                        "update_asset_pattern": "AppManager-*x86_64.AppImage*",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    inv = scan_appimage_inventory(
        [str(apps_dir)],
        desktop_dir=desktop_dir,
        app_manager_registry=registry,
    )
    by_name = {entry.name: entry for entry in inv.entries}
    am_entry = by_name["AppManager"]
    assert am_entry.manager_source == "AppManager"
    assert am_entry.version == "4.0.0-beta7"
    assert am_entry.desktop_entry_path == str(am_desktop)
    assert am_entry.prerelease_enabled is True
    assert am_entry.last_release_tag == "v4.0.0-beta7"
    assert am_entry.update_spec is not None
    assert am_entry.update_spec.transport == "github-releases"
    assert am_entry.update_spec.owner == "kem-a"
    assert am_entry.update_spec.repo == "AppManager"
    assert am_entry.update_spec.source_origin == "appmanager"

    note_entry = by_name["NoteApp"]
    assert note_entry.update_spec is not None
    assert note_entry.update_spec.transport == "github-releases"
    assert note_entry.update_spec.owner == "example"
    assert note_entry.update_spec.repo == "noteapp"
    assert note_entry.update_spec.source_origin == "desktop"


def test_prerelease_version_comparison_and_github_prerelease_updates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert compare_appimage_versions("4.0.0-beta7", "3.8.0") == 1
    assert compare_appimage_versions("3.8.0", "4.0.0-beta7") == -1
    assert compare_appimage_versions("4.0.0-beta7", "4.0.0-beta10") == -1
    assert compare_appimage_versions("4.0.0-beta7", "4.0.0-rc1") == -1
    assert compare_appimage_versions("4.0.0-rc1", "4.0.0") == -1
    assert compare_appimage_versions("v3.1.1-2@2026-01-22_123", "3.1.1-2") == 0
    assert is_prerelease_version("4.0.0-beta7") is True
    assert is_prerelease_version("3.8.0") is False

    beta7_blob = _build_synthetic_type2_elf(
        upd_info="gh-releases-zsync|kem-a|AppManager|latest|AppManager-*x86_64.AppImage.zsync",
        payload=b"hsqsBETA7",
    )
    beta8_blob = _build_synthetic_type2_elf(
        upd_info="gh-releases-zsync|kem-a|AppManager|latest|AppManager-*x86_64.AppImage.zsync",
        payload=b"hsqsBETA8",
    )
    stable_blob = _build_synthetic_type2_elf(
        upd_info="gh-releases-zsync|kem-a|AppManager|latest|AppManager-*x86_64.AppImage.zsync",
        payload=b"hsqsSTABLE380",
    )
    beta8_sha1 = hashlib.sha1(beta8_blob, usedforsecurity=False).hexdigest()
    beta8_sha256 = hashlib.sha256(beta8_blob).hexdigest()
    stable_sha1 = hashlib.sha1(stable_blob, usedforsecurity=False).hexdigest()

    app_path = tmp_path / "AppManager-v4.0.0-beta7-x86_64.AppImage"
    app_path.write_bytes(beta7_blob)
    entry = scan_appimage_inventory(
        [str(tmp_path)],
        desktop_dir=tmp_path / "no_desktop",
        app_manager_registry=tmp_path / "no_am.json",
    ).entries[0]

    zsync_stable = (
        f"zsync: 0.6.2\nFilename: AppManager-3.8.0-x86_64.AppImage\n"
        f"Blocksize: 2048\nLength: {len(stable_blob)}\nHash-Lengths: 2,4,16\n"
        f"URL: AppManager-3.8.0-x86_64.AppImage\nSHA-1: {stable_sha1}\n\n"
    ).encode()
    zsync_beta8 = (
        f"zsync: 0.6.2\nFilename: AppManager-v4.0.0-beta8-x86_64.AppImage\n"
        f"Blocksize: 2048\nLength: {len(beta8_blob)}\nHash-Lengths: 2,4,16\n"
        f"URL: AppManager-v4.0.0-beta8-x86_64.AppImage\nSHA-1: {beta8_sha1}\n\n"
    ).encode()

    latest_json = json.dumps(
        {
            "tag_name": "v3.8.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "AppManager-3.8.0-x86_64.AppImage.zsync",
                    "browser_download_url": "https://github.com/kem-a/AppManager/releases/download/v3.8.0/AppManager-3.8.0-x86_64.AppImage.zsync",
                }
            ],
        }
    ).encode()
    releases_list_json = json.dumps(
        [
            {
                "tag_name": "v4.0.0-beta8",
                "draft": False,
                "prerelease": True,
                "assets": [
                    {
                        "name": "AppManager-v4.0.0-beta8-x86_64.AppImage.zsync",
                        "browser_download_url": "https://github.com/kem-a/AppManager/releases/download/v4.0.0-beta8/AppManager-v4.0.0-beta8-x86_64.AppImage.zsync",
                    },
                    {
                        "name": "AppManager-v4.0.0-beta8-x86_64.AppImage",
                        "browser_download_url": "https://github.com/kem-a/AppManager/releases/download/v4.0.0-beta8/AppManager-v4.0.0-beta8-x86_64.AppImage",
                        "digest": f"sha256:{beta8_sha256}",
                    },
                ],
            },
            {
                "tag_name": "v3.8.0",
                "draft": False,
                "prerelease": False,
                "assets": [],
            },
        ]
    ).encode()

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.headers = {"Content-Length": str(len(data))}

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    def _fake_open_https(url: str, **_kwargs: object) -> _FakeResp:
        if url.endswith("/releases/latest"):
            return _FakeResp(latest_json)
        if "/releases?" in url:
            return _FakeResp(releases_list_json)
        if "v3.8.0" in url and url.endswith(".zsync"):
            return _FakeResp(zsync_stable)
        if "v4.0.0-beta8" in url and url.endswith(".zsync"):
            return _FakeResp(zsync_beta8)
        if url.endswith(".AppImage"):
            return _FakeResp(beta8_blob)
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("dendro.core.appimage_updater._open_https", _fake_open_https)

    # Stable-only channel must NEVER offer older v3.8.0 over installed 4.0.0-beta7
    stable_check = check_appimage_update(entry, include_prereleases=False)
    assert stable_check.status == "up_to_date"
    assert "3.8.0" in stable_check.detail

    # Pre-release channel finds v4.0.0-beta8 and verifies both SHA-1 and SHA-256
    pre_check = check_appimage_update(entry, include_prereleases=True)
    assert pre_check.status == "update_available"
    assert pre_check.available_version == "4.0.0-beta8"
    assert pre_check.expected_sha256 == beta8_sha256

    summary = apply_appimage_update(entry, pre_check)
    assert "verified" in summary
    assert app_path.read_bytes() == beta8_blob


def test_parse_user_update_source_and_direct_github_release_without_zsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gh_spec = parse_user_update_source("https://github.com/kem-a/AppManager/releases")
    assert gh_spec is not None
    assert gh_spec.supported_builtin is True
    assert gh_spec.transport == "github-releases"
    assert (gh_spec.owner, gh_spec.repo) == ("kem-a", "AppManager")

    shorthand = parse_user_update_source("xyasharx/Dendro")
    assert shorthand is not None and shorthand.supported_builtin is True
    assert shorthand.raw_info == "https://github.com/xyasharx/Dendro"

    bad_url = parse_user_update_source("http://github.com/xyasharx/Dendro")
    assert bad_url is not None and bad_url.supported_builtin is False

    old_blob = _build_synthetic_type2_elf(payload=b"hsqsOLD10")
    new_blob = _build_synthetic_type2_elf(payload=b"hsqsNEW20")
    new_sha256 = hashlib.sha256(new_blob).hexdigest()

    app_path = tmp_path / "CustomTool-1.0.0-x86_64.AppImage"
    app_path.write_bytes(old_blob)
    entry = AppImageEntry(
        name="CustomTool",
        file_path=str(app_path),
        directory=str(tmp_path),
        version="1.0.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=len(old_blob),
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path="",
        update_spec=parse_user_update_source("https://github.com/example/customtool"),
        raw_update_info="https://github.com/example/customtool",
    )

    release_json = json.dumps(
        {
            "tag_name": "v2.0.0",
            "assets": [
                {
                    "name": "CustomTool-2.0.0-aarch64.AppImage",
                    "browser_download_url": "https://github.com/example/customtool/releases/download/v2.0.0/CustomTool-2.0.0-aarch64.AppImage",
                    "digest": f"sha256:{'f' * 64}",
                },
                {
                    "name": "CustomTool-2.0.0-x86_64.AppImage",
                    "browser_download_url": "https://github.com/example/customtool/releases/download/v2.0.0/CustomTool-2.0.0-x86_64.AppImage",
                    "digest": f"sha256:{new_sha256}",
                },
            ],
        }
    ).encode()

    class _FakeResp(io.BytesIO):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.headers = {"Content-Length": str(len(data))}

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            self.close()

    def _fake_open_https(url: str, **_kwargs: object) -> _FakeResp:
        if url.endswith("/releases/latest"):
            return _FakeResp(release_json)
        if url.endswith("x86_64.AppImage"):
            return _FakeResp(new_blob)
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr("dendro.core.appimage_updater._open_https", _fake_open_https)

    result = check_appimage_update(entry)
    assert result.status == "update_available"
    assert result.available_version == "2.0.0"
    assert result.expected_sha256 == new_sha256
    assert "x86_64.AppImage" in result.download_url

    summary = apply_appimage_update(entry, result)
    assert "verified" in summary
    assert app_path.read_bytes() == new_blob


def test_install_local_appimage_rejects_name_collision_and_same_path(
    tmp_path: Path,
) -> None:
    src = tmp_path / "Incoming-1.0-x86_64.AppImage"
    src.write_bytes(_build_synthetic_type2_elf())
    dest_dir = tmp_path / "Applications"
    dest_dir.mkdir()

    installed = install_local_appimage(src, dest_dir)
    assert installed.exists()

    # Selecting the already-installed file in the same destination is rejected.
    with pytest.raises(AppImageError, match="already in"):
        install_local_appimage(installed, dest_dir)

    # A different source with the same filename must not overwrite the existing one.
    other_src = tmp_path / "other" / "Incoming-1.0-x86_64.AppImage"
    other_src.parent.mkdir()
    other_src.write_bytes(_build_synthetic_type2_elf(payload=b"hsqsDIFFERENT"))
    with pytest.raises(AppImageError, match="already exists"):
        install_local_appimage(other_src, dest_dir)

    # Original installed file remains intact.
    assert installed.read_bytes() == src.read_bytes()


def test_remove_appimage_validates_desktop_path_before_deleting_binary(
    tmp_path: Path,
) -> None:
    app = tmp_path / "Tool-1.0-x86_64.AppImage"
    app.write_bytes(_build_synthetic_type2_elf())
    outside_desktop = tmp_path / "evil.desktop"
    outside_desktop.write_text("[Desktop Entry]\nName=Evil\n", encoding="utf-8")

    entry = AppImageEntry(
        name="Tool",
        file_path=str(app),
        directory=str(tmp_path),
        version="1.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=app.stat().st_size,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path=str(outside_desktop),
        update_spec=None,
        raw_update_info="",
    )

    with pytest.raises(AppImageError, match="outside the user applications directory"):
        remove_appimage(entry, remove_desktop=True, applications_dir=tmp_path / "apps")

    # The binary must not be deleted when desktop-entry validation fails.
    assert app.exists()
    assert outside_desktop.exists()


def test_remove_appimage_removes_binary_and_safe_desktop_entry(tmp_path: Path) -> None:
    app = tmp_path / "Tool-1.0-x86_64.AppImage"
    app.write_bytes(_build_synthetic_type2_elf())
    apps_dir = tmp_path / "applications"
    apps_dir.mkdir()
    desktop = apps_dir / "tool.desktop"
    desktop.write_text("[Desktop Entry]\nName=Tool\n", encoding="utf-8")

    entry = AppImageEntry(
        name="Tool",
        file_path=str(app),
        directory=str(tmp_path),
        version="1.0",
        arch="x86_64",
        appimage_type="Type 2",
        payload_fs="SquashFS",
        size_bytes=app.stat().st_size,
        executable=True,
        signed_elf=False,
        manager_source="Standalone",
        desktop_entry_path=str(desktop),
        update_spec=None,
        raw_update_info="",
    )

    remove_appimage(entry, remove_desktop=True, applications_dir=apps_dir)
    assert not app.exists()
    assert not desktop.exists()
