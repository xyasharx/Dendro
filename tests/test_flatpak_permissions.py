"""Regression coverage for 2.5 Flatpak permissions, per-user overrides, and portal grants."""

from __future__ import annotations

import subprocess

import pytest

from dendro.core import flatpak_permissions as fp
from dendro.core.flatpak_common import FLATPAK_BINARY, FlatpakUninstallError
from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventoryError
from dendro.ui.flatpak_permissions_widget import FlatpakPermissionsWidget

EFFECTIVE_INI = """\
[Context]
shared=network;ipc;
sockets=wayland;pulseaudio;
devices=dri;
features=bluetooth;if:wayland:true;
filesystems=home;xdg-download:ro;/mnt/media;
persistent=.mozilla;
unset-environment=OLD_VAR;

[Session Bus Policy]
org.freedesktop.Notifications=talk
org.gnome.Shell=none

[System Bus Policy]
org.freedesktop.NetworkManager=talk

[Environment]
GTK_THEME=Adwaita
MOZ_ENABLE_WAYLAND=1
"""

OVERRIDES_INI = """\
[Context]
shared=!ipc;
sockets=!x11;
filesystems=/mnt/media;
unset-environment=OLD_VAR;

[Session Bus Policy]
org.gnome.Shell=none

[Environment]
MOZ_ENABLE_WAYLAND=1
"""

PORTAL_SHOW = """\
Table            Object                 App                    Permissions Data
documents        a1b2c3d4               org.mozilla.firefox    read,write  0x00
notifications    notifications          org.mozilla.firefox    yes         -
"""


def _proc(rc: int = 0, stdout: bytes = b"", stderr: bytes = b""):
    return subprocess.CompletedProcess(
        args=[FLATPAK_BINARY], returncode=rc, stdout=stdout, stderr=stderr
    )


def test_parsers_and_combine_permissions_preserve_case_and_overrides() -> None:
    portal = fp.parse_flatpak_permission_show(PORTAL_SHOW)
    assert len(portal) == 2
    assert portal[0].table == "documents"
    assert portal[0].permissions == ("read", "write")
    assert portal[1].data == ""

    combined = fp.combine_permissions(
        "org.mozilla.firefox", EFFECTIVE_INI, OVERRIDES_INI, portal
    )
    assert "network" in combined.shared
    assert "wayland" in combined.sockets
    assert "dri" in combined.devices
    assert "bluetooth" in combined.features
    # Conditional 'if:wayland:true' skipped from boolean buckets
    assert all(not tok.startswith("if:") for tok in combined.features)
    assert ("GTK_THEME", "Adwaita") in combined.environment
    assert combined.persistent == (".mozilla",)
    assert combined.unset_environment == ("OLD_VAR",)
    assert "ipc" in combined.overridden_shared
    assert "x11" in combined.overridden_sockets
    assert "/mnt/media" in combined.overridden_filesystems
    assert combined.has_user_overrides is True
    assert len(combined.session_bus) == 2
    assert any(
        r.name == "org.gnome.Shell" and r.overridden for r in combined.session_bus
    )


def test_validators_block_flag_and_ini_injection() -> None:
    with pytest.raises(ValueError):
        fp.validate_app_id("--evil")
    with pytest.raises(ValueError):
        fp.validate_env_key("BAD-KEY")
    with pytest.raises(ValueError):
        fp.validate_env_value("line1\nline2")
    with pytest.raises(ValueError):
        fp.validate_dbus_name("-org.bad.Flag")
    with pytest.raises(ValueError):
        fp.validate_filesystem_token("/tmp;shared=network")
    with pytest.raises(ValueError):
        fp.validate_filesystem_token("!home")
    with pytest.raises(ValueError):
        fp.validate_persist_token("/etc/passwd")
    with pytest.raises(ValueError):
        fp.validate_persist_token("../escape")


def test_build_override_commands_generate_exact_flatpak_argv() -> None:
    assert fp.build_override_toggle_command(
        "org.mozilla.firefox", "shared", "network", enabled=False
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--unshare=network",
        "org.mozilla.firefox",
    ]

    assert fp.build_override_toggle_command(
        "org.mozilla.firefox", "sockets", "wayland", enabled=True
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--socket=wayland",
        "org.mozilla.firefox",
    ]

    # Revoking strips :ro/:create suffix cleanly for --nofilesystem
    assert fp.build_override_toggle_command(
        "org.mozilla.firefox", "filesystems", "xdg-download:ro", enabled=False
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--nofilesystem=xdg-download",
        "org.mozilla.firefox",
    ]

    assert fp.build_override_env_command("org.mozilla.firefox", "FOO", "bar") == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--env=FOO=bar",
        "org.mozilla.firefox",
    ]
    assert fp.build_override_env_command("org.mozilla.firefox", "FOO", None) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--unset-env=FOO",
        "org.mozilla.firefox",
    ]
    assert fp.build_override_bus_command(
        "org.mozilla.firefox", "system", "org.freedesktop.UPower", "none"
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--system-no-talk-name=org.freedesktop.UPower",
        "org.mozilla.firefox",
    ]
    assert fp.build_reset_overrides_command("org.mozilla.firefox") == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--reset",
        "org.mozilla.firefox",
    ]
    assert fp.build_portal_reset_command("org.mozilla.firefox") == [
        FLATPAK_BINARY,
        "permission-reset",
        "org.mozilla.firefox",
    ]
    assert fp.build_portal_remove_command(
        "documents", "a1b2c3d4", "org.mozilla.firefox"
    ) == [
        FLATPAK_BINARY,
        "permission-remove",
        "documents",
        "a1b2c3d4",
        "org.mozilla.firefox",
    ]


def test_load_and_run_permissions_refuse_inside_sandbox() -> None:
    def _fail_runner(*_args, **_kwargs):
        raise AssertionError("subprocess must never run in Flatpak sandbox")

    with pytest.raises(FlatpakInventoryError, match="unavailable in Flatpak"):
        fp.load_flatpak_app_permissions(
            "org.mozilla.firefox",
            runner=_fail_runner,
            in_sandbox=lambda: True,
            binary_present=lambda: True,
        )
    with pytest.raises(FlatpakUninstallError, match="unavailable in Flatpak"):
        fp.run_flatpak_permission_command(
            [FLATPAK_BINARY, "--user", "override", "--reset", "org.mozilla.firefox"],
            action_noun="resetting overrides for",
            target_name="org.mozilla.firefox",
            success_message="ok",
            runner=_fail_runner,
            in_sandbox=lambda: True,
            binary_present=lambda: True,
        )


def test_load_flatpak_app_permissions_assembles_from_cli_outputs() -> None:
    def _runner(cmd, **_kwargs):
        if "info" in cmd:
            return _proc(0, stdout=EFFECTIVE_INI.encode("utf-8"))
        if "override" in cmd:
            return _proc(0, stdout=OVERRIDES_INI.encode("utf-8"))
        if "permission-show" in cmd:
            return _proc(0, stdout=PORTAL_SHOW.encode("utf-8"))
        return _proc(1)

    perms = fp.load_flatpak_app_permissions(
        "org.mozilla.firefox",
        installation="system",
        runner=_runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert perms.app_id == "org.mozilla.firefox"
    assert len(perms.portal_permissions) == 2
    assert perms.has_user_overrides is True


def test_permissions_widget_populates_controls_and_ignores_stale_results(
    qtbot, monkeypatch
) -> None:
    widget = FlatpakPermissionsWidget()
    qtbot.addWidget(widget)
    monkeypatch.setattr(widget, "reload_current", lambda: None)

    entry = FlatpakEntry(
        kind="app",
        name="Firefox",
        application_id="org.mozilla.firefox",
        version="132",
        branch="stable",
        arch="x86_64",
        origin="flathub",
        installation="system",
        ref="app/org.mozilla.firefox/x86_64/stable",
        installed_size_text="250 MB",
        installed_size_bytes=250_000_000,
        runtime="org.freedesktop.Platform/x86_64/24.08",
    )
    widget.set_installed_entries((entry,))

    perms = fp.combine_permissions(
        "org.mozilla.firefox",
        EFFECTIVE_INI,
        OVERRIDES_INI,
        fp.parse_flatpak_permission_show(PORTAL_SHOW),
    )

    # Stale serial is ignored
    widget._load_serial = 4
    widget._on_permissions_loaded(2, perms)
    assert widget._current_perms is None

    # Current serial updates UI cleanly
    widget._on_permissions_loaded(4, perms)
    assert widget._checkboxes[("shared", "network")].isChecked() is True
    assert widget._checkboxes[("sockets", "wayland")].isChecked() is True
    assert widget._checkboxes[("filesystems", "xdg-download")].isChecked() is True
    assert "(ro)" in widget._checkboxes[("filesystems", "xdg-download")].text()
    assert widget.custom_fs_list.count() == 1
    assert widget.custom_fs_list.item(0).text() == "/mnt/media"
    assert widget.env_table.rowCount() == 2
    assert widget.bus_table.rowCount() == 3
    assert widget.portal_table.rowCount() == 2
    assert widget.reset_overrides_btn.isEnabled() is True
    assert widget.portal_reset_btn.isEnabled() is True
    assert widget.extra_policies_group.isHidden() is False
    assert "features: if:wayland:true" in widget.extra_policies_display.text()


def test_flatpak_119_permissions_host_root_usb_a11y_and_policies(qtbot) -> None:
    ini_119 = """\
[Context]
devices=if:usb:has-usb-portal;dri;
filesystems=host-root;

[USB Devices]
enumerable-devices=vnd:1234+dev:5678;cls:03:*;
hidden-devices=all;

[Accessibility Bus Policy]
org.a11y.atspi.Registry=own

[Policy Audio]
devices=all;
"""
    combined = fp.combine_permissions("org.mozilla.firefox", ini_119, "")
    assert "host-root" in combined.filesystems
    assert "dri" in combined.devices
    assert combined.conditional_permissions == ("devices: if:usb:has-usb-portal",)
    assert combined.usb_enumerable == ("vnd:1234+dev:5678", "cls:03:*")
    assert combined.usb_hidden == ("all",)
    assert len(combined.a11y_bus) == 1
    assert combined.a11y_bus[0].bus == "a11y"
    assert combined.a11y_bus[0].policy == "own"
    assert combined.generic_policies == (("Audio", "devices", "all"),)

    assert fp.build_override_toggle_command(
        "org.mozilla.firefox", "filesystems", "host-root", enabled=True
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--filesystem=host-root",
        "org.mozilla.firefox",
    ]
    assert fp.build_override_usb_command(
        "org.mozilla.firefox", "vnd:1234+dev:5678", enabled=True
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--usb=vnd:1234+dev:5678",
        "org.mozilla.firefox",
    ]
    assert fp.build_override_usb_command(
        "org.mozilla.firefox", "all", enabled=False
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--nousb=all",
        "org.mozilla.firefox",
    ]
    assert fp.build_override_bus_command(
        "org.mozilla.firefox", "a11y", "org.a11y.atspi.Registry", "own"
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--a11y-own-name=org.a11y.atspi.Registry",
        "org.mozilla.firefox",
    ]
    with pytest.raises(ValueError):
        fp.validate_usb_query("--evil")
    with pytest.raises(ValueError):
        fp.build_override_bus_command(
            "org.mozilla.firefox", "a11y", "org.a11y.atspi.Registry", "none"
        )

    widget = FlatpakPermissionsWidget()
    qtbot.addWidget(widget)
    widget._render_permissions(combined)
    assert widget._checkboxes[("filesystems", "host-root")].isChecked() is True
    assert widget.bus_table.rowCount() == 1
    assert widget.bus_table.item(0, 0).text() == "a11y"
    widget.bus_table.selectRow(0)
    widget._update_controls()
    assert widget.revoke_bus_btn.isEnabled() is False
    extra_txt = widget.extra_policies_display.text()
    assert "if:usb:has-usb-portal" in extra_txt
    assert "USB enumerable: vnd:1234+dev:5678; cls:03:*" in extra_txt
    assert "[Policy Audio] devices=all" in extra_txt
