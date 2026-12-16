# dendro/core/flatpak_permissions.py
"""
Flatpak sandbox permissions inspection, per-user overrides, and XDG portal store.

Aligns with Flatpak's static override model (``flatpak info --show-permissions``,
``flatpak override --user``) and dynamic portal store (``flatpak permission-show``,
``flatpak permission-reset``, ``flatpak permission-remove``) used by Flatseal.

Scope & Safety Rules:
- Only executes ``/usr/bin/flatpak`` with validated argv, closed stdin, and
  ``get_clean_env()``.
- Refuses immediately inside Flatpak Dendro (``is_running_in_flatpak()``).
- Per-user overrides (``--user override``) and portal permission resets affect
  only the current user's desktop session and require no Polkit escalation.
- Strictly validates application IDs, environment variable keys, D-Bus names,
  filesystem tokens, and portal table/object identifiers to forbid option
  injection (leading ``-``) or INI separator injection (``;``, newlines, NUL).
"""

from __future__ import annotations

import configparser
import re
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final, cast

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner, FlatpakCancelled
from dendro.core.flatpak_common import (
    APP_ID_PATTERN,
    FLATPAK_BINARY,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    run_flatpak_action_subprocess,
    sanitize_display_text,
    validate_timeout,
)
from dendro.core.flatpak_inventory import (
    FlatpakInventoryError,
)
from dendro.core.flatpak_maintenance import (
    _remaining_timeout,
    _run_readonly_flatpak,
    normalize_scope,
)
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

PERMISSIONS_TIMEOUT_SECONDS: Final[int] = 30

SHARE_PERMISSIONS: Final[tuple[tuple[str, str], ...]] = (
    ("network", "Network"),
    ("ipc", "Inter-process communications"),
)

SOCKET_PERMISSIONS: Final[tuple[tuple[str, str], ...]] = (
    ("wayland", "Wayland windowing system"),
    ("x11", "X11 windowing system"),
    ("fallback-x11", "Fallback to X11 windowing system"),
    ("pulseaudio", "PulseAudio sound server"),
    ("session-bus", "D-Bus session bus"),
    ("system-bus", "D-Bus system bus"),
    ("ssh-auth", "Secure Shell agent"),
    ("pcsc", "Smart cards"),
    ("cups", "Printing system"),
    ("gpg-agent", "GPG-Agent directories"),
    ("inherit-wayland-socket", "Inherit Wayland socket"),
)

DEVICE_PERMISSIONS: Final[tuple[tuple[str, str], ...]] = (
    ("dri", "GPU acceleration"),
    ("input", "Input devices"),
    ("kvm", "Virtualization"),
    ("shm", "Shared memory"),
    ("usb", "USB devices"),
    ("all", "All devices (e.g. webcam)"),
)

FEATURE_PERMISSIONS: Final[tuple[tuple[str, str], ...]] = (
    ("devel", "Development syscalls (e.g. ptrace)"),
    ("multiarch", "Programs of other architectures"),
    ("bluetooth", "Bluetooth"),
    ("canbus", "Controller Area Network bus"),
    ("per-app-dev-shm", "Application shared memory"),
)

FILESYSTEM_WELL_KNOWN: Final[tuple[tuple[str, str], ...]] = (
    ("home", "All user files"),
    ("host", "All system files"),
    ("host-root", "All system files (read-only at /run/host/root)"),
    ("host-os", "All system libraries, executables and static data"),
    ("host-etc", "All system configurations"),
    ("xdg-desktop", "Desktop folder"),
    ("xdg-documents", "Documents folder"),
    ("xdg-download", "Downloads folder"),
    ("xdg-music", "Music folder"),
    ("xdg-pictures", "Pictures folder"),
    ("xdg-public-share", "Public folder"),
    ("xdg-templates", "Templates folder"),
    ("xdg-videos", "Videos folder"),
)

VALID_SHARES: Final[frozenset[str]] = frozenset(k for k, _ in SHARE_PERMISSIONS)
VALID_SOCKETS: Final[frozenset[str]] = frozenset(k for k, _ in SOCKET_PERMISSIONS)
VALID_DEVICES: Final[frozenset[str]] = frozenset(k for k, _ in DEVICE_PERMISSIONS)
VALID_FEATURES: Final[frozenset[str]] = frozenset(k for k, _ in FEATURE_PERMISSIONS)

ENV_KEY_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]{0,127}$", re.ASCII
)
DBUS_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.-]{0,254}(\.\*)?$", re.ASCII
)
PORTAL_TOKEN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9._:/-]{1,256}$", re.ASCII
)
USB_QUERY_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?:all|vnd:[0-9A-Fa-f]{4}|dev:[0-9A-Fa-f]{4}|cls:(?:[0-9A-Fa-f]{2}):(?:[0-9A-Fa-f]{2}|\*))"
    r"(?:\+(?:all|vnd:[0-9A-Fa-f]{4}|dev:[0-9A-Fa-f]{4}|cls:(?:[0-9A-Fa-f]{2}):(?:[0-9A-Fa-f]{2}|\*)))*$",
    re.ASCII,
)

_FS_SUFFIXES: Final[tuple[str, ...]] = (":ro", ":rw", ":create")
_MAX_ENV_VALUE_LENGTH: Final[int] = 4096
_MAX_USB_QUERY_LENGTH: Final[int] = 64


@dataclass(frozen=True)
class FlatpakBusPolicyEntry:
    """Single D-Bus policy entry on session, system, or accessibility bus."""

    bus: str  # "session", "system", or "a11y"
    name: str
    policy: str  # "talk", "own", "see", or "none"
    overridden: bool = False


@dataclass(frozen=True)
class FlatpakPortalPermission:
    """One dynamic permission row from ``flatpak permission-show``."""

    table: str
    obj_id: str
    app_id: str
    permissions: tuple[str, ...]
    data: str = ""


@dataclass(frozen=True)
class FlatpakAppPermissions:
    """Combined effective permissions, user overrides, and portal permissions."""

    app_id: str
    shared: frozenset[str]
    sockets: frozenset[str]
    devices: frozenset[str]
    features: frozenset[str]
    filesystems: tuple[str, ...]
    persistent: tuple[str, ...]
    environment: tuple[tuple[str, str], ...]
    unset_environment: tuple[str, ...]
    session_bus: tuple[FlatpakBusPolicyEntry, ...]
    system_bus: tuple[FlatpakBusPolicyEntry, ...]
    portal_permissions: tuple[FlatpakPortalPermission, ...]
    overridden_shared: frozenset[str] = frozenset()
    overridden_sockets: frozenset[str] = frozenset()
    overridden_devices: frozenset[str] = frozenset()
    overridden_features: frozenset[str] = frozenset()
    overridden_filesystems: frozenset[str] = frozenset()
    has_user_overrides: bool = False
    raw_permissions_text: str = ""
    raw_overrides_text: str = ""
    conditional_permissions: tuple[str, ...] = ()
    usb_enumerable: tuple[str, ...] = ()
    usb_hidden: tuple[str, ...] = ()
    a11y_bus: tuple[FlatpakBusPolicyEntry, ...] = ()
    generic_policies: tuple[tuple[str, str, str], ...] = ()


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def validate_app_id(app_id: str) -> str:
    if not isinstance(app_id, str):
        raise ValueError(f"Invalid Flatpak application id: {app_id!r}")
    cleaned = app_id.strip()
    if len(cleaned) > 255 or not APP_ID_PATTERN.fullmatch(cleaned):
        raise ValueError(f"Invalid Flatpak application id: {app_id!r}")
    return cleaned


def validate_env_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError(
            "Environment variable name must start with a letter or '_' and use "
            "only letters, digits, and '_'."
        )
    cleaned = key.strip()
    if not ENV_KEY_PATTERN.fullmatch(cleaned):
        raise ValueError(
            "Environment variable name must start with a letter or '_' and use "
            "only letters, digits, and '_'."
        )
    return cleaned


def validate_env_value(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Environment variable value must be a string.")
    if len(value) > _MAX_ENV_VALUE_LENGTH:
        raise ValueError(
            f"Environment variable value is too long (max {_MAX_ENV_VALUE_LENGTH} chars)."
        )
    if _has_control_chars(value):
        raise ValueError(
            "Environment variable value must not contain control characters."
        )
    return value


def validate_dbus_name(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError(
            "D-Bus name must be a valid dotted name (optionally ending in '.*')."
        )
    cleaned = name.strip()
    if (
        cleaned.startswith("-")
        or "." not in cleaned
        or ".." in cleaned
        or cleaned.endswith(".")
        or not DBUS_NAME_PATTERN.fullmatch(cleaned)
    ):
        raise ValueError(
            "D-Bus name must be a valid dotted name (optionally ending in '.*')."
        )
    return cleaned


def validate_filesystem_token(token: str) -> str:
    if not isinstance(token, str):
        raise ValueError("Filesystem path must not be empty.")
    cleaned = token.strip()
    if not cleaned:
        raise ValueError("Filesystem path must not be empty.")
    if cleaned.startswith(("-", "!")):
        raise ValueError("Filesystem path must not start with '-' or '!'.")
    if ";" in cleaned or _has_control_chars(cleaned):
        raise ValueError("Filesystem path must not contain ';' or control characters.")
    if len(cleaned) > 512:
        raise ValueError("Filesystem path is too long.")
    return cleaned


def validate_persist_token(token: str) -> str:
    if not isinstance(token, str):
        raise ValueError("Persistent directory path must not be empty.")
    cleaned = token.strip()
    if not cleaned:
        raise ValueError("Persistent directory path must not be empty.")
    if len(cleaned) > 512:
        raise ValueError("Persistent directory path is too long.")
    segments = cleaned.split("/")
    if (
        cleaned.startswith(("-", "/"))
        or "\\" in cleaned
        or ".." in segments
        or cleaned == "."
        or ";" in cleaned
        or _has_control_chars(cleaned)
    ):
        raise ValueError(
            "Persistent directory must be a relative path inside the home directory."
        )
    return cleaned


def validate_usb_query(query: str) -> str:
    """Validate a Flatpak USB portal query matching ``flatpak_usb_parse_usb``."""
    if not isinstance(query, str):
        raise ValueError(
            "USB query must match Flatpak syntax (e.g. 'vnd:1234+dev:5678', 'cls:03:*', or 'all')."
        )
    cleaned = query.strip()
    if len(cleaned) > _MAX_USB_QUERY_LENGTH or not USB_QUERY_PATTERN.fullmatch(cleaned):
        raise ValueError(
            "USB query must match Flatpak syntax (e.g. 'vnd:1234+dev:5678', 'cls:03:*', or 'all')."
        )
    rule_types = [part.partition(":")[0] for part in cleaned.split("+")]
    if len(set(rule_types)) != len(rule_types):
        raise ValueError(
            "USB query must not repeat the same rule type (e.g. two 'vnd:' rules)."
        )
    if "all" in rule_types and len(rule_types) > 1:
        raise ValueError("USB query 'all' cannot be combined with extra rules.")
    if "dev" in rule_types and "vnd" not in rule_types:
        raise ValueError("USB query with 'dev:' must also specify a 'vnd:' rule.")
    return cleaned


def strip_filesystem_mode(token: str) -> tuple[str, str]:
    """Return ``(base_path, mode)`` from e.g. ``'xdg-download:ro'``."""
    stripped = token.lstrip("!").strip()
    for suffix in _FS_SUFFIXES:
        if stripped.endswith(suffix):
            return stripped[: -len(suffix)], suffix[1:]
    return stripped, "rw"


def _parse_semicolon_tokens(raw_value: str) -> tuple[str, ...]:
    tokens: list[str] = []
    for part in raw_value.split(";"):
        tok = part.strip()
        if not tok:
            continue
        # Preserve Flatpak 1.17+ conditional entries cleanly by skipping them in
        # plain boolean toggle buckets so we never misinterpret or corrupt them.
        if tok.startswith(("if:", "!if:")):
            continue
        tokens.append(tok)
    return tuple(tokens)


def _parse_conditional_tokens(category: str, raw_value: str) -> tuple[str, ...]:
    tokens: list[str] = []
    for part in raw_value.split(";"):
        tok = part.strip()
        if tok.startswith(("if:", "!if:")):
            tokens.append(f"{category}: {tok}")
    return tuple(tokens)


def _merge_unique_tokens(
    first: tuple[str, ...], second: tuple[str, ...]
) -> tuple[str, ...]:
    merged: list[str] = []
    seen: set[str] = set()
    for token in (*first, *second):
        if token not in seen:
            seen.add(token)
            merged.append(token)
    return tuple(merged)


def parse_flatpak_permissions_ini(text: str) -> dict[str, dict[str, str]]:
    """Parse INI output from ``flatpak info --show-permissions`` or ``override --show``."""
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak permissions output must be text.")
    parser = configparser.RawConfigParser(
        strict=False,
        delimiters=("=",),
        comment_prefixes=("#",),
        inline_comment_prefixes=None,
        empty_lines_in_values=False,
    )
    cast(
        Any, parser
    ).optionxform = str  # preserve exact case for ENV vars and D-Bus names
    try:
        parser.read_string(text)
    except configparser.Error as error:
        raise FlatpakInventoryError(
            "Flatpak permissions output could not be parsed."
        ) from error
    parsed: dict[str, dict[str, str]] = {}
    for section in parser.sections():
        parsed[section] = dict(parser.items(section))
    return parsed


def parse_flatpak_permission_show(text: str) -> tuple[FlatpakPortalPermission, ...]:
    """Parse ``flatpak permission-show <app_id>`` tabular lines."""
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak permission-show output must be text.")
    entries: list[FlatpakPortalPermission] = []
    for raw_line in text.split("\n"):
        if not raw_line.strip():
            continue
        line = raw_line.rstrip("\r")
        parts = (
            [p.strip() for p in line.split("\t")]
            if "\t" in line
            else line.strip().split(None, 4)
        )
        if len(parts) < 4:
            continue
        if parts[0].lower() == "table" and parts[1].lower() == "object":
            continue
        table = sanitize_display_text(parts[0], max_chars=256)
        obj_id = sanitize_display_text(parts[1], max_chars=256)
        app_id = sanitize_display_text(parts[2], max_chars=256)
        if not table or not obj_id or not app_id:
            continue
        raw_perms = parts[3]
        data = (
            sanitize_display_text(parts[4], max_chars=1024) if len(parts) >= 5 else ""
        )
        perms = tuple(
            cleaned
            for p in raw_perms.split(",")
            if (cleaned := sanitize_display_text(p, max_chars=128)) and cleaned != "-"
        )
        entries.append(
            FlatpakPortalPermission(
                table=table,
                obj_id=obj_id,
                app_id=app_id,
                permissions=perms,
                data="" if data == "-" else data,
            )
        )
    return tuple(entries)


def combine_permissions(
    app_id: str,
    permissions_ini: str,
    overrides_ini: str,
    portal_entries: tuple[FlatpakPortalPermission, ...] = (),
) -> FlatpakAppPermissions:
    """Combine effective permissions INI, user override INI, and portal entries."""
    valid_id = validate_app_id(app_id)
    eff = parse_flatpak_permissions_ini(permissions_ini)
    ovr = parse_flatpak_permissions_ini(overrides_ini)

    eff_ctx = eff.get("Context", {})
    ovr_ctx = ovr.get("Context", {})

    def _split_overrides(key: str) -> frozenset[str]:
        return frozenset(
            tok.lstrip("!") for tok in _parse_semicolon_tokens(ovr_ctx.get(key, ""))
        )

    def _active_set(key: str) -> frozenset[str]:
        return frozenset(
            tok
            for tok in _parse_semicolon_tokens(eff_ctx.get(key, ""))
            if not tok.startswith("!")
        )

    eff_filesystems = tuple(
        tok
        for tok in _parse_semicolon_tokens(eff_ctx.get("filesystems", ""))
        if not tok.startswith("!")
    )
    ovr_fs_bases = frozenset(
        strip_filesystem_mode(tok)[0]
        for tok in _parse_semicolon_tokens(ovr_ctx.get("filesystems", ""))
    )

    persistent = tuple(
        tok
        for tok in _parse_semicolon_tokens(eff_ctx.get("persistent", ""))
        if not tok.startswith("!")
    )
    unset_env = _merge_unique_tokens(
        _parse_semicolon_tokens(eff_ctx.get("unset-environment", "")),
        _parse_semicolon_tokens(ovr_ctx.get("unset-environment", "")),
    )

    env_section = eff.get("Environment", {})
    environment = tuple(sorted(env_section.items(), key=lambda kv: kv[0]))

    def _bus_entries(
        section_name: str, bus_label: str
    ) -> tuple[FlatpakBusPolicyEntry, ...]:
        eff_bus = eff.get(section_name, {})
        ovr_bus = ovr.get(section_name, {})
        merged_names = sorted(set(eff_bus) | set(ovr_bus))
        items: list[FlatpakBusPolicyEntry] = []
        for name in merged_names:
            policy = (eff_bus.get(name) or ovr_bus.get(name) or "none").strip().lower()
            items.append(
                FlatpakBusPolicyEntry(
                    bus=bus_label,
                    name=name,
                    policy=policy,
                    overridden=name in ovr_bus,
                )
            )
        return tuple(items)

    has_overrides = any(bool(section_map) for section_map in ovr.values())

    conditional_entries: list[str] = []
    for key in ("shared", "sockets", "devices", "features"):
        conditional_entries.extend(_parse_conditional_tokens(key, eff_ctx.get(key, "")))

    eff_usb = eff.get("USB Devices", {})
    ovr_usb = ovr.get("USB Devices", {})
    usb_enumerable = _merge_unique_tokens(
        _parse_semicolon_tokens(eff_usb.get("enumerable-devices", "")),
        _parse_semicolon_tokens(ovr_usb.get("enumerable-devices", "")),
    )
    usb_hidden = _merge_unique_tokens(
        _parse_semicolon_tokens(eff_usb.get("hidden-devices", "")),
        _parse_semicolon_tokens(ovr_usb.get("hidden-devices", "")),
    )

    generic_policies: list[tuple[str, str, str]] = []
    for section_name, section_map in sorted(eff.items()):
        if section_name.startswith("Policy ") and len(section_name) > len("Policy "):
            subsys = section_name[len("Policy ") :].strip()
            for key, value in sorted(section_map.items()):
                tokens = _parse_semicolon_tokens(value)
                cleaned_val = "; ".join(tokens) if tokens else value.strip()
                generic_policies.append((subsys, key, cleaned_val))

    return FlatpakAppPermissions(
        app_id=valid_id,
        shared=_active_set("shared"),
        sockets=_active_set("sockets"),
        devices=_active_set("devices"),
        features=_active_set("features"),
        filesystems=eff_filesystems,
        persistent=persistent,
        environment=environment,
        unset_environment=unset_env,
        session_bus=_bus_entries("Session Bus Policy", "session"),
        system_bus=_bus_entries("System Bus Policy", "system"),
        portal_permissions=portal_entries,
        overridden_shared=_split_overrides("shared"),
        overridden_sockets=_split_overrides("sockets"),
        overridden_devices=_split_overrides("devices"),
        overridden_features=_split_overrides("features"),
        overridden_filesystems=ovr_fs_bases,
        has_user_overrides=has_overrides,
        raw_permissions_text=permissions_ini,
        raw_overrides_text=overrides_ini,
        conditional_permissions=tuple(conditional_entries),
        usb_enumerable=usb_enumerable,
        usb_hidden=usb_hidden,
        # Upstream Flatpak #7038: ``info --show-permissions`` omits this group
        # because ``flatpak_context_load_metadata`` skips it, while
        # ``override --show`` does print it; merging both preserves saved rules.
        a11y_bus=_bus_entries("Accessibility Bus Policy", "a11y"),
        generic_policies=tuple(generic_policies),
    )


def build_show_permissions_command(
    app_id: str,
    *,
    installation: str = "",
) -> list[str]:
    valid_id = validate_app_id(app_id)
    if not isinstance(installation, str):
        raise ValueError(f"Invalid Flatpak installation scope: {installation!r}")
    cmd = [FLATPAK_BINARY]
    if installation.strip():
        cmd.append(f"--{normalize_scope(installation)}")
    cmd.extend(["info", "--show-permissions", valid_id])
    return cmd


def build_show_overrides_command(app_id: str) -> list[str]:
    valid_id = validate_app_id(app_id)
    return [FLATPAK_BINARY, "--user", "override", "--show", valid_id]


def build_permission_show_command(app_id: str) -> list[str]:
    valid_id = validate_app_id(app_id)
    return [FLATPAK_BINARY, "permission-show", valid_id]


def build_override_toggle_command(
    app_id: str,
    category: str,
    value: str,
    *,
    enabled: bool,
) -> list[str]:
    """Build validated ``flatpak --user override ... <app_id>`` argv."""
    valid_id = validate_app_id(app_id)
    if not isinstance(category, str):
        raise ValueError(f"Unsupported Flatpak permission category: {category!r}")
    if not isinstance(value, str):
        raise ValueError(f"Unsupported {category!r} permission value: {value!r}")
    cat = category.strip().lower()
    if cat == "shared":
        if value not in VALID_SHARES:
            raise ValueError(f"Unsupported shared permission: {value!r}")
        flag = f"--share={value}" if enabled else f"--unshare={value}"
    elif cat == "sockets":
        if value not in VALID_SOCKETS:
            raise ValueError(f"Unsupported socket permission: {value!r}")
        flag = f"--socket={value}" if enabled else f"--nosocket={value}"
    elif cat == "devices":
        if value not in VALID_DEVICES:
            raise ValueError(f"Unsupported device permission: {value!r}")
        flag = f"--device={value}" if enabled else f"--nodevice={value}"
    elif cat == "features":
        if value not in VALID_FEATURES:
            raise ValueError(f"Unsupported feature permission: {value!r}")
        flag = f"--allow={value}" if enabled else f"--disallow={value}"
    elif cat == "filesystems":
        clean_fs = validate_filesystem_token(value)
        if enabled:
            flag = f"--filesystem={clean_fs}"
        else:
            base, _mode = strip_filesystem_mode(clean_fs)
            flag = f"--nofilesystem={base}"
    elif cat == "persistent":
        if not enabled:
            raise ValueError(
                "Persistent directories cannot be toggled off via --persist."
            )
        clean_persist = validate_persist_token(value)
        flag = f"--persist={clean_persist}"
    else:
        raise ValueError(f"Unsupported Flatpak permission category: {category!r}")

    return [FLATPAK_BINARY, "--user", "override", flag, valid_id]


def build_override_env_command(
    app_id: str,
    key: str,
    value: str | None = None,
) -> list[str]:
    valid_id = validate_app_id(app_id)
    valid_key = validate_env_key(key)
    if value is None:
        return [
            FLATPAK_BINARY,
            "--user",
            "override",
            f"--unset-env={valid_key}",
            valid_id,
        ]
    valid_value = validate_env_value(value)
    return [
        FLATPAK_BINARY,
        "--user",
        "override",
        f"--env={valid_key}={valid_value}",
        valid_id,
    ]


def build_override_bus_command(
    app_id: str,
    bus: str,
    name: str,
    policy: str,
) -> list[str]:
    valid_id = validate_app_id(app_id)
    valid_name = validate_dbus_name(name)
    if not isinstance(bus, str):
        raise ValueError(f"Invalid D-Bus bus type: {bus!r}")
    if not isinstance(policy, str):
        raise ValueError(f"Invalid D-Bus policy: {policy!r}")
    norm_bus = bus.strip().lower()
    norm_policy = policy.strip().lower()
    if norm_bus == "a11y":
        if norm_policy != "own":
            raise ValueError("Accessibility bus overrides support only 'own' policy.")
        return [
            FLATPAK_BINARY,
            "--user",
            "override",
            f"--a11y-own-name={valid_name}",
            valid_id,
        ]
    if norm_bus == "session":
        prefix = ""
    elif norm_bus == "system":
        prefix = "system-"
    else:
        raise ValueError(f"Invalid D-Bus bus type: {bus!r}")

    if norm_policy == "talk":
        flag = f"--{prefix}talk-name={valid_name}"
    elif norm_policy == "own":
        flag = f"--{prefix}own-name={valid_name}"
    elif norm_policy == "none":
        flag = f"--{prefix}no-talk-name={valid_name}"
    else:
        raise ValueError(f"Invalid D-Bus policy: {policy!r}")

    return [FLATPAK_BINARY, "--user", "override", flag, valid_id]


def build_override_usb_command(
    app_id: str,
    query: str,
    *,
    enabled: bool = True,
) -> list[str]:
    valid_id = validate_app_id(app_id)
    valid_query = validate_usb_query(query)
    flag = f"--usb={valid_query}" if enabled else f"--nousb={valid_query}"
    return [FLATPAK_BINARY, "--user", "override", flag, valid_id]


def build_reset_overrides_command(app_id: str) -> list[str]:
    valid_id = validate_app_id(app_id)
    return [FLATPAK_BINARY, "--user", "override", "--reset", valid_id]


def build_portal_reset_command(app_id: str) -> list[str]:
    valid_id = validate_app_id(app_id)
    return [FLATPAK_BINARY, "permission-reset", valid_id]


def build_portal_remove_command(table: str, obj_id: str, app_id: str) -> list[str]:
    valid_id = validate_app_id(app_id)
    if not isinstance(table, str):
        raise ValueError(f"Invalid portal table name: {table!r}")
    if not isinstance(obj_id, str):
        raise ValueError(f"Invalid portal object id: {obj_id!r}")
    clean_table = table.strip()
    clean_obj = obj_id.strip()
    if clean_table.startswith("-") or not PORTAL_TOKEN_PATTERN.fullmatch(clean_table):
        raise ValueError(f"Invalid portal table name: {table!r}")
    if clean_obj.startswith("-") or not PORTAL_TOKEN_PATTERN.fullmatch(clean_obj):
        raise ValueError(f"Invalid portal object id: {obj_id!r}")
    return [FLATPAK_BINARY, "permission-remove", clean_table, clean_obj, valid_id]


def _run_permissions_query(
    cmd: list[str],
    *,
    runner: Runner,
    deadline: float,
    total_timeout: float,
    env: dict[str, str],
) -> tuple[int, str, str]:
    remaining = _remaining_timeout(deadline, total_timeout, "Flatpak permissions query")
    return _run_readonly_flatpak(
        cmd,
        runner=runner,
        timeout=remaining,
        total_timeout=total_timeout,
        env=env,
        query_label="Flatpak permissions query",
        size_error="Flatpak permissions output exceeded safe limit.",
        utf8_error="Flatpak permissions output was not valid UTF-8.",
    )


def load_flatpak_app_permissions(
    app_id: str,
    *,
    installation: str = "",
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = PERMISSIONS_TIMEOUT_SECONDS,
) -> FlatpakAppPermissions:
    """Load effective permissions, per-user overrides, and portal permissions."""
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(
            flatpak_read_only_unavailable("Flatpak permissions inspection")
        )
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")
    try:
        valid_id = validate_app_id(app_id)
        perm_cmd = build_show_permissions_command(valid_id, installation=installation)
        ovr_cmd = build_show_overrides_command(valid_id)
        portal_cmd = build_permission_show_command(valid_id)
    except ValueError as error:
        raise FlatpakInventoryError(str(error)) from error

    clean_env = get_clean_env()
    deadline = time.monotonic() + total_timeout

    rc_perm, perm_out, perm_err = _run_permissions_query(
        perm_cmd,
        runner=runner,
        deadline=deadline,
        total_timeout=total_timeout,
        env=clean_env,
    )
    if rc_perm != 0:
        detail = f"Flatpak could not read permissions for {valid_id}."
        if perm_err:
            detail = f"{detail} {perm_err}"
        raise FlatpakInventoryError(detail)

    rc_ovr, ovr_out, _ovr_err = _run_permissions_query(
        ovr_cmd,
        runner=runner,
        deadline=deadline,
        total_timeout=total_timeout,
        env=clean_env,
    )
    overrides_text = ovr_out if rc_ovr == 0 else ""

    rc_portal, portal_out, _portal_err = _run_permissions_query(
        portal_cmd,
        runner=runner,
        deadline=deadline,
        total_timeout=total_timeout,
        env=clean_env,
    )
    portal_entries = parse_flatpak_permission_show(portal_out) if rc_portal == 0 else ()

    return combine_permissions(valid_id, perm_out, overrides_text, portal_entries)


def run_flatpak_permission_command(
    command: Sequence[str],
    *,
    action_noun: str,
    target_name: str,
    success_message: str,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = PERMISSIONS_TIMEOUT_SECONDS,
) -> str:
    """Execute one validated per-user override or portal store command."""
    limit = validate_timeout(timeout)
    if (
        isinstance(command, (str, bytes, bytearray))
        or not command
        or command[0] != FLATPAK_BINARY
    ):
        raise ValueError(
            f"Permission command must execute {FLATPAK_BINARY} as argv[0]."
        )
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("Flatpak permission changes")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )
    run_flatpak_action_subprocess(
        command,
        timeout=limit,
        env=get_clean_env(),
        action_noun=action_noun,
        target_name=target_name,
        runner=runner,
    )
    return success_message


class FlatpakPermissionsSignals(QObject):
    loaded = pyqtSignal(int, object)  # serial, FlatpakAppPermissions
    failed = pyqtSignal(int, str)


class FlatpakPermissionsWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        request_serial: int,
        app_id: str,
        *,
        installation: str = "",
        loader: Callable[[], FlatpakAppPermissions] | None = None,
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.signals = FlatpakPermissionsSignals()
        if loader is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        if loader is not None:
            self._loader = loader
        else:
            runner_arg: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._loader = lambda: load_flatpak_app_permissions(
                app_id, installation=installation, runner=runner_arg
            )
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            perms = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error reading Flatpak permissions: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, perms)


class FlatpakPermissionActionSignals(QObject):
    succeeded = pyqtSignal(int, str)
    failed = pyqtSignal(int, str)


class FlatpakPermissionActionWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        request_serial: int,
        *,
        action: Callable[[], str],
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.signals = FlatpakPermissionActionSignals()
        self._action = action
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            message = self._action()
        except FlatpakUninstallError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error changing Flatpak permissions: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.succeeded.emit(self.request_serial, message)


__all__ = (
    "DBUS_NAME_PATTERN",
    "DEVICE_PERMISSIONS",
    "ENV_KEY_PATTERN",
    "FEATURE_PERMISSIONS",
    "FILESYSTEM_WELL_KNOWN",
    "PERMISSIONS_TIMEOUT_SECONDS",
    "PORTAL_TOKEN_PATTERN",
    "SHARE_PERMISSIONS",
    "SOCKET_PERMISSIONS",
    "USB_QUERY_PATTERN",
    "VALID_DEVICES",
    "VALID_FEATURES",
    "VALID_SHARES",
    "VALID_SOCKETS",
    "FlatpakAppPermissions",
    "FlatpakBusPolicyEntry",
    "FlatpakPermissionActionSignals",
    "FlatpakPermissionActionWorker",
    "FlatpakPermissionsSignals",
    "FlatpakPermissionsWorker",
    "FlatpakPortalPermission",
    "build_override_bus_command",
    "build_override_env_command",
    "build_override_toggle_command",
    "build_override_usb_command",
    "build_permission_show_command",
    "build_portal_remove_command",
    "build_portal_reset_command",
    "build_reset_overrides_command",
    "build_show_overrides_command",
    "build_show_permissions_command",
    "combine_permissions",
    "load_flatpak_app_permissions",
    "parse_flatpak_permission_show",
    "parse_flatpak_permissions_ini",
    "run_flatpak_permission_command",
    "strip_filesystem_mode",
    "validate_app_id",
    "validate_dbus_name",
    "validate_env_key",
    "validate_env_value",
    "validate_filesystem_token",
    "validate_persist_token",
    "validate_usb_query",
)
