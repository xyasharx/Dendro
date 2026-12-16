# dendro/core/restart_awareness.py
"""Post-update restart and service impact awareness for Fedora DNF5 hosts.

Fedora's ``dnf5daemon-server`` D-Bus API does not currently expose the
``dnf5 needs-restarting`` plugin over D-Bus.  Dendro bridges that gap in two
strictly non-privileged layers:

1. A deterministic ``TransactionPlan`` / package-name analyzer covering
   ``libdnf5`` core reboot packages (including ``installonly`` kernel upgrades),
   desktop compositor/graphics/audio session packages, and mapped systemd units.
2. On traditional mutable non-Flatpak Fedora hosts where ``dnf5`` and
   ``dnf5-plugins`` are present, an optional bounded read-only probe via
   ``dnf5 needs-restarting --reboothint --json`` and ``--services --json``.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.dnf5daemon_types import TransactionItem, TransactionPlan
from dendro.core.host_environment import (
    HostEnvironment,
    HostEnvironmentKind,
    detect_host_environment,
    sanitize_display_text,
)
from dendro.core.i18n import format_number, tr, tr_plural
from dendro.core.process_utils import get_clean_env
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

DEFAULT_DNF5_BINARY: Final[str] = "/usr/bin/dnf5"
_MAX_CLI_OUTPUT_BYTES: Final[int] = 512 * 1024
_MAX_JSON_ITEMS: Final[int] = 16_384
_DEFAULT_PROBE_TIMEOUT_SECONDS: Final[float] = 10.0

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]

_DEV_DOC_SUFFIXES: Final[tuple[str, ...]] = (
    "-devel",
    "-doc",
    "-docs",
    "-headers",
    "-static",
    "-cross-headers",
    "-srpm-macros",
    "-abi-check",
    "-tools",
    "-tools-libs",
    "-debuginfo",
    "-debugsource",
)

_REBOOT_EXACT_NAMES: Final[frozenset[str]] = frozenset(
    {
        "amd-ucode-firmware",
        "cryptsetup",
        "cryptsetup-libs",
        "dbus",
        "dbus-broker",
        "dbus-common",
        "dbus-daemon",
        "dbus-libs",
        "device-mapper",
        "device-mapper-libs",
        "dracut",
        "glibc",
        "glibc-all-langpacks",
        "glibc-common",
        "glibc-gconv-extra",
        "glibc-minimal-langpack",
        "gnutls",
        "intel-gpu-firmware",
        "kernel",
        "kernel-core",
        "kernel-modules",
        "kernel-modules-core",
        "kernel-modules-extra",
        "kernel-uki-virt",
        "krb5-libs",
        "libgcrypt",
        "libselinux",
        "linux-firmware",
        "lvm2",
        "lvm2-libs",
        "mdadm",
        "microcode_ctl",
        "mokutil",
        "nscd",
        "nss",
        "nss-softokn",
        "nss-util",
        "openssl-libs",
        "selinux-policy",
        "selinux-policy-targeted",
        "systemd",
        "systemd-boot-unsigned",
        "systemd-container",
        "systemd-libs",
        "systemd-networkd",
        "systemd-oomd",
        "systemd-oomd-defaults",
        "systemd-pam",
        "systemd-resolved",
        "systemd-sysusers",
        "systemd-udev",
        "zlib",
        "zlib-ng-compat",
    }
)

_REBOOT_PREFIXES: Final[tuple[str, ...]] = (
    "kernel-",
    "grub2-",
    "shim-",
    "systemd-",
    "glibc-",
    "linux-firmware",
    "dracut-",
    "selinux-policy-",
)

_SESSION_EXACT_NAMES: Final[frozenset[str]] = frozenset(
    {
        "cosmic-comp",
        "gnome-shell",
        "hyprland",
        "kwin-common",
        "kwin-wayland",
        "kwin-x11",
        "libwayland-client",
        "libwayland-server",
        "mesa-dri-drivers",
        "mesa-libEGL",
        "mesa-libGL",
        "mesa-vulkan-drivers",
        "mutter",
        "nvidia-driver",
        "pipewire",
        "pipewire-alsa",
        "pipewire-jack-audio-connection-kit",
        "pipewire-pulseaudio",
        "sway",
        "wireplumber",
        "xorg-x11-server-Xorg",
        "xorg-x11-server-Xwayland",
        "xwayland",
    }
)

_SESSION_PREFIXES: Final[tuple[str, ...]] = (
    "mesa-",
    "xorg-x11-server-",
    "xorg-x11-drv-nvidia",
    "nvidia-",
    "akmod-nvidia",
    "pipewire-",
    "plasma-workspace",
    "gnome-session",
)

PACKAGE_SERVICE_UNITS: Final[dict[str, tuple[str, ...]]] = {
    "NetworkManager": ("NetworkManager.service",),
    "audit": ("auditd.service",),
    "avahi": ("avahi-daemon.service",),
    "bluez": ("bluetooth.service",),
    "chrony": ("chronyd.service",),
    "cups": ("cups.service",),
    "dnf5daemon-server": ("dnf5daemon-server.service",),
    "docker-ce": ("docker.service",),
    "earlyoom": ("earlyoom.service",),
    "firewalld": ("firewalld.service",),
    "gdm": ("gdm.service",),
    "httpd": ("httpd.service",),
    "libvirt-daemon": ("libvirtd.service",),
    "libvirt-daemon-common": ("libvirtd.service",),
    "lightdm": ("lightdm.service",),
    "mariadb-server": ("mariadb.service",),
    "moby-engine": ("docker.service",),
    "nginx": ("nginx.service",),
    "openssh-server": ("sshd.service",),
    "polkit": ("polkit.service",),
    "postgresql-server": ("postgresql.service",),
    "power-profiles-daemon": ("power-profiles-daemon.service",),
    "rtkit": ("rtkit-daemon.service",),
    "sddm": ("sddm.service",),
    "systemd-resolved": ("systemd-resolved.service",),
    "tailscale": ("tailscaled.service",),
    "tuned": ("tuned.service",),
    "upower": ("upower.service",),
}

_PACKAGE_SERVICE_UNITS_CF: Final[dict[str, tuple[str, ...]]] = {
    key.casefold(): units for key, units in PACKAGE_SERVICE_UNITS.items()
}


@dataclass(frozen=True, slots=True)
class PlanChangeSnapshot:
    """Minimal immutable record of one resolved package change for worker use."""

    name: str
    action: str


@dataclass(frozen=True, slots=True)
class Dnf5NeedsRestartingCliResult:
    """Result from optional read-only ``dnf5 needs-restarting`` JSON probes."""

    cli_available: bool = False
    reboot_required: bool = False
    reboot_packages: tuple[str, ...] = ()
    affected_services: tuple[str, ...] = ()
    probe_note: str = ""


@dataclass(frozen=True, slots=True)
class RestartImpactReport:
    """Combined post-transaction reboot, desktop session, and service report."""

    source: str = "clean"
    reboot_required: bool = False
    session_restart_recommended: bool = False
    reboot_packages: tuple[str, ...] = ()
    session_packages: tuple[str, ...] = ()
    affected_services: tuple[str, ...] = ()
    cli_probe_available: bool = False
    cli_probe_note: str = ""

    @property
    def has_any_impact(self) -> bool:
        return bool(
            self.reboot_required
            or self.session_restart_recommended
            or self.affected_services
        )

    @property
    def phase(self) -> str:
        """Semantic severity tag for styling ``RestartImpactBanner``."""
        if self.reboot_required:
            return "reboot"
        if self.session_restart_recommended:
            return "session"
        if self.affected_services:
            return "services"
        return "clean"

    def badge_text(self) -> str:
        if self.reboot_required:
            return tr("RESTART RECOMMENDED")
        if self.session_restart_recommended:
            return tr("SESSION RESTART")
        if self.affected_services:
            return tr("SERVICES UPDATED")
        return tr("UP TO DATE")

    def headline(self) -> str:
        if self.reboot_required:
            return tr("System restart recommended after core package updates")
        if self.session_restart_recommended:
            return tr("Log out and back in to apply desktop and graphics updates")
        if self.affected_services:
            count = len(self.affected_services)
            return tr_plural(
                "{count} background service may need a restart",
                "{count} background services may need a restart",
                count,
            ).format(count=format_number(count))
        return tr("No system or service restarts detected")

    def detail_text(self) -> str:
        parts: list[str] = []
        if self.reboot_packages:
            shown = ", ".join(self.reboot_packages[:6])
            remaining = len(self.reboot_packages) - 6
            if remaining > 0:
                shown = f"{shown}, +{format_number(remaining)}"
            parts.append(
                tr("Core system packages updated: {packages}.").format(packages=shown)
            )
        elif self.reboot_required:
            parts.append(
                tr(
                    "dnf5 needs-restarting reported that a system reboot is required "
                    "for recent updates to take effect."
                )
            )

        if self.session_packages:
            shown = ", ".join(self.session_packages[:6])
            remaining = len(self.session_packages) - 6
            if remaining > 0:
                shown = f"{shown}, +{format_number(remaining)}"
            parts.append(
                tr("Desktop / graphics stack updated: {packages}.").format(
                    packages=shown
                )
            )

        if self.affected_services:
            shown = ", ".join(self.affected_services[:6])
            remaining = len(self.affected_services) - 6
            if remaining > 0:
                shown = f"{shown}, +{format_number(remaining)}"
            parts.append(tr("Affected systemd units: {units}.").format(units=shown))

        if self.cli_probe_available:
            parts.append(tr("Verified with host 'dnf5 needs-restarting'."))
        elif self.cli_probe_note:
            parts.append(self.cli_probe_note)
        return " ".join(parts)


def is_reboot_core_package(package_name: str) -> bool:
    """Return True when ``package_name`` belongs to core boot/libc/systemd sets."""
    if not isinstance(package_name, str):
        return False
    clean = package_name.strip()
    if not clean:
        return False
    cf = clean.casefold()
    if cf.endswith(_DEV_DOC_SUFFIXES):
        return False
    if cf in _REBOOT_EXACT_NAMES:
        return True
    return any(cf.startswith(prefix) for prefix in _REBOOT_PREFIXES)


def is_session_restart_package(package_name: str) -> bool:
    """Return True when ``package_name`` affects compositor, GPU, or audio session."""
    if not isinstance(package_name, str):
        return False
    clean = package_name.strip()
    if not clean:
        return False
    cf = clean.casefold()
    if cf.endswith(_DEV_DOC_SUFFIXES):
        return False
    if cf in _SESSION_EXACT_NAMES:
        return True
    return any(cf.startswith(prefix) for prefix in _SESSION_PREFIXES)


def mapped_service_units_for_package(package_name: str) -> tuple[str, ...]:
    """Return known systemd units associated with ``package_name``."""
    if not isinstance(package_name, str):
        return ()
    return _PACKAGE_SERVICE_UNITS_CF.get(package_name.strip().casefold(), ())


def snapshot_plan_items(plan: TransactionPlan) -> tuple[PlanChangeSnapshot, ...]:
    """Capture immutable ``(name, action)`` pairs from a resolved ``TransactionPlan``."""
    snapshots: list[PlanChangeSnapshot] = []
    for item in plan.items:
        if item.is_skipped or item.is_group_or_environment:
            continue
        clean_name = item.name.strip()
        clean_action = item.action.strip().casefold()
        if clean_name:
            snapshots.append(PlanChangeSnapshot(name=clean_name, action=clean_action))
    return tuple(snapshots)


def analyze_changes_restart_impact(
    changes: Sequence[PlanChangeSnapshot | TransactionItem],
) -> RestartImpactReport:
    """Inspect resolved or executed changes for core reboot and service impacts."""
    reboot_pkgs: list[str] = []
    session_pkgs: list[str] = []
    services: list[str] = []
    seen_reboot: set[str] = set()
    seen_session: set[str] = set()
    seen_services: set[str] = set()

    for entry in changes:
        if isinstance(entry, TransactionItem):
            if entry.is_skipped or entry.is_group_or_environment:
                continue
            name = entry.name.strip()
            action = entry.action.strip().casefold()
        else:
            name = entry.name.strip()
            action = entry.action.strip().casefold()

        if not name or action == "skipped":
            continue

        # In RPM/DNF5, kernel packages are ``installonly`` so kernel upgrades
        # appear as ``install``.  For normal packages, installing something new
        # does not leave stale old shared libraries mapped in running binaries,
        # whereas upgrades, reinstalls, downgrades, and removals do.
        is_existing_replacement = action in {
            "upgrade",
            "update",
            "reinstall",
            "downgrade",
            "remove",
            "erase",
            "replaced",
        }
        is_core_install = action == "install" and (
            is_reboot_core_package(name) or name.casefold().startswith("akmod-")
        )
        if not (is_existing_replacement or is_core_install):
            continue

        key = name.casefold()
        if is_reboot_core_package(name) and key not in seen_reboot:
            seen_reboot.add(key)
            reboot_pkgs.append(name)
        elif is_session_restart_package(name) and key not in seen_session:
            seen_session.add(key)
            session_pkgs.append(name)

        if is_existing_replacement:
            for unit in mapped_service_units_for_package(name):
                if unit not in seen_services:
                    seen_services.add(unit)
                    services.append(unit)

    has_impact = bool(reboot_pkgs or session_pkgs or services)
    return RestartImpactReport(
        source="plan_heuristic" if has_impact else "clean",
        reboot_required=bool(reboot_pkgs),
        session_restart_recommended=bool(session_pkgs),
        reboot_packages=tuple(sorted(reboot_pkgs, key=str.casefold)),
        session_packages=tuple(sorted(session_pkgs, key=str.casefold)),
        affected_services=tuple(sorted(services, key=str.casefold)),
        cli_probe_available=False,
    )


def analyze_transaction_plan_restart_impact(
    plan: TransactionPlan,
) -> RestartImpactReport:
    """Evaluate one resolved ``TransactionPlan`` before or after execution."""
    return analyze_changes_restart_impact(snapshot_plan_items(plan))


def _decode_bounded_output(raw: bytes | bytearray | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw[:_MAX_CLI_OUTPUT_BYTES]).decode("utf-8", errors="replace")
    return str(raw)[:_MAX_CLI_OUTPUT_BYTES]


def _load_json_bounded(stripped: str) -> Any:
    try:
        return json.loads(stripped)
    except RecursionError as exc:
        raise ValueError(
            "JSON output from dnf5 needs-restarting is too deeply nested."
        ) from exc


def parse_dnf5_needs_restarting_reboot_json(
    raw_text: str,
) -> tuple[bool, tuple[str, ...]]:
    """Parse ``dnf5 needs-restarting --reboothint --json`` stdout safely."""
    if not isinstance(raw_text, str):
        raise ValueError("JSON output from dnf5 needs-restarting must be text.")
    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("Empty JSON output from dnf5 needs-restarting.")
    payload: Any = _load_json_bounded(stripped)
    items = payload if isinstance(payload, list) else [payload]
    reboot_required = False
    packages: list[str] = []
    seen: set[str] = set()
    found_record = False
    for entry in items[:_MAX_JSON_ITEMS]:
        if not isinstance(entry, dict):
            continue
        raw_type = entry.get("type")
        if raw_type is not None and not isinstance(raw_type, str):
            continue
        entry_type = (raw_type or "").strip().casefold()
        if entry_type and entry_type != "reboot":
            continue
        raw_flag = entry.get("reboot_required")
        if isinstance(raw_flag, bool):
            found_record = True
            reboot_required = reboot_required or raw_flag
        raw_pkgs = entry.get("packages")
        if isinstance(raw_pkgs, list):
            for pkg in raw_pkgs[:_MAX_JSON_ITEMS]:
                if not isinstance(pkg, str):
                    continue
                cleaned = sanitize_display_text(pkg, max_length=160).strip()
                if cleaned and cleaned not in seen:
                    seen.add(cleaned)
                    packages.append(cleaned)
                    if len(packages) >= _MAX_JSON_ITEMS:
                        break
    if not found_record:
        raise ValueError("dnf5 needs-restarting JSON output omitted 'reboot_required'.")
    return reboot_required, tuple(sorted(packages, key=str.casefold))


def parse_dnf5_needs_restarting_services_json(raw_text: str) -> tuple[str, ...]:
    """Parse ``dnf5 needs-restarting --services --json`` stdout safely."""
    if not isinstance(raw_text, str):
        raise ValueError("JSON output from dnf5 needs-restarting must be text.")
    stripped = raw_text.strip()
    if not stripped:
        return ()
    payload: Any = _load_json_bounded(stripped)
    if not isinstance(payload, list):
        raise ValueError(
            "dnf5 needs-restarting --services --json did not return a list."
        )
    units: list[str] = []
    seen: set[str] = set()
    for entry in payload[:_MAX_JSON_ITEMS]:
        if not isinstance(entry, dict):
            continue
        raw_type = entry.get("type")
        if raw_type is not None and not isinstance(raw_type, str):
            continue
        entry_type = (raw_type or "").strip().casefold()
        if entry_type and entry_type != "unit":
            continue
        raw_unit = entry.get("unit")
        if not isinstance(raw_unit, str):
            continue
        cleaned = sanitize_display_text(raw_unit, max_length=160).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            units.append(cleaned)
    return tuple(sorted(units, key=str.casefold))


def resolve_dnf5_binary(explicit_path: str | None = None) -> str | None:
    """Locate the host ``dnf5`` executable if installed."""
    if explicit_path is not None:
        if (
            not isinstance(explicit_path, str)
            or not explicit_path
            or "\x00" in explicit_path
        ):
            return None
        if os.path.isfile(explicit_path) and os.access(explicit_path, os.X_OK):
            return explicit_path
        return None
    if os.path.isfile(DEFAULT_DNF5_BINARY) and os.access(DEFAULT_DNF5_BINARY, os.X_OK):
        return DEFAULT_DNF5_BINARY
    discovered = shutil.which("dnf5")
    if discovered and os.path.isfile(discovered) and os.access(discovered, os.X_OK):
        return discovered
    return None


def probe_dnf5_needs_restarting(
    *,
    environment: HostEnvironment | None = None,
    binary_path: str | None = None,
    runner: Runner = subprocess.run,
    timeout: float = _DEFAULT_PROBE_TIMEOUT_SECONDS,
    cancellation: threading.Event | None = None,
) -> Dnf5NeedsRestartingCliResult:
    """Run read-only ``dnf5 needs-restarting --json`` on eligible traditional hosts.

    ``dnf5 needs-restarting`` exits with ``0`` when clean and ``1`` when a
    reboot or service restart is needed, so both ``0`` and ``1`` are accepted as
    successful JSON responses.  Any missing plugin, sandbox block, or session
    D-Bus error (such as dnf5 issue #2562 for ``--services``) degrades cleanly
    without elevating privileges or raising.
    """
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive finite number")
    if cancellation is not None and cancellation.is_set():
        return Dnf5NeedsRestartingCliResult(cli_available=False)

    env = environment or detect_host_environment()
    if (
        env.kind is not HostEnvironmentKind.TRADITIONAL_FEDORA
        or env.is_flatpak
        or env.usr_read_only
        or env.ostree_booted
        or env.bootc_composefs
    ):
        return Dnf5NeedsRestartingCliResult(
            cli_available=False,
            probe_note=tr(
                "Host CLI verification via 'dnf5 needs-restarting' is disabled "
                "in this environment; showing transaction heuristic results."
            ),
        )

    dnf5_exe = resolve_dnf5_binary(binary_path)
    if dnf5_exe is None:
        return Dnf5NeedsRestartingCliResult(
            cli_available=False,
            probe_note=tr(
                "Host 'dnf5' CLI is unavailable; showing transaction heuristic results."
            ),
        )

    clean_env = get_clean_env()
    reboot_ok = False
    reboot_required = False
    reboot_packages: tuple[str, ...] = ()
    services: tuple[str, ...] = ()
    notes: list[str] = []

    try:
        reboot_proc = runner(
            [dnf5_exe, "needs-restarting", "--reboothint", "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
            env=clean_env,
        )
        if reboot_proc.returncode in (0, 1):
            stdout_text = _decode_bounded_output(reboot_proc.stdout)
            try:
                reboot_required, reboot_packages = (
                    parse_dnf5_needs_restarting_reboot_json(stdout_text)
                )
                reboot_ok = True
            except (ValueError, json.JSONDecodeError):
                notes.append(
                    tr(
                        "Installed 'dnf5 needs-restarting' output could not be parsed; "
                        "using Dendro's core-package heuristic."
                    )
                )
        else:
            notes.append(
                tr(
                    "Host 'dnf5 needs-restarting' plugin is not available; "
                    "using Dendro's core-package heuristic."
                )
            )
    except (OSError, subprocess.TimeoutExpired):
        notes.append(
            tr(
                "Host 'dnf5 needs-restarting' did not complete; "
                "using Dendro's core-package heuristic."
            )
        )

    if reboot_ok and (cancellation is None or not cancellation.is_set()):
        try:
            svc_proc = runner(
                [dnf5_exe, "needs-restarting", "--services", "--json"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
                env=clean_env,
            )
            if svc_proc.returncode in (0, 1):
                services = parse_dnf5_needs_restarting_services_json(
                    _decode_bounded_output(svc_proc.stdout)
                )
        except (OSError, subprocess.TimeoutExpired, ValueError, json.JSONDecodeError):
            pass

    return Dnf5NeedsRestartingCliResult(
        cli_available=reboot_ok,
        reboot_required=reboot_required,
        reboot_packages=reboot_packages,
        affected_services=services,
        probe_note="" if reboot_ok else " ".join(notes),
    )


def merge_restart_impact_reports(
    plan_report: RestartImpactReport,
    cli_result: Dnf5NeedsRestartingCliResult,
) -> RestartImpactReport:
    """Combine transaction-plan heuristics with optional host CLI verification."""
    combined_reboot_pkgs = tuple(
        sorted(
            set(plan_report.reboot_packages) | set(cli_result.reboot_packages),
            key=str.casefold,
        )
    )
    combined_services = tuple(
        sorted(
            set(plan_report.affected_services) | set(cli_result.affected_services),
            key=str.casefold,
        )
    )
    reboot_required = bool(plan_report.reboot_required or cli_result.reboot_required)
    session_restart = bool(plan_report.session_restart_recommended)
    has_impact = bool(reboot_required or session_restart or combined_services)

    if cli_result.cli_available and plan_report.has_any_impact:
        source = "dnf5_cli_and_plan"
    elif cli_result.cli_available:
        source = "dnf5_cli" if has_impact else "clean"
    else:
        source = "plan_heuristic" if has_impact else "clean"

    return RestartImpactReport(
        source=source,
        reboot_required=reboot_required,
        session_restart_recommended=session_restart,
        reboot_packages=combined_reboot_pkgs,
        session_packages=plan_report.session_packages,
        affected_services=combined_services,
        cli_probe_available=cli_result.cli_available,
        cli_probe_note=cli_result.probe_note,
    )


class RestartImpactSignals(QObject):
    """Signals emitted by ``RestartImpactWorker``."""

    completed = pyqtSignal(object)


class RestartImpactWorker(ShutdownSafeRunnable):
    """Assess post-update restart & service impact off the GUI thread."""

    def __init__(
        self,
        changes: Sequence[PlanChangeSnapshot],
        *,
        environment: HostEnvironment | None = None,
        probe_cli: bool = True,
        binary_path: str | None = None,
        runner: Runner = subprocess.run,
    ) -> None:
        super().__init__()
        self.changes = tuple(changes)
        self.environment = environment
        self.probe_cli = probe_cli
        self.binary_path = binary_path
        self.runner = runner
        self.signals = RestartImpactSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        plan_report = analyze_changes_restart_impact(self.changes)
        if self._is_cancelled.is_set():
            return
        if self.probe_cli:
            environment = (
                self.environment
                if self.environment is not None
                else detect_host_environment()
            )
            cli_result = probe_dnf5_needs_restarting(
                environment=environment,
                binary_path=self.binary_path,
                runner=self.runner,
                cancellation=self._is_cancelled,
            )
            merged = merge_restart_impact_reports(plan_report, cli_result)
        else:
            merged = plan_report
        if not self._is_cancelled.is_set():
            self.signals.completed.emit(merged)


__all__ = (
    "DEFAULT_DNF5_BINARY",
    "PACKAGE_SERVICE_UNITS",
    "Dnf5NeedsRestartingCliResult",
    "PlanChangeSnapshot",
    "RestartImpactReport",
    "RestartImpactSignals",
    "RestartImpactWorker",
    "Runner",
    "analyze_changes_restart_impact",
    "analyze_transaction_plan_restart_impact",
    "is_reboot_core_package",
    "is_session_restart_package",
    "mapped_service_units_for_package",
    "merge_restart_impact_reports",
    "parse_dnf5_needs_restarting_reboot_json",
    "parse_dnf5_needs_restarting_services_json",
    "probe_dnf5_needs_restarting",
    "resolve_dnf5_binary",
    "snapshot_plan_items",
)
