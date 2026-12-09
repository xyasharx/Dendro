# dendro/core/flatpak_system_update.py
"""
Update one system-wide Flatpak app through Flatpak's own privileged helper.

Scope is deliberately narrow: one app in the system-wide installation per request.
Runtimes, installs, uninstalls, and named system installations are not handled here.

How authorization works: the ``flatpak`` command runs as the logged-in user. It
forwards the change to ``org.freedesktop.Flatpak.SystemHelper``, which asks Polkit
to authorize it. Dendro never runs as root, never handles a password, and never
passes ``--noninteractive``, because that flag would stop Polkit from showing the
desktop agent's prompt. Where Polkit refuses, Flatpak's own message is shown.

Safety rules:
- Only the fixed binary ``/usr/bin/flatpak`` runs, with an argument list and no shell.
- The ref comes from a listing of installed apps and must match strict patterns, so
  an ID that starts with ``-`` can never reach Flatpak as an option.
- The installed Flatpak must be at least ``SYSTEM_MIN_VERSION``. Older releases
  lack fixes for the system helper, so they are refused.
- Only one host-affecting operation runs at a time. The request claims the shared
  ``HostOperationGate`` and releases it on every path. Without a gate the request
  is refused, so Dendro never runs an unguarded system change.
- Stdin is closed (``DEVNULL``), and the child gets ``get_clean_env()``.
- Inside a Flatpak sandbox the action is refused rather than bridged to the host.
- The result message states only what the app's version before and after shows.
"""

from __future__ import annotations

import re
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_common import (
    APP_ID_PATTERN,
    ARCH_PATTERN,
    BRANCH_PATTERN,
    FLATPAK_BINARY,
    MAX_STDERR_EXCERPT_CHARS,
    FlatpakUninstallError,
    flatpak_binary_present,
    run_flatpak_action_subprocess,
    sanitize_stderr_excerpt,
    validate_flatpak_ref,
)
from dendro.core.flatpak_inventory import FlatpakEntry
from dendro.core.flatpak_progress import FlatpakProgress
from dendro.core.flatpak_versions import (
    SYSTEM_SCOPE,
    read_installed_version,
    update_summary,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

# Flatpak names the system-wide installation "system" on Fedora (confirmed on a real
# machine); "default" is the internal id of the same installation in other builds.
SYSTEM_INSTALLATIONS: frozenset[str] = frozenset({"system", "default"})
SYSTEM_MIN_VERSION: tuple[int, int, int] = (1, 16, 4)
SYSTEM_RECOMMENDED_VERSION: tuple[int, int, int] = (1, 18, 6)
SYSTEM_UPDATE_TIMEOUT_SECONDS = 900  # downloads and authentication can take a while
VERSION_PROBE_TIMEOUT_SECONDS = 10
GATE_OWNER = "flatpak-system"

_APP_ID_PATTERN = APP_ID_PATTERN
_ARCH_PATTERN = ARCH_PATTERN
_BRANCH_PATTERN = BRANCH_PATTERN
_VERSION_PATTERN = re.compile(
    r"^[ \t]*Flatpak\s+(\d+)\.(\d+)(?:\.(\d+))?", re.MULTILINE
)

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]
Version = tuple[int, int, int]


@dataclass(frozen=True)
class SystemUpdateResult:
    """What one successful system update reports back to the dialog."""

    flatpak_version: Version
    summary: str


def is_system_app(entry: FlatpakEntry) -> bool:
    """True only for apps in the system-wide installation, the only scope handled here."""
    return entry.kind == "app" and entry.installation in SYSTEM_INSTALLATIONS


def system_app_ref(entry: FlatpakEntry) -> str:
    """Validate a system app entry and return its ref (``app/<id>/<arch>/<branch>``)."""
    if not is_system_app(entry):
        raise ValueError(
            "Only apps in the system-wide Flatpak installation can be updated here."
        )
    return validate_flatpak_ref(
        "app", entry.application_id, entry.arch, entry.branch, entry.ref
    )


def build_system_update_command(entry: FlatpakEntry) -> list[str]:
    """Return the exact argv that updates one system-wide app.

    ``--noninteractive`` is deliberately absent: it would stop Polkit from asking
    the desktop agent for authorization. ``-y`` only answers Flatpak's own CLI
    questions, which matters because stdin is closed.
    """
    ref = system_app_ref(entry)
    return [FLATPAK_BINARY, "--system", "update", "-y", ref]


def parse_flatpak_version(text: str) -> Version | None:
    """Parse the output of ``flatpak --version`` (for example ``Flatpak 1.16.6``)."""
    match = _VERSION_PATTERN.search(text)
    if match is None:
        return None
    major, minor, patch = match.groups()
    return (int(major), int(minor), int(patch or 0))


def format_version(version: Version) -> str:
    return ".".join(str(part) for part in version)


_flatpak_binary_present = flatpak_binary_present
_sanitize_excerpt = sanitize_stderr_excerpt


def _probe_version(runner: Runner) -> Version:
    """Read the installed Flatpak version, or refuse with a clear message."""
    try:
        result = runner(
            [FLATPAK_BINARY, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=VERSION_PROBE_TIMEOUT_SECONDS,
            env=get_clean_env(),
        )
    except subprocess.TimeoutExpired as error:
        raise FlatpakUninstallError(
            "Flatpak did not report its version in time. Nothing was changed."
        ) from error
    except OSError as error:
        raise FlatpakUninstallError(
            f"Could not start Flatpak: {type(error).__name__}. Nothing was changed."
        ) from error
    if result.returncode != 0:
        raise FlatpakUninstallError(
            "Could not read the Flatpak version. Nothing was changed."
        )
    version = parse_flatpak_version(result.stdout.decode("utf-8", errors="replace"))
    if version is None:
        raise FlatpakUninstallError(
            "Could not read the Flatpak version. Nothing was changed."
        )
    return version


def run_flatpak_system_update(
    entry: FlatpakEntry,
    *,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = _flatpak_binary_present,
    timeout: float | None = None,
) -> SystemUpdateResult:
    """Update one system-wide app. Blocking; call from a worker thread only."""
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("System-wide Flatpak update")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )
    if gate is None:
        raise FlatpakUninstallError(
            "Dendro could not confirm that no other system operation is running. "
            "Nothing was changed."
        )
    try:
        command = build_system_update_command(entry)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    conflict = gate.claim(GATE_OWNER, f"System-wide Flatpak update of {entry.name}")
    if conflict is not None:
        raise FlatpakUninstallError(
            f"Another system operation is running ({conflict.label}). "
            "Try again when it finishes. Nothing was changed."
        )
    try:
        version = _probe_version(runner)
        if version < SYSTEM_MIN_VERSION:
            raise FlatpakUninstallError(
                f"Flatpak {format_version(version)} is older than "
                f"{format_version(SYSTEM_MIN_VERSION)}, the minimum for system-wide "
                "actions. Update Flatpak first. Nothing was changed."
            )
        before = read_installed_version(entry, scope_flag=SYSTEM_SCOPE, runner=runner)
        limit = SYSTEM_UPDATE_TIMEOUT_SECONDS if timeout is None else timeout
        run_flatpak_action_subprocess(
            command,
            timeout=limit,
            env=get_clean_env(),
            action_noun="the update of",
            target_name=entry.name,
            runner=runner,
        )
        after = read_installed_version(entry, scope_flag=SYSTEM_SCOPE, runner=runner)
        return SystemUpdateResult(
            flatpak_version=version,
            summary=update_summary(entry.name, before, after),
        )
    finally:
        gate.release(GATE_OWNER)


class FlatpakSystemUpdateSignals(QObject):
    """Results carry the request serial so the UI can drop superseded results."""

    succeeded = pyqtSignal(int, str)  # serial, finished message for the status line
    failed = pyqtSignal(int, str)  # serial, user-presentable detail
    progress = pyqtSignal(int, object)  # serial, FlatpakProgress snapshot


class FlatpakSystemUpdateWorker(ShutdownSafeRunnable):
    """Runs one system-wide update off the UI thread and reports exactly one result."""

    def __init__(
        self,
        request_serial: int,
        entry: FlatpakEntry,
        *,
        gate: HostOperationGate | None,
        action: Callable[[], SystemUpdateResult] | None = None,
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.request_serial = request_serial
        self.entry = entry
        self.signals = FlatpakSystemUpdateSignals()
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()
        self._action: Callable[[], SystemUpdateResult] = action or (
            lambda: run_flatpak_system_update(entry, gate=gate)
        )

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    def report_progress(self, snapshot: FlatpakProgress) -> None:
        """Called on the worker's reader thread. The UI receives it as a queued signal."""
        if not self._is_cancelled.is_set():
            self.signals.progress.emit(self.request_serial, snapshot)

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            result = self._action()
        except FlatpakUninstallError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error while trying to update: {type(error).__name__}.",
                )
            return
        message = result.summary
        if result.flatpak_version < SYSTEM_RECOMMENDED_VERSION:
            message += (
                f" Flatpak {format_version(result.flatpak_version)} is older than the "
                f"recommended {format_version(SYSTEM_RECOMMENDED_VERSION)}. "
                "Consider updating Flatpak."
            )
        if not self._is_cancelled.is_set():
            self.signals.succeeded.emit(self.request_serial, message)


__all__ = (
    "GATE_OWNER",
    "MAX_STDERR_EXCERPT_CHARS",
    "SYSTEM_MIN_VERSION",
    "SYSTEM_RECOMMENDED_VERSION",
    "FlatpakSystemUpdateWorker",
    "SystemUpdateResult",
    "build_system_update_command",
    "is_system_app",
    "parse_flatpak_version",
    "run_flatpak_system_update",
    "system_app_ref",
)
