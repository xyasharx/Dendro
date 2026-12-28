# dendro/core/flatpak_system_update.py
"""
Update one system-wide Flatpak app through Flatpak's own privileged helper.

Scope is deliberately narrow: one app in the system-wide installation per request.
Runtimes, installs, uninstalls, and named system installations are not handled here.

How authorization works: the ``flatpak`` command runs as the logged-in user. It
forwards the change to ``org.freedesktop.Flatpak.SystemHelper``, which asks Polkit
to authorize it. Dendro never runs as root, never handles a password, and never
passes ``--noninteractive``, so ``FlatpakCliTransaction`` emits progress lines and
Polkit interaction stays enabled on Flatpak 1.19.0+. Note that on Flatpak <= 1.18.x,
passing ``-y`` (``--assumeyes``) also called ``flatpak_transaction_set_no_interaction``
(fixed in Flatpak 1.19.0, commit ``0717cd1685`` / PR #6744): active local desktop
updates (``allow_active=yes``) and ``wheel`` uninstalls succeed without a prompt,
while sessions that require an interactive admin prompt receive a Polkit denial on
Flatpak < 1.19. Where Polkit refuses, Flatpak's own message is shown (with a short
hint when running Flatpak < 1.19).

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

import itertools
import re
import subprocess
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import (
    CancellableRunner,
    FlatpakCancelled,
    runner_without_on_line,
)
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    MAX_STDERR_EXCERPT_CHARS,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    run_flatpak_action_subprocess,
    sanitize_display_text,
    validate_flatpak_ref,
    validate_timeout,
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
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

Version = tuple[int, int, int]

# Flatpak names the system-wide installation "system" on Fedora (confirmed on a real
# machine); "default" is the internal id of the same installation in other builds.
SYSTEM_INSTALLATIONS: Final[frozenset[str]] = frozenset({"system", "default"})
# Version floors, checked against upstream, not against an RPM EVR: Fedora 45
# ships ``flatpak-1.19.0^really1.18.6``, so package metadata advertises 1.19.0
# while ``flatpak --version`` (the only thing this module parses) prints 1.18.6.
# * Minimum 1.16.4: the system-helper and CLI behaviour this module drives.
# * Recommended 1.18.6 (upstream's current stable branch, 2026-11-24): 1.18.4
#   fixed CVE-2026-97023 … CVE-2026-97029 (privileged file overwrite/deletion
#   during install, token visibility, temp-dir permissions, .desktop and D-Bus
#   allowlist handling, signal-driven DoS) and 1.18.6 fixed CVE-2026-133842
#   (extra-data creating setuid root files on the host) and CVE-2026-133845
#   (sandbox escape through flatpak-portal fd passing) - all reachable through
#   the app installs and updates Dendro drives. Fedora 44 (1.18.6) and Fedora 45
#   (1.19.0^really1.18.6) both satisfy it, so the notice is actionable.
# * 1.19.0: ``-y`` no longer implies ``flatpak_transaction_set_no_interaction``,
#   which is what keeps Polkit prompts interactive (see the module docstring).
SYSTEM_MIN_VERSION: Final[Version] = (1, 16, 4)
SYSTEM_RECOMMENDED_VERSION: Final[Version] = (1, 18, 6)
SYSTEM_POLKIT_INTERACTIVE_MIN_VERSION: Final[Version] = (1, 19, 0)
SYSTEM_UPDATE_TIMEOUT_SECONDS: Final[int] = 900  # downloads and auth can take a while
VERSION_PROBE_TIMEOUT_SECONDS: Final[int] = 10
GATE_OWNER: Final[str] = "flatpak-system"
_MAX_VERSION_OUTPUT_BYTES: Final[int] = 4096
_GATE_OWNER_SEQ = itertools.count(1)
_POLKIT_NO_INTERACTION_HINT: Final[str] = (
    "Flatpak before 1.19 suppresses Polkit prompts with -y; retry in a terminal."
)

_VERSION_PATTERN = re.compile(
    r"^[ \t]*Flatpak\s+(\d{1,6})\.(\d{1,6})(?:\.(\d{1,6}))?(?![0-9])",
    re.MULTILINE | re.ASCII,
)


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
            "Only apps in the system-wide Flatpak installation can be changed here."
        )
    return validate_flatpak_ref(
        "app", entry.application_id, entry.arch, entry.branch, entry.ref
    )


def build_system_update_command(entry: FlatpakEntry) -> list[str]:
    """Return the exact argv that updates one system-wide app.

    ``--noninteractive`` is deliberately absent so ``FlatpakCliTransaction`` emits
    progress lines and Flatpak 1.19.0+ keeps interactive Polkit prompts enabled.
    ``-y`` answers Flatpak's own CLI prompts because stdin is closed (on Flatpak
    <= 1.18.x, ``-y`` also enabled ``no_interaction``; see module docstring).
    """
    ref = system_app_ref(entry)
    return [FLATPAK_BINARY, "--system", "update", "-y", ref]


def parse_flatpak_version(text: str) -> Version | None:
    """Parse the output of ``flatpak --version`` (for example ``Flatpak 1.16.6``)."""
    if not isinstance(text, str):
        return None
    match = _VERSION_PATTERN.search(text)
    if match is None:
        return None
    major, minor, patch = match.groups()
    return (int(major), int(minor), int(patch or 0))


def format_version(version: Version) -> str:
    return ".".join(str(part) for part in version)


def _new_gate_owner() -> str:
    """Return a unique ``HostOperationGate`` owner token for one system Flatpak run.

    ``HostOperationGate.claim`` is idempotent for the same owner, so concurrent
    system-wide Flatpak actions must each use a distinct owner identifier instead of
    sharing the constant ``GATE_OWNER`` string.
    """
    return f"{GATE_OWNER}:{next(_GATE_OWNER_SEQ)}"


def _probe_version(runner: Runner) -> Version:
    """Read the installed Flatpak version, or refuse with a clear message."""
    try:
        with runner_without_on_line(runner):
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
    raw_stdout = result.stdout or b""
    if not isinstance(raw_stdout, (bytes, bytearray, memoryview)):
        raise FlatpakUninstallError(
            "Could not read the Flatpak version. Nothing was changed."
        )
    text = bytes(raw_stdout[:_MAX_VERSION_OUTPUT_BYTES]).decode(
        "utf-8", errors="replace"
    )
    version = parse_flatpak_version(text)
    if version is None:
        raise FlatpakUninstallError(
            "Could not read the Flatpak version. Nothing was changed."
        )
    return version


@contextmanager
def system_flatpak_operation(
    *,
    gate: HostOperationGate | None,
    label: str,
    runner: Runner,
) -> Iterator[Version]:
    """Claim the shared gate with a unique owner, verify Flatpak version, and release."""
    if gate is None:
        raise FlatpakUninstallError(
            "Dendro could not confirm that no other system operation is running. "
            "Nothing was changed."
        )
    clean_label = sanitize_display_text(label) or "System-wide Flatpak operation"
    owner = _new_gate_owner()
    conflict = gate.claim(owner, clean_label)
    if conflict is not None:
        conflict_label = sanitize_display_text(conflict.label) or "another operation"
        raise FlatpakUninstallError(
            f"Another system operation is running ({conflict_label}). "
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
        yield version
    finally:
        gate.release(owner)


def run_system_flatpak_subprocess(
    command: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None,
    action_noun: str,
    target_name: str,
    flatpak_version: Version,
    runner: Runner = subprocess.run,
) -> subprocess.CompletedProcess[bytes]:
    """Run one system-wide Flatpak command with Flatpak < 1.19 Polkit denial guidance."""
    try:
        return run_flatpak_action_subprocess(
            command,
            timeout=timeout,
            env=env,
            action_noun=action_noun,
            target_name=target_name,
            runner=runner,
        )
    except FlatpakCancelled:
        raise
    except FlatpakUninstallError as error:
        if (
            flatpak_version < SYSTEM_POLKIT_INTERACTIVE_MIN_VERSION
            and "not allowed for user" in error.detail.lower()
            and _POLKIT_NO_INTERACTION_HINT not in error.detail
        ):
            raise FlatpakUninstallError(
                f"{error.detail} {_POLKIT_NO_INTERACTION_HINT}"
            ) from error
        raise


def run_flatpak_system_update(
    entry: FlatpakEntry,
    *,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> SystemUpdateResult:
    """Update one system-wide app. Blocking; call from a worker thread only."""
    limit = validate_timeout(
        SYSTEM_UPDATE_TIMEOUT_SECONDS if timeout is None else timeout
    )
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

    display_name = sanitize_display_text(entry.name) or entry.application_id
    with system_flatpak_operation(
        gate=gate,
        label=f"System-wide Flatpak update of {display_name}",
        runner=runner,
    ) as version:
        before = read_installed_version(entry, scope_flag=SYSTEM_SCOPE, runner=runner)
        run_system_flatpak_subprocess(
            command,
            timeout=limit,
            env=get_clean_env(),
            action_noun="the update of",
            target_name=display_name,
            flatpak_version=version,
            runner=runner,
        )
        try:
            after = read_installed_version(
                entry, scope_flag=SYSTEM_SCOPE, runner=runner
            )
        except FlatpakCancelled:
            # The update itself already exited 0; never report it as cancelled.
            after = None
        return SystemUpdateResult(
            flatpak_version=version,
            summary=update_summary(display_name, before, after),
        )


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
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.entry = entry
        self.signals = FlatpakSystemUpdateSignals()
        if action is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()
        if action is not None:
            self._action: Callable[[], SystemUpdateResult] = action
        else:
            default_runner: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._action = lambda: run_flatpak_system_update(
                entry, gate=gate, runner=default_runner
            )

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    def report_progress(self, snapshot: FlatpakProgress) -> None:
        """Called on the worker's reader thread. The UI receives it as a queued signal."""
        if self._is_cancelled.is_set():
            return
        try:
            self.signals.progress.emit(self.request_serial, snapshot)
        except RuntimeError as exc:
            if not is_deleted_qobject_error(exc):
                raise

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
    "SYSTEM_INSTALLATIONS",
    "SYSTEM_MIN_VERSION",
    "SYSTEM_POLKIT_INTERACTIVE_MIN_VERSION",
    "SYSTEM_RECOMMENDED_VERSION",
    "SYSTEM_UPDATE_TIMEOUT_SECONDS",
    "VERSION_PROBE_TIMEOUT_SECONDS",
    "FlatpakSystemUpdateSignals",
    "FlatpakSystemUpdateWorker",
    "SystemUpdateResult",
    "Version",
    "build_system_update_command",
    "format_version",
    "is_system_app",
    "parse_flatpak_version",
    "run_flatpak_system_update",
    "run_system_flatpak_subprocess",
    "system_app_ref",
    "system_flatpak_operation",
)
