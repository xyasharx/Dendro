# dendro/core/flatpak_maintenance.py
"""
Flatpak unused runtime cleanup and full-installation updates on RPM/Atomic hosts.

Scope & Safety Rules:
- Only executes the fixed binary ``/usr/bin/flatpak`` with validated argv lists
  and no shell. Stdin is closed (``DEVNULL``) and ``get_clean_env()`` is used.
- Inside a Flatpak sandbox (``is_running_in_flatpak()``) all discovery and
  mutation actions refuse cleanly instead of bridging to the host.
- Per-user actions pass ``--user``; system-wide actions pass ``--system``,
  verify ``Flatpak >= SYSTEM_MIN_VERSION``, claim the shared
  ``HostOperationGate``, and deliberately omit ``--noninteractive`` so
  Flatpak's own Polkit helper can display an authentication prompt.
- ``flatpak update -y`` never uses ``--noninteractive`` so ``FlatpakProgress``
  continues receiving download progress lines, steps, speed, and ETA.
"""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    FlatpakUninstallError,
    flatpak_binary_present,
    run_flatpak_action_subprocess,
    sanitize_stderr_excerpt,
)
from dendro.core.flatpak_inventory import (
    _COLUMNS,
    MAX_FLATPAK_OUTPUT_BYTES,
    FlatpakEntry,
    FlatpakInventoryError,
    parse_flatpak_list_output,
)
from dendro.core.flatpak_progress import (
    FlatpakProgress,
    ProgressTracker,
    progress_line_handler,
)
from dendro.core.flatpak_system_update import (
    GATE_OWNER,
    SYSTEM_MIN_VERSION,
    _probe_version,
    format_version,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

MAINTENANCE_TIMEOUT_SECONDS: Final[int] = 900
UNUSED_PREVIEW_TIMEOUT_SECONDS: Final[int] = 45
VALID_SCOPES: Final[tuple[str, ...]] = ("user", "system")

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


@dataclass(frozen=True)
class UnusedRuntimesPreview:
    """Preview of unused Flatpak runtimes ready to be reclaimed."""

    entries: tuple[FlatpakEntry, ...]
    warnings: tuple[str, ...] = ()

    @property
    def total_bytes(self) -> int:
        return sum(entry.installed_size_bytes or 0 for entry in self.entries)

    @property
    def scopes(self) -> tuple[str, ...]:
        present: list[str] = []
        if any(e.installation == "user" for e in self.entries):
            present.append("user")
        if any(e.installation in ("system", "default") for e in self.entries):
            present.append("system")
        return tuple(present)


def normalize_scope(scope: str) -> str:
    cleaned = str(scope or "").strip().lower()
    if cleaned == "default":
        return "system"
    if cleaned not in VALID_SCOPES:
        raise ValueError(f"Invalid Flatpak installation scope: {scope!r}")
    return cleaned


def build_unused_list_command(scope: str) -> list[str]:
    """Return argv for listing unused Flatpak runtimes in ``scope``."""
    norm = normalize_scope(scope)
    return [
        FLATPAK_BINARY,
        f"--{norm}",
        "list",
        "--unused",
        f"--columns={','.join(_COLUMNS)}",
    ]


def build_unused_cleanup_command(scope: str) -> list[str]:
    """Return argv for removing unused runtimes in ``scope``.

    ``--noninteractive`` is omitted for ``--system`` so Polkit prompts work.
    """
    norm = normalize_scope(scope)
    if norm == "system":
        return [FLATPAK_BINARY, "--system", "uninstall", "-y", "--unused"]
    return [FLATPAK_BINARY, "--user", "uninstall", "--noninteractive", "-y", "--unused"]


def build_update_all_command(scope: str) -> list[str]:
    """Return argv for updating all installed Flatpak apps and runtimes in ``scope``.

    ``--noninteractive`` is omitted so Flatpak prints progress lines and allows
    Polkit prompts for ``--system``.
    """
    norm = normalize_scope(scope)
    return [FLATPAK_BINARY, f"--{norm}", "update", "-y"]


def load_unused_flatpak_runtimes(
    scopes: Sequence[str] = VALID_SCOPES,
    *,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = UNUSED_PREVIEW_TIMEOUT_SECONDS,
) -> UnusedRuntimesPreview:
    """Query unused Flatpak runtimes across requested scopes."""
    if in_sandbox():
        raise FlatpakInventoryError(
            flatpak_read_only_unavailable("Flatpak unused runtime inspection")
        )
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    normalized_scopes: list[str] = []
    for scope in scopes:
        norm = normalize_scope(scope)
        if norm not in normalized_scopes:
            normalized_scopes.append(norm)

    entries: list[FlatpakEntry] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()
    clean_env = get_clean_env()

    for scope in normalized_scopes:
        cmd = build_unused_list_command(scope)
        try:
            proc = runner(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
                env=clean_env,
            )
        except subprocess.TimeoutExpired as error:
            raise FlatpakInventoryError(
                f"Flatpak unused runtime query did not finish within {int(timeout)} seconds."
            ) from error
        except OSError as error:
            raise FlatpakInventoryError(
                f"Could not start Flatpak: {type(error).__name__}."
            ) from error

        if proc.returncode != 0:
            excerpt = sanitize_stderr_excerpt(proc.stderr or b"")
            if excerpt:
                warnings.append(f"{scope}: {excerpt}")
            else:
                warnings.append(
                    f"{scope}: Flatpak exited with status {proc.returncode}."
                )
            continue

        raw_stdout = proc.stdout or b""
        if len(raw_stdout) > MAX_FLATPAK_OUTPUT_BYTES:
            raise FlatpakInventoryError("Flatpak output was too large to read safely.")
        try:
            text = raw_stdout.decode("utf-8")
        except UnicodeDecodeError as error:
            raise FlatpakInventoryError(
                "Flatpak output was not valid UTF-8."
            ) from error

        parsed = parse_flatpak_list_output(text, "runtime")
        for entry in parsed:
            key = (entry.installation, entry.ref)
            if key not in seen:
                seen.add(key)
                entries.append(entry)

    if warnings and not entries and len(warnings) == len(normalized_scopes):
        raise FlatpakInventoryError(" ".join(warnings))
    return UnusedRuntimesPreview(entries=tuple(entries), warnings=tuple(warnings))


def run_flatpak_unused_cleanup(
    scopes: Sequence[str],
    *,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> str:
    """Remove unused Flatpak runtimes in ``scopes``."""
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("Flatpak unused runtime cleanup")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    normalized: list[str] = []
    for scope in scopes:
        try:
            norm = normalize_scope(scope)
        except ValueError as error:
            raise FlatpakUninstallError(str(error)) from error
        if norm not in normalized:
            normalized.append(norm)
    if not normalized:
        return "No unused runtimes to remove."

    limit = MAINTENANCE_TIMEOUT_SECONDS if timeout is None else timeout
    clean_env = get_clean_env()

    if "system" in normalized:
        if gate is None:
            raise FlatpakUninstallError(
                "Dendro could not confirm that no other system operation is running. "
                "Nothing was changed."
            )
        conflict = gate.claim(GATE_OWNER, "System-wide Flatpak unused runtime cleanup")
        if conflict is not None:
            raise FlatpakUninstallError(
                f"Another system operation is running ({conflict.label}). "
                "Try again when it finishes. Nothing was changed."
            )
    try:
        if "system" in normalized:
            version = _probe_version(runner)
            if version < SYSTEM_MIN_VERSION:
                raise FlatpakUninstallError(
                    f"Flatpak {format_version(version)} is older than "
                    f"{format_version(SYSTEM_MIN_VERSION)}, the minimum for system-wide "
                    "actions. Update Flatpak first. Nothing was changed."
                )
        for scope in normalized:
            command = build_unused_cleanup_command(scope)
            if cancellable is not None and runner is subprocess.run:
                cancellable.run_action(
                    command,
                    timeout=limit,
                    env=clean_env,
                    action_noun="cleaning unused runtimes in",
                    target_name=f"{scope} installation",
                )
            else:
                run_flatpak_action_subprocess(
                    command,
                    timeout=limit,
                    env=clean_env,
                    action_noun="cleaning unused runtimes in",
                    target_name=f"{scope} installation",
                    runner=runner,
                )
    finally:
        if "system" in normalized and gate is not None:
            gate.release(GATE_OWNER)

    scope_desc = " and ".join(normalized)
    return f"Removed unused Flatpak runtimes ({scope_desc})."


def run_flatpak_update_all(
    scopes: Sequence[str],
    *,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    on_progress: Callable[[FlatpakProgress], None] | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> str:
    """Update all installed Flatpak apps and runtimes in ``scopes``."""
    if in_sandbox():
        raise FlatpakUninstallError(flatpak_read_only_unavailable("Flatpak update all"))
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    normalized: list[str] = []
    for scope in scopes:
        try:
            norm = normalize_scope(scope)
        except ValueError as error:
            raise FlatpakUninstallError(str(error)) from error
        if norm not in normalized:
            normalized.append(norm)
    if not normalized:
        normalized = ["user"]

    limit = MAINTENANCE_TIMEOUT_SECONDS if timeout is None else timeout
    clean_env = get_clean_env()

    if "system" in normalized:
        if gate is None:
            raise FlatpakUninstallError(
                "Dendro could not confirm that no other system operation is running. "
                "Nothing was changed."
            )
        conflict = gate.claim(GATE_OWNER, "System-wide Flatpak update all")
        if conflict is not None:
            raise FlatpakUninstallError(
                f"Another system operation is running ({conflict.label}). "
                "Try again when it finishes. Nothing was changed."
            )
    try:
        if "system" in normalized:
            version = _probe_version(runner)
            if version < SYSTEM_MIN_VERSION:
                raise FlatpakUninstallError(
                    f"Flatpak {format_version(version)} is older than "
                    f"{format_version(SYSTEM_MIN_VERSION)}, the minimum for system-wide "
                    "actions. Update Flatpak first. Nothing was changed."
                )
        for scope in normalized:
            command = build_update_all_command(scope)
            line_handler = (
                progress_line_handler(ProgressTracker(on_progress))
                if on_progress is not None
                else None
            )
            if cancellable is not None and runner is subprocess.run:
                cancellable.run_action(
                    command,
                    timeout=limit,
                    env=clean_env,
                    action_noun="updating all Flatpaks in",
                    target_name=f"{scope} installation",
                    on_line=line_handler,
                )
            else:
                run_flatpak_action_subprocess(
                    command,
                    timeout=limit,
                    env=clean_env,
                    action_noun="updating all Flatpaks in",
                    target_name=f"{scope} installation",
                    runner=runner,
                )
    finally:
        if "system" in normalized and gate is not None:
            gate.release(GATE_OWNER)

    scope_desc = " and ".join(normalized)
    return f"Updated Flatpak apps and runtimes ({scope_desc})."


class FlatpakUnusedPreviewSignals(QObject):
    loaded = pyqtSignal(int, object)  # serial, UnusedRuntimesPreview
    failed = pyqtSignal(int, str)  # serial, detail


class FlatpakUnusedPreviewWorker(ShutdownSafeRunnable):
    """Background worker that discovers unused Flatpak runtimes."""

    def __init__(
        self,
        request_serial: int,
        scopes: Sequence[str] = VALID_SCOPES,
        *,
        loader: Callable[[], UnusedRuntimesPreview] | None = None,
    ):
        super().__init__()
        self.request_serial = request_serial
        self.signals = FlatpakUnusedPreviewSignals()
        self._loader = loader or (lambda: load_unused_flatpak_runtimes(scopes))
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            preview = self._loader()
        except FlatpakInventoryError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error checking unused Flatpak runtimes: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, preview)


class FlatpakMaintenanceSignals(QObject):
    succeeded = pyqtSignal(int, str)
    failed = pyqtSignal(int, str)
    progress = pyqtSignal(int, object)


class FlatpakMaintenanceWorker(ShutdownSafeRunnable):
    """Runs bulk Flatpak update-all or unused-runtime cleanup off the UI thread."""

    def __init__(
        self,
        request_serial: int,
        operation: str,
        *,
        action: Callable[[], str],
        cancellable: CancellableRunner | None = None,
    ):
        super().__init__()
        self.request_serial = request_serial
        self.operation = operation
        self.signals = FlatpakMaintenanceSignals()
        self._action = action
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    def report_progress(self, snapshot: FlatpakProgress) -> None:
        if not self._is_cancelled.is_set():
            self.signals.progress.emit(self.request_serial, snapshot)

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
                    f"Unexpected error during Flatpak {self.operation}: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.succeeded.emit(self.request_serial, message)


__all__ = (
    "MAINTENANCE_TIMEOUT_SECONDS",
    "UNUSED_PREVIEW_TIMEOUT_SECONDS",
    "VALID_SCOPES",
    "FlatpakMaintenanceSignals",
    "FlatpakMaintenanceWorker",
    "FlatpakUnusedPreviewSignals",
    "FlatpakUnusedPreviewWorker",
    "UnusedRuntimesPreview",
    "build_unused_cleanup_command",
    "build_unused_list_command",
    "build_update_all_command",
    "load_unused_flatpak_runtimes",
    "normalize_scope",
    "run_flatpak_unused_cleanup",
    "run_flatpak_update_all",
)
