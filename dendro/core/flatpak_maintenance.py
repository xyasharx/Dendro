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
  ``HostOperationGate`` with a unique per-run owner via
  ``system_flatpak_operation``, and deliberately omit ``--noninteractive`` so
  ``FlatpakCliTransaction`` emits live progress lines and Flatpak 1.19.0+ keeps
  interactive Polkit prompts enabled.
- Note on upstream Flatpak ``<= 1.18.x``: passing ``-y`` calls
  ``flatpak_transaction_set_no_interaction(..., TRUE)``, suppressing Polkit
  prompts for ``--system`` updates/uninstalls unless a Polkit rule permits the
  action (e.g., active local ``wheel`` users). ``run_system_flatpak_subprocess``
  surfaces guidance when Flatpak reports ``not allowed for user`` before 1.19.
- ``flatpak update -y`` never uses ``--noninteractive`` so ``FlatpakProgress``
  continues receiving download progress lines, steps, speed, and ETA.
"""

from __future__ import annotations

import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner, FlatpakCancelled
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    format_timeout_seconds,
    run_flatpak_action_subprocess,
    sanitize_display_text,
    sanitize_stderr_excerpt,
    validate_timeout,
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
    progress_line_handler,
)
from dendro.core.flatpak_system_update import (
    SYSTEM_INSTALLATIONS,
    Version,
    run_system_flatpak_subprocess,
    system_flatpak_operation,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

MAINTENANCE_TIMEOUT_SECONDS: Final[int] = 900
UNUSED_PREVIEW_TIMEOUT_SECONDS: Final[int] = 45
VALID_SCOPES: Final[tuple[str, ...]] = ("user", "system")

_NOTHING_CHANGED_SUFFIX: Final[str] = " Nothing was changed."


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
        if any(e.installation in SYSTEM_INSTALLATIONS for e in self.entries):
            present.append("system")
        return tuple(present)


def normalize_scope(scope: str) -> str:
    """Normalize a Flatpak scope string to ``'user'`` or ``'system'``."""
    if not isinstance(scope, str):
        raise ValueError(f"Invalid Flatpak installation scope: {scope!r}")
    cleaned = scope.strip().lower()
    if cleaned == "default":
        return "system"
    if cleaned not in VALID_SCOPES:
        raise ValueError(f"Invalid Flatpak installation scope: {scope!r}")
    return cleaned


def normalize_scopes(scopes: Sequence[str]) -> tuple[str, ...]:
    """Normalize and deduplicate a sequence of Flatpak scopes in order."""
    if isinstance(scopes, (str, bytes, bytearray)):
        raise ValueError("scopes must be a sequence of scope names, not a string.")
    normalized: list[str] = []
    for scope in scopes:
        norm = normalize_scope(scope)
        if norm not in normalized:
            normalized.append(norm)
    return tuple(normalized)


_DEFAULT_SUBPROCESS_RUN: Final[Runner] = subprocess.run


def _select_runner(runner: Runner, cancellable: CancellableRunner | None) -> Runner:
    """Prefer ``cancellable`` when the caller did not supply a custom ``runner``."""
    if cancellable is not None and runner is _DEFAULT_SUBPROCESS_RUN:
        return cancellable
    return runner


def _remaining_timeout(
    deadline: float, total_timeout: float, query_label: str
) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FlatpakInventoryError(
            f"{query_label} did not finish within "
            f"{format_timeout_seconds(total_timeout)} seconds."
        )
    return remaining


def _run_readonly_flatpak(
    command: Sequence[str],
    *,
    runner: Runner,
    timeout: float,
    total_timeout: float,
    env: Mapping[str, str],
    query_label: str,
    size_error: str,
    utf8_error: str,
    type_error: str = "Flatpak returned unexpected stdout data.",
    max_bytes: int = MAX_FLATPAK_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    """Run one read-only Flatpak query with bounded UTF-8 decoding on success."""
    try:
        proc = runner(
            list(command),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as error:
        raise FlatpakInventoryError(
            f"{query_label} did not finish within "
            f"{format_timeout_seconds(total_timeout)} seconds."
        ) from error
    except OSError as error:
        raise FlatpakInventoryError(
            f"Could not start Flatpak: {type(error).__name__}."
        ) from error

    raw_stderr = proc.stderr
    stderr_bytes: bytes | bytearray | memoryview = (
        raw_stderr if isinstance(raw_stderr, (bytes, bytearray, memoryview)) else b""
    )
    stderr_excerpt = sanitize_stderr_excerpt(stderr_bytes)

    if proc.returncode != 0:
        return proc.returncode, "", stderr_excerpt

    raw_stdout = proc.stdout
    if raw_stdout is None:
        return 0, "", stderr_excerpt
    if not isinstance(raw_stdout, (bytes, bytearray, memoryview)):
        raise FlatpakInventoryError(type_error)
    stdout_view = memoryview(raw_stdout)
    if stdout_view.nbytes > max_bytes:
        raise FlatpakInventoryError(size_error)
    try:
        text = stdout_view.tobytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise FlatpakInventoryError(utf8_error) from error
    return 0, text, stderr_excerpt


def _canonical_installation(installation: str) -> str:
    cleaned = installation.strip().lower()
    if cleaned in SYSTEM_INSTALLATIONS:
        return "system"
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

    ``--noninteractive`` is omitted for ``--system`` so Flatpak 1.19.0+ keeps
    interactive Polkit prompts enabled.
    """
    norm = normalize_scope(scope)
    if norm == "system":
        return [FLATPAK_BINARY, "--system", "uninstall", "-y", "--unused"]
    return [FLATPAK_BINARY, "--user", "uninstall", "--noninteractive", "-y", "--unused"]


def build_update_all_command(scope: str) -> list[str]:
    """Return argv for updating all installed Flatpak apps and runtimes in ``scope``.

    ``--noninteractive`` is omitted so Flatpak prints progress lines and allows
    Polkit prompts for ``--system`` on Flatpak 1.19.0+.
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
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(
            flatpak_read_only_unavailable("Flatpak unused runtime inspection")
        )
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    normalized_scopes = normalize_scopes(scopes)
    if not normalized_scopes:
        return UnusedRuntimesPreview(entries=(), warnings=())

    entries: list[FlatpakEntry] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()
    clean_env = get_clean_env()
    deadline = time.monotonic() + total_timeout

    for scope in normalized_scopes:
        remaining = _remaining_timeout(
            deadline, total_timeout, "Flatpak unused runtime query"
        )
        cmd = build_unused_list_command(scope)
        rc, text, excerpt = _run_readonly_flatpak(
            cmd,
            runner=runner,
            timeout=remaining,
            total_timeout=total_timeout,
            env=clean_env,
            query_label="Flatpak unused runtime query",
            size_error="Flatpak output was too large to read safely.",
            utf8_error="Flatpak output was not valid UTF-8.",
        )
        if rc != 0:
            if excerpt:
                warnings.append(f"{scope}: {excerpt}")
            else:
                warnings.append(f"{scope}: Flatpak exited with status {rc}.")
            continue

        for entry in parse_flatpak_list_output(text, "runtime"):
            key = (_canonical_installation(entry.installation), entry.ref)
            if key not in seen:
                seen.add(key)
                entries.append(entry)

    if warnings and not entries and len(warnings) == len(normalized_scopes):
        raise FlatpakInventoryError(" ".join(warnings))
    return UnusedRuntimesPreview(entries=tuple(entries), warnings=tuple(warnings))


def _annotate_partial_failure(
    error: FlatpakUninstallError, completed: Sequence[str]
) -> FlatpakUninstallError:
    if not completed:
        return error
    detail = error.detail
    detail = detail.removesuffix(_NOTHING_CHANGED_SUFFIX)
    done = ", ".join(completed)
    return FlatpakUninstallError(f"{detail} Already completed: {done}.")


def _run_scoped_maintenance(
    scopes: Sequence[str],
    *,
    sandbox_label: str,
    gate_label: str,
    action_noun: str,
    command_builder: Callable[[str], list[str]],
    success_prefix: str,
    empty_result: str | None,
    gate: HostOperationGate | None,
    runner: Runner,
    cancellable: CancellableRunner | None,
    on_progress: Callable[[FlatpakProgress], None] | None,
    in_sandbox: Callable[[], bool],
    binary_present: Callable[[], bool],
    timeout: float | None,
) -> str:
    limit = (
        float(MAINTENANCE_TIMEOUT_SECONDS)
        if timeout is None
        else validate_timeout(timeout)
    )
    if in_sandbox():
        raise FlatpakUninstallError(flatpak_read_only_unavailable(sandbox_label))
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    try:
        normalized = normalize_scopes(scopes)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error
    if not normalized:
        if empty_result is not None:
            return empty_result
        normalized = ("user",)

    clean_env = get_clean_env()
    effective_runner = _select_runner(runner, cancellable)
    scope_ctx: AbstractContextManager[Version | None] = (
        system_flatpak_operation(gate=gate, label=gate_label, runner=effective_runner)
        if "system" in normalized
        else nullcontext(None)
    )

    completed: list[str] = []
    with scope_ctx as version:
        for scope in normalized:
            command = command_builder(scope)
            target_name = f"{scope} installation"
            progress_runner = (
                effective_runner
                if (
                    on_progress is not None
                    and isinstance(effective_runner, CancellableRunner)
                )
                else None
            )
            if progress_runner is not None and on_progress is not None:
                progress_runner.set_on_line(progress_line_handler(on_progress))
            try:
                if scope == "system" and version is not None:
                    run_system_flatpak_subprocess(
                        command,
                        timeout=limit,
                        env=clean_env,
                        action_noun=action_noun,
                        target_name=target_name,
                        flatpak_version=version,
                        runner=effective_runner,
                    )
                else:
                    run_flatpak_action_subprocess(
                        command,
                        timeout=limit,
                        env=clean_env,
                        action_noun=action_noun,
                        target_name=target_name,
                        runner=effective_runner,
                    )
            except FlatpakCancelled:
                raise
            except FlatpakUninstallError as error:
                if completed:
                    raise _annotate_partial_failure(error, completed) from error
                raise
            finally:
                if progress_runner is not None:
                    progress_runner.set_on_line(None)
            completed.append(scope)

    scope_desc = " and ".join(normalized)
    return f"{success_prefix} ({scope_desc})."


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
    return _run_scoped_maintenance(
        scopes,
        sandbox_label="Flatpak unused runtime cleanup",
        gate_label="System-wide Flatpak unused runtime cleanup",
        action_noun="cleaning unused runtimes in",
        command_builder=build_unused_cleanup_command,
        success_prefix="Removed unused Flatpak runtimes",
        empty_result="No unused runtimes to remove.",
        gate=gate,
        runner=runner,
        cancellable=cancellable,
        on_progress=None,
        in_sandbox=in_sandbox,
        binary_present=binary_present,
        timeout=timeout,
    )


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
    return _run_scoped_maintenance(
        scopes,
        sandbox_label="Flatpak update all",
        gate_label="System-wide Flatpak update all",
        action_noun="updating all Flatpaks in",
        command_builder=build_update_all_command,
        success_prefix="Updated Flatpak apps and runtimes",
        empty_result=None,
        gate=gate,
        runner=runner,
        cancellable=cancellable,
        on_progress=on_progress,
        in_sandbox=in_sandbox,
        binary_present=binary_present,
        timeout=timeout,
    )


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
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        if isinstance(scopes, (str, bytes, bytearray)):
            raise ValueError("scopes must be a sequence of scope names, not a string.")
        scopes_snapshot = tuple(scopes)
        self.request_serial = request_serial
        self.signals = FlatpakUnusedPreviewSignals()
        if loader is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        if loader is not None:
            self._loader = loader
        else:
            runner_arg: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._loader = lambda: load_unused_flatpak_runtimes(
                scopes_snapshot, runner=runner_arg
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
            preview = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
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
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.operation = sanitize_display_text(operation) or "maintenance"
        self.signals = FlatpakMaintenanceSignals()
        self._action = action
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    def report_progress(self, snapshot: FlatpakProgress) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            self.signals.progress.emit(self.request_serial, snapshot)
        except RuntimeError as error:
            if not is_deleted_qobject_error(error):
                raise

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
    "normalize_scopes",
    "run_flatpak_unused_cleanup",
    "run_flatpak_update_all",
)
