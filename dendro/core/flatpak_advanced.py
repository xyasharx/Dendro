# dendro/core/flatpak_advanced.py
"""
Flatpak update pinning (``flatpak mask``), transaction history (``flatpak history``),
and dry-run verification / user repair (``flatpak repair``) on RPM/Atomic hosts.

Scope & Safety Rules:
- Executes only the fixed binary ``/usr/bin/flatpak`` with validated argv lists,
  closed stdin (``DEVNULL``), and ``get_clean_env()``. No shell is ever used.
- Refuses immediately inside a Flatpak sandbox (``is_running_in_flatpak()``).
- Per-user actions pass ``--user``. System-wide mask mutations pass ``--system``,
  verify ``Flatpak >= SYSTEM_MIN_VERSION``, claim ``HostOperationGate``, and
  deliberately omit ``--noninteractive`` so Flatpak's own Polkit helper handles
  authorization.
- ``flatpak repair --system`` has no Polkit helper upstream and falls back to
  ``--dry-run`` unless run as root. Dendro therefore runs only ``--dry-run`` for
  system repair verification and surfaces an explicit copyable ``sudo`` command
  for terminal execution rather than wrapping ``flatpak`` in ``pkexec``/``sudo``.
"""

from __future__ import annotations

import fnmatch
import re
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
    MAX_FLATPAK_OUTPUT_BYTES,
    FlatpakEntry,
    FlatpakInventoryError,
)
from dendro.core.flatpak_maintenance import VALID_SCOPES, normalize_scope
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

MASK_TIMEOUT_SECONDS: Final[int] = 60
HISTORY_TIMEOUT_SECONDS: Final[int] = 45
REPAIR_TIMEOUT_SECONDS: Final[int] = 900

MASK_PATTERN_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9*][A-Za-z0-9._/*-]{0,255}$"
)
SINCE_VALUE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9 _.:+-]{0,63}$"
)

_HISTORY_COLUMNS: Final[tuple[str, ...]] = (
    "time",
    "change",
    "ref",
    "application",
    "arch",
    "branch",
    "installation",
    "remote",
    "old-commit",
    "commit",
    "user",
    "tool",
)

_REPAIR_ISSUE_HINTS: Final[tuple[str, ...]] = (
    "deleting",
    "removing",
    "pruning",
    "prune",
    "invalid",
    "corrupt",
    "missing",
    "reinstall",
    "error:",
    "warning:",
    "uninstalled",
    "not deployed",
)

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


@dataclass(frozen=True, slots=True)
class FlatpakMaskEntry:
    """One active ``flatpak mask`` pattern in a specific installation scope."""

    pattern: str
    scope: str  # "user" or "system"


@dataclass(frozen=True, slots=True)
class FlatpakHistoryEntry:
    """One Flatpak transaction record parsed from ``flatpak history``."""

    time: str
    change: str
    ref: str
    application: str
    arch: str
    branch: str
    installation: str
    remote: str
    old_commit: str
    commit: str
    user: str = ""
    tool: str = ""

    @property
    def short_old_commit(self) -> str:
        return self.old_commit[:12] if self.old_commit else ""

    @property
    def short_commit(self) -> str:
        return self.commit[:12] if self.commit else ""

    @property
    def commit_transition(self) -> str:
        old = self.short_old_commit
        new = self.short_commit
        if old and new and old != new:
            return f"{old} -> {new}"
        if new:
            return new
        if old:
            return f"{old} -> (removed)"
        return "—"


@dataclass(frozen=True, slots=True)
class FlatpakRepairReport:
    """Structured output of a ``flatpak repair`` verification or repair run."""

    scope: str
    dry_run: bool
    reinstall_all: bool
    command: tuple[str, ...]
    exit_code: int
    lines: tuple[str, ...]
    issues_found: int
    manual_command: str = ""

    @property
    def summary(self) -> str:
        if self.dry_run:
            if self.issues_found > 0:
                return (
                    f"Dry-run verification for {self.scope} installation found "
                    f"{self.issues_found} issue(s) to repair."
                )
            return (
                f"Dry-run verification for {self.scope} installation found "
                "no OSTree integrity issues."
            )
        return f"Completed {self.scope} Flatpak repair."


def validate_mask_pattern(pattern: str) -> str:
    """Validate a ``flatpak mask`` pattern strictly against option/path injection."""
    clean = str(pattern or "").strip()
    if not clean:
        raise ValueError("Mask pattern cannot be empty.")
    if any(ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in clean):
        raise ValueError(
            "Mask pattern cannot contain whitespace or control characters."
        )
    if ".." in clean:
        raise ValueError("Mask pattern cannot contain parent-directory traversal.")
    if not MASK_PATTERN_RE.fullmatch(clean):
        raise ValueError(
            "Mask pattern may only use letters, digits, '.', '_', '-', '/', and '*'."
        )
    return clean


def _sanitize_line(raw_line: str, *, max_chars: int = 512) -> str:
    cleaned = "".join(
        ch if ch.isprintable() or ch == " " else " " for ch in raw_line
    ).strip()
    return cleaned[:max_chars]


def _entry_scope(entry: FlatpakEntry) -> str:
    inst = entry.installation.strip().lower()
    return "user" if inst == "user" else "system"


def flatpak_entry_is_masked(
    entry: FlatpakEntry, masks: Sequence[FlatpakMaskEntry]
) -> bool:
    """Return True when any active mask pattern matches ``entry`` in its scope."""
    entry_scope = _entry_scope(entry)
    for mask in masks:
        if mask.scope != entry_scope:
            continue
        pat = mask.pattern.strip()
        if not pat:
            continue
        if pat.startswith(("app/", "runtime/")):
            if fnmatch.fnmatchcase(entry.ref, pat):
                return True
            continue
        if "/" not in pat:
            if fnmatch.fnmatchcase(entry.application_id, pat):
                return True
            continue
        parts = pat.split("/")
        if len(parts) > 3:
            continue
        p_id = parts[0] or "*"
        p_arch = parts[1] if len(parts) > 1 and parts[1] else "*"
        p_branch = parts[2] if len(parts) > 2 and parts[2] else "*"
        if (
            fnmatch.fnmatchcase(entry.application_id, p_id)
            and fnmatch.fnmatchcase(entry.arch, p_arch)
            and fnmatch.fnmatchcase(entry.branch, p_branch)
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# flatpak mask
# ---------------------------------------------------------------------------


def build_mask_list_command(scope: str) -> list[str]:
    norm = normalize_scope(scope)
    return [FLATPAK_BINARY, f"--{norm}", "mask"]


def build_mask_add_command(pattern: str, scope: str) -> list[str]:
    norm = normalize_scope(scope)
    clean = validate_mask_pattern(pattern)
    return [FLATPAK_BINARY, f"--{norm}", "mask", "--", clean]


def build_mask_remove_command(pattern: str, scope: str) -> list[str]:
    norm = normalize_scope(scope)
    clean = validate_mask_pattern(pattern)
    return [FLATPAK_BINARY, f"--{norm}", "mask", "--remove", "--", clean]


def parse_flatpak_mask_output(text: str, scope: str) -> tuple[FlatpakMaskEntry, ...]:
    norm = normalize_scope(scope)
    if not text.strip():
        return ()
    entries: list[FlatpakMaskEntry] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = _sanitize_line(raw_line, max_chars=256)
        if not line:
            continue
        if line in seen:
            continue
        seen.add(line)
        entries.append(FlatpakMaskEntry(pattern=line, scope=norm))
    return tuple(entries)


def load_flatpak_masks(
    scopes: Sequence[str] = VALID_SCOPES,
    *,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = MASK_TIMEOUT_SECONDS,
) -> tuple[FlatpakMaskEntry, ...]:
    """List active Flatpak update masks across requested scopes."""
    if in_sandbox():
        raise FlatpakInventoryError(flatpak_read_only_unavailable("Flatpak masks"))
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    normalized_scopes: list[str] = []
    for scope in scopes:
        norm = normalize_scope(scope)
        if norm not in normalized_scopes:
            normalized_scopes.append(norm)

    results: list[FlatpakMaskEntry] = []
    warnings: list[str] = []
    clean_env = get_clean_env()

    for scope in normalized_scopes:
        cmd = build_mask_list_command(scope)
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
                f"Flatpak mask query did not finish within {int(timeout)} seconds."
            ) from error
        except OSError as error:
            raise FlatpakInventoryError(
                f"Could not start Flatpak: {type(error).__name__}."
            ) from error

        if proc.returncode != 0:
            excerpt = sanitize_stderr_excerpt(proc.stderr or b"")
            warnings.append(
                f"{scope}: {excerpt or f'exited with status {proc.returncode}.'}"
            )
            continue

        raw_stdout = proc.stdout or b""
        if len(raw_stdout) > MAX_FLATPAK_OUTPUT_BYTES:
            raise FlatpakInventoryError("Flatpak mask output was too large.")
        try:
            text = raw_stdout.decode("utf-8")
        except UnicodeDecodeError as error:
            raise FlatpakInventoryError(
                "Flatpak mask output was not valid UTF-8."
            ) from error
        results.extend(parse_flatpak_mask_output(text, scope))

    if warnings and not results and len(warnings) == len(normalized_scopes):
        raise FlatpakInventoryError(" ".join(warnings))
    return tuple(results)


def run_flatpak_mask_change(
    pattern: str,
    scope: str,
    *,
    remove: bool = False,
    gate: HostOperationGate | None = None,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = MASK_TIMEOUT_SECONDS,
) -> str:
    """Add or remove one ``flatpak mask`` pattern in ``user`` or ``system`` scope."""
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("Flatpak mask management")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    try:
        norm = normalize_scope(scope)
        clean_pattern = validate_mask_pattern(pattern)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    cmd = (
        build_mask_remove_command(clean_pattern, norm)
        if remove
        else build_mask_add_command(clean_pattern, norm)
    )
    action_noun = "removing mask for" if remove else "masking"
    clean_env = get_clean_env()

    if norm == "system":
        if gate is None:
            raise FlatpakUninstallError(
                "Dendro could not confirm that no other system operation is running. "
                "Nothing was changed."
            )
        conflict = gate.claim(GATE_OWNER, "System-wide Flatpak mask change")
        if conflict is not None:
            raise FlatpakUninstallError(
                f"Another operation is already changing system packages ({conflict.label}). "
                "Wait for it to finish before changing system Flatpak masks."
            )
        try:
            version = _probe_version(runner=runner)
            if version < SYSTEM_MIN_VERSION:
                raise FlatpakUninstallError(
                    f"Flatpak {format_version(version)} is installed; changing "
                    f"system-wide masks requires Flatpak {format_version(SYSTEM_MIN_VERSION)} "
                    "or newer."
                )
            run_flatpak_action_subprocess(
                cmd,
                timeout=timeout,
                env=clean_env,
                action_noun=action_noun,
                target_name=clean_pattern,
                runner=runner,
            )
        finally:
            gate.release(GATE_OWNER)
    else:
        run_flatpak_action_subprocess(
            cmd,
            timeout=timeout,
            env=clean_env,
            action_noun=action_noun,
            target_name=clean_pattern,
            runner=runner,
        )

    verb = "Removed mask" if remove else "Pinned (masked)"
    return f"{verb} '{clean_pattern}' in {norm} installation."


# ---------------------------------------------------------------------------
# flatpak history
# ---------------------------------------------------------------------------


def build_flatpak_history_command(
    scope: str | None = None,
    *,
    since: str = "",
    reverse: bool = True,
) -> list[str]:
    """Build argv for ``flatpak history --columns=...``."""
    cmd = [FLATPAK_BINARY]
    if scope is not None and scope.strip():
        cmd.append(f"--{normalize_scope(scope)}")
    cmd.append("history")
    if reverse:
        cmd.append("--reverse")
    clean_since = since.strip()
    if clean_since:
        if not SINCE_VALUE_RE.fullmatch(clean_since):
            raise ValueError("Invalid '--since' timestamp filter.")
        cmd.append(f"--since={clean_since}")
    cols = ",".join(f"{col}:full" for col in _HISTORY_COLUMNS)
    cmd.append(f"--columns={cols}")
    return cmd


def parse_flatpak_history_output(text: str) -> tuple[FlatpakHistoryEntry, ...]:
    """Parse tab-separated ``flatpak history`` output strictly."""
    if not text.strip():
        return ()
    entries: list[FlatpakHistoryEntry] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) > len(_HISTORY_COLUMNS) or len(fields) < 7:
            raise FlatpakInventoryError(
                f"Flatpak history line {idx} has {len(fields)} fields; "
                f"expected 7..{len(_HISTORY_COLUMNS)}."
            )
        if len(fields) < len(_HISTORY_COLUMNS):
            fields.extend([""] * (len(_HISTORY_COLUMNS) - len(fields)))
        row = dict(zip(_HISTORY_COLUMNS, fields, strict=True))
        entries.append(
            FlatpakHistoryEntry(
                time=_sanitize_line(row["time"], max_chars=64),
                change=_sanitize_line(row["change"], max_chars=48),
                ref=_sanitize_line(row["ref"], max_chars=256),
                application=_sanitize_line(row["application"], max_chars=256),
                arch=_sanitize_line(row["arch"], max_chars=32),
                branch=_sanitize_line(row["branch"], max_chars=64),
                installation=_sanitize_line(row["installation"], max_chars=64),
                remote=_sanitize_line(row["remote"], max_chars=64),
                old_commit=_sanitize_line(row["old-commit"], max_chars=128),
                commit=_sanitize_line(row["commit"], max_chars=128),
                user=_sanitize_line(row["user"], max_chars=64),
                tool=_sanitize_line(row["tool"], max_chars=128),
            )
        )
    return tuple(entries)


def load_flatpak_history(
    scope: str | None = None,
    *,
    since: str = "",
    reverse: bool = True,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = HISTORY_TIMEOUT_SECONDS,
) -> tuple[FlatpakHistoryEntry, ...]:
    """Read Flatpak transaction history from systemd journal via ``flatpak history``."""
    if in_sandbox():
        raise FlatpakInventoryError(flatpak_read_only_unavailable("Flatpak history"))
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    try:
        cmd = build_flatpak_history_command(scope, since=since, reverse=reverse)
    except ValueError as error:
        raise FlatpakInventoryError(str(error)) from error

    try:
        proc = runner(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
            env=get_clean_env(),
        )
    except subprocess.TimeoutExpired as error:
        raise FlatpakInventoryError(
            f"Flatpak history query did not finish within {int(timeout)} seconds."
        ) from error
    except OSError as error:
        raise FlatpakInventoryError(
            f"Could not start Flatpak: {type(error).__name__}."
        ) from error

    if proc.returncode != 0:
        excerpt = sanitize_stderr_excerpt(proc.stderr or b"")
        suffix = f" {excerpt}" if excerpt else ""
        raise FlatpakInventoryError(
            f"Flatpak history exited with status {proc.returncode}.{suffix}"
        )

    raw_stdout = proc.stdout or b""
    if len(raw_stdout) > MAX_FLATPAK_OUTPUT_BYTES:
        raise FlatpakInventoryError("Flatpak history output was too large.")
    try:
        text = raw_stdout.decode("utf-8")
    except UnicodeDecodeError as error:
        raise FlatpakInventoryError(
            "Flatpak history output was not valid UTF-8."
        ) from error
    return parse_flatpak_history_output(text)


# ---------------------------------------------------------------------------
# flatpak repair
# ---------------------------------------------------------------------------


def build_flatpak_repair_command(
    scope: str,
    *,
    dry_run: bool = True,
    reinstall_all: bool = False,
) -> list[str]:
    """Build argv for ``flatpak repair``.

    System-wide repair is restricted strictly to ``--dry-run`` inside Dendro
    because Flatpak has no Polkit helper for ``repair`` and Dendro never invokes
    ``pkexec``/``sudo`` around Flatpak.
    """
    norm = normalize_scope(scope)
    if norm == "system" and not dry_run:
        raise FlatpakUninstallError(
            "System-wide 'flatpak repair' requires root privileges without Polkit. "
            "Run dry-run verification here, then run 'sudo flatpak repair --system' in a terminal."
        )
    cmd = [FLATPAK_BINARY, "repair", f"--{norm}"]
    if dry_run:
        cmd.append("--dry-run")
    if reinstall_all:
        cmd.append("--reinstall-all")
    return cmd


def _count_repair_issues(lines: Sequence[str]) -> int:
    count = 0
    for line in lines:
        low = line.casefold()
        if any(hint in low for hint in _REPAIR_ISSUE_HINTS):
            count += 1
    return count


def run_flatpak_repair(
    scope: str,
    *,
    dry_run: bool = True,
    reinstall_all: bool = False,
    on_line: Callable[[str], None] | None = None,
    cancellable: CancellableRunner | None = None,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = REPAIR_TIMEOUT_SECONDS,
) -> FlatpakRepairReport:
    """Run ``flatpak repair`` verification or user repair and return diagnostics."""
    if in_sandbox():
        raise FlatpakUninstallError(flatpak_read_only_unavailable("Flatpak repair"))
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    try:
        norm = normalize_scope(scope)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    cmd = build_flatpak_repair_command(
        norm, dry_run=dry_run, reinstall_all=reinstall_all
    )
    clean_env = get_clean_env()
    lines: list[str] = []

    def _collect_line(raw: str) -> None:
        cleaned = _sanitize_line(raw)
        if not cleaned:
            return
        if len(lines) < 5000:
            lines.append(cleaned)
        if on_line is not None:
            on_line(cleaned)

    if cancellable is not None and runner is subprocess.run:
        cancellable.set_on_line(_collect_line)
        try:
            proc = cancellable(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
                env=clean_env,
            )
        except subprocess.TimeoutExpired as error:
            raise FlatpakUninstallError(
                f"Flatpak repair did not finish within {int(timeout)} seconds."
            ) from error
        except OSError as error:
            raise FlatpakUninstallError(
                f"Could not start Flatpak: {type(error).__name__}."
            ) from error
        finally:
            cancellable.set_on_line(None)
        returncode = proc.returncode
        for raw_line in (
            (proc.stderr or b"").decode("utf-8", errors="replace").splitlines()
        ):
            _collect_line(raw_line)
    else:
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
            raise FlatpakUninstallError(
                f"Flatpak repair did not finish within {int(timeout)} seconds."
            ) from error
        except OSError as error:
            raise FlatpakUninstallError(
                f"Could not start Flatpak: {type(error).__name__}."
            ) from error
        returncode = proc.returncode
        combined = (proc.stdout or b"") + b"\n" + (proc.stderr or b"")
        for raw_line in combined.decode("utf-8", errors="replace").splitlines():
            _collect_line(raw_line)

    if returncode != 0 and not lines:
        raise FlatpakUninstallError(f"Flatpak repair exited with status {returncode}.")
    if returncode != 0:
        raise FlatpakUninstallError(
            f"Flatpak repair exited with status {returncode}: {lines[-1]}"
        )

    manual_command = ""
    if norm == "system":
        manual_command = "sudo flatpak repair --system"
        if reinstall_all:
            manual_command += " --reinstall-all"

    return FlatpakRepairReport(
        scope=norm,
        dry_run=dry_run,
        reinstall_all=reinstall_all,
        command=tuple(cmd),
        exit_code=returncode,
        lines=tuple(lines),
        issues_found=_count_repair_issues(lines),
        manual_command=manual_command,
    )


# ---------------------------------------------------------------------------
# Qt Worker Classes
# ---------------------------------------------------------------------------


class FlatpakMasksSignals(QObject):
    loaded = pyqtSignal(int, object)  # serial, tuple[FlatpakMaskEntry, ...]
    failed = pyqtSignal(int, str)


class FlatpakMasksWorker(ShutdownSafeRunnable):
    """Background worker loading ``flatpak mask`` patterns."""

    def __init__(
        self,
        request_serial: int,
        *,
        scopes: Sequence[str] = VALID_SCOPES,
        loader: Callable[[], tuple[FlatpakMaskEntry, ...]] | None = None,
    ) -> None:
        super().__init__()
        self.request_serial = request_serial
        self.scopes = tuple(scopes)
        self.signals = FlatpakMasksSignals()
        self._loader = loader or (lambda: load_flatpak_masks(self.scopes))
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            masks = self._loader()
        except FlatpakInventoryError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error while reading Flatpak masks: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, masks)


class FlatpakMaskActionSignals(QObject):
    succeeded = pyqtSignal(int, str)
    failed = pyqtSignal(int, str)


class FlatpakMaskActionWorker(ShutdownSafeRunnable):
    """Background worker adding or removing one ``flatpak mask`` pattern."""

    def __init__(
        self,
        request_serial: int,
        pattern: str,
        scope: str,
        *,
        remove: bool = False,
        gate: HostOperationGate | None = None,
        action: Callable[[], str] | None = None,
    ) -> None:
        super().__init__()
        self.request_serial = request_serial
        self.pattern = pattern
        self.scope = scope
        self.remove = remove
        self.gate = gate
        self.signals = FlatpakMaskActionSignals()
        self._action = action or (
            lambda: run_flatpak_mask_change(
                self.pattern, self.scope, remove=self.remove, gate=self.gate
            )
        )
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            summary = self._action()
        except FlatpakUninstallError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error while updating Flatpak mask: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.succeeded.emit(self.request_serial, summary)


class FlatpakHistorySignals(QObject):
    loaded = pyqtSignal(int, object)  # serial, tuple[FlatpakHistoryEntry, ...]
    failed = pyqtSignal(int, str)


class FlatpakHistoryWorker(ShutdownSafeRunnable):
    """Background worker reading ``flatpak history``."""

    def __init__(
        self,
        request_serial: int,
        *,
        scope: str | None = None,
        since: str = "",
        loader: Callable[[], tuple[FlatpakHistoryEntry, ...]] | None = None,
    ) -> None:
        super().__init__()
        self.request_serial = request_serial
        self.scope = scope
        self.since = since
        self.signals = FlatpakHistorySignals()
        self._loader = loader or (
            lambda: load_flatpak_history(self.scope, since=self.since)
        )
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            entries = self._loader()
        except FlatpakInventoryError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error while reading Flatpak history: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, entries)


class FlatpakRepairSignals(QObject):
    line_received = pyqtSignal(int, str)
    finished = pyqtSignal(int, object)  # serial, FlatpakRepairReport
    failed = pyqtSignal(int, str)


class FlatpakRepairWorker(ShutdownSafeRunnable):
    """Cancellable background worker for ``flatpak repair``."""

    def __init__(
        self,
        request_serial: int,
        scope: str,
        *,
        dry_run: bool = True,
        reinstall_all: bool = False,
        action: Callable[[Callable[[str], None]], FlatpakRepairReport] | None = None,
    ) -> None:
        super().__init__()
        self.request_serial = request_serial
        self.scope = scope
        self.dry_run = dry_run
        self.reinstall_all = reinstall_all
        self.signals = FlatpakRepairSignals()
        self.cancellable = CancellableRunner()
        self._action = action
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()
        self.cancellable.cancel()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return

        def _emit_line(line: str) -> None:
            if not self._is_cancelled.is_set():
                self.signals.line_received.emit(self.request_serial, line)

        try:
            if self._action is not None:
                report = self._action(_emit_line)
            else:
                report = run_flatpak_repair(
                    self.scope,
                    dry_run=self.dry_run,
                    reinstall_all=self.reinstall_all,
                    on_line=_emit_line,
                    cancellable=self.cancellable,
                )
        except FlatpakUninstallError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error during Flatpak repair: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.finished.emit(self.request_serial, report)


__all__ = (
    "HISTORY_TIMEOUT_SECONDS",
    "MASK_TIMEOUT_SECONDS",
    "REPAIR_TIMEOUT_SECONDS",
    "FlatpakHistoryEntry",
    "FlatpakHistorySignals",
    "FlatpakHistoryWorker",
    "FlatpakMaskActionSignals",
    "FlatpakMaskActionWorker",
    "FlatpakMaskEntry",
    "FlatpakMasksSignals",
    "FlatpakMasksWorker",
    "FlatpakRepairReport",
    "FlatpakRepairSignals",
    "FlatpakRepairWorker",
    "build_flatpak_history_command",
    "build_flatpak_repair_command",
    "build_mask_add_command",
    "build_mask_list_command",
    "build_mask_remove_command",
    "flatpak_entry_is_masked",
    "load_flatpak_history",
    "load_flatpak_masks",
    "parse_flatpak_history_output",
    "parse_flatpak_mask_output",
    "run_flatpak_mask_change",
    "run_flatpak_repair",
    "validate_mask_pattern",
)
