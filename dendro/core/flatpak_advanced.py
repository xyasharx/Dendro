# dendro/core/flatpak_advanced.py
"""
Flatpak update pinning (``flatpak mask``), transaction history (``flatpak history``),
and dry-run verification / user repair (``flatpak repair``) on RPM/Atomic hosts.

Scope & Safety Rules:
- Executes only the fixed binary ``/usr/bin/flatpak`` with validated argv lists,
  closed stdin (``DEVNULL``), and ``get_clean_env()``. No shell is ever used.
- Refuses immediately inside a Flatpak sandbox (``is_running_in_flatpak()``).
- Per-user actions pass ``--user``. System-wide mask mutations pass ``--system``,
  verify ``Flatpak >= SYSTEM_MIN_VERSION``, and claim ``HostOperationGate``
  with a unique per-run owner via ``system_flatpak_operation`` (``flatpak mask``
  has no ``-y`` flag, so interactive Polkit prompts work via
  ``org.freedesktop.Flatpak.configure``).
- ``flatpak repair --system`` has no Polkit helper upstream and falls back to
  ``--dry-run`` unless run as root. Dendro therefore runs only ``--dry-run`` for
  system repair verification and surfaces an explicit copyable ``sudo`` command
  for terminal execution rather than wrapping ``flatpak`` in ``pkexec``/``sudo``.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import (
    MAX_CAPTURE_BYTES,
    CancellableRunner,
    FlatpakCancelled,
)
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    format_timeout_seconds,
    run_flatpak_action_subprocess,
    sanitize_display_text,
    validate_timeout,
)
from dendro.core.flatpak_inventory import (
    FlatpakEntry,
    FlatpakInventoryError,
)
from dendro.core.flatpak_maintenance import (
    VALID_SCOPES,
    _remaining_timeout,
    _run_readonly_flatpak,
    _select_runner,
    normalize_scope,
    normalize_scopes,
)
from dendro.core.flatpak_system_update import (
    SYSTEM_INSTALLATIONS,
    Version,
    system_flatpak_operation,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

MASK_TIMEOUT_SECONDS: Final[int] = 60
HISTORY_TIMEOUT_SECONDS: Final[int] = 45
REPAIR_TIMEOUT_SECONDS: Final[int] = 900

MASK_PATTERN_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9*][A-Za-z0-9._/*-]{0,255}$", re.ASCII
)
SINCE_VALUE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9 _.:+-]{0,63}$", re.ASCII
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
    "can't load",
)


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
    if not isinstance(pattern, str):
        raise ValueError("Mask pattern cannot be empty.")
    clean = pattern.strip()
    if not clean:
        raise ValueError("Mask pattern cannot be empty.")
    if any(ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in clean):
        raise ValueError(
            "Mask pattern cannot contain whitespace or control characters."
        )
    if ".." in clean:
        raise ValueError("Mask pattern cannot contain parent-directory traversal.")
    if clean.count("/") > 3:
        raise ValueError("Mask pattern may have at most four '/'-separated segments.")
    if not MASK_PATTERN_RE.fullmatch(clean):
        raise ValueError(
            "Mask pattern may only use letters, digits, '.', '_', '-', '/', and '*'."
        )
    return clean


def _sanitize_line(raw_line: str, *, max_chars: int = 512) -> str:
    return sanitize_display_text(raw_line, max_chars=max_chars)


def _canonical_scope_label(installation: str) -> str:
    inst = installation.strip().lower()
    if inst in SYSTEM_INSTALLATIONS:
        return "system"
    return inst


def _entry_scope(entry: FlatpakEntry) -> str:
    return _canonical_scope_label(entry.installation)


def _star_match(text: str, pattern: str) -> bool:
    """Match one ref segment where only ``*`` acts as a wildcard (linear backtrack)."""
    ti = 0
    pi = 0
    star_pi = -1
    match_ti = 0
    t_len = len(text)
    p_len = len(pattern)
    while ti < t_len:
        if pi < p_len and pattern[pi] != "*" and pattern[pi] == text[ti]:
            ti += 1
            pi += 1
        elif pi < p_len and pattern[pi] == "*":
            star_pi = pi
            match_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            match_ti += 1
            ti = match_ti
        else:
            return False
    while pi < p_len and pattern[pi] == "*":
        pi += 1
    return pi == p_len


def flatpak_entry_is_masked(
    entry: FlatpakEntry, masks: Sequence[FlatpakMaskEntry]
) -> bool:
    """Return True when any active mask pattern matches ``entry`` in its scope.

    Matches Flatpak's ``flatpak_filter_glob_to_regexp`` segment model: only
    ``*`` is treated as a wildcard (never ``?`` or ``[...]``), and omitted
    trailing ``arch`` / ``branch`` segments match any value.
    """
    entry_scope = _entry_scope(entry)
    for mask in masks:
        if _canonical_scope_label(mask.scope) != entry_scope:
            continue
        pat = mask.pattern.strip()
        if not pat:
            continue
        if pat.startswith(("app/", "runtime/")):
            parts = pat.split("/")
            if len(parts) < 2 or len(parts) > 4 or not parts[1]:
                continue
            if parts[0] != entry.kind:
                continue
            p_id = parts[1]
            p_arch = parts[2] if len(parts) > 2 and parts[2] else "*"
            p_branch = parts[3] if len(parts) > 3 and parts[3] else "*"
        else:
            parts = pat.split("/")
            if len(parts) > 3 or not parts[0]:
                continue
            p_id = parts[0]
            p_arch = parts[1] if len(parts) > 1 and parts[1] else "*"
            p_branch = parts[2] if len(parts) > 2 and parts[2] else "*"
        if (
            _star_match(entry.application_id, p_id)
            and _star_match(entry.arch, p_arch)
            and _star_match(entry.branch, p_branch)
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
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak mask output must be text.")
    norm = normalize_scope(scope)
    if not text.strip():
        return ()
    entries: list[FlatpakMaskEntry] = []
    seen: set[str] = set()
    for raw_line in text.split("\n"):
        line = _sanitize_line(raw_line.rstrip("\r"), max_chars=256)
        if not line or line in seen:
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
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(flatpak_read_only_unavailable("Flatpak masks"))
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    normalized_scopes = normalize_scopes(scopes)
    if not normalized_scopes:
        return ()

    results: list[FlatpakMaskEntry] = []
    seen: set[tuple[str, str]] = set()
    warnings: list[str] = []
    clean_env = get_clean_env()
    deadline = time.monotonic() + total_timeout

    for scope in normalized_scopes:
        remaining = _remaining_timeout(deadline, total_timeout, "Flatpak mask query")
        cmd = build_mask_list_command(scope)
        rc, text, excerpt = _run_readonly_flatpak(
            cmd,
            runner=runner,
            timeout=remaining,
            total_timeout=total_timeout,
            env=clean_env,
            query_label="Flatpak mask query",
            size_error="Flatpak mask output was too large.",
            utf8_error="Flatpak mask output was not valid UTF-8.",
        )
        if rc != 0:
            warnings.append(f"{scope}: {excerpt or f'exited with status {rc}.'}")
            continue

        for entry in parse_flatpak_mask_output(text, scope):
            key = (entry.scope, entry.pattern)
            if key not in seen:
                seen.add(key)
                results.append(entry)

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
    cancellable: CancellableRunner | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = MASK_TIMEOUT_SECONDS,
) -> str:
    """Add or remove one ``flatpak mask`` pattern in ``user`` or ``system`` scope."""
    limit = validate_timeout(timeout)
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
    effective_runner = _select_runner(runner, cancellable)

    gate_label = "System-wide Flatpak mask change"
    scope_ctx: AbstractContextManager[Version | None] = (
        system_flatpak_operation(
            gate=gate,
            label=gate_label,
            runner=effective_runner,
        )
        if norm == "system"
        else nullcontext(None)
    )
    # ``flatpak mask`` does not take ``-y``, so interactive Polkit prompts stay
    # enabled across Flatpak versions via ``org.freedesktop.Flatpak.configure``.
    with scope_ctx:
        run_flatpak_action_subprocess(
            cmd,
            timeout=limit,
            env=clean_env,
            action_noun=action_noun,
            target_name=clean_pattern,
            runner=effective_runner,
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
    if scope is not None:
        if not isinstance(scope, str):
            raise ValueError(f"Invalid Flatpak installation scope: {scope!r}")
        if scope.strip():
            cmd.append(f"--{normalize_scope(scope)}")
    cmd.append("history")
    if reverse:
        cmd.append("--reverse")
    if not isinstance(since, str):
        raise ValueError("Invalid '--since' timestamp filter.")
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
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak history output must be text.")
    if not text.strip():
        return ()
    entries: list[FlatpakHistoryEntry] = []
    for idx, raw_line in enumerate(text.split("\n"), start=1):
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
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(flatpak_read_only_unavailable("Flatpak history"))
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    try:
        cmd = build_flatpak_history_command(scope, since=since, reverse=reverse)
    except ValueError as error:
        raise FlatpakInventoryError(str(error)) from error

    rc, text, excerpt = _run_readonly_flatpak(
        cmd,
        runner=runner,
        timeout=total_timeout,
        total_timeout=total_timeout,
        env=get_clean_env(),
        query_label="Flatpak history query",
        size_error="Flatpak history output was too large.",
        utf8_error="Flatpak history output was not valid UTF-8.",
    )
    if rc != 0:
        suffix = f" {excerpt}" if excerpt else ""
        raise FlatpakInventoryError(f"Flatpak history exited with status {rc}.{suffix}")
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


def _decode_bounded_stream(raw: Any, *, max_bytes: int | None = None) -> str:
    if not isinstance(raw, (bytes, bytearray, memoryview)) or not raw:
        return ""
    limit = MAX_CAPTURE_BYTES if max_bytes is None else max_bytes
    return bytes(memoryview(raw)[:limit]).decode("utf-8", errors="replace")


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
    limit = validate_timeout(timeout)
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

    effective_runner = _select_runner(runner, cancellable)
    stream_runner = (
        effective_runner if isinstance(effective_runner, CancellableRunner) else None
    )
    if stream_runner is not None:
        stream_runner.set_on_line(_collect_line)
    try:
        proc = effective_runner(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=limit,
            env=clean_env,
        )
    except subprocess.TimeoutExpired as error:
        raise FlatpakUninstallError(
            f"Flatpak repair did not finish within "
            f"{format_timeout_seconds(limit)} seconds."
        ) from error
    except OSError as error:
        raise FlatpakUninstallError(
            f"Could not start Flatpak: {type(error).__name__}."
        ) from error
    finally:
        if stream_runner is not None:
            stream_runner.set_on_line(None)

    returncode = proc.returncode
    # ``flatpak repair`` writes fsck errors (missing/invalid objects and refs)
    # to stderr via ``g_printerr``, while ``CancellableRunner`` streams stdout.
    if stream_runner is None:
        for raw_line in _decode_bounded_stream(proc.stdout).split("\n"):
            _collect_line(raw_line.rstrip("\r"))
    for raw_line in _decode_bounded_stream(proc.stderr).split("\n"):
        _collect_line(raw_line.rstrip("\r"))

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
        cancellable: Any | None = None,
    ) -> None:
        super().__init__()
        self.setAutoDelete(True)
        if isinstance(scopes, (str, bytes, bytearray)):
            raise ValueError("scopes must be a sequence of scope names, not a string.")
        self.request_serial = request_serial
        self.scopes = tuple(scopes)
        self.signals = FlatpakMasksSignals()
        if loader is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        if loader is not None:
            self._loader = loader
        else:
            runner_arg: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._loader = lambda: load_flatpak_masks(self.scopes, runner=runner_arg)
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
            masks = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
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
        cancellable: CancellableRunner | None = None,
    ) -> None:
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.pattern = pattern
        self.scope = scope
        self.remove = remove
        self.gate = gate
        self.signals = FlatpakMaskActionSignals()
        if action is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        self._action = action or (
            lambda: run_flatpak_mask_change(
                self.pattern,
                self.scope,
                remove=self.remove,
                gate=self.gate,
                cancellable=self._cancellable,
            )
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
        cancellable: Any | None = None,
    ) -> None:
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.scope = scope
        self.since = since
        self.signals = FlatpakHistorySignals()
        if loader is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        if loader is not None:
            self._loader = loader
        else:
            runner_arg: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._loader = lambda: load_flatpak_history(
                self.scope, since=self.since, runner=runner_arg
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
            entries = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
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
        cancellable: CancellableRunner | None = None,
    ) -> None:
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.scope = scope
        self.dry_run = dry_run
        self.reinstall_all = reinstall_all
        self.signals = FlatpakRepairSignals()
        self.cancellable = (
            cancellable if cancellable is not None else CancellableRunner()
        )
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
            if self._is_cancelled.is_set():
                return
            try:
                self.signals.line_received.emit(self.request_serial, line)
            except RuntimeError as error:
                if not is_deleted_qobject_error(error):
                    raise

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
