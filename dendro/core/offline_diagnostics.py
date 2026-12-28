"""Read-only offline-transaction diagnostics for DNF5.

This module complements ``org.rpm.dnf.v0.Offline`` D-Bus status with two local,
read-only sources that the daemon does not expose:

* the offline transaction state file
  (``/usr/lib/sysimage/libdnf5/offline/offline-transaction-state.toml``), used
  to surface prepared-but-invalidated transactions that ``get_status()`` hides;
* the systemd journal entries recorded by DNF5 offline runs, used to show prior
  offline attempt history and per-boot logs.

No privileged commands are executed, no DNF state is mutated, and no journal or
state-file content is treated as instructions.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final

from dendro.core.dnf5daemon_types import (
    OfflineTransactionPhase,
    OfflineTransactionStatus,
)
from dendro.core.host_environment import sanitize_display_text
from dendro.core.process_utils import get_clean_env

DEFAULT_OFFLINE_STATE_FILE: Final[str] = (
    "/usr/lib/sysimage/libdnf5/offline/offline-transaction-state.toml"
)
_OFFLINE_STATE_HEADER: Final[str] = "offline-transaction-state"
_SUPPORTED_STATE_VERSIONS: Final[frozenset[int]] = frozenset({1, 2})

OFFLINE_STARTED_MESSAGE_ID: Final[str] = "3e0a5636d16b4ca4bbe5321d06c6aa62"
OFFLINE_FINISHED_MESSAGE_ID: Final[str] = "8cec00a1566f4d3594f116450395f06c"
OFFLINE_REBOOT_REQUESTED_MESSAGE_ID: Final[str] = "9348174c5cc74001a71ef26bd79d302e"

_JOURNALCTL_BIN: Final[str] = "/usr/bin/journalctl"
_JOURNAL_QUERY_TIMEOUT_SECONDS: Final[int] = 15
_JOURNAL_LOG_TIMEOUT_SECONDS: Final[int] = 20
_MAX_JOURNAL_JSON_BYTES: Final[int] = 512 * 1024
_MAX_JOURNAL_LOG_BYTES: Final[int] = 512 * 1024
_MAX_JOURNAL_LOG_LINES: Final[int] = 4000
_MAX_BOOT_ENTRIES: Final[int] = 50

_BOOT_ID_HEX_LENGTH: Final[int] = 32

Runner = Callable[..., subprocess.CompletedProcess[str]]


class OfflineAttemptOutcome(StrEnum):
    """Best-effort outcome classification for one recorded offline boot attempt."""

    COMPLETED = "completed"
    STARTED_NOT_FINISHED = "started_not_finished"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class OfflineStateFileSnapshot:
    """Parsed fields from DNF5's offline-transaction-state TOML file."""

    path: str
    status: str = ""
    cachedir: str = ""
    target_releasever: str = ""
    system_releasever: str = ""
    verb: str = ""
    cmd_line: str = ""
    poweroff_after: bool = False
    module_platform_id: str = ""
    state_version: int = 0
    rpmdb_cookie_present: bool = False
    read_error: str = ""

    @property
    def is_pending_status(self) -> bool:
        """Whether the stored status means a prepared transaction exists.

        Mirrors libdnf5 ``OfflineTransactionState::is_pending()``: only
        ``download-complete`` and ``ready`` are considered pending/prepared.
        """

        return self.status in {"download-complete", "ready"}

    @property
    def is_readable(self) -> bool:
        return not self.read_error and self.state_version in _SUPPORTED_STATE_VERSIONS


@dataclass(frozen=True, slots=True)
class OfflineBootEntry:
    """One recorded DNF5 offline-transaction boot attempt from the journal."""

    boot_id: str
    timestamp_utc_usec: int = 0
    timestamp_display: str = ""
    system_releasever: str = ""
    target_releasever: str = ""
    started: bool = False
    finished: bool = False

    @property
    def outcome(self) -> OfflineAttemptOutcome:
        if self.started and self.finished:
            return OfflineAttemptOutcome.COMPLETED
        if self.started and not self.finished:
            return OfflineAttemptOutcome.STARTED_NOT_FINISHED
        return OfflineAttemptOutcome.UNKNOWN

    @property
    def releasever_transition(self) -> str:
        source = self.system_releasever.strip()
        target = self.target_releasever.strip()
        if source and target and source != target:
            return f"{source} → {target}"
        return target or source


@dataclass(frozen=True, slots=True)
class OfflineLogResult:
    """Bounded journal log text for one offline boot attempt."""

    boot_id: str
    text: str
    command: tuple[str, ...]
    error: str = ""
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class OfflineBootListResult:
    """Result of listing prior offline boot attempts."""

    entries: tuple[OfflineBootEntry, ...] = ()
    error: str = ""
    command: tuple[str, ...] = ()


def _normalize_boot_id(raw: object) -> str:
    """Return a sanitized journal boot id or an empty string."""

    if not isinstance(raw, str):
        return ""
    candidate = raw.strip().lower()
    if len(candidate) != _BOOT_ID_HEX_LENGTH:
        return ""
    if not all(ch in "0123456789abcdef" for ch in candidate):
        return ""
    return candidate


def _sanitize_short(value: object, *, max_length: int = 256) -> str:
    if not isinstance(value, str):
        return ""
    return sanitize_display_text(value, max_length=max_length).strip()


def _coerce_int(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isascii() and stripped.isdigit():
            try:
                return int(stripped)
            except ValueError:
                return 0
    return 0


def _validate_positive_limit(name: str, value: int, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return max(1, min(value, maximum))


def _format_realtime_usec(raw_usec: int) -> str:
    if raw_usec <= 0:
        return ""
    try:
        stamp = datetime.fromtimestamp(raw_usec / 1_000_000, tz=UTC).astimezone()
    except (OverflowError, OSError, ValueError):
        return ""
    # Localized display is handled by the UI layer; keep an ISO-like fallback.
    return stamp.strftime("%Y-%m-%d %H:%M:%S %Z")


def _read_bounded_text_file(path: str, *, max_bytes: int = 128 * 1024) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("invalid offline state file path")
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    descriptor = os.open(path, flags)
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError("offline state file must be a regular file")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(descriptor, min(8192, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("offline state file exceeds maximum supported size")
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(descriptor)


def read_offline_state_file(
    path: str = DEFAULT_OFFLINE_STATE_FILE,
) -> OfflineStateFileSnapshot | None:
    """Parse the DNF5 offline state TOML file.

    Returns ``None`` when the file does not exist. Returns a snapshot with
    ``read_error`` set when the file exists but cannot be read or parsed.
    """

    safe_path = path if isinstance(path, str) else ""
    try:
        content = _read_bounded_text_file(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        return OfflineStateFileSnapshot(
            path=sanitize_display_text(safe_path, max_length=512),
            read_error=sanitize_display_text(str(exc), max_length=256),
        )

    try:
        payload = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        return OfflineStateFileSnapshot(
            path=path,
            read_error=sanitize_display_text(str(exc), max_length=256),
        )
    except (TypeError, ValueError) as exc:
        return OfflineStateFileSnapshot(
            path=path,
            read_error=sanitize_display_text(str(exc), max_length=256),
        )

    if not isinstance(payload, Mapping):
        return OfflineStateFileSnapshot(path=path, read_error="invalid state file")

    raw_state = payload.get(_OFFLINE_STATE_HEADER)
    if not isinstance(raw_state, Mapping):
        return OfflineStateFileSnapshot(path=path, read_error="missing state header")

    state_version = _coerce_int(raw_state.get("state_version"))
    status = _sanitize_short(raw_state.get("status"), max_length=120).casefold()
    rpmdb_cookie = raw_state.get("rpmdb_cookie")
    snapshot = OfflineStateFileSnapshot(
        path=path,
        status=status,
        cachedir=_sanitize_short(raw_state.get("cachedir"), max_length=512),
        target_releasever=_sanitize_short(
            raw_state.get("target_releasever"), max_length=64
        ),
        system_releasever=_sanitize_short(
            raw_state.get("system_releasever"), max_length=64
        ),
        verb=_sanitize_short(raw_state.get("verb"), max_length=64),
        cmd_line=_sanitize_short(raw_state.get("cmd_line"), max_length=512),
        poweroff_after=raw_state.get("poweroff_after") is True,
        module_platform_id=_sanitize_short(
            raw_state.get("module_platform_id"), max_length=128
        ),
        state_version=state_version,
        rpmdb_cookie_present=isinstance(rpmdb_cookie, str)
        and bool(rpmdb_cookie.strip()),
    )
    if state_version not in _SUPPORTED_STATE_VERSIONS:
        return replace(
            snapshot, read_error=f"unsupported state version {state_version}"
        )
    return snapshot


def probe_invalidated_offline_state(
    status: OfflineTransactionStatus,
    *,
    state_path: str = DEFAULT_OFFLINE_STATE_FILE,
    state_reader: Callable[
        [str], OfflineStateFileSnapshot | None
    ] = read_offline_state_file,
) -> OfflineTransactionStatus:
    """Return a richer status when D-Bus hid an invalidated pending transaction.

    The DNF5 daemon's ``Offline.get_status()`` intentionally hides state when a
    pending offline transaction's RPMDB cookie no longer matches the system.
    Dendro surfaces that case by reading the local state file as a read-only
    diagnostic fallback.
    """

    if status.has_state:
        return status

    try:
        snapshot = state_reader(state_path)
    except OSError:
        # A broken/missing probe must not hide the daemon's authoritative
        # "no visible state" answer.
        return status

    if snapshot is None or not snapshot.is_readable:
        return status
    if not snapshot.is_pending_status:
        return status

    return OfflineTransactionStatus(
        pending=False,
        status=snapshot.status or "invalidated",
        phase=OfflineTransactionPhase.INVALIDATED,
        cachedir=snapshot.cachedir,
        target_releasever=snapshot.target_releasever,
        system_releasever=snapshot.system_releasever,
        verb=snapshot.verb,
        cmd_line=snapshot.cmd_line,
        poweroff_after=snapshot.poweroff_after,
        module_platform_id=snapshot.module_platform_id,
    )


def _run_capture(
    args: Sequence[str],
    *,
    timeout_seconds: int,
    runner: Runner = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    return runner(
        list(args),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        # journal fields are arbitrary bytes and journalctl can emit entries
        # that are not valid UTF-8. Decode explicitly so the result does not
        # depend on the locale (Python 3.15 defaults to UTF-8, Python 3.14 on
        # Fedora 44 does not) and so an undecodable field renders as U+FFFD
        # instead of raising UnicodeDecodeError in the diagnostics dialog.
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout_seconds,
        env=get_clean_env(),
    )


def _journalctl_command(*extra_args: str) -> list[str]:
    binary = (
        _JOURNALCTL_BIN
        if os.path.isfile(_JOURNALCTL_BIN) and os.access(_JOURNALCTL_BIN, os.X_OK)
        else "journalctl"
    )
    return [binary, "--no-pager", *extra_args]


def _parse_journal_json_lines(output: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            # Some journalctl modes may emit an array; handle that too.
            continue
        if isinstance(parsed, dict):
            entries.append(parsed)
        elif isinstance(parsed, list):
            entries.extend(item for item in parsed if isinstance(item, dict))
    if entries:
        return entries
    # Fallback: whole output may be a JSON array.
    stripped = output.strip()
    if not stripped.startswith("["):
        return []
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


def list_offline_boot_entries(
    *,
    runner: Runner = subprocess.run,
    max_entries: int = _MAX_BOOT_ENTRIES,
) -> OfflineBootListResult:
    """List recorded DNF5 offline-transaction boot attempts from the journal.

    Uses DNF5's stable offline message IDs (shared with ``dnf4 system-upgrade``)
    so the result matches ``dnf5 offline log`` semantics without parsing
    localized CLI output.
    """

    effective_max_entries = _validate_positive_limit(
        "max_entries", max_entries, maximum=1_000
    )
    command = _journalctl_command(
        "-o",
        "json",
        "-n",
        str(effective_max_entries * 4),
        f"MESSAGE_ID={OFFLINE_STARTED_MESSAGE_ID}",
        f"MESSAGE_ID={OFFLINE_FINISHED_MESSAGE_ID}",
    )
    try:
        result = _run_capture(
            command,
            timeout_seconds=_JOURNAL_QUERY_TIMEOUT_SECONDS,
            runner=runner,
        )
    except FileNotFoundError:
        return OfflineBootListResult(
            error="journalctl is not available on this system.",
            command=tuple(command),
        )
    except subprocess.TimeoutExpired:
        return OfflineBootListResult(
            error="Timed out while reading offline transaction journal entries.",
            command=tuple(command),
        )
    except OSError as exc:
        return OfflineBootListResult(
            error=sanitize_display_text(str(exc), max_length=256),
            command=tuple(command),
        )

    output = result.stdout or ""
    encoded_output = output.encode("utf-8", errors="replace")
    if len(encoded_output) > _MAX_JOURNAL_JSON_BYTES:
        output = encoded_output[:_MAX_JOURNAL_JSON_BYTES].decode(
            "utf-8", errors="replace"
        )

    if result.returncode != 0 and not output.strip():
        # journalctl exits 1 for "no entries" on some systems; treat as empty
        # when there is no usable output.
        stderr = _sanitize_short(result.stderr, max_length=256)
        lowered = (stderr or "").casefold()
        if result.returncode == 1 and (
            not stderr
            or "no entries" in lowered
            or "no journal" in lowered
            or "does not exist" in lowered
        ):
            return OfflineBootListResult(entries=(), command=tuple(command))
        return OfflineBootListResult(
            error=stderr or f"journalctl exited with status {result.returncode}.",
            command=tuple(command),
        )

    parsed_entries = _parse_journal_json_lines(output)
    by_boot: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for entry in parsed_entries:
        boot_id = _normalize_boot_id(entry.get("_BOOT_ID"))
        if not boot_id:
            continue
        record = by_boot.get(boot_id)
        if record is None:
            record = {
                "boot_id": boot_id,
                "timestamp_utc_usec": 0,
                "system_releasever": "",
                "target_releasever": "",
                "started": False,
                "finished": False,
            }
            by_boot[boot_id] = record
            order.append(boot_id)

        message_id = _sanitize_short(entry.get("MESSAGE_ID"), max_length=64).lower()
        timestamp = _coerce_int(entry.get("__REALTIME_TIMESTAMP"))
        if timestamp > 0 and (
            record["timestamp_utc_usec"] == 0
            or timestamp < record["timestamp_utc_usec"]
        ):
            record["timestamp_utc_usec"] = timestamp

        system_releasever = _sanitize_short(
            entry.get("SYSTEM_RELEASEVER"), max_length=64
        )
        target_releasever = _sanitize_short(
            entry.get("TARGET_RELEASEVER"), max_length=64
        )
        if system_releasever and not record["system_releasever"]:
            record["system_releasever"] = system_releasever
        if target_releasever and not record["target_releasever"]:
            record["target_releasever"] = target_releasever

        if message_id == OFFLINE_STARTED_MESSAGE_ID:
            record["started"] = True
        elif message_id == OFFLINE_FINISHED_MESSAGE_ID:
            record["finished"] = True

    entries: list[OfflineBootEntry] = []
    for boot_id in order:
        record = by_boot[boot_id]
        # Match `dnf5 offline log`: list boots that contain an offline-started record.
        if not record["started"]:
            continue
        timestamp_usec = int(record["timestamp_utc_usec"])
        entries.append(
            OfflineBootEntry(
                boot_id=boot_id,
                timestamp_utc_usec=timestamp_usec,
                timestamp_display=_format_realtime_usec(timestamp_usec),
                system_releasever=str(record["system_releasever"]),
                target_releasever=str(record["target_releasever"]),
                started=bool(record["started"]),
                finished=bool(record["finished"]),
            )
        )

    entries.sort(key=lambda item: (item.timestamp_utc_usec, item.boot_id), reverse=True)
    if len(entries) > effective_max_entries:
        entries = entries[:effective_max_entries]
    return OfflineBootListResult(entries=tuple(entries), command=tuple(command))


def read_offline_boot_log(
    boot_id: str,
    *,
    runner: Runner = subprocess.run,
    max_lines: int = _MAX_JOURNAL_LOG_LINES,
    max_bytes: int = _MAX_JOURNAL_LOG_BYTES,
) -> OfflineLogResult:
    """Return a bounded journal log for one recorded DNF5 offline boot attempt.

    The focused unit log is preferred because a whole-boot journal is large and
    usually irrelevant. When the unit log is unavailable/empty, the function
    falls back to DNF5 offline marker messages for the same boot.
    """

    effective_max_lines = _validate_positive_limit(
        "max_lines", max_lines, maximum=50_000
    )
    effective_max_bytes = _validate_positive_limit(
        "max_bytes", max_bytes, maximum=16 * 1024 * 1024
    )
    normalized_boot_id = _normalize_boot_id(boot_id)
    if not normalized_boot_id:
        return OfflineLogResult(
            boot_id="",
            text="",
            command=(),
            error="Invalid offline log boot identifier.",
        )

    primary_command = _journalctl_command(
        "--boot",
        normalized_boot_id,
        "--unit",
        "dnf5-offline-transaction.service",
        "-o",
        "short-iso",
        "--no-hostname",
        "-n",
        str(effective_max_lines),
    )
    fallback_command = _journalctl_command(
        "--boot",
        normalized_boot_id,
        "-o",
        "short-iso",
        "--no-hostname",
        "-n",
        str(effective_max_lines),
        f"MESSAGE_ID={OFFLINE_STARTED_MESSAGE_ID}",
        f"MESSAGE_ID={OFFLINE_FINISHED_MESSAGE_ID}",
    )

    def _run(command: list[str]) -> tuple[str, str, int | None]:
        try:
            result = _run_capture(
                command,
                timeout_seconds=_JOURNAL_LOG_TIMEOUT_SECONDS,
                runner=runner,
            )
        except FileNotFoundError:
            return "", "journalctl is not available on this system.", None
        except subprocess.TimeoutExpired:
            return (
                "",
                "Timed out while reading the offline transaction journal log.",
                None,
            )
        except OSError as exc:
            return "", sanitize_display_text(str(exc), max_length=256), None
        stdout = result.stdout or ""
        stderr = _sanitize_short(result.stderr, max_length=256)
        return stdout, stderr, result.returncode

    stdout, stderr, returncode = _run(primary_command)
    command_used = primary_command

    if returncode is not None and returncode != 0 and not (stdout or "").strip():
        # Retry with marker-only view: it works even if the service unit name is
        # not present in the journal for this boot.
        fallback_stdout, fallback_stderr, fallback_code = _run(fallback_command)
        stdout, stderr, returncode = fallback_stdout, fallback_stderr, fallback_code
        command_used = fallback_command
    elif returncode == 0 and not (stdout or "").strip():
        # Unit produced no lines; try marker-only so we still show something.
        fallback_stdout, fallback_stderr, fallback_code = _run(fallback_command)
        if (fallback_stdout or "").strip() or fallback_code == 0:
            stdout, stderr, returncode = fallback_stdout, fallback_stderr, fallback_code
            command_used = fallback_command

    if returncode is None:
        return OfflineLogResult(
            boot_id=normalized_boot_id,
            text="",
            command=tuple(command_used),
            error=stderr or "Could not read the offline transaction journal log.",
        )

    text = stdout or ""
    encoded = text.encode("utf-8", errors="replace")
    truncated = False
    if len(encoded) > effective_max_bytes:
        text = encoded[-effective_max_bytes:].decode("utf-8", errors="replace")
        truncated = True
    lines = text.splitlines()
    if len(lines) > effective_max_lines:
        text = "\n".join(lines[-effective_max_lines:])
        truncated = True
    text = text.strip("\n")

    if returncode != 0 and not text.strip():
        lowered = (stderr or "").casefold()
        if returncode == 1 and (
            not stderr
            or "no entries" in lowered
            or "no journal" in lowered
            or "not found" in lowered
        ):
            # No log lines for this boot is a valid, explainable state.
            return OfflineLogResult(
                boot_id=normalized_boot_id,
                text="",
                command=tuple(command_used),
                error="",
            )
        return OfflineLogResult(
            boot_id=normalized_boot_id,
            text="",
            command=tuple(command_used),
            error=stderr or f"journalctl exited with status {returncode}.",
        )

    return OfflineLogResult(
        boot_id=normalized_boot_id,
        text=text,
        command=tuple(command_used),
        error="",
        truncated=truncated,
    )


def format_offline_boot_command(boot_id: str) -> str:
    """Return a copyable host command for viewing one offline boot log."""

    normalized_boot_id = _normalize_boot_id(boot_id)
    if not normalized_boot_id:
        return "dnf5 offline log"
    return f"journalctl --boot {normalized_boot_id} -u dnf5-offline-transaction.service"


def offline_log_unavailable_hint(*, is_flatpak: bool) -> str:
    """Human-readable reason/copyable command when Dendro cannot read logs."""

    if is_flatpak:
        return (
            "Offline boot logs cannot be read from inside the Flatpak sandbox. "
            "Run 'dnf5 offline log' on the host to list attempts, then "
            "'dnf5 offline log --number=<N>' to view one."
        )
    return (
        "Offline boot logs are unavailable. Run 'dnf5 offline log' on the host "
        "to list attempts, then 'dnf5 offline log --number=<N>' to view one."
    )


class OfflineCurrentStateKind(StrEnum):
    """High-level classification of the current staged offline state."""

    NONE = "none"
    SCHEDULED = "scheduled"
    PRE_STAGED = "pre_staged"
    DOWNLOAD_INCOMPLETE = "download_incomplete"
    ATTEMPTED_INCOMPLETE = "attempted_incomplete"
    INVALIDATED = "invalidated"
    UNKNOWN = "unknown"


def classify_offline_status(
    status: OfflineTransactionStatus | None,
) -> OfflineCurrentStateKind:
    """Classify the current offline state for UI diagnostics."""

    if status is None or not status.has_state:
        return OfflineCurrentStateKind.NONE
    if status.phase is OfflineTransactionPhase.INVALIDATED:
        return OfflineCurrentStateKind.INVALIDATED
    if status.is_scheduled_for_boot:
        return OfflineCurrentStateKind.SCHEDULED
    if status.is_pre_staged:
        return OfflineCurrentStateKind.PRE_STAGED
    if status.phase is OfflineTransactionPhase.TRANSACTION_INCOMPLETE:
        return OfflineCurrentStateKind.ATTEMPTED_INCOMPLETE
    if status.phase is OfflineTransactionPhase.DOWNLOAD_INCOMPLETE:
        return OfflineCurrentStateKind.DOWNLOAD_INCOMPLETE
    if status.phase is OfflineTransactionPhase.NONE:
        return OfflineCurrentStateKind.NONE
    return OfflineCurrentStateKind.UNKNOWN


__all__ = (
    "DEFAULT_OFFLINE_STATE_FILE",
    "OFFLINE_FINISHED_MESSAGE_ID",
    "OFFLINE_REBOOT_REQUESTED_MESSAGE_ID",
    "OFFLINE_STARTED_MESSAGE_ID",
    "OfflineAttemptOutcome",
    "OfflineBootEntry",
    "OfflineBootListResult",
    "OfflineCurrentStateKind",
    "OfflineLogResult",
    "OfflineStateFileSnapshot",
    "Runner",
    "classify_offline_status",
    "format_offline_boot_command",
    "list_offline_boot_entries",
    "offline_log_unavailable_hint",
    "probe_invalidated_offline_state",
    "read_offline_boot_log",
    "read_offline_state_file",
)
