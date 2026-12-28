# dendro/core/flatpak_inventory.py
"""
Read-only inventory of Flatpak apps and runtimes installed on an RPM host.

Flatpak packages are managed by Flatpak, not by DNF. This module therefore
never mixes them into the RPM package model, categories, or dependency trees.

Safety rules:
- Only the fixed binary ``/usr/bin/flatpak`` is executed, with an argument list
  and no shell.
- The child process gets the sanitized environment from ``get_clean_env``.
- Output is bounded in size and parsed strictly from stdout only; stderr is
  shown as a truncated, sanitized excerpt and never parsed.
- Inside a Flatpak sandbox the feature reports itself unavailable instead of
  bridging to host commands (no ``flatpak-spawn --host``).

Output format: ``flatpak list --app|--runtime --columns=...`` writes one
tab-separated row per installed ref when stdout is not a terminal, in the
column order requested, with no header row. The ``ref`` column holds the
partial ref (``id/arch/branch``), so the kind comes from which listing ran.
``--json`` and ``--bytes`` are omitted by default: ``--bytes`` only exists from
Flatpak 1.19.1, while the supported floor (``flatpak_system_update.
SYSTEM_MIN_VERSION``) and both current Fedora releases are 1.18.x, where
``flatpak list`` rejects the flag outright. Callers that have already probed
``flatpak --version`` can request it via ``build_flatpak_list_command(...,
exact_bytes=True, flatpak_version=version)``; the flag is emitted only when that
version is at least ``EXACT_BYTES_MIN_VERSION``.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner, FlatpakCancelled
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    MAX_STDERR_EXCERPT_CHARS,
    Runner,
    flatpak_binary_present,
    format_timeout_seconds,
    sanitize_stderr_excerpt,
    strip_ansi_escapes,
    validate_timeout,
)
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

FLATPAK_TIMEOUT_SECONDS: Final[int] = 60
MAX_FLATPAK_OUTPUT_BYTES: Final[int] = 8 * 1024 * 1024
_MAX_SIZE_DIGITS: Final[int] = 32
_MAX_SIZE_BYTES: Final[int] = (1 << 64) - 1

# ``flatpak list --bytes`` (``-b``) first shipped in 1.19.1 ("`flatpak list
# --bytes`, `-b` lists sizes in bytes", NEWS for 1.19.1). It is absent from the
# 1.16.x and 1.18.x option tables, where ``flatpak list`` exits with
# "Unknown option --bytes" instead of listing anything, and every Fedora release
# Dendro supports ships a 1.18.x Flatpak: Fedora 44 carries flatpak 1.18.6 and
# Fedora 45 carries ``flatpak-1.19.0^really1.18.6`` (the 1.18.6 code under a
# higher EVR), so ``flatpak --version`` still prints 1.18.6 there. Passing the
# flag is therefore gated on the probed version rather than assumed.
EXACT_BYTES_MIN_VERSION: Final[tuple[int, int, int]] = (1, 19, 1)

# Requested column order. Parsing depends on it, so it lives in one place.
_COLUMNS: tuple[str, ...] = (
    "name",
    "application",
    "version",
    "branch",
    "arch",
    "origin",
    "installation",
    "ref",
    "size",
    "runtime",
)
_KINDS: tuple[str, ...] = ("app", "runtime")
# Flatpak formats sizes with decimal units (or IEC units in some builds); the
# separator and decimal mark vary across builds and locales, so match both.
_SIZE_PATTERN = re.compile(
    r"^([0-9]+(?:[.,][0-9]+)?)[^0-9A-Za-z]{0,2}"
    r"(bytes|byte|B|kB|MB|GB|TB|PB|EB|KiB|MiB|GiB|TiB|PiB|EiB)$"
)
_UNIT_FACTORS = {
    "bytes": 1,
    "byte": 1,
    "B": 1,
    "kB": 10**3,
    "MB": 10**6,
    "GB": 10**9,
    "TB": 10**12,
    "PB": 10**15,
    "EB": 10**18,
    "KiB": 1024,
    "MiB": 1024**2,
    "GiB": 1024**3,
    "TiB": 1024**4,
    "PiB": 1024**5,
    "EiB": 1024**6,
}


class FlatpakInventoryError(Exception):
    """A user-presentable failure while reading Flatpak installations."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class FlatpakEntry:
    kind: str  # "app" or "runtime"
    name: str
    application_id: str
    version: str
    branch: str
    arch: str
    origin: str
    installation: str
    ref: str
    installed_size_text: str  # as printed by Flatpak, shown to the user
    installed_size_bytes: int | None  # used only for sorting; None if unknown
    runtime: str


@dataclass(frozen=True)
class FlatpakInventory:
    entries: tuple[FlatpakEntry, ...]


def supports_exact_bytes(version: tuple[int, int, int] | None) -> bool:
    """True only for a Flatpak release that accepts ``list --bytes``."""
    if version is None:
        return False
    return tuple(version) >= EXACT_BYTES_MIN_VERSION


def build_flatpak_list_command(
    kind: str,
    *,
    exact_bytes: bool = False,
    flatpak_version: tuple[int, int, int] | None = None,
) -> list[str]:
    """Return the exact argv listing one kind (no shell, fixed binary).

    ``--bytes`` is only appended when the caller passes the host's probed
    ``flatpak --version`` and it is at least ``EXACT_BYTES_MIN_VERSION``.
    Without that evidence the sizes stay human-readable, which every supported
    release parses and sorts correctly (the parser reads both formats).
    """
    if kind not in _KINDS:
        raise ValueError(f"unknown Flatpak kind: {kind!r}")
    cmd = [FLATPAK_BINARY, "list", f"--{kind}"]
    if exact_bytes and supports_exact_bytes(flatpak_version):
        cmd.append("--bytes")
    cmd.append(f"--columns={','.join(_COLUMNS)}")
    return cmd


def _parse_size_bytes(text: str) -> int | None:
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if stripped.isascii() and stripped.isdigit():
        if len(stripped) > _MAX_SIZE_DIGITS:
            return None
        value = int(stripped)
        return value if value <= _MAX_SIZE_BYTES else None
    match = _SIZE_PATTERN.match(stripped)
    if match is None:
        return None
    number, unit = match.groups()
    if len(number) > _MAX_SIZE_DIGITS:
        return None
    try:
        scaled = Decimal(number.replace(",", ".")) * _UNIT_FACTORS[unit]
        rounded = int(scaled.to_integral_value(rounding=ROUND_HALF_UP))
    except (InvalidOperation, ValueError, OverflowError):
        return None
    if rounded < 0 or rounded > _MAX_SIZE_BYTES:
        return None
    return rounded


def _excerpt_line(line: str) -> str:
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in line)
    return cleaned[:80]


def _has_control_or_space(value: str) -> bool:
    return any(not ch.isprintable() or ch.isspace() for ch in value)


def _strip_control_chars(value: str) -> str:
    return "".join(
        ch
        for ch in strip_ansi_escapes(value)
        if ch.isprintable() or ch in "\u00a0\u202f"
    )


def _parse_line(line: str, kind: str, index: int) -> FlatpakEntry:
    fields = line.split("\t")
    # Some Flatpak builds omit the trailing, empty "runtime" cell. Only that
    # trailing cell may be missing; the ref cross-check below still rejects any
    # other misalignment.
    if len(fields) == len(_COLUMNS) - 1:
        fields.append("")
    if len(fields) != len(_COLUMNS):
        raise FlatpakInventoryError(
            f"Flatpak output line {index} has {len(fields)} fields; expected "
            f"{len(_COLUMNS)} (line starts: {_excerpt_line(line)!r})."
        )
    row = dict(zip(_COLUMNS, fields, strict=True))

    partial_ref = row["ref"]
    ref_parts = partial_ref.split("/")
    if (
        len(ref_parts) != 3
        or not all(ref_parts)
        or any(_has_control_or_space(part) for part in ref_parts)
    ):
        raise FlatpakInventoryError(f"Flatpak output line {index} has a malformed ref.")
    ref_app_id, ref_arch, ref_branch = ref_parts
    if (ref_app_id, ref_arch, ref_branch) != (
        row["application"],
        row["arch"],
        row["branch"],
    ):
        raise FlatpakInventoryError(
            f"Flatpak output line {index} has columns that disagree with its ref."
        )
    if not row["installation"].strip() or any(
        not ch.isprintable() for ch in row["installation"]
    ):
        raise FlatpakInventoryError(f"Flatpak output line {index} has no installation.")

    raw_name = _strip_control_chars(row["name"])
    size_text = _strip_control_chars(row["size"])
    return FlatpakEntry(
        kind=kind,
        name=raw_name if raw_name.strip() else row["application"],
        application_id=row["application"],
        version=_strip_control_chars(row["version"]),
        branch=row["branch"],
        arch=row["arch"],
        origin=_strip_control_chars(row["origin"]),
        installation=row["installation"],
        ref=f"{kind}/{partial_ref}",
        installed_size_text=size_text,
        installed_size_bytes=_parse_size_bytes(size_text),
        runtime=_strip_control_chars(row["runtime"]),
    )


def parse_flatpak_list_output(text: str, kind: str) -> tuple[FlatpakEntry, ...]:
    """Parse ``flatpak list --<kind> --columns=...`` output strictly.

    Flatpak prints nothing when there are no rows, so empty or whitespace-only
    text means an empty inventory.
    """
    if kind not in _KINDS:
        raise ValueError(f"unknown Flatpak kind: {kind!r}")
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak output was not text.")
    if not text.strip():
        return ()
    lines = [line.rstrip("\r") for line in text.split("\n") if line.strip()]
    entries = tuple(
        _parse_line(line, kind, index) for index, line in enumerate(lines, start=1)
    )
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        key = (entry.installation, entry.ref)
        if key in seen:
            raise FlatpakInventoryError(
                f"Flatpak output lists {entry.ref} twice in one installation."
            )
        seen.add(key)
    return entries


_monotonic = time.monotonic


def load_flatpak_inventory(
    *,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = FLATPAK_TIMEOUT_SECONDS,
) -> FlatpakInventory:
    """Read Flatpak installations. Blocking; call from a worker thread only."""
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(flatpak_read_only_unavailable("Flatpak inventory"))
    if not binary_present():
        raise FlatpakInventoryError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. "
            "Install Flatpak to see Flatpak apps and runtimes."
        )

    # One deadline covers both listings, so the total wait is bounded by `timeout`.
    # ``parse_flatpak_list_output`` rejects duplicates within each kind, and
    # ``app/`` and ``runtime/`` refs are disjoint, so no second dedup pass is needed.
    deadline = _monotonic() + total_timeout
    entries: list[FlatpakEntry] = []
    for kind in _KINDS:
        remaining = max(deadline - _monotonic(), 0.0)
        text = _run_flatpak_list(
            kind, runner=runner, timeout=remaining, total_timeout=total_timeout
        )
        entries.extend(parse_flatpak_list_output(text, kind))

    return FlatpakInventory(entries=tuple(entries))


def _run_flatpak_list(
    kind: str,
    *,
    runner: Runner,
    timeout: float,
    total_timeout: float | None = None,
) -> str:
    command = build_flatpak_list_command(kind)
    reported_seconds = format_timeout_seconds(
        total_timeout if total_timeout is not None else max(timeout, 1.0)
    )
    if timeout <= 0:
        raise FlatpakInventoryError(
            f"Flatpak did not finish within {reported_seconds} seconds."
        )
    try:
        result = runner(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
            env=get_clean_env(),
        )
    except subprocess.TimeoutExpired as error:
        raise FlatpakInventoryError(
            f"Flatpak did not finish within {reported_seconds} seconds."
        ) from error
    except OSError as error:
        raise FlatpakInventoryError(
            f"Could not start Flatpak: {type(error).__name__}."
        ) from error

    if result.returncode != 0:
        excerpt = sanitize_stderr_excerpt(result.stderr or b"")
        suffix = f" {excerpt}" if excerpt else ""
        raise FlatpakInventoryError(
            f"Flatpak exited with status {result.returncode}.{suffix}"
        )

    stdout = result.stdout or b""
    if not isinstance(stdout, (bytes, bytearray, memoryview)):
        raise FlatpakInventoryError("Flatpak output was not valid bytes.")
    if len(stdout) > MAX_FLATPAK_OUTPUT_BYTES:
        raise FlatpakInventoryError("Flatpak output was too large to read safely.")
    try:
        return bytes(stdout).decode("utf-8")
    except UnicodeDecodeError as error:
        raise FlatpakInventoryError("Flatpak output was not valid UTF-8.") from error


class FlatpakInventorySignals(QObject):
    """Results carry the request serial so the UI can drop superseded refreshes."""

    loaded = pyqtSignal(int, object)  # request serial, FlatpakInventory
    failed = pyqtSignal(int, str)  # request serial, user-presentable detail


class FlatpakInventoryWorker(ShutdownSafeRunnable):
    """Runs the blocking Flatpak query off the UI thread and reports one result."""

    def __init__(
        self,
        request_serial: int,
        loader: Callable[[], FlatpakInventory] | None = None,
        *,
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.signals = FlatpakInventorySignals()
        if loader is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        if loader is not None:
            self._loader: Callable[[], FlatpakInventory] = loader
        elif callable(cancellable):
            self._loader = lambda: load_flatpak_inventory(runner=cancellable)
        else:
            self._loader = load_flatpak_inventory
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
            inventory = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:  # Never leave the dialog loading forever
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error while reading Flatpak: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, inventory)


__all__: Sequence[str] = (
    "EXACT_BYTES_MIN_VERSION",
    "FLATPAK_BINARY",
    "FLATPAK_TIMEOUT_SECONDS",
    "MAX_FLATPAK_OUTPUT_BYTES",
    "MAX_STDERR_EXCERPT_CHARS",
    "FlatpakEntry",
    "FlatpakInventory",
    "FlatpakInventoryError",
    "FlatpakInventorySignals",
    "FlatpakInventoryWorker",
    "build_flatpak_list_command",
    "load_flatpak_inventory",
    "parse_flatpak_list_output",
    "supports_exact_bytes",
)
