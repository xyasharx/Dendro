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
``--json`` and ``--bytes`` are omitted by default because Flatpak releases
prior to 1.19.1 reject ``--bytes`` (callers targeting Flatpak 1.19.1+ can opt
in via ``build_flatpak_list_command(..., exact_bytes=True)``).
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    MAX_STDERR_EXCERPT_CHARS,
    flatpak_binary_present,
    sanitize_stderr_excerpt,
)
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

FLATPAK_TIMEOUT_SECONDS = 60
MAX_FLATPAK_OUTPUT_BYTES = 8 * 1024 * 1024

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
    r"^([0-9]+(?:[.,][0-9]+)?)[^0-9A-Za-z]{0,2}(bytes|B|kB|MB|GB|TB|KiB|MiB|GiB|TiB)$"
)
_UNIT_FACTORS = {
    "bytes": 1,
    "B": 1,
    "kB": 10**3,
    "MB": 10**6,
    "GB": 10**9,
    "TB": 10**12,
    "KiB": 1024,
    "MiB": 1024**2,
    "GiB": 1024**3,
    "TiB": 1024**4,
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


def build_flatpak_list_command(kind: str, *, exact_bytes: bool = False) -> list[str]:
    """Return the exact argv listing one kind (no shell, fixed binary)."""
    if kind not in _KINDS:
        raise ValueError(f"unknown Flatpak kind: {kind!r}")
    cmd = [FLATPAK_BINARY, "list", f"--{kind}"]
    if exact_bytes:
        cmd.append("--bytes")
    cmd.append(f"--columns={','.join(_COLUMNS)}")
    return cmd


def _parse_size_bytes(text: str) -> int | None:
    stripped = text.strip()
    if stripped.isdigit():
        return int(stripped)
    match = _SIZE_PATTERN.match(stripped)
    if match is None:
        return None
    number, unit = match.groups()
    return round(float(number.replace(",", ".")) * _UNIT_FACTORS[unit])


def _excerpt_line(line: str) -> str:
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in line)
    return cleaned[:80]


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
    if len(ref_parts) != 3 or not all(ref_parts):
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
    if not row["installation"]:
        raise FlatpakInventoryError(f"Flatpak output line {index} has no installation.")

    size_text = row["size"]
    return FlatpakEntry(
        kind=kind,
        name=row["name"] or row["application"],
        application_id=row["application"],
        version=row["version"],
        branch=row["branch"],
        arch=row["arch"],
        origin=row["origin"],
        installation=row["installation"],
        ref=f"{kind}/{partial_ref}",
        installed_size_text=size_text,
        installed_size_bytes=_parse_size_bytes(size_text),
        runtime=row["runtime"],
    )


def parse_flatpak_list_output(text: str, kind: str) -> tuple[FlatpakEntry, ...]:
    """Parse ``flatpak list --<kind> --columns=...`` output strictly.

    Flatpak prints nothing when there are no rows, so empty or whitespace-only
    text means an empty inventory.
    """
    if kind not in _KINDS:
        raise ValueError(f"unknown Flatpak kind: {kind!r}")
    if not text.strip():
        return ()
    lines = [line.rstrip("\r") for line in text.split("\n") if line.strip()]
    entries = tuple(
        _parse_line(line, kind, index) for index, line in enumerate(lines, start=1)
    )
    seen = set()
    for entry in entries:
        key = (entry.installation, entry.ref)
        if key in seen:
            raise FlatpakInventoryError(
                f"Flatpak output lists {entry.ref} twice in one installation."
            )
        seen.add(key)
    return entries


_sanitize_excerpt = sanitize_stderr_excerpt

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


_monotonic = time.monotonic


_flatpak_binary_present = flatpak_binary_present


def load_flatpak_inventory(
    *,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = _flatpak_binary_present,
    timeout: float = FLATPAK_TIMEOUT_SECONDS,
) -> FlatpakInventory:
    """Read Flatpak installations. Blocking; call from a worker thread only."""
    if in_sandbox():
        raise FlatpakInventoryError(flatpak_read_only_unavailable("Flatpak inventory"))
    if not binary_present():
        raise FlatpakInventoryError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. "
            "Install Flatpak to see Flatpak apps and runtimes."
        )

    # One deadline covers both listings, so the total wait is bounded by `timeout`.
    deadline = _monotonic() + timeout
    entries: list[FlatpakEntry] = []
    for kind in _KINDS:
        remaining = max(deadline - _monotonic(), 0.0)
        text = _run_flatpak_list(kind, runner=runner, timeout=remaining)
        entries.extend(parse_flatpak_list_output(text, kind))

    seen: set[tuple[str, str]] = set()
    for entry in entries:
        key = (entry.installation, entry.ref)
        if key in seen:
            raise FlatpakInventoryError(
                f"Flatpak output lists {entry.ref} twice in one installation."
            )
        seen.add(key)
    return FlatpakInventory(entries=tuple(entries))


def _run_flatpak_list(kind: str, *, runner: Runner, timeout: float) -> str:
    command = build_flatpak_list_command(kind)
    if timeout <= 0:
        raise FlatpakInventoryError(
            f"Flatpak did not finish within {int(FLATPAK_TIMEOUT_SECONDS)} seconds."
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
            f"Flatpak did not finish within {int(FLATPAK_TIMEOUT_SECONDS)} seconds."
        ) from error
    except OSError as error:
        raise FlatpakInventoryError(
            f"Could not start Flatpak: {type(error).__name__}."
        ) from error

    if result.returncode != 0:
        excerpt = _sanitize_excerpt(result.stderr or b"")
        suffix = f" {excerpt}" if excerpt else ""
        raise FlatpakInventoryError(
            f"Flatpak exited with status {result.returncode}.{suffix}"
        )

    stdout = result.stdout or b""
    if len(stdout) > MAX_FLATPAK_OUTPUT_BYTES:
        raise FlatpakInventoryError("Flatpak output was too large to read safely.")
    try:
        return stdout.decode("utf-8")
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
    ):
        super().__init__()
        self.request_serial = request_serial
        self.signals = FlatpakInventorySignals()
        self._loader: Callable[[], FlatpakInventory] = loader or load_flatpak_inventory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            inventory = self._loader()
        except FlatpakInventoryError as error:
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
    "FLATPAK_BINARY",
    "MAX_STDERR_EXCERPT_CHARS",
    "FlatpakEntry",
    "FlatpakInventory",
    "FlatpakInventoryError",
    "FlatpakInventoryWorker",
    "build_flatpak_list_command",
    "load_flatpak_inventory",
    "parse_flatpak_list_output",
)
