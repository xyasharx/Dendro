# dendro/core/flatpak_progress.py
"""
Read Flatpak's progress output so the dialog can show a progress bar and steps.

Flatpak prints progress as plain text lines when its output is not a terminal
(which is how Dendro runs it). Observed on Flatpak 1.16.6:

    Looking for updates…
     1.\\t   \\torg.test.App\\tstable\\tu\\tlocaltest\\t< 40.0 MB     <- planned steps
    Updating…                        0%  0 bytes/s                 <- progress
    Updating… ███████████████▍      77%  6.3 MB/s  00:01
    Updates complete.

With ``--noninteractive`` Flatpak prints no progress lines at all, so the stage is
known but no percentage is.

Honesty rules:
- The percentage is the one Flatpak reports for the operation in progress. The
  overall figure is an estimate built from the number of planned steps, and is shown
  only when the step count is known.
- Lines this module does not recognise are ignored. Nothing is inferred from them.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from dendro.core.flatpak_common import sanitize_display_text, strip_ansi_escapes

STAGE_WAITING = "waiting"
STAGE_LOOKING = "looking"
STAGE_UPDATING = "updating"
STAGE_COMPLETE = "complete"

_MAX_STEPS: Final[int] = 4096
_OP_SHORTHANDS: Final[frozenset[str]] = frozenset({"i", "u", "r"})

_STEP_PATTERN = re.compile(r"^\s*(\d{1,6})\.\t(.*)$", re.ASCII)
_PERCENT_PATTERN = re.compile(r"(\d{1,3})%", re.ASCII)
_SPEED_PATTERN = re.compile(
    r"(\d+(?:[.,]\d+)?)[ \t\u00a0\u202f]?"
    r"(bytes|byte|B|kB|MB|GB|TB|PB|KiB|MiB|GiB|TiB|PiB)/s",
    re.ASCII,
)
_REF_PATTERN = re.compile(
    r"^(?:Updating|Installing|Uninstalling)\s+(?:app|runtime)?/?([A-Za-z0-9_.\-]+)/",
    re.ASCII,
)
_OPERATION_LINE_PATTERN = re.compile(
    r"^(Updating|Installing|Uninstalling)"
    r"(?:\s+(\d{1,6})/(\d{1,6})[.…]|\s+(?:app|runtime)/|[.…]|\s*$)",
    re.ASCII,
)
_ETA_PATTERN = re.compile(r"(\d{2,}:\d{2}(?::\d{2})?)\s*$", re.ASCII)


@dataclass(frozen=True)
class FlatpakProgress:
    """One snapshot of an update, install, or uninstall, ready for the dialog to display."""

    stage: str = STAGE_WAITING
    steps: tuple[str, ...] = ()  # planned operations, e.g. "org.test.App stable"
    current: int = 0  # 1-based operation in progress; 0 if unknown
    percent: int | None = None  # Flatpak's percentage for the current operation
    speed: str | None = None
    eta: str | None = None
    completed_steps: int = 0
    finished_ok: bool = False
    name: str = ""  # application name from the operation line, if printed
    mode: str = "update"  # "update", "install", "uninstall", or "changes"

    @property
    def overall_percent(self) -> int | None:
        """Estimated share of the whole operation. None when it cannot be estimated."""
        if self.stage == STAGE_COMPLETE:
            return 100
        if self.stage != STAGE_UPDATING or self.percent is None:
            return None
        if not self.steps:
            return max(0, min(100, self.percent))
        clamped = max(0, min(100, self.percent))
        fraction = (self.completed_steps + clamped / 100) / len(self.steps)
        return max(0, min(99, int(fraction * 100)))

    @property
    def message(self) -> str:
        if self.stage == STAGE_LOOKING:
            return (
                "Looking for matches…"
                if self.mode == "install"
                else "Checking for updates…"
            )
        if self.stage == STAGE_COMPLETE:
            if self.mode == "install":
                return "Installation finished."
            if self.mode == "uninstall":
                return "Uninstall finished."
            if self.mode == "changes":
                return "Changes finished."
            return "Update finished."
        if self.stage == STAGE_UPDATING:
            verb = (
                "Installing"
                if self.mode == "install"
                else "Uninstalling"
                if self.mode == "uninstall"
                else "Updating"
            )
            name = self._current_name()
            if self.steps and self.current:
                return f"{verb} {name} (step {self.current} of {len(self.steps)})"
            return f"{verb} {name}"
        if self.mode == "install":
            return "Starting installation…"
        if self.mode == "uninstall":
            return "Starting uninstall…"
        return "Starting update…"

    @property
    def status_text(self) -> str:
        """One line for the status label: step, percentage, speed, and time left."""
        parts = [self.message]
        shown = self.overall_percent
        if shown is None and self.stage == STAGE_UPDATING:
            shown = self.percent
        if shown is not None and self.stage != STAGE_COMPLETE:
            parts.append(f"{shown}%")
        if self.speed and self.stage == STAGE_UPDATING:
            parts.append(self.speed)
        if self.eta and self.stage == STAGE_UPDATING:
            parts.append(f"{self.eta} left")
        return " · ".join(parts)

    @property
    def steps_text(self) -> str:
        """The planned operations, one per line, marked done, current, or pending."""
        lines = []
        finished = self.stage == STAGE_COMPLETE
        for index, step in enumerate(self.steps):
            if finished or index < self.completed_steps:
                mark = "✓"
            elif index + 1 == self.current:
                mark = "▶"
            else:
                mark = "·"
            lines.append(f"{mark} {step}")
        return "\n".join(lines)

    def _current_name(self) -> str:
        if self.steps and 1 <= self.current <= len(self.steps):
            return self.steps[self.current - 1].split(" ", 1)[0]
        return self.name or "the app"


@dataclass
class ProgressTracker:
    """Turns Flatpak's output lines, in order, into successive ``FlatpakProgress`` values.

    Feed one line at a time with ``feed``. Lines that carry no progress information
    return ``None``, so the caller keeps the previous snapshot.
    """

    _steps: list[str] = field(default_factory=list)
    _stage: str = STAGE_WAITING
    _completed: int = 0
    _last_percent: int | None = None
    _last_op_index: int | None = None
    _speed: str | None = None
    _eta: str | None = None
    _percent: int | None = None
    _finished_ok: bool = False
    _name: str = ""
    _mode: str = "update"

    def _reset_for_new_transaction(self, mode: str) -> None:
        if self._stage == STAGE_COMPLETE:
            self._steps.clear()
            self._completed = 0
            self._last_percent = None
            self._last_op_index = None
            self._percent = None
            self._speed = None
            self._eta = None
            self._finished_ok = False
            self._name = ""
        self._stage = STAGE_LOOKING
        self._mode = mode

    def _finish(
        self, *, mode: str | None = None, mark_complete: bool = True
    ) -> FlatpakProgress:
        self._stage = STAGE_COMPLETE
        if mode is not None:
            self._mode = mode
        self._finished_ok = True
        self._speed = None
        self._eta = None
        self._last_percent = None
        self._last_op_index = None
        if mark_complete:
            self._completed = len(self._steps)
            self._percent = 100
        return self._snapshot()

    def feed(self, line: str) -> FlatpakProgress | None:
        if not isinstance(line, str):
            return None
        cleaned_line = strip_ansi_escapes(line)
        text = cleaned_line.strip()
        if not text:
            return None
        if text.startswith("Looking for updates"):
            self._reset_for_new_transaction("update")
            return self._snapshot()
        if text.startswith("Looking for matches"):
            self._reset_for_new_transaction("install")
            return self._snapshot()
        if text.startswith("Nothing to update"):
            # Flatpak PR #6521 (2026) replaced "Nothing to do." in flatpak update.
            return self._finish(mode="update", mark_complete=False)
        if text.startswith("Nothing to do"):
            return self._finish(mark_complete=False)
        if text.startswith("Updates complete"):
            return self._finish(mode="update")
        if text.startswith("Installation complete"):
            return self._finish(mode="install")
        if text.startswith("Uninstall complete"):
            return self._finish(mode="uninstall")
        if text.startswith("Changes complete"):
            return self._finish(mode="changes")
        step = _STEP_PATTERN.match(cleaned_line)
        if step is not None and self._stage in (STAGE_LOOKING, STAGE_WAITING):
            described = _describe_step(step.group(2))
            if not described:
                return None
            # Flatpak reprints the numbered plan starting at 1 after interaction/auth.
            if int(step.group(1)) == 1 and self._steps:
                self._steps.clear()
            if len(self._steps) < _MAX_STEPS:
                self._steps.append(described)
            return self._snapshot()
        op_match = _OPERATION_LINE_PATTERN.match(text)
        if op_match is not None:
            verb = op_match.group(1)
            mode = (
                "install"
                if verb == "Installing"
                else "uninstall"
                if verb == "Uninstalling"
                else "update"
            )
            op_index: int | None = None
            op_total: int | None = None
            if op_match.group(2) is not None and op_match.group(3) is not None:
                parsed_index = int(op_match.group(2))
                parsed_total = int(op_match.group(3))
                if 1 <= parsed_index <= parsed_total:
                    op_index = parsed_index
                    op_total = parsed_total
            return self._feed_updating(
                text, mode=mode, op_index=op_index, op_total=op_total
            )
        return None

    def _feed_updating(
        self,
        text: str,
        *,
        mode: str = "update",
        op_index: int | None = None,
        op_total: int | None = None,
    ) -> FlatpakProgress:
        if self._stage == STAGE_COMPLETE:
            self._finished_ok = False
        self._stage = STAGE_UPDATING
        self._mode = mode
        if op_index is not None and op_total is not None:
            if self._last_op_index != op_index:
                self._last_op_index = op_index
                self._last_percent = None
                self._name = ""
            self._completed = max(self._completed, op_index - 1)
        ref = _REF_PATTERN.match(text)
        if ref is not None:
            self._name = sanitize_display_text(ref.group(1))
        percent_match = _PERCENT_PATTERN.search(text)
        if percent_match is None:
            # Start of an operation, or a --noninteractive run with no percentage.
            self._percent = None
            self._speed = None
            self._eta = None
            return self._snapshot()
        percent = min(100, int(percent_match.group(1)))
        # When Flatpak prints no explicit N/M counter, a drop from 100% means the
        # previous operation finished and a new one began.
        if (
            op_index is None
            and self._last_percent is not None
            and self._last_percent >= 100
            and percent < 100
        ):
            self._completed += 1
        self._last_percent = percent
        self._percent = percent
        speed = _SPEED_PATTERN.search(text)
        self._speed = f"{speed.group(1)} {speed.group(2)}/s" if speed else None
        eta = _ETA_PATTERN.search(text)
        self._eta = eta.group(1) if eta else None
        return self._snapshot()

    def _snapshot(self) -> FlatpakProgress:
        steps = tuple(self._steps)
        completed = min(self._completed, len(steps)) if steps else 0
        current = 0
        if self._stage == STAGE_UPDATING:
            current = min(completed + 1, len(steps)) if steps else 0
        return FlatpakProgress(
            stage=self._stage,
            steps=steps,
            current=current,
            percent=self._percent,
            speed=self._speed,
            eta=self._eta,
            completed_steps=completed,
            finished_ok=self._finished_ok,
            name=self._name,
            mode=self._mode,
        )


def progress_line_handler(
    on_progress: Callable[[FlatpakProgress], None],
) -> Callable[[str], None]:
    """Return a line callback for ``CancellableRunner`` that reports each new snapshot.

    Each run needs its own handler, because the tracker keeps state between lines.
    The handler is called on the runner's reader thread.
    """
    tracker = ProgressTracker()

    def handle(line: str) -> None:
        snapshot = tracker.feed(line)
        if snapshot is not None:
            on_progress(snapshot)

    return handle


def _describe_step(raw: str) -> str:
    """Return ``"<app id> <branch>"`` from one planned-step row, else cleaned text.

    When all planned operations share the host architecture, Flatpak prints
    ``id, branch, op, remote, download``. When a non-default architecture is
    included (such as ``i386``), it inserts an ``arch`` column before ``branch``.
    """
    fields = [
        cleaned for part in raw.split("\t") if (cleaned := sanitize_display_text(part))
    ]
    if (
        len(fields) >= 4
        and fields[3] in _OP_SHORTHANDS
        and fields[2] not in _OP_SHORTHANDS
    ):
        return f"{fields[0]} {fields[2]}"
    if len(fields) >= 2:
        return f"{fields[0]} {fields[1]}"
    return fields[0] if fields else ""


__all__ = (
    "STAGE_COMPLETE",
    "STAGE_LOOKING",
    "STAGE_UPDATING",
    "STAGE_WAITING",
    "FlatpakProgress",
    "ProgressTracker",
    "progress_line_handler",
)
