# dendro/core/flatpak_cancel.py
"""
Run one Flatpak command that the user can cancel while it is running.

A system-wide Flatpak change can wait for a Polkit prompt or a long download. The
user must be able to stop that wait. ``CancellableRunner`` has the same call shape
as ``subprocess.run`` (so tests and the existing code keep working), and it adds
``cancel()``, which can be called from the UI thread while the worker waits.

What cancelling does and does not do:
- It stops the local ``flatpak`` process: SIGTERM first, then SIGKILL if the process
  ignores it for ``kill_after`` seconds.
- It cannot undo anything Flatpak's privileged helper has already started. So a
  cancelled run raises ``FlatpakCancelled`` with a message that says the change may
  be partly applied or may still finish, and that the list must be refreshed.
- If the command finished before the cancel took effect, its real result is used.
  A successful run is reported as a success, never as a cancel.
"""

from __future__ import annotations

import logging
import math
import os
import re
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext, suppress
from typing import Any, Final

from dendro.core.flatpak_common import (
    FlatpakUninstallError,
    Runner,
    run_flatpak_action_subprocess,
    validate_timeout,
)

_log = logging.getLogger(__name__)

CANCEL_KILL_AFTER_SECONDS: Final[float] = 10.0
MAX_CAPTURE_BYTES: Final[int] = 16 * 1024 * 1024
_MAX_PENDING_LINE_BYTES: Final[int] = 64 * 1024
_POLL_INTERVAL_SECONDS = 0.25
_READER_JOIN_TIMEOUT_SECONDS = 5.0
_EMERGENCY_WAIT_TIMEOUT_SECONDS = 5.0
_READ_CHUNK_BYTES = 4096
_LINE_SPLIT = re.compile(rb"[\r\n]")

CANCELLED_DETAIL = (
    "Cancelled. Flatpak was stopped before it reported a result, so the change may be "
    "partly applied or may still finish. Refresh the list to see the current state."
)


class FlatpakCancelled(FlatpakUninstallError):
    """The user cancelled a Flatpak command before it reported a result."""

    def __init__(self) -> None:
        super().__init__(CANCELLED_DETAIL)


class CancellableRunner:
    """A ``subprocess.run`` replacement that the UI thread can cancel.

    Use one instance per operation. Only ``__call__`` runs on a worker thread, and
    only ``cancel`` is called from the UI thread.
    """

    def __init__(
        self,
        *,
        kill_after: float = CANCEL_KILL_AFTER_SECONDS,
        on_line: Callable[[str], None] | None = None,
        max_capture_bytes: int = MAX_CAPTURE_BYTES,
    ) -> None:
        if (
            isinstance(kill_after, bool)
            or not isinstance(kill_after, (int, float))
            or not math.isfinite(kill_after)
            or kill_after < 0
        ):
            raise ValueError("kill_after must be a finite, non-negative number.")
        if (
            isinstance(max_capture_bytes, bool)
            or not isinstance(max_capture_bytes, int)
            or max_capture_bytes < 0
        ):
            raise ValueError("max_capture_bytes must be a non-negative integer.")
        self._kill_after = float(kill_after)
        self._max_capture_bytes = max_capture_bytes
        # Called on a reader thread, once per line of stdout, while the command runs.
        self._on_line = on_line
        self._lock = threading.Lock()
        self._process: subprocess.Popen[bytes] | None = None
        self._running = False
        self._cancel_requested_at: float | None = None

    @property
    def cancel_requested(self) -> bool:
        with self._lock:
            return self._cancel_requested_at is not None

    def set_on_line(self, handler: Callable[[str], None] | None) -> None:
        """Set the line callback. Call it before the command starts, not while it runs."""
        with self._lock:
            self._on_line = handler

    @contextmanager
    def suppress_on_line(self) -> Iterator[None]:
        """Temporarily suppress ``on_line`` for machine-readable helper queries."""
        with self._lock:
            previous = self._on_line
            self._on_line = None
        try:
            yield
        finally:
            with self._lock:
                if self._on_line is None:
                    self._on_line = previous

    def run_action(
        self,
        command: Sequence[str],
        *,
        timeout: float,
        env: Mapping[str, str] | None,
        action_noun: str,
        target_name: str,
        on_line: Callable[[str], None] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run one cancellable Flatpak command with optional live stdout line handler."""
        self.set_on_line(on_line)
        try:
            return run_flatpak_action_subprocess(
                command,
                timeout=timeout,
                env=env,
                action_noun=action_noun,
                target_name=target_name,
                runner=self,
            )
        finally:
            self.set_on_line(None)

    def _signal_process(self, process: subprocess.Popen[bytes], sig: int) -> None:
        """Send ``sig`` to the process group when possible, else the process itself."""
        pid = getattr(process, "pid", None)
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            if pid == os.getpid():
                return
            try:
                pgid = os.getpgid(pid)
            except (ProcessLookupError, OSError):
                pgid = None
            own_pgid: int | None = None
            with suppress(OSError):
                own_pgid = os.getpgrp()
            if pgid is not None and pgid == pid and pgid != own_pgid:
                try:
                    os.killpg(pgid, sig)
                except ProcessLookupError:
                    return
                except (PermissionError, OSError):
                    # Fall back to signalling the tracked process directly.
                    pass
                else:
                    return
        send_signal = getattr(process, "send_signal", None)
        if callable(send_signal):
            with suppress(ProcessLookupError, PermissionError, OSError):
                send_signal(sig)
            return
        fallback = getattr(
            process, "kill" if sig == signal.SIGKILL else "terminate", None
        )
        if callable(fallback):
            with suppress(ProcessLookupError, PermissionError, OSError):
                fallback()

    def cancel(self) -> None:
        """Ask the running command to stop. Safe to call at any time, any number of times."""
        with self._lock:
            if self._cancel_requested_at is None:
                self._cancel_requested_at = time.monotonic()
            process = self._process
        if process is not None and process.poll() is None:
            self._signal_process(process, signal.SIGTERM)

    def __call__(
        self,
        command: Sequence[str],
        *,
        stdin: Any = None,
        capture_output: bool = True,  # always captured; accepted for signature parity
        check: bool = False,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        if (
            isinstance(command, (str, bytes, bytearray))
            or not command
            or not all(isinstance(part, str) for part in command)
            or not command[0]
        ):
            raise ValueError("command must be a non-empty sequence of strings.")
        validated_timeout = None if timeout is None else validate_timeout(timeout)
        with self._lock:
            if self._running:
                raise RuntimeError("CancellableRunner is already running a command.")
            if self._cancel_requested_at is not None:
                raise FlatpakCancelled()
            self._running = True
            on_line = self._on_line

        argv = list(command)
        process: subprocess.Popen[bytes] | None = None
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        stop_readers = threading.Event()
        started_readers: list[tuple[threading.Thread, Any]] = []
        timed_out = False
        try:
            process = subprocess.Popen(
                argv,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            with self._lock:
                self._process = process
                # A cancel that arrived while the process was starting must still stop it.
                already_cancelled = self._cancel_requested_at is not None
            if already_cancelled and process.poll() is None:
                self._signal_process(process, signal.SIGTERM)
            deadline = (
                None
                if validated_timeout is None
                else time.monotonic() + validated_timeout
            )
            if process.stdout is not None:
                stdout_thread = threading.Thread(
                    target=_pump_stdout,
                    args=(
                        process.stdout,
                        stdout_chunks,
                        on_line,
                        self._max_capture_bytes,
                        stop_readers,
                    ),
                    daemon=True,
                    name="dendro-flatpak-stdout",
                )
                stdout_thread.start()
                started_readers.append((stdout_thread, process.stdout))
            if process.stderr is not None:
                stderr_thread = threading.Thread(
                    target=_drain,
                    args=(
                        process.stderr,
                        stderr_chunks,
                        self._max_capture_bytes,
                        stop_readers,
                    ),
                    daemon=True,
                    name="dendro-flatpak-stderr",
                )
                stderr_thread.start()
                started_readers.append((stderr_thread, process.stderr))
            timed_out = self._wait(process, deadline)
        finally:
            try:
                with self._lock:
                    self._process = None
                    cancelled = self._cancel_requested_at is not None
                if process is not None and process.poll() is None:
                    self._signal_process(process, signal.SIGKILL)
                    with suppress(subprocess.TimeoutExpired, OSError):
                        process.wait(timeout=_EMERGENCY_WAIT_TIMEOUT_SECONDS)
                join_deadline = time.monotonic() + _READER_JOIN_TIMEOUT_SECONDS
                for reader, _stream in started_readers:
                    remaining = max(0.0, join_deadline - time.monotonic())
                    reader.join(timeout=remaining)
                if any(reader.is_alive() for reader, _stream in started_readers):
                    stop_readers.set()
                    stop_deadline = time.monotonic() + max(
                        1.0, _POLL_INTERVAL_SECONDS * 4
                    )
                    for reader, _stream in started_readers:
                        if reader.is_alive():
                            remaining = max(0.0, stop_deadline - time.monotonic())
                            reader.join(timeout=remaining)
                alive_streams = {
                    id(stream)
                    for reader, stream in started_readers
                    if reader.is_alive()
                }
                if process is not None:
                    for stream in (process.stdout, process.stderr):
                        if stream is None or id(stream) in alive_streams:
                            continue
                        close = getattr(stream, "close", None)
                        if callable(close):
                            with suppress(OSError):
                                close()
            finally:
                with self._lock:
                    self._running = False

        if process is None:
            raise RuntimeError("Flatpak subprocess was not started.")
        stdout = b"".join(stdout_chunks)
        stderr = b"".join(stderr_chunks)
        if timed_out:
            raise subprocess.TimeoutExpired(
                argv, validated_timeout or 0.0, output=stdout, stderr=stderr
            )
        if cancelled and process.returncode != 0:
            raise FlatpakCancelled()
        if check and process.returncode != 0:
            raise subprocess.CalledProcessError(
                process.returncode, argv, output=stdout, stderr=stderr
            )
        return subprocess.CompletedProcess(
            argv,
            process.returncode,
            stdout,
            stderr,
        )

    def _wait(
        self,
        process: subprocess.Popen[bytes],
        deadline: float | None,
    ) -> bool:
        """Wait for ``process`` to exit. Returns True when ``deadline`` expired."""
        killed = False
        while True:
            now = time.monotonic()
            with self._lock:
                requested_at = self._cancel_requested_at
            if (
                not killed
                and requested_at is not None
                and now - requested_at >= self._kill_after
            ):
                self._signal_process(process, signal.SIGKILL)
                killed = True
            if deadline is not None and now >= deadline:
                if not killed:
                    self._signal_process(process, signal.SIGKILL)
                with suppress(subprocess.TimeoutExpired, OSError):
                    process.wait(timeout=_EMERGENCY_WAIT_TIMEOUT_SECONDS)
                return True
            wait_slice = _POLL_INTERVAL_SECONDS
            if deadline is not None:
                wait_slice = min(wait_slice, max(0.0, deadline - now))
            if not killed and requested_at is not None:
                kill_at = requested_at + self._kill_after
                wait_slice = min(wait_slice, max(0.0, kill_at - now))
            try:
                process.wait(timeout=wait_slice)
                return False
            except subprocess.TimeoutExpired:
                pass


def runner_without_on_line(runner: Runner) -> AbstractContextManager[None]:
    """Return a context manager disabling ``on_line`` when ``runner`` is cancellable."""
    if isinstance(runner, CancellableRunner):
        return runner.suppress_on_line()
    return nullcontext()


def _make_selector() -> selectors.BaseSelector:
    poll_selector = getattr(selectors, "PollSelector", None)
    if poll_selector is not None:
        return poll_selector()
    return selectors.SelectSelector()


def _read_stream(
    stream: Any,
    stop_event: threading.Event,
    on_chunk: Callable[[bytes], None],
) -> None:
    try:
        fd = stream.fileno()
    except (OSError, ValueError):
        return
    with _make_selector() as selector:
        try:
            selector.register(fd, selectors.EVENT_READ)
        except (OSError, ValueError):
            return
        while not stop_event.is_set():
            try:
                events = selector.select(timeout=_POLL_INTERVAL_SECONDS)
            except (OSError, ValueError):
                return
            if not events:
                continue
            try:
                data = os.read(fd, _READ_CHUNK_BYTES)
            except (OSError, ValueError):
                return
            if not data:
                return
            on_chunk(data)


def _append_bounded(
    chunks: list[bytes], captured: list[int], max_bytes: int, data: bytes
) -> None:
    remaining = max_bytes - captured[0]
    if remaining <= 0:
        return
    if len(data) > remaining:
        data = data[:remaining]
    chunks.append(data)
    captured[0] += len(data)


def _pump_stdout(
    stream: Any,
    chunks: list[bytes],
    on_line: Callable[[str], None] | None,
    max_capture_bytes: int = MAX_CAPTURE_BYTES,
    stop_event: threading.Event | None = None,
) -> None:
    """Keep up to ``max_capture_bytes`` of stdout and stream complete lines to ``on_line``.

    Always drains the pipe to EOF (until ``stop_event`` is set after child exit) so the
    child cannot deadlock on a full pipe. Both newline and carriage return end a line.
    A failing callback is logged and does not stop the run.
    """
    pending = b""
    dropping_line = False
    captured = [0]
    stop = stop_event if stop_event is not None else threading.Event()

    def handle_chunk(data: bytes) -> None:
        nonlocal pending, dropping_line
        _append_bounded(chunks, captured, max_capture_bytes, data)
        if on_line is None:
            return
        parts = _LINE_SPLIT.split(data)
        if len(parts) == 1:
            if dropping_line:
                return
            pending += data
            if len(pending) > _MAX_PENDING_LINE_BYTES:
                pending = b""
                dropping_line = True
            return
        first, *middle, last = parts
        if not dropping_line:
            combined = pending + first
            if len(combined) <= _MAX_PENDING_LINE_BYTES:
                _emit(on_line, combined)
        pending = b""
        dropping_line = False
        for raw in middle:
            if len(raw) <= _MAX_PENDING_LINE_BYTES:
                _emit(on_line, raw)
        if len(last) > _MAX_PENDING_LINE_BYTES:
            dropping_line = True
        else:
            pending = last

    _read_stream(stream, stop, handle_chunk)
    if on_line is not None and not dropping_line and pending:
        _emit(on_line, pending)


def _emit(on_line: Callable[[str], None], raw: bytes) -> None:
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return
    try:
        on_line(text)
    except Exception:  # A display callback must never break the command
        _log.exception("Flatpak output callback failed")


def _drain(
    stream: Any,
    chunks: list[bytes],
    max_capture_bytes: int = MAX_CAPTURE_BYTES,
    stop_event: threading.Event | None = None,
) -> None:
    captured = [0]
    stop = stop_event if stop_event is not None else threading.Event()
    _read_stream(
        stream,
        stop,
        lambda data: _append_bounded(chunks, captured, max_capture_bytes, data),
    )


__all__ = (
    "CANCELLED_DETAIL",
    "CANCEL_KILL_AFTER_SECONDS",
    "MAX_CAPTURE_BYTES",
    "CancellableRunner",
    "FlatpakCancelled",
    "runner_without_on_line",
)
