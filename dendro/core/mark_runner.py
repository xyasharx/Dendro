# dendro/core/mark_runner.py
"""Narrow frontend launcher for Dendro's constrained Polkit install-reason helper.

``org.rpm.dnf.v0`` exposes package ``reason`` in ``Rpm.list_fd``, but has no
D-Bus ``Mark`` method.  Reading reasons stays unprivileged via DNF5 daemon /
repoquery, while changing install reasons (``user``, ``dependency``, ``weak``)
invokes Dendro's packaged Polkit helper (``/usr/libexec/dendro-mark-helper``)
via ``pkexec``.  The helper mutates state exclusively in-process through
``libdnf5.base.Goal.add_rpm_reason_change`` against the local ``@System``
repository — never invoking ``dnf``/``dnf5`` CLI or performing network I/O.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence
from typing import Any, Final, cast

from PyQt6.QtCore import QObject, QProcess, QProcessEnvironment, pyqtSignal

from dendro.core.dnf5daemon import Dnf5DaemonValidationError
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.operation_gate import HostOperationGate
from dendro.core.repository_deletion import (
    DEFAULT_PKEXEC_PATH,
    PKEXEC_DISMISSED_EXIT_CODE,
    PKEXEC_NOT_AUTHORIZED_EXIT_CODE,
)

DEFAULT_MARK_HELPER_PATH: Final[str] = "/usr/libexec/dendro-mark-helper"
VALID_MARK_REASONS: Final[frozenset[str]] = frozenset({"user", "dependency", "weak"})
MAX_MARK_SPECS_PER_CALL: Final[int] = 64
_MARK_SPEC_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+:~-]{0,255}$"
)


def is_mark_helper_installed(
    helper_path: str = DEFAULT_MARK_HELPER_PATH,
) -> bool:
    """Return True when the packaged Polkit mark helper is executable."""
    return os.path.isfile(helper_path) and os.access(helper_path, os.X_OK)


def validate_mark_inputs(
    reason: str, specs: Sequence[str]
) -> tuple[str, tuple[str, ...]]:
    """Validate target install reason and RPM specs strictly."""
    clean_reason = str(reason or "").strip().lower()
    if clean_reason not in VALID_MARK_REASONS:
        raise ValueError(
            f"Unsupported install reason {reason!r}; expected user, dependency, or weak."
        )
    if not specs:
        raise ValueError("Select at least one installed package.")
    if len(specs) > MAX_MARK_SPECS_PER_CALL:
        raise ValueError(
            f"Too many packages selected ({len(specs)}); maximum is {MAX_MARK_SPECS_PER_CALL}."
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in specs:
        spec = str(raw or "").strip()
        if not spec or spec.startswith("-"):
            raise ValueError(f"Invalid package spec {raw!r}.")
        if any(ch in spec for ch in ("*", "?", "[", "]", "/", "\\")):
            raise ValueError(f"Wildcards and paths are not allowed in {spec!r}.")
        if any(ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in spec):
            raise ValueError(f"Invalid control/whitespace characters in {spec!r}.")
        if not _MARK_SPEC_RE.fullmatch(spec):
            raise ValueError(f"Invalid RPM package spec {spec!r}.")
        if spec not in seen:
            seen.add(spec)
            cleaned.append(spec)
    return clean_reason, tuple(cleaned)


def describe_mark_helper_exit(exit_code: int) -> str:
    """Return a clear user-facing explanation for a finished mark helper."""
    if exit_code == PKEXEC_DISMISSED_EXIT_CODE:
        return (
            "Authorization was cancelled before package install reasons were changed."
        )
    if exit_code == PKEXEC_NOT_AUTHORIZED_EXIT_CODE:
        return (
            "Authorization was not granted or could not be obtained, "
            "so package install reasons were not modified."
        )
    return f"Install-reason helper exited with status {exit_code}."


class MarkRunner(QObject):
    """Event-driven process lifecycle for the constrained Polkit mark helper."""

    log_received = pyqtSignal(str)
    finished = pyqtSignal(bool, str)

    def __init__(
        self,
        *,
        helper_path: str = DEFAULT_MARK_HELPER_PATH,
        flatpak_detector: Callable[[], bool] | None = None,
        environment_detector: Callable[[], HostEnvironment] | None = None,
        host_operation_gate: HostOperationGate | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(cast(Any, parent))
        self._helper_path = helper_path
        self._explicit_flatpak_detector = flatpak_detector
        self._environment_detector = environment_detector
        self._host_operation_gate = host_operation_gate
        self._host_operation_owner = "dnf5-mark-mutation"
        self._process: QProcess | None = None
        self._process_failure_detail: str | None = None
        self._last_error_output: str = ""
        self._cancel_requested = False
        self._finished = False
        self._gate_claimed = False
        self._pending_reason: str = ""
        self._pending_count: int = 0

    def _current_environment(self) -> HostEnvironment:
        if self._environment_detector is not None:
            environment = self._environment_detector()
            if (
                self._explicit_flatpak_detector is not None
                and self._explicit_flatpak_detector()
                and not environment.is_flatpak
            ):
                return HostEnvironment.flatpak()
            return environment
        if self._explicit_flatpak_detector is not None:
            return (
                HostEnvironment.flatpak()
                if self._explicit_flatpak_detector()
                else HostEnvironment.traditional()
            )
        return detect_host_environment()

    def is_helper_installed(self) -> bool:
        return os.path.isfile(self._helper_path) and os.access(
            self._helper_path, os.X_OK
        )

    def _require_helper_supported(self) -> None:
        environment = self._current_environment()
        if not environment.supports_mark_helper:
            title, detail = environment.mark_helper_unavailable()
            raise Dnf5DaemonValidationError(title, detail)
        if not self.is_helper_installed():
            raise Dnf5DaemonValidationError(
                "Install-reason helper is unavailable",
                f"The RPM-host helper is not installed or executable: {self._helper_path}",
            )

    @property
    def is_running(self) -> bool:
        return self._process is not None and not self._finished

    def mark_packages(self, reason: str, specs: Sequence[str]) -> None:
        try:
            clean_reason, clean_specs = validate_mark_inputs(reason, specs)
        except ValueError as exc:
            raise Dnf5DaemonValidationError(
                "Invalid install-reason request", str(exc)
            ) from exc
        self._pending_reason = clean_reason
        self._pending_count = len(clean_specs)
        self._launch(
            ["mark", clean_reason, *clean_specs],
            summary=f"Marking {len(clean_specs)} package(s) as '{clean_reason}'",
        )

    def _launch(self, helper_args: list[str], *, summary: str) -> None:
        if self.is_running:
            raise Dnf5DaemonValidationError(
                "Install-reason update already active",
                "Wait for the active install-reason update to finish before starting another one.",
            )
        self._require_helper_supported()
        self._claim_host_operation()
        self._finished = False
        self._process_failure_detail = None
        self._last_error_output = ""
        self._cancel_requested = False

        try:
            process = QProcess(self)
            process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
            environment: QProcessEnvironment = QProcessEnvironment.systemEnvironment()
            for variable in (
                "LD_AUDIT",
                "LD_LIBRARY_PATH",
                "LD_PRELOAD",
                "PYTHONPATH",
                "PYTHONHOME",
                "QT_PLUGIN_PATH",
                "QT_QPA_PLATFORM_PLUGIN_PATH",
            ):
                environment.remove(variable)
            process.setProcessEnvironment(environment)
            process.started.connect(self._on_process_started)
            process.readyReadStandardOutput.connect(self._read_output)
            process.errorOccurred.connect(self._on_process_error)
            process.finished.connect(self._on_process_finished)
            self._process = process

            if os.geteuid() == 0:
                self.log_received.emit(f"{summary}…\n")
                process.start(self._helper_path, helper_args)
            else:
                self.log_received.emit(f"Requesting Polkit authorization: {summary}…\n")
                process.start(DEFAULT_PKEXEC_PATH, [self._helper_path, *helper_args])
        except Exception as exc:
            self._finish(
                False,
                f"Could not start install-reason helper: {type(exc).__name__}: {exc}",
            )

    def _claim_host_operation(self) -> None:
        if self._host_operation_gate is None:
            return
        conflict = self._host_operation_gate.claim(
            self._host_operation_owner,
            "install-reason update",
        )
        if conflict is not None:
            raise Dnf5DaemonValidationError(
                "Another host package operation is active",
                f"Cannot change DNF install reasons while {conflict.label} is active.",
            )
        self._gate_claimed = True

    def _release_host_operation(self) -> None:
        if self._host_operation_gate is None or not self._gate_claimed:
            return
        self._host_operation_gate.release(self._host_operation_owner)
        self._gate_claimed = False

    def cancel(self) -> None:
        if not self.is_running or self._process is None:
            return
        self._cancel_requested = True
        self.log_received.emit("Requesting cancellation of install-reason update…\n")
        self._process.terminate()

    def shutdown(self, timeout_ms: int = 2000) -> None:
        if not self.is_running or self._process is None:
            return
        self.cancel()
        process = self._process
        if process is not None and timeout_ms > 0:
            process.waitForFinished(timeout_ms)

    def _on_process_started(self) -> None:
        if self._cancel_requested and self._process is not None:
            self._process.terminate()

    def _read_output(self) -> None:
        process = self._process
        if process is None:
            return
        data = process.readAllStandardOutput().data().decode("utf-8", errors="replace")
        if data:
            self._last_error_output = (self._last_error_output + data)[-4096:]
            self.log_received.emit(data)

    def _on_process_error(self, error: QProcess.ProcessError) -> None:
        process = self._process
        detail = (
            process.errorString()
            if process is not None
            else "Unknown subprocess error."
        )
        self._process_failure_detail = detail
        if error == QProcess.ProcessError.FailedToStart:
            self._finish(False, f"Could not launch install-reason helper: {detail}")

    def _on_process_finished(
        self, exit_code: int, exit_status: QProcess.ExitStatus
    ) -> None:
        self._read_output()
        if self._cancel_requested:
            self._finish(False, "Install-reason update was cancelled.")
            return
        if exit_status == QProcess.ExitStatus.CrashExit:
            detail = (
                self._process_failure_detail
                or "Install-reason helper terminated unexpectedly."
            )
            self._finish(False, detail)
            return
        if exit_code != 0:
            output_tail = self._last_error_output.strip()
            msg = describe_mark_helper_exit(exit_code)
            if (
                exit_code
                not in {PKEXEC_DISMISSED_EXIT_CODE, PKEXEC_NOT_AUTHORIZED_EXIT_CODE}
                and output_tail
            ):
                msg = f"{msg} ({output_tail.splitlines()[-1]})"
            self._finish(False, msg)
            return
        output_tail = self._last_error_output.strip()
        summary = (
            output_tail.splitlines()[-1]
            if output_tail
            else f"Marked {self._pending_count} package(s) as '{self._pending_reason}'."
        )
        self._finish(True, summary)

    def _finish(self, success: bool, summary: str) -> None:
        if self._finished:
            return
        self._finished = True
        process = self._process
        self._process = None
        if process is not None:
            process.deleteLater()
        self._release_host_operation()
        self.finished.emit(success, summary)
