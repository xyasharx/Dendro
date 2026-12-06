# dendro/core/versionlock_runner.py
"""Narrow frontend launcher for Dendro's constrained Polkit versionlock helper.

``org.rpm.dnf.v0`` exposes no Versionlock D-Bus interface.  All reads of
``/etc/dnf/versionlock.toml`` stay unprivileged via ``tomllib``, while mutations
(``add``, ``exclude``, ``delete``, ``clear``) invoke Dendro's fixed RPM-installed
Polkit helper (``/usr/libexec/dendro-versionlock-helper``) via ``pkexec`` and
never spawn a shell or ``sudo``.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any, cast

from PyQt6.QtCore import QObject, QProcess, QProcessEnvironment, pyqtSignal

from dendro.core.dnf5daemon import Dnf5DaemonValidationError
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.operation_gate import HostOperationGate
from dendro.core.repository_deletion import (
    DEFAULT_PKEXEC_PATH,
    PKEXEC_DISMISSED_EXIT_CODE,
    PKEXEC_NOT_AUTHORIZED_EXIT_CODE,
)
from dendro.core.versionlock import (
    validate_delete_mutation_inputs,
    validate_lock_mutation_inputs,
)

DEFAULT_VERSIONLOCK_HELPER_PATH = "/usr/libexec/dendro-versionlock-helper"


def is_versionlock_helper_installed(
    helper_path: str = DEFAULT_VERSIONLOCK_HELPER_PATH,
) -> bool:
    """Return True when the packaged Polkit root helper is executable."""
    return os.path.isfile(helper_path) and os.access(helper_path, os.X_OK)


def describe_versionlock_helper_exit(exit_code: int) -> str:
    """Return a clear user-facing explanation for a finished versionlock helper."""
    if exit_code == PKEXEC_DISMISSED_EXIT_CODE:
        return "Authorization was cancelled before the versionlock change was applied."
    if exit_code == PKEXEC_NOT_AUTHORIZED_EXIT_CODE:
        return (
            "Authorization was not granted or could not be obtained, "
            "so '/etc/dnf/versionlock.toml' was not modified."
        )
    return f"Versionlock helper exited with status {exit_code}."


class VersionlockRunner(QObject):
    """Event-driven process lifecycle for the constrained Polkit versionlock helper."""

    log_received = pyqtSignal(str)
    finished = pyqtSignal(bool, str)

    def __init__(
        self,
        *,
        helper_path: str = DEFAULT_VERSIONLOCK_HELPER_PATH,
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
        self._host_operation_owner = "dnf5-versionlock-mutation"
        self._process: QProcess | None = None
        self._process_failure_detail: str | None = None
        self._last_error_output: str = ""
        self._cancel_requested = False
        self._finished = False
        self._gate_claimed = False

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
        if not environment.supports_versionlock_helper:
            title, detail = environment.versionlock_helper_unavailable()
            raise Dnf5DaemonValidationError(title, detail)
        if not self.is_helper_installed():
            raise Dnf5DaemonValidationError(
                "Versionlock helper is unavailable",
                f"The RPM-host helper is not installed or executable: {self._helper_path}",
            )

    @property
    def is_running(self) -> bool:
        return self._process is not None and not self._finished

    def add_lock(
        self,
        package_name: str,
        evr: str,
        *,
        arch: str = "",
        comment: str = "",
    ) -> None:
        try:
            clean_name, clean_evr, clean_arch, clean_comment = (
                validate_lock_mutation_inputs(
                    package_name, evr, arch=arch, comment=comment
                )
            )
        except ValueError as exc:
            raise Dnf5DaemonValidationError(
                "Invalid versionlock rule", str(exc)
            ) from exc
        args = ["add", clean_name, clean_evr]
        if clean_arch:
            args.extend(["--arch", clean_arch])
        if clean_comment:
            args.extend(["--comment", clean_comment])
        self._launch(args, summary=f"Adding versionlock on {clean_name} ({clean_evr})")

    def exclude_version(
        self,
        package_name: str,
        evr: str,
        *,
        arch: str = "",
        comment: str = "",
    ) -> None:
        try:
            clean_name, clean_evr, clean_arch, clean_comment = (
                validate_lock_mutation_inputs(
                    package_name, evr, arch=arch, comment=comment
                )
            )
        except ValueError as exc:
            raise Dnf5DaemonValidationError(
                "Invalid versionlock rule", str(exc)
            ) from exc
        args = ["exclude", clean_name, clean_evr]
        if clean_arch:
            args.extend(["--arch", clean_arch])
        if clean_comment:
            args.extend(["--comment", clean_comment])
        self._launch(
            args, summary=f"Adding versionlock exclude on {clean_name} (!= {clean_evr})"
        )

    def delete_rule(
        self,
        package_name: str,
        *,
        evr: str = "",
        index: int | None = None,
    ) -> None:
        try:
            clean_name, clean_evr, clean_index = validate_delete_mutation_inputs(
                package_name, evr=evr, index=index
            )
        except ValueError as exc:
            raise Dnf5DaemonValidationError(
                "Invalid versionlock selector", str(exc)
            ) from exc
        args = ["delete", clean_name]
        if clean_evr:
            args.extend(["--evr", clean_evr])
        if clean_index is not None:
            args.extend(["--index", str(clean_index)])
        self._launch(args, summary=f"Removing versionlock rule for {clean_name}")

    def clear_all(self) -> None:
        self._launch(["clear"], summary="Clearing all DNF5 versionlock rules")

    def _launch(self, helper_args: list[str], *, summary: str) -> None:
        if self.is_running:
            raise Dnf5DaemonValidationError(
                "Versionlock operation already active",
                "Wait for the active versionlock update to finish before starting another one.",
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
                f"Could not start versionlock helper: {type(exc).__name__}: {exc}",
            )

    def _claim_host_operation(self) -> None:
        if self._host_operation_gate is None:
            return
        conflict = self._host_operation_gate.claim(
            self._host_operation_owner,
            "versionlock update",
        )
        if conflict is not None:
            raise Dnf5DaemonValidationError(
                "Another host package operation is active",
                f"Cannot modify '/etc/dnf/versionlock.toml' while {conflict.label} is active.",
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
        self.log_received.emit("Requesting cancellation of versionlock update…\n")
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
            self._finish(False, f"Could not launch versionlock helper: {detail}")

    def _on_process_finished(
        self, exit_code: int, exit_status: QProcess.ExitStatus
    ) -> None:
        self._read_output()
        if self._cancel_requested:
            self._finish(False, "Versionlock update was cancelled.")
            return
        if exit_status == QProcess.ExitStatus.CrashExit:
            detail = (
                self._process_failure_detail
                or "Versionlock helper terminated unexpectedly."
            )
            self._finish(False, detail)
            return
        if exit_code != 0:
            output_tail = self._last_error_output.strip()
            msg = describe_versionlock_helper_exit(exit_code)
            if (
                exit_code
                not in {PKEXEC_DISMISSED_EXIT_CODE, PKEXEC_NOT_AUTHORIZED_EXIT_CODE}
                and output_tail
            ):
                msg = f"{msg} ({output_tail.splitlines()[-1]})"
            self._finish(False, msg)
            return
        self._finish(True, "Updated '/etc/dnf/versionlock.toml'.")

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
