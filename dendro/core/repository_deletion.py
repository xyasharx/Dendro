"""Narrow frontend launcher for Dendro's repository-file deletion helper.

Package transactions and repository enable/disable use Fedora's DNF5 daemon.
Deletion is intentionally the one exception because that daemon has no API for
removing a repository configuration file.  This class can launch only the
fixed, packaged helper with one validated ``delete <file>`` verb; it never
accepts an executable or arbitrary argument list from the UI.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any, Final, cast

from PyQt6.QtCore import QObject, QProcess, QProcessEnvironment, pyqtSignal

from dendro.core.dnf5daemon import Dnf5DaemonValidationError
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import get_clean_env

DEFAULT_HELPER_PATH: Final[str] = "/usr/libexec/dendro-repo-helper"
# Fedora's polkit package owns this fixed executable path. Do not resolve it
# through a user-controlled PATH before requesting authorization.
DEFAULT_PKEXEC_PATH: Final[str] = "/usr/bin/pkexec"
_ALLOWED_REPOSITORY_DIRECTORIES = (
    PurePosixPath("/etc/yum.repos.d"),
    PurePosixPath("/etc/dnf/repos.d"),
)


# pkexec documents 126 for a dismissed authentication dialog and 127 when the
# action is not authorized or authorization could not be obtained.
PKEXEC_DISMISSED_EXIT_CODE: Final[int] = 126
PKEXEC_NOT_AUTHORIZED_EXIT_CODE: Final[int] = 127

__all__ = (
    "DEFAULT_HELPER_PATH",
    "DEFAULT_PKEXEC_PATH",
    "PKEXEC_DISMISSED_EXIT_CODE",
    "PKEXEC_NOT_AUTHORIZED_EXIT_CODE",
    "RepositoryDeletionRunner",
    "can_delete_repository_file",
    "describe_helper_exit",
    "is_package_owned_repository_file",
    "validate_repository_file_path",
)


def _has_disallowed_control(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _validate_shutdown_timeout_ms(timeout_ms: int) -> int:
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise ValueError("timeout_ms must be an integer number of milliseconds.")
    return max(0, timeout_ms)


def _resolve_helper_environment(
    environment_detector: Callable[[], HostEnvironment] | None,
    explicit_flatpak_detector: Callable[[], bool] | None,
) -> HostEnvironment:
    if environment_detector is not None:
        environment = environment_detector()
        if (
            explicit_flatpak_detector is not None
            and explicit_flatpak_detector()
            and not environment.is_flatpak
        ):
            return HostEnvironment.flatpak()
        return environment
    if explicit_flatpak_detector is not None:
        return (
            HostEnvironment.flatpak()
            if explicit_flatpak_detector()
            else HostEnvironment.traditional()
        )
    return detect_host_environment()


def _create_sanitized_helper_process(parent: QObject) -> QProcess:
    """Create a ``QProcess`` with merged output and a stripped child environment."""
    process = QProcess(parent)
    process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
    environment = QProcessEnvironment()
    for key, value in get_clean_env().items():
        environment.insert(key, value)
    process.setProcessEnvironment(environment)
    return process


def _dispose_helper_process(process: QProcess | None) -> None:
    if process is None:
        return
    with contextlib.suppress(RuntimeError, TypeError):
        disconnect = getattr(process, "disconnect", None)
        if callable(disconnect):
            disconnect()
    process.deleteLater()


def describe_helper_exit(exit_code: int) -> str:
    """Return a user-facing explanation for a finished privileged-helper process."""
    if exit_code == PKEXEC_DISMISSED_EXIT_CODE:
        return "Authorization was cancelled before the repository change was applied."
    if exit_code == PKEXEC_NOT_AUTHORIZED_EXIT_CODE:
        return (
            "Authorization was not granted or could not be obtained, "
            "so the repository change was not applied."
        )
    return f"Repository helper exited with status {exit_code}."


def is_package_owned_repository_file(value: str) -> bool:
    """Return True when ``value`` is a normalized path inside ``/usr``.

    Fedora 45 relocates distribution and RPM-packaged repository definitions
    to ``/usr/share/dnf5/repos.d`` (with overrides in
    ``/usr/share/dnf5/repos.override.d``). Those files belong to installed
    packages and should be disabled through DNF5 overrides rather than deleted.
    """
    if not isinstance(value, str) or not value or _has_disallowed_control(value):
        return False
    path = PurePosixPath(value)
    return (
        path.is_absolute() and ".." not in path.parts and path.parts[:2] == ("/", "usr")
    )


def can_delete_repository_file(value: str) -> bool:
    """Return whether ``value`` lives directly inside a deletable repo dir."""
    if not isinstance(value, str) or not value or _has_disallowed_control(value):
        return False
    path = PurePosixPath(value)
    return (
        path.is_absolute()
        and path.name not in {"", ".", ".."}
        and path.suffix.casefold() == ".repo"
        and path.parent in _ALLOWED_REPOSITORY_DIRECTORIES
    )


def validate_repository_file_path(value: str) -> str:
    """Validate the client-side portion of the helper's narrow contract.

    The privileged helper repeats and strengthens these checks using directory
    file descriptors.  Revalidating here gives the user an immediate, clear
    failure without treating UI data as trustworthy authority.
    """
    if not isinstance(value, str) or not value or _has_disallowed_control(value):
        raise Dnf5DaemonValidationError(
            "Invalid repository file",
            "A repository file path must be non-empty text without control characters.",
        )
    path = PurePosixPath(value)
    if (
        not path.is_absolute()
        or path.name in {"", ".", ".."}
        or path.suffix.casefold() != ".repo"
    ):
        raise Dnf5DaemonValidationError(
            "Invalid repository file",
            "Only an absolute .repo file directly inside a supported repository directory can be removed.",
        )
    if not can_delete_repository_file(value):
        raise Dnf5DaemonValidationError(
            "Invalid repository file",
            "Dendro can delete only files directly in /etc/yum.repos.d or /etc/dnf/repos.d.",
        )
    return str(path)


class RepositoryDeletionRunner(QObject):
    """Event-driven process lifecycle for the fixed privileged helper."""

    log_received = pyqtSignal(str)
    finished = pyqtSignal(bool, str)

    def __init__(
        self,
        *,
        helper_path: str = DEFAULT_HELPER_PATH,
        flatpak_detector: Callable[[], bool] | None = None,
        environment_detector: Callable[[], HostEnvironment] | None = None,
        host_operation_gate: HostOperationGate | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(cast(Any, parent))
        self._helper_path = helper_path
        self._explicit_flatpak_detector = flatpak_detector
        self._flatpak_detector = flatpak_detector or (
            lambda: os.path.exists("/.flatpak-info")
        )
        self._environment_detector = environment_detector
        self._host_operation_gate = host_operation_gate
        self._host_operation_owner = "repository-file-deletion"
        self._process: QProcess | None = None
        self._process_failure_detail: str | None = None
        self._cancel_requested = False
        self._finished = False
        self._gate_claimed = False

    def _current_environment(self) -> HostEnvironment:
        return _resolve_helper_environment(
            self._environment_detector, self._explicit_flatpak_detector
        )

    def _require_helper_supported(self) -> None:
        environment = self._current_environment()
        if not environment.supports_repository_helper:
            title, detail = environment.repository_helper_unavailable("deletion")
            raise Dnf5DaemonValidationError(title, detail)

    @property
    def is_running(self) -> bool:
        # QProcess may briefly still report NotRunning after start() was called.
        # Ownership, rather than that transitional process state, defines the
        # operation lifecycle and prevents a duplicate helper launch.
        return self._process is not None and not self._finished

    def delete(self, repository_file: str) -> None:
        path = validate_repository_file_path(repository_file)
        if self.is_running:
            raise Dnf5DaemonValidationError(
                "Repository deletion already active",
                "Wait for the active repository-file deletion to finish before starting another one.",
            )
        self._require_helper_supported()
        if not os.path.isfile(self._helper_path) or not os.access(
            self._helper_path, os.X_OK
        ):
            raise Dnf5DaemonValidationError(
                "Repository deletion helper is unavailable",
                f"The RPM-host helper is not installed or executable: {self._helper_path}",
            )

        self._claim_host_operation()
        self._finished = False
        self._process_failure_detail = None
        self._cancel_requested = False
        try:
            process = _create_sanitized_helper_process(self)
            process.started.connect(self._on_process_started)
            process.readyReadStandardOutput.connect(self._read_output)
            process.errorOccurred.connect(self._on_process_error)
            process.finished.connect(self._on_process_finished)
            self._process = process

            if os.geteuid() == 0:
                self.log_received.emit(
                    "Deleting repository configuration with the fixed Dendro helper…\n"
                )
                process.start(self._helper_path, ["delete", path])
            else:
                self.log_received.emit(
                    "Requesting authorization for the fixed Dendro repository helper…\n"
                )
                process.start(DEFAULT_PKEXEC_PATH, [self._helper_path, "delete", path])
        except Exception as exc:
            # QProcess construction and signal wiring are local UI work. Turn
            # an unexpected failure into the same terminal lifecycle result as
            # a child-process error, and always release the shared operation
            # reservation.
            self._finish(
                False, f"Could not start repository helper: {type(exc).__name__}: {exc}"
            )

    def _claim_host_operation(self) -> None:
        if self._host_operation_gate is None:
            return
        conflict = self._host_operation_gate.claim(
            self._host_operation_owner,
            "repository-file deletion",
        )
        if conflict is not None:
            raise Dnf5DaemonValidationError(
                "Another host package operation is active",
                f"Cannot delete a repository file while {conflict.label} is active.",
            )
        self._gate_claimed = True

    def _release_host_operation(self) -> None:
        if self._host_operation_gate is None or not self._gate_claimed:
            return
        self._host_operation_gate.release(self._host_operation_owner)
        self._gate_claimed = False

    def cancel(self) -> None:
        """Request graceful termination; no forced kill is used for this helper."""
        if not self.is_running or self._process is None:
            return
        self._cancel_requested = True
        self.log_received.emit("Requesting cancellation of repository-file deletion…\n")
        self._process.terminate()

    def shutdown(self, timeout_ms: int = 2000) -> None:
        """Cooperatively stop an active helper process during window teardown."""
        clamped_timeout_ms = _validate_shutdown_timeout_ms(timeout_ms)
        if not self.is_running or self._process is None:
            return
        self.cancel()
        process = self._process
        if process is not None and clamped_timeout_ms > 0:
            process.waitForFinished(clamped_timeout_ms)

    def _on_process_started(self) -> None:
        # terminate() has no effect while QProcess is still starting. Honor a
        # close/cancel request as soon as the helper has a child process while
        # retaining the host-operation reservation until it exits.
        if self._cancel_requested and self._process is not None:
            self._process.terminate()

    def _read_output(self) -> None:
        process = self._process
        if process is None:
            return
        data = process.readAllStandardOutput().data().decode("utf-8", errors="replace")
        if data:
            self.log_received.emit(data)

    def _on_process_error(self, error: QProcess.ProcessError) -> None:
        if error == QProcess.ProcessError.Timedout:
            # waitForFinished() emits Timedout without altering process state.
            return
        process = self._process
        detail = process.errorString() if process is not None else str(error)
        message = f"Repository helper process error: {detail}"
        if error == QProcess.ProcessError.FailedToStart:
            # Qt does not guarantee a finished signal when exec never starts.
            self._finish(False, message)
            return
        # A stream error or crash can arrive before finished. Keep the shared
        # host-operation gate until QProcess confirms that the child is gone.
        if self._process_failure_detail is None:
            self._process_failure_detail = message

    def _on_process_finished(
        self, exit_code: int, exit_status: QProcess.ExitStatus
    ) -> None:
        process = self._process
        if process is not None:
            self._read_output()
        if self._cancel_requested and (
            exit_status != QProcess.ExitStatus.NormalExit or exit_code != 0
        ):
            self._finish(False, "Repository-file deletion was cancelled.")
            return
        if self._process_failure_detail:
            self._finish(False, self._process_failure_detail)
            return
        if exit_status != QProcess.ExitStatus.NormalExit:
            self._finish(False, "Repository helper terminated unexpectedly.")
            return
        if exit_code != 0:
            self._finish(False, describe_helper_exit(exit_code))
            return
        self._finish(True, "")

    def _finish(self, success: bool, detail: str) -> None:
        if self._finished:
            return
        self._finished = True
        self._process_failure_detail = None
        self._cancel_requested = False
        process = self._process
        self._process = None
        _dispose_helper_process(process)
        self._release_host_operation()
        self.finished.emit(success, detail)
