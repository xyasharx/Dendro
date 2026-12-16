# dendro/core/flatpak_uninstall.py
"""
Uninstall and update Flatpak apps that belong to the current user's installation.

Scope is deliberately narrow. Only applications in the per-user installation
(``flatpak --user``) can be changed here. Installing new apps, changing runtimes
directly, and touching the system-wide installation are handled by dedicated
modules (such as ``flatpak_system_update`` and ``flatpak_system_uninstall``).

Safety rules:
- Only the fixed binary ``/usr/bin/flatpak`` runs, with an argument list and no
  shell. Every element of the command is validated before it is used.
- The ref comes from a listing of installed apps. Its application ID, arch, and
  branch must match strict patterns, so no option or path can be injected.
- Each command names exactly one app ref. Nothing else in the installation is
  touched, and no runtime cleanup is requested.
- Stdin is closed (``DEVNULL``), so Flatpak cannot wait on a question.
- The child process gets the sanitized environment from ``get_clean_env``.
- Inside a Flatpak sandbox the action is refused rather than bridged to the host.
- Data removal (``~/.var/app/<id>``) happens only when the caller asks for it.
"""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner, FlatpakCancelled
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    run_flatpak_action_subprocess,
    sanitize_display_text,
    validate_flatpak_ref,
    validate_timeout,
)
from dendro.core.flatpak_inventory import FlatpakEntry
from dendro.core.flatpak_progress import FlatpakProgress
from dendro.core.flatpak_versions import (
    USER_SCOPE,
    read_installed_version,
    update_summary,
)
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

UNINSTALL_TIMEOUT_SECONDS: Final[int] = 300
UPDATE_TIMEOUT_SECONDS: Final[int] = (
    900  # updates download content, so they can take longer
)
USER_INSTALLATION: Final[str] = "user"
OPERATIONS: Final[tuple[str, ...]] = ("uninstall", "update")


def is_user_app(entry: FlatpakEntry) -> bool:
    """True only for apps in the per-user installation, the only scope handled here."""
    return entry.kind == "app" and entry.installation == USER_INSTALLATION


def data_directory_for(application_id: str) -> str:
    """Display path of the app's data directory (shown to the user, never used)."""
    return f"~/.var/app/{sanitize_display_text(application_id)}"


def describe_uninstall(entry: FlatpakEntry, *, delete_data: bool) -> str:
    """Plain-language description shown in the uninstall confirmation."""
    display_name = sanitize_display_text(entry.name) or "the app"
    display_id = sanitize_display_text(entry.application_id)
    lines = [
        f"{display_name} ({display_id}) will be removed from your user "
        "Flatpak installation.",
        "Other apps and shared runtimes are not removed.",
    ]
    if delete_data:
        lines.append(
            f"Its data in {data_directory_for(entry.application_id)} will also be "
            "deleted. This cannot be undone."
        )
    else:
        lines.append(
            f"Its data in {data_directory_for(entry.application_id)} will be kept."
        )
    return "\n".join(lines)


def user_app_ref(entry: FlatpakEntry) -> str:
    """Validate an entry for a per-user action and return its ref (``app/<id>/<arch>/<branch>``)."""
    if not is_user_app(entry):
        raise ValueError(
            "Only apps in the per-user Flatpak installation can be changed here."
        )
    return validate_flatpak_ref(
        "app", entry.application_id, entry.arch, entry.branch, entry.ref
    )


def build_uninstall_command(entry: FlatpakEntry, *, delete_data: bool) -> list[str]:
    """Return the exact argv that uninstalls one per-user app (no shell)."""
    ref = user_app_ref(entry)
    argv = [FLATPAK_BINARY, "--user", "uninstall", "--noninteractive", "-y"]
    if delete_data:
        argv.append("--delete-data")
    argv.append(ref)
    return argv


def build_update_command(entry: FlatpakEntry) -> list[str]:
    """Return the exact argv that updates one per-user app (no shell, no runtime cleanup).

    ``--noninteractive`` is deliberately absent: it makes Flatpak print no progress
    lines, so the progress bar would have no percentage. Stdin is closed by the caller,
    the ref is one exact ref, and ``-y`` answers any prompt, so Flatpak cannot wait.
    """
    ref = user_app_ref(entry)
    return [FLATPAK_BINARY, "--user", "update", "-y", ref]


def run_flatpak_user_action(
    entry: FlatpakEntry,
    operation: str,
    *,
    delete_data: bool = False,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> str:
    """Run one uninstall or update of a per-user app. Blocking; worker threads only.

    Returns the finished message for the status line.
    """
    if operation not in OPERATIONS:
        raise ValueError(f"unknown Flatpak operation: {operation!r}")
    if operation == "update" and delete_data:
        raise ValueError("delete_data is only valid for Flatpak uninstall.")
    default_timeout = (
        UNINSTALL_TIMEOUT_SECONDS
        if operation == "uninstall"
        else UPDATE_TIMEOUT_SECONDS
    )
    limit = validate_timeout(default_timeout if timeout is None else timeout)
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable(f"Flatpak {operation}")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )
    try:
        if operation == "uninstall":
            command = build_uninstall_command(entry, delete_data=delete_data)
        else:
            command = build_update_command(entry)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    before = (
        None
        if operation == "uninstall"
        else read_installed_version(entry, scope_flag=USER_SCOPE, runner=runner)
    )
    display_name = sanitize_display_text(entry.name) or entry.application_id
    run_flatpak_action_subprocess(
        command,
        timeout=limit,
        env=get_clean_env(),
        action_noun=f"the {operation} of",
        target_name=display_name,
        runner=runner,
    )
    if operation == "uninstall":
        return f"Uninstalled {display_name}."
    try:
        after = read_installed_version(entry, scope_flag=USER_SCOPE, runner=runner)
    except FlatpakCancelled:
        # The update itself already exited 0; never report it as cancelled.
        after = None
    return update_summary(display_name, before, after)


def run_flatpak_uninstall(
    entry: FlatpakEntry, *, delete_data: bool, **kwargs: Any
) -> str:
    """Uninstall one per-user app. Blocking; call from a worker thread only."""
    return run_flatpak_user_action(
        entry, "uninstall", delete_data=delete_data, **kwargs
    )


class FlatpakUserActionSignals(QObject):
    """Results carry the request serial so the UI can drop superseded results."""

    succeeded = pyqtSignal(
        int, str
    )  # request serial, finished message for the status line
    failed = pyqtSignal(int, str)  # request serial, user-presentable detail
    progress = pyqtSignal(int, object)  # request serial, FlatpakProgress snapshot


class FlatpakUserActionWorker(ShutdownSafeRunnable):
    """Runs one uninstall or update off the UI thread and reports exactly one result."""

    def __init__(
        self,
        request_serial: int,
        entry: FlatpakEntry,
        *,
        operation: str = "uninstall",
        delete_data: bool = False,
        action: Callable[[], Any] | None = None,
        cancellable: Any | None = None,
    ):
        super().__init__()
        if operation not in OPERATIONS:
            raise ValueError(f"unknown Flatpak operation: {operation!r}")
        if operation == "update" and delete_data:
            raise ValueError("delete_data is only valid for Flatpak uninstall.")
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.entry = entry
        self.operation = operation
        self.signals = FlatpakUserActionSignals()
        if action is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()
        if action is not None:
            self._action: Callable[[], str | None] = action
        else:
            default_runner: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._action = lambda: run_flatpak_user_action(
                entry, operation, delete_data=delete_data, runner=default_runner
            )

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    def report_progress(self, snapshot: FlatpakProgress) -> None:
        """Called on the worker's reader thread. The UI receives it as a queued signal."""
        if self._is_cancelled.is_set():
            return
        try:
            self.signals.progress.emit(self.request_serial, snapshot)
        except RuntimeError as exc:
            if not is_deleted_qobject_error(exc):
                raise

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            message = self._action()
        except FlatpakUninstallError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error while trying to {self.operation}: "
                    f"{type(error).__name__}.",
                )
            return
        if not message:
            past = "Uninstalled" if self.operation == "uninstall" else "Updated"
            display_name = sanitize_display_text(self.entry.name) or "the app"
            message = f"{past} {display_name}."
        if not self._is_cancelled.is_set():
            self.signals.succeeded.emit(self.request_serial, message)


__all__ = (
    "OPERATIONS",
    "UNINSTALL_TIMEOUT_SECONDS",
    "UPDATE_TIMEOUT_SECONDS",
    "USER_INSTALLATION",
    "FlatpakUninstallError",
    "FlatpakUserActionSignals",
    "FlatpakUserActionWorker",
    "build_uninstall_command",
    "build_update_command",
    "data_directory_for",
    "describe_uninstall",
    "is_user_app",
    "run_flatpak_uninstall",
    "run_flatpak_user_action",
    "user_app_ref",
)
