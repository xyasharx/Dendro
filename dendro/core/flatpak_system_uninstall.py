# dendro/core/flatpak_system_uninstall.py
"""
Uninstall one system-wide Flatpak app through Flatpak's own privileged helper.

This is Phase B of the system-wide design. It follows the same authorization path
as the system update in ``flatpak_system_update``: the ``flatpak`` command runs as
the logged-in user, Flatpak's helper asks Polkit, and Dendro never runs as root,
never handles a password, and never passes ``--noninteractive``.

Scope: one app in the system-wide installation per request. Runtimes and named
installations are not handled here.

Effect on other users: the app is removed for everyone on the computer. Data
deletion (``--delete-data``) calls ``flatpak_user_data_delete`` (verified against
upstream ``common/flatpak-user-data-utils.c``), removing only the calling user's
``~/.var/app/<app_id>`` and resetting that app's entries in the calling user's
permission store.
"""

from __future__ import annotations

import subprocess
import threading
from collections.abc import Callable
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner
from dendro.core.flatpak_common import (
    FLATPAK_BINARY,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    sanitize_display_text,
    validate_timeout,
)
from dendro.core.flatpak_inventory import FlatpakEntry
from dendro.core.flatpak_system_update import (
    run_system_flatpak_subprocess,
    system_app_ref,
    system_flatpak_operation,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

SYSTEM_UNINSTALL_TIMEOUT_SECONDS: Final[int] = 600  # includes a possible admin prompt
SYSTEM_DATA_DIRECTORY_NOTE: Final[str] = (
    "Only your own data is deleted; other users' data is kept."
)


def build_system_uninstall_command(
    entry: FlatpakEntry, *, delete_data: bool
) -> list[str]:
    """Return the exact argv that uninstalls one system-wide app.

    ``--noninteractive`` is deliberately absent so Flatpak 1.19.0+ keeps Polkit
    prompts enabled. ``-y`` answers Flatpak's own CLI questions because stdin is
    closed (on Flatpak <= 1.18.x, ``-y`` also enabled ``no_interaction``; see
    ``flatpak_system_update``).
    """
    ref = system_app_ref(entry)
    argv = [FLATPAK_BINARY, "--system", "uninstall", "-y"]
    if delete_data:
        argv.append("--delete-data")
    argv.append(ref)
    return argv


def describe_system_uninstall(entry: FlatpakEntry, *, delete_data: bool) -> str:
    """Plain-language description shown in the confirmation for a system-wide app."""
    display_name = sanitize_display_text(entry.name) or "the app"
    display_id = sanitize_display_text(entry.application_id)
    lines = [
        f"{display_name} ({display_id}) will be removed from the system-wide "
        "Flatpak installation. It is removed for everyone on this computer.",
        "You may be asked for an administrator password.",
        "Other apps and shared runtimes are not removed.",
    ]
    if delete_data:
        lines.append(
            f"Your data for this app will also be deleted. {SYSTEM_DATA_DIRECTORY_NOTE} "
            "This cannot be undone."
        )
    else:
        lines.append("Your data for this app will be kept.")
    return "\n".join(lines)


def run_flatpak_system_uninstall(
    entry: FlatpakEntry,
    *,
    delete_data: bool,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> str:
    """Uninstall one system-wide app. Blocking; call from a worker thread only.

    Returns the finished message for the status line.
    """
    limit = validate_timeout(
        SYSTEM_UNINSTALL_TIMEOUT_SECONDS if timeout is None else timeout
    )
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("System-wide Flatpak uninstall")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )
    if gate is None:
        raise FlatpakUninstallError(
            "Dendro could not confirm that no other system operation is running. "
            "Nothing was changed."
        )
    try:
        command = build_system_uninstall_command(entry, delete_data=delete_data)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    display_name = sanitize_display_text(entry.name) or entry.application_id
    with system_flatpak_operation(
        gate=gate,
        label=f"System-wide Flatpak uninstall of {display_name}",
        runner=runner,
    ) as version:
        run_system_flatpak_subprocess(
            command,
            timeout=limit,
            env=get_clean_env(),
            action_noun="the uninstall of",
            target_name=display_name,
            flatpak_version=version,
            runner=runner,
        )

    if delete_data:
        return f"Uninstalled {display_name} for everyone, and deleted your data for it."
    return f"Uninstalled {display_name} for everyone. Your data was kept."


class FlatpakSystemUninstallSignals(QObject):
    """Results carry the request serial so the UI can drop superseded results."""

    succeeded = pyqtSignal(int, str)  # serial, finished message for the status line
    failed = pyqtSignal(int, str)  # serial, user-presentable detail


class FlatpakSystemUninstallWorker(ShutdownSafeRunnable):
    """Runs one system-wide uninstall off the UI thread and reports exactly one result."""

    def __init__(
        self,
        request_serial: int,
        entry: FlatpakEntry,
        *,
        delete_data: bool,
        gate: HostOperationGate | None,
        action: Callable[[], str] | None = None,
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.entry = entry
        self.signals = FlatpakSystemUninstallSignals()
        if action is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()
        if action is not None:
            self._action: Callable[[], str] = action
        else:
            default_runner: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._action = lambda: run_flatpak_system_uninstall(
                entry, delete_data=delete_data, gate=gate, runner=default_runner
            )

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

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
                    f"Unexpected error while trying to uninstall: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            display_name = sanitize_display_text(self.entry.name) or "the app"
            self.signals.succeeded.emit(
                self.request_serial, message or f"Uninstalled {display_name}."
            )


__all__ = (
    "SYSTEM_DATA_DIRECTORY_NOTE",
    "SYSTEM_UNINSTALL_TIMEOUT_SECONDS",
    "FlatpakSystemUninstallSignals",
    "FlatpakSystemUninstallWorker",
    "build_system_uninstall_command",
    "describe_system_uninstall",
    "run_flatpak_system_uninstall",
)
