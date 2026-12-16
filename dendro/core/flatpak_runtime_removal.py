# dendro/core/flatpak_runtime_removal.py
"""
Remove a Flatpak runtime that an uninstalled app leaves unused.

Flatpak's own ``--unused`` removes every unused runtime on the computer, which
could include runtimes the user did not mean to touch, and it cannot be previewed.
So Dendro decides itself which runtime may go, and then removes only that exact ref.

A runtime is offered only when all of these hold:
- the app's runtime (from the listing) is installed in the same installation as the
  app, and that runtime is in the per-user or system-wide installation;
- no other installed app or runtime, in any installation, lists it as its runtime.
  Any doubt keeps the runtime.

Removal runs with ``--no-related`` so that Flatpak does not also remove the
runtime's extensions (for example GPU drivers) that other software may use.

Authorization matches the other Flatpak actions. A per-user runtime runs as the
user. A system-wide runtime goes through Flatpak's helper and Polkit, under the
shared host operation gate, and never through ``sudo`` or ``pkexec``.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Iterable
from typing import Final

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
from dendro.core.flatpak_system_update import (
    SYSTEM_INSTALLATIONS,
    run_system_flatpak_subprocess,
    system_flatpak_operation,
)
from dendro.core.flatpak_uninstall import USER_INSTALLATION
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)

RUNTIME_REMOVAL_TIMEOUT_SECONDS: Final[int] = 600  # includes a possible admin prompt


def _same_installation(first: str, second: str) -> bool:
    return first == second or (
        first in SYSTEM_INSTALLATIONS and second in SYSTEM_INSTALLATIONS
    )


def runtime_key(entry: FlatpakEntry) -> str:
    """The ``id/arch/branch`` form that an app's listing uses to name its runtime."""
    return f"{entry.application_id}/{entry.arch}/{entry.branch}"


def is_removable_runtime(entry: FlatpakEntry) -> bool:
    """True for runtimes in the per-user or system-wide installation only."""
    return entry.kind == "runtime" and (
        entry.installation == USER_INSTALLATION
        or entry.installation in SYSTEM_INSTALLATIONS
    )


def runtime_for_app(
    app: FlatpakEntry, entries: Iterable[FlatpakEntry]
) -> FlatpakEntry | None:
    """The one runtime, in the app's own installation, that the app names."""
    if app.kind != "app" or not app.runtime:
        return None
    matches = [
        entry
        for entry in entries
        if entry.kind == "runtime"
        and _same_installation(entry.installation, app.installation)
        and runtime_key(entry) == app.runtime
    ]
    return matches[0] if len(matches) == 1 else None


def runtime_left_unused(
    app: FlatpakEntry, entries: Iterable[FlatpakEntry]
) -> FlatpakEntry | None:
    """Return the app's runtime if removing ``app`` would leave it unused, else None.

    ``entries`` is the full inventory. Any other entry that names the runtime keeps
    it, whichever installation that entry is in.
    """
    entries = tuple(entries)
    runtime = runtime_for_app(app, entries)
    if runtime is None or not is_removable_runtime(runtime):
        return None
    key = runtime_key(runtime)
    for other in entries:
        if _same_installation(other.installation, app.installation) and (
            other.ref == app.ref
        ):
            continue  # the app being removed does not count
        if other.runtime == key:
            return None
    return runtime


def runtime_removal_ref(runtime: FlatpakEntry) -> str:
    """Validate a runtime entry and return its ref (``runtime/<id>/<arch>/<branch>``)."""
    if runtime.kind != "runtime":
        raise ValueError("Only runtimes can be removed here.")
    if not is_removable_runtime(runtime):
        raise ValueError(
            "Only runtimes in the per-user or system-wide Flatpak installation "
            "can be removed here."
        )
    return validate_flatpak_ref(
        "runtime", runtime.application_id, runtime.arch, runtime.branch, runtime.ref
    )


def is_system_runtime(runtime: FlatpakEntry) -> bool:
    return runtime.kind == "runtime" and runtime.installation in SYSTEM_INSTALLATIONS


def build_runtime_removal_command(runtime: FlatpakEntry) -> list[str]:
    """Return the exact argv that removes one unused runtime (no shell, no ``--unused``).

    ``--noninteractive`` is omitted for the system-wide case so Flatpak 1.19.0+ keeps
    Polkit prompts enabled. ``-y`` answers Flatpak's own CLI questions because stdin is
    closed (on Flatpak <= 1.18.x, ``-y`` also enabled ``no_interaction``; see
    ``flatpak_system_update``).
    """
    ref = runtime_removal_ref(runtime)
    if is_system_runtime(runtime):
        return [FLATPAK_BINARY, "--system", "uninstall", "-y", "--no-related", ref]
    return [
        FLATPAK_BINARY,
        "--user",
        "uninstall",
        "--noninteractive",
        "-y",
        "--no-related",
        ref,
    ]


def describe_runtime_removal(runtime: FlatpakEntry) -> str:
    """Plain-language text for the confirmation, one line per fact."""
    if is_system_runtime(runtime):
        where = (
            "from the system-wide installation, so it is removed for everyone on this "
            "computer. You may be asked for an administrator password."
        )
    else:
        where = "from your user installation."
    app_id = sanitize_display_text(runtime.application_id)
    branch = sanitize_display_text(runtime.branch)
    arch = sanitize_display_text(runtime.arch)
    return (
        f"The runtime {app_id} {branch} ({arch}) is "
        f"not used by any other installed app. It will be removed {where}"
    )


def run_flatpak_runtime_removal(
    runtime: FlatpakEntry,
    *,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> str:
    """Remove one unused runtime. Blocking; call from a worker thread only.

    Raises ``FlatpakUninstallError`` with a user-presentable detail on failure.
    Returns the finished message for the status line.
    """
    limit = validate_timeout(
        RUNTIME_REMOVAL_TIMEOUT_SECONDS if timeout is None else timeout
    )
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("Flatpak runtime removal")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )
    try:
        command = build_runtime_removal_command(runtime)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    name = f"{runtime.application_id} {runtime.branch}"
    if not is_system_runtime(runtime):
        run_flatpak_action_subprocess(
            command,
            timeout=limit,
            env=get_clean_env(),
            action_noun="removing",
            target_name=name,
            runner=runner,
        )
        return f"Removed the unused runtime {name}."

    with system_flatpak_operation(
        gate=gate,
        label=f"System-wide Flatpak runtime removal of {name}",
        runner=runner,
    ) as version:
        run_system_flatpak_subprocess(
            command,
            timeout=limit,
            env=get_clean_env(),
            action_noun="removing",
            target_name=name,
            flatpak_version=version,
            runner=runner,
        )
    return f"Removed the unused runtime {name} for everyone."


def uninstall_app_and_runtime(
    remove_app: Callable[[], str],
    runtime: FlatpakEntry | None,
    *,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
) -> str:
    """Remove the app first, then the runtime only if the app removal succeeded.

    If the app removal fails, its ``FlatpakUninstallError`` propagates and the
    runtime is never touched. If the runtime removal fails after the app is gone,
    the message says the app was removed and reports what happened to the runtime
    without claiming it was kept when removal was cancelled or timed out.
    """
    message = remove_app()
    if runtime is None:
        return message
    if isinstance(runner, CancellableRunner) and runner.cancel_requested:
        return (
            f"{message} The runtime was not removed because the action was cancelled."
        )
    try:
        extra = run_flatpak_runtime_removal(runtime, gate=gate, runner=runner)
    except FlatpakCancelled as error:
        return f"{message} Runtime removal was cancelled: {error.detail}"
    except FlatpakUninstallError as error:
        if isinstance(error.__cause__, subprocess.TimeoutExpired):
            return f"{message} Runtime removal did not finish: {error.detail}"
        return f"{message} The runtime was kept: {error.detail}"
    return f"{message} {extra}"


__all__ = (
    "RUNTIME_REMOVAL_TIMEOUT_SECONDS",
    "build_runtime_removal_command",
    "describe_runtime_removal",
    "is_removable_runtime",
    "is_system_runtime",
    "run_flatpak_runtime_removal",
    "runtime_for_app",
    "runtime_key",
    "runtime_left_unused",
    "runtime_removal_ref",
    "uninstall_app_and_runtime",
)
