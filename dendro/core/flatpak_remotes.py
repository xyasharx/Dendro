# dendro/core/flatpak_remotes.py
"""
Flatpak remote repository inspection, management, and remote app installation.

Scope & Safety Rules:
- Executes only the fixed binary ``/usr/bin/flatpak`` with validated argv,
  closed stdin (``DEVNULL``), and ``get_clean_env()``.
- Refuses immediately inside a Flatpak sandbox (``is_running_in_flatpak()``).
- Adding/toggling/deleting a ``--system`` remote or installing a ``--system``
  app verifies ``Flatpak >= SYSTEM_MIN_VERSION``, acquires the shared
  ``HostOperationGate`` with a unique per-run owner via
  ``system_flatpak_operation``, and omits ``--noninteractive``. Note that on
  upstream Flatpak ``<= 1.18.x``, ``install -y`` sets ``no_interaction`` and
  suppresses Polkit prompts unless permitted by a Polkit rule (while
  ``remote-add`` / ``remote-modify`` / ``remote-delete`` do not pass ``-y``).
- Adding a remote accepts HTTPS URLs only (``https://...`` with non-empty
  hostname and no embedded credentials, whitespace, or control chars).
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlparse

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.flatpak_cancel import CancellableRunner, FlatpakCancelled
from dendro.core.flatpak_common import (
    APP_ID_PATTERN,
    FLATPAK_BINARY,
    FlatpakUninstallError,
    Runner,
    flatpak_binary_present,
    run_flatpak_action_subprocess,
    sanitize_display_text,
    validate_flatpak_ref,
    validate_timeout,
)
from dendro.core.flatpak_inventory import (
    MAX_FLATPAK_OUTPUT_BYTES,
    FlatpakInventoryError,
    _parse_size_bytes,
    _strip_control_chars,
)
from dendro.core.flatpak_maintenance import (
    VALID_SCOPES,
    _remaining_timeout,
    _run_readonly_flatpak,
    _select_runner,
    normalize_scope,
    normalize_scopes,
)
from dendro.core.flatpak_progress import (
    FlatpakProgress,
    progress_line_handler,
)
from dendro.core.flatpak_system_update import (
    Version,
    run_system_flatpak_subprocess,
    system_flatpak_operation,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.process_utils import (
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

FLATHUB_REMOTE_NAME: Final[str] = "flathub"
FLATHUB_REPO_URL: Final[str] = "https://dl.flathub.org/repo/flathub.flatpakrepo"
FLATHUB_TITLE: Final[str] = "Flathub"

REMOTES_TIMEOUT_SECONDS: Final[int] = 45
REMOTE_LS_TIMEOUT_SECONDS: Final[int] = 120
INSTALL_TIMEOUT_SECONDS: Final[int] = 900
_MAX_REMOTE_LS_OUTPUT_BYTES: Final[int] = MAX_FLATPAK_OUTPUT_BYTES * 8

REMOTE_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z][A-Za-z0-9._-]{0,63}$", re.ASCII
)

_REMOTE_COLUMNS: Final[tuple[str, ...]] = (
    "name",
    "title",
    "url",
    "subset",
    "filter",
    "options",
    "homepage",
)

_REMOTE_LS_COLUMNS: Final[tuple[str, ...]] = (
    "name",
    "description",
    "application",
    "version",
    "branch",
    "arch",
    "origin",
    "ref",
    "installed-size",
    "download-size",
)


@dataclass(frozen=True)
class FlatpakRemote:
    """One configured Flatpak remote repository."""

    name: str
    title: str
    url: str
    installation: str
    enabled: bool
    subset: str
    filter_path: str
    options: tuple[str, ...]
    homepage: str = ""
    is_oci: bool = False
    gpg_verify: bool = True

    @property
    def is_filtered(self) -> bool:
        return bool(self.subset or self.filter_path or "filtered" in self.options)


@dataclass(frozen=True)
class FlatpakRemoteApp:
    """One installable Flatpak application listed by ``flatpak remote-ls``."""

    name: str
    description: str
    application_id: str
    version: str
    branch: str
    arch: str
    origin: str
    ref: str
    installed_size_text: str
    installed_size_bytes: int | None
    download_size_text: str
    download_size_bytes: int | None


def validate_remote_name(name: str) -> str:
    """Validate and return a Flatpak remote identifier."""
    if not isinstance(name, str):
        raise ValueError(
            "Remote name must start with a letter and use only letters, digits, "
            "'.', '_', or '-' (max 64 chars)."
        )
    cleaned = name.strip()
    if not REMOTE_NAME_PATTERN.fullmatch(cleaned):
        raise ValueError(
            "Remote name must start with a letter and use only letters, digits, "
            "'.', '_', or '-' (max 64 chars)."
        )
    return cleaned


def validate_remote_url(url: str) -> str:
    """Validate an HTTPS Flatpak repository or ``.flatpakrepo`` URL."""
    if not isinstance(url, str):
        raise ValueError("Repository URL must not be empty.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Repository URL must not be empty.")
    if len(cleaned) > 2048:
        raise ValueError("Repository URL is too long (max 2048 chars).")
    if any(
        ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or not ch.isprintable()
        for ch in cleaned
    ):
        raise ValueError(
            "Repository URL must not contain whitespace or control characters."
        )
    if cleaned.startswith("-") or "\\" in cleaned:
        raise ValueError("Repository URL must not start with '-' or contain '\\'.")
    try:
        parsed = urlparse(cleaned)
        _ = parsed.port
    except ValueError as error:
        raise ValueError("Repository URL is not valid.") from error
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Repository URL must use https:// with a valid hostname.")
    if (
        "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("Repository URL must not embed credentials or fragments.")
    return cleaned


def _clean_cell(value: str) -> str:
    stripped = _strip_control_chars(value).strip()
    return "" if stripped == "-" else stripped


def _parse_remote_options(raw_options: str) -> tuple[str, ...]:
    cleaned = _strip_control_chars(raw_options)
    tokens = [
        tok.strip().lower()
        for tok in cleaned.split(",")
        if tok.strip() and tok.strip() != "-"
    ]
    return tuple(tokens)


def parse_flatpak_remotes_output(
    text: str,
    default_installation: str = "system",
) -> tuple[FlatpakRemote, ...]:
    """Parse tab-separated ``flatpak remotes --show-disabled --columns=...`` lines."""
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak remotes output must be text.")
    norm_default = normalize_scope(default_installation)
    remotes: list[FlatpakRemote] = []
    for raw_line in text.split("\n"):
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 3:
            raise FlatpakInventoryError(
                f"Flatpak remotes output has {len(fields)} fields; expected at least 3."
            )
        while len(fields) < len(_REMOTE_COLUMNS):
            fields.append("")
        raw_name, raw_title, raw_url, raw_subset, raw_filter, raw_opts, raw_home = (
            fields[: len(_REMOTE_COLUMNS)]
        )
        name = _clean_cell(raw_name)
        if not REMOTE_NAME_PATTERN.fullmatch(name):
            raise FlatpakInventoryError(f"Malformed Flatpak remote name: {name!r}.")
        opts = _parse_remote_options(raw_opts)
        if "user" in opts:
            installation = "user"
        elif "system" in opts or "default" in opts:
            installation = "system"
        else:
            installation = norm_default
        remotes.append(
            FlatpakRemote(
                name=name,
                title=_clean_cell(raw_title) or name,
                url=_clean_cell(raw_url),
                installation=installation,
                enabled="disabled" not in opts,
                subset=_clean_cell(raw_subset),
                filter_path=_clean_cell(raw_filter),
                options=opts,
                homepage=_clean_cell(raw_home),
                is_oci="oci" in opts,
                gpg_verify="no-gpg-verify" not in opts,
            )
        )
    return tuple(remotes)


def parse_flatpak_remote_ls_output(
    text: str,
    *,
    fallback_origin: str = "",
) -> tuple[FlatpakRemoteApp, ...]:
    """Parse ``flatpak remote-ls --app --columns=...`` tab-separated lines."""
    if not isinstance(text, str):
        raise FlatpakInventoryError("Flatpak remote-ls output must be text.")
    clean_fallback_origin = _clean_cell(fallback_origin) if fallback_origin else ""
    apps: list[FlatpakRemoteApp] = []
    seen_keys: set[tuple[str, str]] = set()
    for raw_line in text.split("\n"):
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 8:
            raise FlatpakInventoryError(
                f"Flatpak remote-ls output has {len(fields)} fields; expected at least 8."
            )
        while len(fields) < len(_REMOTE_LS_COLUMNS):
            fields.append("")
        (
            raw_name,
            raw_desc,
            raw_app_id,
            raw_ver,
            raw_branch,
            raw_arch,
            raw_origin,
            raw_ref,
            raw_inst_size,
            raw_dl_size,
        ) = fields[: len(_REMOTE_LS_COLUMNS)]

        app_id = _clean_cell(raw_app_id)
        branch = _clean_cell(raw_branch)
        arch = _clean_cell(raw_arch)
        ref = _clean_cell(raw_ref)
        origin = _clean_cell(raw_origin) or clean_fallback_origin

        if len(app_id) > 255 or not APP_ID_PATTERN.fullmatch(app_id):
            continue
        if not ref:
            if not (arch and branch):
                continue
            ref = f"app/{app_id}/{arch}/{branch}"
        elif ref.count("/") == 2:
            ref = f"app/{ref}"
        ref_parts = ref.split("/")
        if len(ref_parts) != 4:
            raise FlatpakInventoryError(
                f"Flatpak remote-ls returned invalid ref: {ref!r}."
            )
        eff_arch = arch or ref_parts[2]
        eff_branch = branch or ref_parts[3]
        try:
            validated_ref = validate_flatpak_ref(
                "app", app_id, eff_arch, eff_branch, ref
            )
        except ValueError as error:
            raise FlatpakInventoryError(
                f"Flatpak remote-ls returned invalid ref: {error}"
            ) from error

        dedupe_key = (origin, validated_ref)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)

        inst_text = _clean_cell(raw_inst_size)
        dl_text = _clean_cell(raw_dl_size)
        apps.append(
            FlatpakRemoteApp(
                name=_clean_cell(raw_name) or app_id,
                description=_clean_cell(raw_desc),
                application_id=app_id,
                version=_clean_cell(raw_ver),
                branch=eff_branch,
                arch=eff_arch,
                origin=origin,
                ref=validated_ref,
                installed_size_text=inst_text,
                installed_size_bytes=_parse_size_bytes(inst_text)
                if inst_text
                else None,
                download_size_text=dl_text,
                download_size_bytes=_parse_size_bytes(dl_text) if dl_text else None,
            )
        )
    return tuple(apps)


def build_remotes_list_command(scope: str) -> list[str]:
    norm = normalize_scope(scope)
    return [
        FLATPAK_BINARY,
        f"--{norm}",
        "remotes",
        "--show-disabled",
        f"--columns={','.join(_REMOTE_COLUMNS)}",
    ]


def build_remote_ls_command(
    remote_name: str = "",
    *,
    scope: str = "system",
    cached: bool = False,
    exact_bytes: bool = False,
) -> list[str]:
    """Build argv for ``flatpak remote-ls --app --columns=...``.

    Note: upstream ``flatpak remote-ls`` does not accept ``--bytes`` (unlike
    ``flatpak list --bytes``). ``exact_bytes`` is retained as an opt-in flag
    for forward/caller compatibility and must remain ``False`` for live calls.
    """
    if not isinstance(remote_name, str):
        raise ValueError(f"Invalid Flatpak remote name: {remote_name!r}")
    norm = normalize_scope(scope)
    cmd = [
        FLATPAK_BINARY,
        f"--{norm}",
        "remote-ls",
        "--app",
    ]
    if cached:
        cmd.append("--cached")
    if exact_bytes:
        cmd.append("--bytes")
    cmd.append(f"--columns={','.join(_REMOTE_LS_COLUMNS)}")
    if remote_name.strip():
        cmd.append(validate_remote_name(remote_name))
    return cmd


def build_remote_add_command(
    name: str,
    url: str,
    *,
    scope: str = "user",
) -> list[str]:
    norm = normalize_scope(scope)
    valid_name = validate_remote_name(name)
    valid_url = validate_remote_url(url)
    return [
        FLATPAK_BINARY,
        f"--{norm}",
        "remote-add",
        "--if-not-exists",
        valid_name,
        valid_url,
    ]


def build_remote_toggle_command(
    name: str,
    *,
    enabled: bool,
    scope: str = "user",
) -> list[str]:
    norm = normalize_scope(scope)
    valid_name = validate_remote_name(name)
    flag = "--enable" if enabled else "--disable"
    return [FLATPAK_BINARY, f"--{norm}", "remote-modify", flag, valid_name]


def build_remote_delete_command(
    name: str,
    *,
    scope: str = "user",
    force: bool = False,
) -> list[str]:
    norm = normalize_scope(scope)
    valid_name = validate_remote_name(name)
    cmd = [FLATPAK_BINARY, f"--{norm}", "remote-delete"]
    if force:
        cmd.append("--force")
    cmd.append(valid_name)
    return cmd


def build_install_app_command(
    remote_name: str,
    ref_or_app_id: str,
    *,
    scope: str = "user",
) -> list[str]:
    """Build argv for ``flatpak install`` without ``--noninteractive``.

    Omitting ``--noninteractive`` lets Flatpak emit live progress lines for
    ``FlatpakProgress`` and permits Polkit authorization prompts on ``--system``
    in Flatpak 1.19.0+ (on ``<= 1.18.x``, ``-y`` also sets ``no_interaction``).
    """
    norm = normalize_scope(scope)
    valid_remote = validate_remote_name(remote_name)
    if not isinstance(ref_or_app_id, str):
        raise ValueError(f"Invalid Flatpak application id or ref: {ref_or_app_id!r}")
    target = ref_or_app_id.strip()
    if "/" in target:
        parts = target.split("/")
        if len(parts) != 4 or parts[0] != "app":
            raise ValueError(f"Invalid Flatpak application ref: {ref_or_app_id!r}")
        validate_flatpak_ref("app", parts[1], parts[2], parts[3], target)
    elif len(target) > 255 or not APP_ID_PATTERN.fullmatch(target):
        raise ValueError(f"Invalid Flatpak application id or ref: {ref_or_app_id!r}")
    return [
        FLATPAK_BINARY,
        f"--{norm}",
        "install",
        "-y",
        valid_remote,
        target,
    ]


def load_flatpak_remotes(
    scopes: Sequence[str] = VALID_SCOPES,
    *,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = REMOTES_TIMEOUT_SECONDS,
) -> tuple[FlatpakRemote, ...]:
    """List configured Flatpak remotes (including disabled ones)."""
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(
            flatpak_read_only_unavailable("Flatpak remotes inspection")
        )
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    normalized_scopes = normalize_scopes(scopes)
    if not normalized_scopes:
        return ()

    remotes: list[FlatpakRemote] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()
    clean_env = get_clean_env()
    deadline = time.monotonic() + total_timeout

    for scope in normalized_scopes:
        remaining = _remaining_timeout(deadline, total_timeout, "Flatpak remotes query")
        cmd = build_remotes_list_command(scope)
        rc, text, excerpt = _run_readonly_flatpak(
            cmd,
            runner=runner,
            timeout=remaining,
            total_timeout=total_timeout,
            env=clean_env,
            query_label="Flatpak remotes query",
            size_error="Flatpak remotes output was too large to read safely.",
            utf8_error="Flatpak remotes output was not valid UTF-8.",
        )
        if rc != 0:
            warnings.append(excerpt or f"Flatpak exited with status {rc}.")
            continue

        for remote in parse_flatpak_remotes_output(text, default_installation=scope):
            key = (remote.installation, remote.name)
            if key not in seen:
                seen.add(key)
                remotes.append(remote)

    if warnings and not remotes and len(warnings) == len(normalized_scopes):
        raise FlatpakInventoryError(" ".join(warnings))
    return tuple(remotes)


def load_flatpak_remote_apps(
    remote_name: str,
    *,
    scope: str = "system",
    cached: bool = False,
    runner: Runner = subprocess.run,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = REMOTE_LS_TIMEOUT_SECONDS,
) -> tuple[FlatpakRemoteApp, ...]:
    """Query installable applications available in a Flatpak remote."""
    total_timeout = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakInventoryError(
            flatpak_read_only_unavailable("Flatpak remote app browsing")
        )
    if not binary_present():
        raise FlatpakInventoryError(f"Flatpak is not installed at {FLATPAK_BINARY}.")

    try:
        if not isinstance(remote_name, str):
            raise ValueError(f"Invalid Flatpak remote name: {remote_name!r}")
        valid_remote = validate_remote_name(remote_name) if remote_name.strip() else ""
        cmd = build_remote_ls_command(valid_remote, scope=scope, cached=cached)
    except ValueError as error:
        raise FlatpakInventoryError(str(error)) from error

    rc, text, excerpt = _run_readonly_flatpak(
        cmd,
        runner=runner,
        timeout=total_timeout,
        total_timeout=total_timeout,
        env=get_clean_env(),
        query_label="Flatpak remote app query",
        size_error="Flatpak remote-ls output exceeded safe size limit.",
        utf8_error="Flatpak remote-ls output was not valid UTF-8.",
        max_bytes=_MAX_REMOTE_LS_OUTPUT_BYTES,
    )
    if rc != 0:
        msg = f"Flatpak could not list apps from {valid_remote or 'remotes'}."
        if excerpt:
            msg = f"{msg} {excerpt}"
        raise FlatpakInventoryError(msg)

    return parse_flatpak_remote_ls_output(text, fallback_origin=valid_remote)


def _run_scoped_remote_mutation(
    command: list[str],
    *,
    scope: str,
    action_noun: str,
    target_name: str,
    gate_label: str,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = 120,
) -> None:
    limit = validate_timeout(timeout)
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("Flatpak remote management")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    norm = normalize_scope(scope)
    clean_env = get_clean_env()
    effective_runner = _select_runner(runner, cancellable)
    scope_ctx: AbstractContextManager[Version | None] = (
        system_flatpak_operation(gate=gate, label=gate_label, runner=effective_runner)
        if norm == "system"
        else nullcontext(None)
    )
    # ``remote-add`` / ``remote-modify`` / ``remote-delete`` do not take ``-y``,
    # so interactive Polkit prompts stay enabled across Flatpak versions.
    with scope_ctx:
        run_flatpak_action_subprocess(
            command,
            timeout=limit,
            env=clean_env,
            action_noun=action_noun,
            target_name=target_name,
            runner=effective_runner,
        )


def run_flatpak_add_remote(
    name: str,
    url: str,
    *,
    scope: str = "user",
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = REMOTE_LS_TIMEOUT_SECONDS,
) -> str:
    """Add a Flatpak remote repository (passes ``--if-not-exists``).

    Note: per upstream ``flatpak remote-add --if-not-exists``, re-adding an
    existing remote updates or clears its ``xa.filter`` to match the new repo.
    """
    limit = validate_timeout(timeout)
    try:
        cmd = build_remote_add_command(name, url, scope=scope)
        valid_name = validate_remote_name(name)
        norm = normalize_scope(scope)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    _run_scoped_remote_mutation(
        cmd,
        scope=norm,
        action_noun="adding Flatpak remote",
        target_name=valid_name,
        gate_label=f"Adding system Flatpak remote {valid_name}",
        gate=gate,
        runner=runner,
        cancellable=cancellable,
        in_sandbox=in_sandbox,
        binary_present=binary_present,
        timeout=limit,
    )
    return f"Added {norm} Flatpak remote '{valid_name}'."


def run_flatpak_toggle_remote(
    name: str,
    *,
    enabled: bool,
    scope: str = "user",
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = REMOTE_LS_TIMEOUT_SECONDS,
) -> str:
    """Enable or disable a configured Flatpak remote."""
    limit = validate_timeout(timeout)
    try:
        cmd = build_remote_toggle_command(name, enabled=enabled, scope=scope)
        valid_name = validate_remote_name(name)
        norm = normalize_scope(scope)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    verb = "enabling" if enabled else "disabling"
    _run_scoped_remote_mutation(
        cmd,
        scope=norm,
        action_noun=f"{verb} Flatpak remote",
        target_name=valid_name,
        gate_label=f"{verb.capitalize()} system Flatpak remote {valid_name}",
        gate=gate,
        runner=runner,
        cancellable=cancellable,
        in_sandbox=in_sandbox,
        binary_present=binary_present,
        timeout=limit,
    )
    state = "Enabled" if enabled else "Disabled"
    return f"{state} {norm} Flatpak remote '{valid_name}'."


def run_flatpak_delete_remote(
    name: str,
    *,
    scope: str = "user",
    force: bool = False,
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float = REMOTE_LS_TIMEOUT_SECONDS,
) -> str:
    """Delete a configured Flatpak remote."""
    limit = validate_timeout(timeout)
    try:
        cmd = build_remote_delete_command(name, scope=scope, force=force)
        valid_name = validate_remote_name(name)
        norm = normalize_scope(scope)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    _run_scoped_remote_mutation(
        cmd,
        scope=norm,
        action_noun="removing Flatpak remote",
        target_name=valid_name,
        gate_label=f"Removing system Flatpak remote {valid_name}",
        gate=gate,
        runner=runner,
        cancellable=cancellable,
        in_sandbox=in_sandbox,
        binary_present=binary_present,
        timeout=limit,
    )
    return f"Removed {norm} Flatpak remote '{valid_name}'."


def run_flatpak_install_app(
    remote_name: str,
    ref_or_app_id: str,
    *,
    app_display_name: str = "",
    scope: str = "user",
    gate: HostOperationGate | None,
    runner: Runner = subprocess.run,
    cancellable: CancellableRunner | None = None,
    on_progress: Callable[[FlatpakProgress], None] | None = None,
    in_sandbox: Callable[[], bool] = is_running_in_flatpak,
    binary_present: Callable[[], bool] = flatpak_binary_present,
    timeout: float | None = None,
) -> str:
    """Install a Flatpak application from ``remote_name`` into ``scope``."""
    limit = (
        float(INSTALL_TIMEOUT_SECONDS) if timeout is None else validate_timeout(timeout)
    )
    if in_sandbox():
        raise FlatpakUninstallError(
            flatpak_read_only_unavailable("Flatpak app installation")
        )
    if not binary_present():
        raise FlatpakUninstallError(
            f"Flatpak is not installed at {FLATPAK_BINARY}. Nothing was changed."
        )

    try:
        cmd = build_install_app_command(remote_name, ref_or_app_id, scope=scope)
        valid_remote = validate_remote_name(remote_name)
        norm = normalize_scope(scope)
    except ValueError as error:
        raise FlatpakUninstallError(str(error)) from error

    raw_label = app_display_name if isinstance(app_display_name, str) else ""
    label = (
        sanitize_display_text(raw_label)
        or sanitize_display_text(ref_or_app_id)
        or "Flatpak app"
    )
    clean_env = get_clean_env()
    effective_runner = _select_runner(runner, cancellable)
    scope_ctx: AbstractContextManager[Version | None] = (
        system_flatpak_operation(
            gate=gate,
            label=f"Installing {label} (system-wide)",
            runner=effective_runner,
        )
        if norm == "system"
        else nullcontext(None)
    )

    with scope_ctx as version:
        progress_runner = (
            effective_runner
            if (
                on_progress is not None
                and isinstance(effective_runner, CancellableRunner)
            )
            else None
        )
        if progress_runner is not None and on_progress is not None:
            progress_runner.set_on_line(progress_line_handler(on_progress))
        try:
            if norm == "system" and version is not None:
                run_system_flatpak_subprocess(
                    cmd,
                    timeout=limit,
                    env=clean_env,
                    action_noun="installing",
                    target_name=label,
                    flatpak_version=version,
                    runner=effective_runner,
                )
            else:
                run_flatpak_action_subprocess(
                    cmd,
                    timeout=limit,
                    env=clean_env,
                    action_noun="installing",
                    target_name=label,
                    runner=effective_runner,
                )
        finally:
            if progress_runner is not None:
                progress_runner.set_on_line(None)

    return f"Installed {label} from {valid_remote} ({norm})."


class FlatpakRemotesSignals(QObject):
    loaded = pyqtSignal(int, object)  # serial, tuple[FlatpakRemote, ...]
    failed = pyqtSignal(int, str)


class FlatpakRemotesWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        request_serial: int,
        *,
        loader: Callable[[], tuple[FlatpakRemote, ...]] | None = None,
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.signals = FlatpakRemotesSignals()
        if loader is None and cancellable is None:
            cancellable = CancellableRunner()
        self._cancellable = cancellable
        if loader is not None:
            self._loader = loader
        else:
            runner_arg: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._loader = lambda: load_flatpak_remotes(runner=runner_arg)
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
            remotes = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error listing Flatpak remotes: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, remotes)


class FlatpakRemoteAppsSignals(QObject):
    loaded = pyqtSignal(int, object)  # serial, tuple[FlatpakRemoteApp, ...]
    failed = pyqtSignal(int, str)


class FlatpakRemoteAppsWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        request_serial: int,
        remote_name: str,
        *,
        scope: str = "system",
        cached: bool = False,
        loader: Callable[[], tuple[FlatpakRemoteApp, ...]] | None = None,
        cancellable: Any | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.signals = FlatpakRemoteAppsSignals()
        if loader is None and cancellable is None:
            # Allow the full remote-ls cap plus one byte so oversized output is
            # rejected explicitly instead of being silently truncated at 16 MiB.
            cancellable = CancellableRunner(
                max_capture_bytes=_MAX_REMOTE_LS_OUTPUT_BYTES + 1
            )
        self._cancellable = cancellable
        if loader is not None:
            self._loader = loader
        else:
            runner_arg: Runner = (
                cancellable if callable(cancellable) else subprocess.run
            )
            self._loader = lambda: load_flatpak_remote_apps(
                remote_name, scope=scope, cached=cached, runner=runner_arg
            )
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
            apps = self._loader()
        except (FlatpakCancelled, FlatpakInventoryError) as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error listing remote Flatpak apps: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.request_serial, apps)


class FlatpakRemoteActionSignals(QObject):
    succeeded = pyqtSignal(int, str)
    failed = pyqtSignal(int, str)
    progress = pyqtSignal(int, object)


class FlatpakRemoteActionWorker(ShutdownSafeRunnable):
    def __init__(
        self,
        request_serial: int,
        action_name: str,
        *,
        action: Callable[[], str],
        cancellable: CancellableRunner | None = None,
    ):
        super().__init__()
        self.setAutoDelete(True)
        self.request_serial = request_serial
        self.action_name = sanitize_display_text(action_name) or "Flatpak action"
        self.signals = FlatpakRemoteActionSignals()
        self._action = action
        self._cancellable = cancellable
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()
        if self._cancellable is not None:
            self._cancellable.cancel()

    def report_progress(self, snapshot: FlatpakProgress) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            self.signals.progress.emit(self.request_serial, snapshot)
        except RuntimeError as error:
            if not is_deleted_qobject_error(error):
                raise

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            msg = self._action()
        except FlatpakUninstallError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.request_serial, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.request_serial,
                    f"Unexpected error during {self.action_name}: {type(error).__name__}.",
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.succeeded.emit(self.request_serial, msg)


__all__ = (
    "FLATHUB_REMOTE_NAME",
    "FLATHUB_REPO_URL",
    "FLATHUB_TITLE",
    "INSTALL_TIMEOUT_SECONDS",
    "REMOTES_TIMEOUT_SECONDS",
    "REMOTE_LS_TIMEOUT_SECONDS",
    "REMOTE_NAME_PATTERN",
    "FlatpakRemote",
    "FlatpakRemoteActionSignals",
    "FlatpakRemoteActionWorker",
    "FlatpakRemoteApp",
    "FlatpakRemoteAppsSignals",
    "FlatpakRemoteAppsWorker",
    "FlatpakRemotesSignals",
    "FlatpakRemotesWorker",
    "build_install_app_command",
    "build_remote_add_command",
    "build_remote_delete_command",
    "build_remote_ls_command",
    "build_remote_toggle_command",
    "build_remotes_list_command",
    "load_flatpak_remote_apps",
    "load_flatpak_remotes",
    "parse_flatpak_remote_ls_output",
    "parse_flatpak_remotes_output",
    "run_flatpak_add_remote",
    "run_flatpak_delete_remote",
    "run_flatpak_install_app",
    "run_flatpak_toggle_remote",
    "validate_remote_name",
    "validate_remote_url",
)
