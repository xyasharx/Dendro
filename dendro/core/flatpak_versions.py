# dendro/core/flatpak_versions.py
"""
Read one installed app's version, so an update can report what really changed.

Flatpak exits successfully when an update finds nothing new, so a zero exit code
alone cannot tell the user whether anything changed. This module compares the
version before and after the update and writes a message that says only what is
known. When a version cannot be read, the message makes no claim about the result.
"""

from __future__ import annotations

import subprocess
from typing import Final

from dendro.core.flatpak_cancel import runner_without_on_line
from dendro.core.flatpak_common import FLATPAK_BINARY, Runner, sanitize_display_text
from dendro.core.flatpak_inventory import MAX_FLATPAK_OUTPUT_BYTES, FlatpakEntry
from dendro.core.process_utils import get_clean_env

VERSION_READ_TIMEOUT_SECONDS: Final[int] = 30
USER_SCOPE: Final[str] = "--user"
SYSTEM_SCOPE: Final[str] = "--system"
_SCOPES: Final[tuple[str, str]] = (USER_SCOPE, SYSTEM_SCOPE)
_VERSION_COLUMNS: Final[str] = "application,arch,branch,version"


def read_installed_version(
    entry: FlatpakEntry,
    *,
    scope_flag: str,
    runner: Runner = subprocess.run,
) -> str | None:
    """Return the installed version of ``entry`` in one scope, or ``None`` if unknown.

    Raises ``ValueError`` for an invalid ``scope_flag`` and lets ``FlatpakCancelled``
    propagate so callers can abort before starting a mutation (and ignore cancellation
    on a post-mutation version read). All other subprocess/parsing failures return
    ``None``.
    """
    if scope_flag not in _SCOPES:
        raise ValueError(f"unknown Flatpak scope: {scope_flag!r}")
    if (
        entry.kind != "app"
        or not entry.application_id
        or not entry.arch
        or not entry.branch
    ):
        return None
    try:
        with runner_without_on_line(runner):
            result = runner(
                [
                    FLATPAK_BINARY,
                    scope_flag,
                    "list",
                    "--app",
                    f"--columns={_VERSION_COLUMNS}",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=VERSION_READ_TIMEOUT_SECONDS,
                env=get_clean_env(),
            )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0:
        return None
    raw_stdout = result.stdout
    if not raw_stdout or not isinstance(raw_stdout, (bytes, bytearray, memoryview)):
        return None
    if len(raw_stdout) > MAX_FLATPAK_OUTPUT_BYTES:
        return None
    text = bytes(raw_stdout).decode("utf-8", errors="replace")
    target = (entry.application_id, entry.arch, entry.branch)
    matched: str | None = None
    found = False
    for raw_line in text.split("\n"):
        fields = raw_line.rstrip("\r").split("\t")
        if len(fields) != 4:
            continue
        application, arch, branch, version = fields
        if (application, arch, branch) == target:
            if found:
                # Duplicate rows in one scope make the reported version ambiguous.
                return None
            found = True
            matched = sanitize_display_text(version) or None
    return matched


def update_summary(name: str, before: str | None, after: str | None) -> str:
    """Plain-language result of an update, stating only what the versions show."""
    display_name = sanitize_display_text(name) or "the app"
    clean_before = sanitize_display_text(before) or None if before is not None else None
    clean_after = sanitize_display_text(after) or None if after is not None else None
    if clean_before is None or clean_after is None:
        return f"Flatpak finished the update of {display_name}."
    if clean_before == clean_after:
        return (
            f"Flatpak finished, but {display_name} is still at version {clean_after}, "
            "so no newer version was installed."
        )
    return f"Updated {display_name} from version {clean_before} to {clean_after}."


__all__ = (
    "SYSTEM_SCOPE",
    "USER_SCOPE",
    "VERSION_READ_TIMEOUT_SECONDS",
    "read_installed_version",
    "update_summary",
)
