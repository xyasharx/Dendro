# dendro/core/flatpak_common.py
"""Shared pure-stdlib helpers and constants for ``core.flatpak_*`` modules.

Centralizes the fixed Flatpak binary path, identifier validation, stderr excerpt
sanitization, and standardized subprocess error translation without pulling Qt or
RPM backend dependencies.
"""

from __future__ import annotations

import math
import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from typing import Final

FLATPAK_BINARY: Final[str] = "/usr/bin/flatpak"
MAX_APP_ID_LENGTH: Final[int] = 255
MAX_STDERR_EXCERPT_CHARS: Final[int] = 300
MAX_DISPLAY_TEXT_CHARS: Final[int] = 200
_MAX_STDERR_DECODE_BYTES: Final[int] = 64 * 1024
VALID_REF_KINDS: Final[frozenset[str]] = frozenset({"app", "runtime"})

# Matches upstream ``flatpak_is_valid_name`` (``common/flatpak-ref-utils.c``):
# 1..255 ASCII chars, at least 3 dot-separated segments, segments start with
# ``[A-Za-z_]`` (no leading digit), and ``-`` is allowed only in the last segment.
APP_ID_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"(?=.{{5,{MAX_APP_ID_LENGTH}}}\Z)"
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+"
    r"\.[A-Za-z_-][A-Za-z0-9_-]*",
    re.ASCII,
)
ARCH_PATTERN: Final[re.Pattern[str]] = re.compile(r"[a-z0-9_]{1,32}", re.ASCII)
# Matches ``flatpak_is_valid_branch`` while also rejecting a leading ``-`` or ``.``
# (so ``.``, ``..``, and flag-like branch names are refused).
BRANCH_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", re.ASCII
)
_ANSI_ESCAPE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])"
)

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


class FlatpakUninstallError(Exception):
    """A user-presentable failure while changing a Flatpak app or runtime."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


def flatpak_binary_present() -> bool:
    """Return True when ``/usr/bin/flatpak`` exists and is executable."""
    return os.path.isfile(FLATPAK_BINARY) and os.access(FLATPAK_BINARY, os.X_OK)


def validate_timeout(timeout: float, *, name: str = "timeout") -> float:
    """Validate that a subprocess timeout is a finite, strictly positive number."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError(f"{name} must be a finite number greater than zero.")
    return float(timeout)


def format_timeout_seconds(timeout: float) -> int:
    """Format a validated positive timeout as whole seconds (at least 1)."""
    return max(1, math.ceil(timeout))


def strip_ansi_escapes(text: str) -> str:
    """Remove ANSI CSI, OSC (including OSC 9;4), and 2-byte ESC sequences."""
    if "\x1b" not in text:
        return text
    return _ANSI_ESCAPE_PATTERN.sub("", text)


def sanitize_display_text(text: str, *, max_chars: int = MAX_DISPLAY_TEXT_CHARS) -> str:
    """Normalize untrusted single-line text for status and confirmation messages."""
    if isinstance(max_chars, bool) or max_chars <= 0 or not isinstance(text, str):
        return ""
    without_ansi = strip_ansi_escapes(text)
    cleaned = "".join(
        ch if ch.isprintable() or ch == " " else " " for ch in without_ansi
    )
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_chars]


def sanitize_stderr_excerpt(
    raw: bytes | bytearray | memoryview,
    *,
    max_chars: int = MAX_STDERR_EXCERPT_CHARS,
) -> str:
    """Normalize and bound untrusted stderr output for status messages."""
    if isinstance(max_chars, bool) or max_chars <= 0 or not raw:
        return ""
    window = bytes(memoryview(raw)[:_MAX_STDERR_DECODE_BYTES])
    text = window.decode("utf-8", errors="replace")
    return sanitize_display_text(text, max_chars=max_chars)


def validate_flatpak_ref(
    kind: str,
    application_id: str,
    arch: str,
    branch: str,
    actual_ref: str,
) -> str:
    """Validate Flatpak ref components strictly and return ``<kind>/<id>/<arch>/<branch>``."""
    if not isinstance(kind, str) or kind not in VALID_REF_KINDS:
        raise ValueError(f"Flatpak ref kind must be 'app' or 'runtime', got {kind!r}.")
    noun = "application" if kind == "app" else "runtime"
    if (
        not isinstance(application_id, str)
        or len(application_id) > MAX_APP_ID_LENGTH
        or not APP_ID_PATTERN.fullmatch(application_id)
    ):
        raise ValueError(f"Flatpak {noun} ID is not a valid reverse-DNS name.")
    if not isinstance(arch, str) or not ARCH_PATTERN.fullmatch(arch):
        raise ValueError("Flatpak architecture is not a valid identifier.")
    if not isinstance(branch, str) or not BRANCH_PATTERN.fullmatch(branch):
        raise ValueError("Flatpak branch is not a valid identifier.")
    expected_ref = f"{kind}/{application_id}/{arch}/{branch}"
    if not isinstance(actual_ref, str) or actual_ref != expected_ref:
        raise ValueError(f"Flatpak ref does not match its {noun}, arch, and branch.")
    return expected_ref


_GERUND_FAILURE_VERBS: dict[str, str] = {
    "adding": "add",
    "checking": "check",
    "cleaning": "clean",
    "disabling": "disable",
    "enabling": "enable",
    "installing": "install",
    "masking": "mask",
    "reinstalling": "reinstall",
    "removing": "remove",
    "repairing": "repair",
    "resetting": "reset",
    "revoking": "revoke",
    "setting": "set",
    "uninstalling": "uninstall",
    "unsetting": "unset",
    "updating": "update",
}


def _failure_verb(action_noun: str) -> str:
    verb = action_noun.removeprefix("the ").removesuffix(" of").strip()
    head, sep, tail = verb.partition(" ")
    mapped_head = _GERUND_FAILURE_VERBS.get(head)
    if mapped_head is not None:
        return f"{mapped_head}{sep}{tail}"
    return verb


def run_flatpak_action_subprocess(
    command: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None,
    action_noun: str,
    target_name: str,
    runner: Runner = subprocess.run,
) -> subprocess.CompletedProcess[bytes]:
    """Execute one Flatpak action command with uniform timeout/OSError/stderr handling."""
    if (
        isinstance(command, (str, bytes, bytearray))
        or not command
        or not all(isinstance(part, str) for part in command)
        or not command[0]
    ):
        raise ValueError("Flatpak command must be a non-empty sequence of strings.")
    validated_timeout = validate_timeout(timeout)
    display_target = sanitize_display_text(target_name) or "Flatpak item"
    display_action = sanitize_display_text(action_noun) or "changing"
    argv = list(command)
    try:
        result = runner(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=validated_timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as error:
        raise FlatpakUninstallError(
            f"Flatpak did not finish {display_action} {display_target} within "
            f"{format_timeout_seconds(validated_timeout)} seconds. "
            "Refresh the list to see its current state."
        ) from error
    except OSError as error:
        raise FlatpakUninstallError(
            f"Could not start Flatpak: {type(error).__name__}. Nothing was changed."
        ) from error

    if result.returncode != 0:
        excerpt = sanitize_stderr_excerpt(result.stderr or b"")
        suffix = f" {excerpt}" if excerpt else ""
        verb = _failure_verb(display_action)
        raise FlatpakUninstallError(
            f"Flatpak could not {verb} {display_target} "
            f"(status {result.returncode}).{suffix}"
        )
    return result


__all__ = (
    "APP_ID_PATTERN",
    "ARCH_PATTERN",
    "BRANCH_PATTERN",
    "FLATPAK_BINARY",
    "MAX_APP_ID_LENGTH",
    "MAX_DISPLAY_TEXT_CHARS",
    "MAX_STDERR_EXCERPT_CHARS",
    "VALID_REF_KINDS",
    "FlatpakUninstallError",
    "Runner",
    "flatpak_binary_present",
    "format_timeout_seconds",
    "run_flatpak_action_subprocess",
    "sanitize_display_text",
    "sanitize_stderr_excerpt",
    "strip_ansi_escapes",
    "validate_flatpak_ref",
    "validate_timeout",
)
