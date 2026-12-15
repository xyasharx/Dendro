# dendro/core/process_utils.py
"""Pure-stdlib runtime sandbox, clean-environment, and subprocess-error helpers.

Kept intentionally free of Qt, D-Bus, ``librpm``, and ``sqlite3`` imports so
leaf modules (such as Flatpak workers and test harnesses) never pull heavy
native or bus dependencies into pure-Python processes.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Final

FLATPAK_INFO_PATH: Final[str] = "/.flatpak-info"
# Variables stripped from subprocess environments for host tooling (rpm, dnf,
# flatpak, git, pkexec). Covers glibc ld.so(8) secure-execution variables
# (excluding TMPDIR, which legitimate callers and tests may configure), Python
# startup/import hooks, and Qt/QML plugin loader paths.
_UNSAFE_CHILD_ENV_VARS: Final[tuple[str, ...]] = (
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LD_ASSUME_KERNEL",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_DYNAMIC_WEAK",
    "LD_HWCAP_MASK",
    "LD_LIBRARY_PATH",
    "LD_LIBRARY_PATH_ORIG",
    "LD_ORIGIN_PATH",
    "LD_PRELOAD",
    "LD_PROFILE",
    "LD_PROFILE_OUTPUT",
    "LD_SHOW_AUXV",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NIS_PATH",
    "NLSPATH",
    "PYTHONBREAKPOINT",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHON_BASIC_REPL",
    "PYTHON_FROZEN_MODULES",
    "QML2_IMPORT_PATH",
    "QML_IMPORT_PATH",
    "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TZDIR",
)
_APPRUN_PRESERVED_VARS: Final[tuple[str, ...]] = (
    "PATH",
    "LD_LIBRARY_PATH",
    "PYTHONHOME",
    "PYTHONPATH",
    "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH",
)
_APPIMAGE_RUNTIME_VARS: Final[tuple[str, ...]] = (
    "APPDIR",
    "APPIMAGE",
    "ARGV0",
    "OWD",
    "DENDRO_APPRUN_ENV_SAVED",
    "DENDRO_APPDIR",
)
_QT_LOADER_PATH_VARS: Final[frozenset[str]] = frozenset(
    {
        "LD_LIBRARY_PATH",
        "LD_LIBRARY_PATH_ORIG",
        "QML2_IMPORT_PATH",
        "QML_IMPORT_PATH",
        "QT_PLUGIN_PATH",
        "QT_QPA_PLATFORM_PLUGIN_PATH",
    }
)
# Per ld.so(8), LD_LIBRARY_PATH treats both ':' and ';' as directory separators.
_LD_PATH_VARS: Final[frozenset[str]] = frozenset(
    {"LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG"}
)
_LD_PATH_SPLIT_PATTERN: Final = re.compile(r"[:;]")
_BUNDLE_SCRUBBED_PATH_VARS: Final[tuple[str, ...]] = (
    "PATH",
    "LD_LIBRARY_PATH",
    "LD_LIBRARY_PATH_ORIG",
    "PYTHONPATH",
    "QML2_IMPORT_PATH",
    "QML_IMPORT_PATH",
    "QT_PLUGIN_PATH",
    "QT_QPA_PLATFORM_PLUGIN_PATH",
    "GI_TYPELIB_PATH",
    "GIO_MODULE_DIR",
    "GSETTINGS_SCHEMA_DIR",
    "XDG_DATA_DIRS",
)
_ORIG_ENV_PREFIX: Final[str] = "DENDRO_ORIG_"
_HOST_ENV_LOCK: Final[threading.RLock] = threading.RLock()


def is_running_in_flatpak() -> bool:
    """Detect whether Dendro runs inside a Flatpak sandbox."""
    return os.path.exists(FLATPAK_INFO_PATH)


def flatpak_read_only_unavailable(feature: str) -> str:
    """Explain why a host-RPM or local-Flatpak action is unavailable in Flatpak."""
    return (
        f"{feature} is unavailable in Flatpak. Dendro does not inspect the host RPM database "
        "or run host commands from the sandbox."
    )


def _snapshot_env(source_env: Mapping[str, str] | None) -> dict[str, str]:
    """Return a consistent copy of ``source_env`` or ``os.environ``."""
    if source_env is not None:
        return dict(source_env)
    with _HOST_ENV_LOCK:
        return dict(os.environ)


def _split_path_entries(var: str, raw: str) -> list[str]:
    if var in _LD_PATH_VARS and ";" in raw:
        return _LD_PATH_SPLIT_PATTERN.split(raw)
    return raw.split(os.pathsep)


def _bundle_roots(env: Mapping[str, str]) -> tuple[str, ...]:
    """Return deduplicated non-empty AppImage root paths referenced by ``env``."""
    roots: list[str] = []
    for key in ("DENDRO_APPDIR", "APPDIR"):
        value = env.get(key, "")
        if value and value not in roots:
            roots.append(value)
    return tuple(roots)


def _is_path_within(candidate: str, root: str) -> bool:
    """Return whether ``candidate`` resolves inside ``root``."""
    if not candidate or not root or "\x00" in candidate or "\x00" in root:
        return False
    for normalizer in (os.path.normpath, os.path.realpath):
        try:
            root_path = normalizer(root)
            if not root_path or root_path == os.sep:
                continue
            candidate_path = normalizer(candidate)
            if os.path.commonpath((candidate_path, root_path)) == root_path:
                return True
        except (OSError, ValueError):
            continue
    return False


def _is_bundled_qt_entry(entry: str) -> bool:
    """Return whether ``entry`` points into a wheel/bundle ``PyQt6/Qt6`` tree."""
    if not entry or "\x00" in entry:
        return False
    parts = os.path.normpath(entry).split(os.sep)
    return any(
        parts[index] == "PyQt6" and parts[index + 1] == "Qt6"
        for index in range(len(parts) - 1)
    )


def _scrub_path_var(
    env: dict[str, str],
    var: str,
    appdirs: tuple[str, ...],
    *,
    strip_bundled_qt: bool,
) -> None:
    """Remove bundle paths from ``env[var]`` without rewriting clean values."""
    raw = env.get(var)
    if raw is None:
        return
    entries = _split_path_entries(var, raw)
    kept: list[str] = []
    removed = False
    for entry in entries:
        if not entry:
            continue
        if any(_is_path_within(entry, root) for root in appdirs) or (
            strip_bundled_qt and _is_bundled_qt_entry(entry)
        ):
            removed = True
            continue
        kept.append(entry)

    if not removed:
        return
    if kept:
        env[var] = os.pathsep.join(kept)
    elif var == "PATH":
        env[var] = os.defpath
    else:
        env.pop(var, None)


def has_bundled_desktop_env(source_env: Mapping[str, str] | None = None) -> bool:
    """Return whether AppImage or bundled Qt/Python overrides are present."""
    env = _snapshot_env(source_env)
    if env.get("DENDRO_APPRUN_ENV_SAVED") == "1":
        return True
    if any(key in env for key in ("APPDIR", "APPIMAGE", "DENDRO_APPDIR")):
        return True
    for var in _QT_LOADER_PATH_VARS:
        raw = env.get(var, "")
        if any(
            _is_bundled_qt_entry(entry)
            for entry in _split_path_entries(var, raw)
            if entry
        ):
            return True
    return False


def get_host_desktop_env(
    source_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return an environment restored for host desktop URL and app handoffs."""
    env = _snapshot_env(source_env)
    appdirs = _bundle_roots(env)
    saved_by_apprun = env.get("DENDRO_APPRUN_ENV_SAVED") == "1"

    if saved_by_apprun:
        for var in _APPRUN_PRESERVED_VARS:
            orig_key = f"{_ORIG_ENV_PREFIX}{var}"
            if orig_key in env:
                env[var] = env.pop(orig_key)
            else:
                env.pop(var, None)
    elif appdirs or "APPIMAGE" in env:
        env.pop("PYTHONHOME", None)
        env.pop("PYTHONPATH", None)

    for marker in _APPIMAGE_RUNTIME_VARS:
        env.pop(marker, None)
    for key in list(env):
        if key.startswith(_ORIG_ENV_PREFIX):
            env.pop(key, None)

    pythonhome = env.get("PYTHONHOME", "")
    if pythonhome and any(_is_path_within(pythonhome, root) for root in appdirs):
        env.pop("PYTHONHOME", None)

    for var in _BUNDLE_SCRUBBED_PATH_VARS:
        _scrub_path_var(
            env,
            var,
            appdirs,
            strip_bundled_qt=var in _QT_LOADER_PATH_VARS,
        )

    return env


def host_desktop_env_delta(
    source_env: Mapping[str, str] | None = None,
) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    """Return ``(unset_keys, set_items)`` transforming ``source_env`` to host env."""
    current = _snapshot_env(source_env)
    target = get_host_desktop_env(current)
    unset_keys = tuple(sorted(k for k in current if k not in target))
    changed = sorted((k, v) for k, v in target.items() if current.get(k) != v)
    return unset_keys, tuple(changed)


@contextmanager
def restored_host_desktop_env() -> Iterator[None]:
    """Temporarily restore the pre-AppImage host environment around desktop handoffs.

    Note: mutating ``os.environ`` calls POSIX ``setenv(3)``/``unsetenv(3)``,
    which glibc marks ``MT-Unsafe const:env``.  ``_HOST_ENV_LOCK`` serializes
    Python callers in this module (including ``get_clean_env()``), so prefer
    passing an explicit environment via :func:`get_host_desktop_env` or
    ``Gio.AppLaunchContext`` whenever the launch API supports it, and reserve
    this context manager for short main-thread calls (such as
    ``QDesktopServices.openUrl``) that inherit the process environment.
    """
    with _HOST_ENV_LOCK:
        previous_env = dict(os.environ)
        if not has_bundled_desktop_env(previous_env):
            yield
            return

        unset_keys, set_items = host_desktop_env_delta(previous_env)
        if not unset_keys and not set_items:
            yield
            return

        removed: dict[str, str] = {}
        overwritten: dict[str, str | None] = {}
        for key in unset_keys:
            if key in os.environ:
                removed[key] = os.environ[key]
                del os.environ[key]
        for key, value in set_items:
            overwritten[key] = os.environ.get(key)
            os.environ[key] = value
        try:
            yield
        finally:
            for key, old_value in overwritten.items():
                if old_value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = old_value
            for key, old_value in removed.items():
                os.environ[key] = old_value


def get_clean_env(source_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an environment safe for host RPM, DNF, and Flatpak subprocesses."""
    snapshot = _snapshot_env(source_env)
    env = (
        get_host_desktop_env(snapshot)
        if has_bundled_desktop_env(snapshot)
        else snapshot
    )
    for variable in _UNSAFE_CHILD_ENV_VARS:
        env.pop(variable, None)
    return env


def describe_subprocess_failure(exc: BaseException, command: str = "") -> str:
    """Return a user-facing reason for a failed host command."""
    tool = command or "the command"
    if isinstance(exc, FileNotFoundError):
        return f"{tool} is not installed on this system"
    if isinstance(exc, PermissionError):
        return f"permission denied while starting {tool}"
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"{tool} did not finish in time"
    detail = str(exc).strip()
    return detail or type(exc).__name__


__all__ = (
    "FLATPAK_INFO_PATH",
    "describe_subprocess_failure",
    "flatpak_read_only_unavailable",
    "get_clean_env",
    "get_host_desktop_env",
    "has_bundled_desktop_env",
    "host_desktop_env_delta",
    "is_running_in_flatpak",
    "restored_host_desktop_env",
)
