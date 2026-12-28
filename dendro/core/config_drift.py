# dendro/core/config_drift.py
"""Read-only scanner and diff engine for unmerged ``.rpmnew`` / ``.rpmsave`` files.

Discovers RPM ``%config`` paths directly from installed RPM headers via
``RPMTAG_FILEFLAGS`` (``RPMFILE_CONFIG = 1 << 0``, ``RPMFILE_NOREPLACE = 1 << 4``),
probes for ``.rpmnew`` and ``.rpmsave`` siblings without privilege escalation,
surfaces root-restricted paths using Dendro's explicit ``[UNREADABLE]``
semantics, and produces read-only unified diffs via :mod:`difflib`.
"""

from __future__ import annotations

import difflib
import errno
import os
import stat
import subprocess
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from dendro.core.backend_parsers import RPM_DATABASE_PSEUDO_PACKAGE_NAMES
from dendro.core.i18n import tr
from dendro.core.package_types import _decode_rpm_str, _normalise_rpm_epoch
from dendro.core.process_utils import get_clean_env
from dendro.core.rpm_inspection import (
    RPM_GLOBAL_LOCK,
    create_rpm_transaction_set,
    rpm,
)

__all__ = [
    "MAX_DIFF_FILE_BYTES",
    "RPMFILE_CONFIG",
    "RPMFILE_GHOST",
    "RPMFILE_NOREPLACE",
    "ConfigDriftDiff",
    "ConfigDriftItem",
    "ConfigDriftKind",
    "ConfigDriftScanReport",
    "InstalledConfigPath",
    "collect_installed_config_paths",
    "compute_config_drift_diff",
    "scan_config_drift",
]

RPMFILE_CONFIG: Final[int] = 1 << 0
RPMFILE_NOREPLACE: Final[int] = 1 << 4
RPMFILE_GHOST: Final[int] = 1 << 6

MAX_DIFF_FILE_BYTES: Final[int] = 512 * 1024


class ConfigDriftKind(StrEnum):
    """Kind of unmerged RPM configuration artifact or unreadable probe."""

    RPMNEW = "rpmnew"
    RPMSAVE = "rpmsave"
    UNREADABLE = "unreadable"


@dataclass(frozen=True, slots=True)
class InstalledConfigPath:
    """One ``%config`` file recorded in an installed RPM header."""

    package_name: str
    package_nevra: str
    config_path: str
    is_noreplace: bool = False


@dataclass(frozen=True, slots=True)
class ConfigDriftItem:
    """One discovered ``.rpmnew``/``.rpmsave`` sibling or unreadable probe."""

    package_name: str
    package_nevra: str
    config_path: str
    sibling_path: str
    kind: ConfigDriftKind
    is_noreplace: bool = False
    is_unreadable: bool = False
    unreadable_reason: str = ""
    config_size_bytes: int | None = None
    sibling_size_bytes: int | None = None
    sibling_mtime: float | None = None

    @property
    def display_path(self) -> str:
        target = self.sibling_path or self.config_path
        if self.is_unreadable:
            prefix = f"[{tr('UNREADABLE')}] {target}"
            return (
                f"{prefix} ({self.unreadable_reason})"
                if self.unreadable_reason
                else prefix
            )
        return target


@dataclass(frozen=True, slots=True)
class ConfigDriftDiff:
    """Read-only unified diff between an active config and ``.rpmnew``/``.rpmsave``."""

    item: ConfigDriftItem
    left_label: str
    right_label: str
    diff_text: str
    added_lines: int = 0
    removed_lines: int = 0
    is_identical: bool = False
    is_binary: bool = False
    is_truncated: bool = False
    left_unreadable: bool = False
    right_unreadable: bool = False
    unreadable_detail: str = ""
    left_missing: bool = False
    right_missing: bool = False


@dataclass(frozen=True, slots=True)
class ConfigDriftScanReport:
    """Complete result of a read-only RPM ``%config`` drift scan."""

    items: tuple[ConfigDriftItem, ...]
    scanned_packages: int
    scanned_config_files: int
    rpmnew_count: int
    rpmsave_count: int
    unreadable_count: int


def _read_header_value(hdr: Any, tag: Any) -> Any:
    if tag is None:
        return None
    try:
        return hdr[tag]
    except (KeyError, IndexError, TypeError):
        return None


def _extract_header_nevra(hdr: Any, rpm_mod: Any) -> tuple[str, str]:
    name = _decode_rpm_str(
        _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_NAME", None))
    ).strip()
    version = _decode_rpm_str(
        _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_VERSION", None))
    ).strip()
    release = _decode_rpm_str(
        _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_RELEASE", None))
    ).strip()
    arch = _decode_rpm_str(
        _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_ARCH", None))
    ).strip()
    raw_epoch = _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_EPOCH", None))
    epoch = _normalise_rpm_epoch(raw_epoch)
    if not all((name, version, release, arch)):
        return name, name
    evr = f"{epoch}:{version}" if epoch != "0" else version
    return name, f"{name}-{evr}-{release}.{arch}"


def _extract_header_paths(hdr: Any, rpm_mod: Any) -> list[str]:
    raw_filenames = _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_FILENAMES", None))
    if raw_filenames:
        return [_decode_rpm_str(p) for p in raw_filenames]

    raw_dirnames = _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_DIRNAMES", None))
    raw_basenames = _read_header_value(hdr, getattr(rpm_mod, "RPMTAG_BASENAMES", None))
    raw_dirindexes = _read_header_value(
        hdr, getattr(rpm_mod, "RPMTAG_DIRINDEXES", None)
    )
    if not (raw_dirnames and raw_basenames and raw_dirindexes):
        return []
    try:
        dirnames = [_decode_rpm_str(d) for d in raw_dirnames]
        basenames = [_decode_rpm_str(b) for b in raw_basenames]
        dirindexes: list[int] = []
        for idx in raw_dirindexes:
            if isinstance(idx, bool):
                return []
            dirindexes.append(int(idx))
    except (TypeError, ValueError):
        return []
    if len(dirindexes) != len(basenames):
        return []
    paths: list[str] = []
    for basename, dir_idx in zip(basenames, dirindexes, strict=True):
        if not basename or not (0 <= dir_idx < len(dirnames)):
            paths.append("")
            continue
        directory = dirnames[dir_idx].rstrip("/")
        paths.append(f"/{basename}" if not directory else f"{directory}/{basename}")
    return paths


def collect_installed_config_paths(
    *,
    package_name: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[list[InstalledConfigPath], int]:
    """Enumerate ``%config`` paths from the local RPM database via ``RPMTAG_FILEFLAGS``."""
    if "\x00" in package_name:
        raise RuntimeError("Could not inspect RPM %config paths: invalid package name.")
    if cancel_check is not None and cancel_check():
        return [], 0

    config_bit = (
        getattr(rpm, "RPMFILE_CONFIG", RPMFILE_CONFIG) if rpm else RPMFILE_CONFIG
    )
    noreplace_bit = (
        getattr(rpm, "RPMFILE_NOREPLACE", RPMFILE_NOREPLACE)
        if rpm
        else RPMFILE_NOREPLACE
    )

    ts: Any = create_rpm_transaction_set()
    if ts is not None and rpm is not None:
        collected: list[InstalledConfigPath] = []
        scanned_packages = 0
        with RPM_GLOBAL_LOCK:
            matches = None
            try:
                matches = (
                    ts.dbMatch("name", package_name) if package_name else ts.dbMatch()
                )
                fileflags_tag = getattr(rpm, "RPMTAG_FILEFLAGS", None)
                for hdr in matches:
                    if cancel_check is not None and cancel_check():
                        break
                    scanned_packages += 1
                    raw_flags = _read_header_value(hdr, fileflags_tag)
                    if not raw_flags:
                        continue
                    try:
                        flags_ints: list[int] = []
                        for flag in raw_flags:
                            if isinstance(flag, bool):
                                raise TypeError("boolean RPM file flag")
                            flags_ints.append(int(flag))
                    except (TypeError, ValueError):
                        continue
                    if not any(flag & config_bit for flag in flags_ints):
                        continue
                    paths = _extract_header_paths(hdr, rpm)
                    if len(paths) != len(flags_ints):
                        continue
                    pkg_name, pkg_nevra = _extract_header_nevra(hdr, rpm)
                    if not pkg_name or pkg_name in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
                        continue
                    for path, flag in zip(paths, flags_ints, strict=True):
                        if (
                            not (flag & config_bit)
                            or not path.startswith("/")
                            or "\x00" in path
                        ):
                            continue
                        collected.append(
                            InstalledConfigPath(
                                package_name=pkg_name,
                                package_nevra=pkg_nevra,
                                config_path=path,
                                is_noreplace=bool(flag & noreplace_bit),
                            )
                        )
            finally:
                if matches is not None:
                    del matches
                del ts
        return collected, scanned_packages
    if ts is not None:
        with RPM_GLOBAL_LOCK:
            del ts

    return _collect_config_paths_via_rpm_cli(
        package_name=package_name,
        config_bit=config_bit,
        noreplace_bit=noreplace_bit,
        cancel_check=cancel_check,
    )


def _collect_config_paths_via_rpm_cli(
    *,
    package_name: str,
    config_bit: int,
    noreplace_bit: int,
    cancel_check: Callable[[], bool] | None = None,
) -> tuple[list[InstalledConfigPath], int]:
    if cancel_check is not None and cancel_check():
        return [], 0
    sep = "\x1f"
    qf = f"[%{{NAME}}{sep}%{{EPOCHNUM}}:%{{VERSION}}-%{{RELEASE}}.%{{ARCH}}{sep}%{{FILENAMES}}{sep}%{{FILEFLAGS}}\n]"
    cmd = ["rpm", "-q" if package_name else "-qa", "--queryformat", qf]
    if package_name:
        cmd.extend(["--", package_name])
    env = get_clean_env()
    env["LC_ALL"] = "C"
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
        timeout=20,
    )
    if proc.returncode != 0:
        detail = (
            proc.stderr.strip()
            or proc.stdout.strip()
            or f"rpm query exited with status {proc.returncode}"
        )
        raise RuntimeError(f"Could not inspect RPM %config paths: {detail}")

    collected: list[InstalledConfigPath] = []
    seen_packages: set[str] = set()
    for line in proc.stdout.splitlines():
        if cancel_check is not None and cancel_check():
            break
        if not line:
            continue
        parts = line.split(sep)
        if len(parts) != 4:
            continue
        pkg_name, raw_evra, path, raw_flag = parts
        pkg_name = pkg_name.strip()
        if not pkg_name or pkg_name in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
            continue
        seen_packages.add(pkg_name)
        try:
            flag = int(raw_flag)
        except ValueError:
            continue
        if not (flag & config_bit) or not path.startswith("/") or "\x00" in path:
            continue
        evra = raw_evra.strip().removeprefix("0:")
        nevra = f"{pkg_name}-{evra}" if evra else pkg_name
        collected.append(
            InstalledConfigPath(
                package_name=pkg_name,
                package_nevra=nevra,
                config_path=path,
                is_noreplace=bool(flag & noreplace_bit),
            )
        )
    return collected, len(seen_packages)


def _safe_readonly_open_flags() -> int:
    flags = os.O_RDONLY
    for flag_name in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
        flags |= getattr(os, flag_name, 0)
    return flags


def _probe_file_readability(
    path: str,
) -> tuple[bool, bool, str, int | None, float | None]:
    """Return ``(exists, is_readable, reason, size_bytes, mtime)`` safely."""
    if not path or "\x00" in path:
        return False, False, "Invalid path", None, None
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, False, "", None, None
    except PermissionError as exc:
        return True, False, exc.strerror or "Permission denied", None, None
    except OSError:
        return False, False, "", None, None

    size_bytes = st.st_size if stat.S_ISREG(st.st_mode) else None
    mtime = st.st_mtime
    if stat.S_ISLNK(st.st_mode):
        return True, False, "Symbolic link (not opened)", size_bytes, mtime
    if not stat.S_ISREG(st.st_mode):
        return True, False, "Not a regular file", size_bytes, mtime

    try:
        fd = os.open(path, _safe_readonly_open_flags())
    except FileNotFoundError:
        return False, False, "", None, None
    except PermissionError as exc:
        return True, False, exc.strerror or "Permission denied", size_bytes, mtime
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return True, False, "Symbolic link (not opened)", None, mtime
        return True, False, exc.strerror or str(exc), size_bytes, mtime
    try:
        fd_stat = os.fstat(fd)
        if not stat.S_ISREG(fd_stat.st_mode):
            return True, False, "Not a regular file", None, fd_stat.st_mtime
        return True, True, "", fd_stat.st_size, fd_stat.st_mtime
    except OSError as exc:
        return True, False, exc.strerror or str(exc), size_bytes, mtime
    finally:
        with suppress(OSError):
            os.close(fd)


def scan_config_drift(
    config_paths: Sequence[InstalledConfigPath] | None = None,
    *,
    package_name: str = "",
    scanned_packages: int = 0,
    cancel_check: Callable[[], bool] | None = None,
) -> ConfigDriftScanReport:
    """Scan installed ``%config`` paths for ``.rpmnew`` and ``.rpmsave`` siblings."""
    if config_paths is None:
        resolved_paths, scanned_packages = collect_installed_config_paths(
            package_name=package_name,
            cancel_check=cancel_check,
        )
    else:
        resolved_paths = list(config_paths)

    seen_config_paths: set[str] = set()
    items: list[ConfigDriftItem] = []
    rpmnew_count = 0
    rpmsave_count = 0
    unreadable_count = 0

    for entry in resolved_paths:
        if cancel_check is not None and cancel_check():
            break
        if (
            not entry.config_path
            or "\x00" in entry.config_path
            or not entry.config_path.startswith("/")
            or entry.config_path in seen_config_paths
        ):
            continue
        seen_config_paths.add(entry.config_path)

        cfg_probe: tuple[bool, bool, str, int | None, float | None] | None = None
        unreadable_parent_recorded = False

        for suffix, kind in (
            (".rpmnew", ConfigDriftKind.RPMNEW),
            (".rpmsave", ConfigDriftKind.RPMSAVE),
        ):
            sibling_path = f"{entry.config_path}{suffix}"
            try:
                sib_stat = os.lstat(sibling_path)
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                if not unreadable_parent_recorded:
                    unreadable_parent_recorded = True
                    if cfg_probe is None:
                        cfg_probe = _probe_file_readability(entry.config_path)
                    unreadable_count += 1
                    items.append(
                        ConfigDriftItem(
                            package_name=entry.package_name,
                            package_nevra=entry.package_nevra,
                            config_path=entry.config_path,
                            sibling_path="",
                            kind=ConfigDriftKind.UNREADABLE,
                            is_noreplace=entry.is_noreplace,
                            is_unreadable=True,
                            unreadable_reason=exc.strerror or "Permission denied",
                            config_size_bytes=cfg_probe[3],
                        )
                    )
                continue
            except OSError:
                continue

            if not (stat.S_ISREG(sib_stat.st_mode) or stat.S_ISLNK(sib_stat.st_mode)):
                continue

            if cfg_probe is None:
                cfg_probe = _probe_file_readability(entry.config_path)
            cfg_exists, cfg_readable, cfg_reason, cfg_size, _ = cfg_probe
            _, sib_readable, sib_reason, sib_size, sib_mtime = _probe_file_readability(
                sibling_path
            )
            # Determine if either side is permission-restricted. A missing active
            # config file (e.g. only .rpmsave exists) is allowed and diffed cleanly.
            item_unreadable = (not sib_readable) or (cfg_exists and not cfg_readable)
            reason = ""
            if not sib_readable:
                reason = sib_reason
            elif cfg_exists and not cfg_readable:
                reason = cfg_reason

            if kind is ConfigDriftKind.RPMNEW:
                rpmnew_count += 1
            else:
                rpmsave_count += 1
            if item_unreadable:
                unreadable_count += 1

            items.append(
                ConfigDriftItem(
                    package_name=entry.package_name,
                    package_nevra=entry.package_nevra,
                    config_path=entry.config_path,
                    sibling_path=sibling_path,
                    kind=kind,
                    is_noreplace=entry.is_noreplace,
                    is_unreadable=item_unreadable,
                    unreadable_reason=reason,
                    config_size_bytes=cfg_size,
                    sibling_size_bytes=sib_size,
                    sibling_mtime=sib_mtime,
                )
            )

    items.sort(
        key=lambda item: (
            0 if item.kind is not ConfigDriftKind.UNREADABLE else 1,
            item.config_path,
            item.sibling_path,
        )
    )
    return ConfigDriftScanReport(
        items=tuple(items),
        scanned_packages=scanned_packages,
        scanned_config_files=len(seen_config_paths),
        rpmnew_count=rpmnew_count,
        rpmsave_count=rpmsave_count,
        unreadable_count=unreadable_count,
    )


def _read_text_for_diff(
    path: str,
) -> tuple[list[str], bool, bool, bool, str]:
    """Return ``(lines, missing, unreadable, binary, detail_or_truncated)``."""
    if not path:
        return [], True, False, False, ""
    if "\x00" in path:
        return [], False, True, False, "Invalid path"
    try:
        fd = os.open(path, _safe_readonly_open_flags())
    except FileNotFoundError:
        return [], True, False, False, ""
    except PermissionError as exc:
        return [], False, True, False, exc.strerror or "Permission denied"
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return [], False, True, False, "Symbolic link (not opened)"
        return [], False, True, False, exc.strerror or str(exc)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return [], False, True, False, "Not a regular file"
        chunks: list[bytes] = []
        total = 0
        truncated = False
        while total <= MAX_DIFF_FILE_BYTES:
            to_read = min(65536, MAX_DIFF_FILE_BYTES + 1 - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_DIFF_FILE_BYTES:
            raw = raw[:MAX_DIFF_FILE_BYTES]
            truncated = True
    except OSError as exc:
        return [], False, True, False, exc.strerror or str(exc)
    finally:
        with suppress(OSError):
            os.close(fd)

    if b"\x00" in raw:
        return [], False, False, True, ""
    text = raw.decode("utf-8", errors="replace")
    return text.splitlines(), False, False, False, "truncated" if truncated else ""


def compute_config_drift_diff(item: ConfigDriftItem) -> ConfigDriftDiff:
    """Compute a read-only unified diff for one :class:`ConfigDriftItem`."""
    if item.kind is ConfigDriftKind.UNREADABLE and not item.sibling_path:
        detail = item.unreadable_reason or "Permission denied"
        return ConfigDriftDiff(
            item=item,
            left_label=item.config_path,
            right_label=f"{item.config_path}.rpmnew / .rpmsave",
            diff_text="",
            left_unreadable=True,
            right_unreadable=True,
            unreadable_detail=f"[{tr('UNREADABLE')}] {item.config_path} ({detail})",
        )

    if item.kind is ConfigDriftKind.RPMNEW:
        left_path = item.config_path
        right_path = item.sibling_path
        left_label = f"{left_path} (active)"
        right_label = f"{right_path} (package default)"
    else:
        left_path = item.sibling_path
        right_path = item.config_path
        left_label = f"{left_path} (saved backup)"
        right_label = f"{right_path} (active)"

    left_lines, left_missing, left_unreadable, left_binary, left_note = (
        _read_text_for_diff(left_path)
    )
    right_lines, right_missing, right_unreadable, right_binary, right_note = (
        _read_text_for_diff(right_path)
    )

    if left_unreadable or right_unreadable:
        parts: list[str] = []
        if left_unreadable:
            parts.append(f"[{tr('UNREADABLE')}] {left_path} ({left_note})")
        if right_unreadable:
            parts.append(f"[{tr('UNREADABLE')}] {right_path} ({right_note})")
        return ConfigDriftDiff(
            item=item,
            left_label=left_label,
            right_label=right_label,
            diff_text="",
            left_unreadable=left_unreadable,
            right_unreadable=right_unreadable,
            unreadable_detail="\n".join(parts),
            left_missing=left_missing,
            right_missing=right_missing,
        )

    if left_binary or right_binary:
        return ConfigDriftDiff(
            item=item,
            left_label=left_label,
            right_label=right_label,
            diff_text="",
            is_binary=True,
            left_missing=left_missing,
            right_missing=right_missing,
        )

    diff_lines = list(
        difflib.unified_diff(
            left_lines,
            right_lines,
            fromfile=left_label,
            tofile=right_label,
            lineterm="",
        )
    )
    added = sum(
        1 for line in diff_lines if line.startswith("+") and not line.startswith("+++ ")
    )
    removed = sum(
        1 for line in diff_lines if line.startswith("-") and not line.startswith("--- ")
    )
    return ConfigDriftDiff(
        item=item,
        left_label=left_label,
        right_label=right_label,
        diff_text="\n".join(diff_lines),
        added_lines=added,
        removed_lines=removed,
        is_identical=(not diff_lines and not left_missing and not right_missing),
        is_truncated=(left_note == "truncated" or right_note == "truncated"),
        left_missing=left_missing,
        right_missing=right_missing,
    )
