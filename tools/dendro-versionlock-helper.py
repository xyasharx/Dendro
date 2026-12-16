#!/usr/bin/python3
"""Perform one constrained DNF5 versionlock operation as root.

This helper manages only ``/etc/dnf/versionlock.toml`` using Python's standard
library ``tomllib`` parser and atomic directory-fd replacement. It never
invokes ``dnf``, a shell, network I/O, or arbitrary paths.

Supported subcommands:
* ``add <name> <evr> [--arch ARCH] [--comment TEXT]``
* ``exclude <name> <evr> [--arch ARCH] [--comment TEXT]``
* ``delete <name> [--evr EVR] [--index N]``
* ``clear``
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import json
import os
import re
import secrets
import signal
import stat
import sys
import tomllib
from collections.abc import Sequence
from os import ST_RDONLY as _ST_RDONLY
from os import statvfs as _statvfs
from pathlib import Path
from typing import Any

_TARGET_DIRECTORY = "/etc/dnf"
_TARGET_FILENAME = "versionlock.toml"
_SUPPORTED_SCHEMA_VERSION = "1.0"
_MAX_VERSIONLOCK_BYTES = 1024 * 1024
_MAX_COMMENT_LENGTH = 512

_OSTREE_BOOTED_PATH = Path("/run/ostree-booted")
_OSTREE_DIR_PATH = Path("/ostree")
_BOOTC_RUNTIME_PATH = Path("/run/bootc")
_SYSROOT_PATH = Path("/sysroot")
_SYSROOT_COMPOSEFS_PATH = Path("/sysroot/composefs")
_PROC_MOUNTINFO_PATH = Path("/proc/self/mountinfo")
_USR_PATH = "/usr"
_MAX_MOUNTINFO_BYTES = 128 * 1024

_PACKAGE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,254}$")
_DELETE_NAME_PATTERN = re.compile(r"^(?!-)[A-Za-z0-9*?\[\]._+:~-]{1,255}$")
_EVR_VALUE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,254}$")
_ARCH_VALUE_PATTERN = re.compile(r"^[A-Za-z0-9_]{1,64}$")

__all__ = (
    "add_versionlock",
    "clear_versionlocks",
    "delete_versionlock",
    "exclude_versionlock",
    "main",
)


def _fail(message: str, exit_code: int = 2) -> int:
    print(f"dendro-versionlock-helper: {message}", file=sys.stderr)
    return exit_code


def _has_disallowed_control(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 32 or (0x7F <= code <= 0x9F):
            return True
    return False


def _is_distinct_mountpoint(path: Path) -> bool:
    try:
        path_stat = path.lstat()
        if stat.S_ISLNK(path_stat.st_mode):
            return False
        parent_stat = path.parent.lstat()
    except OSError:
        return False
    return (
        path_stat.st_dev != parent_stat.st_dev or path_stat.st_ino == parent_stat.st_ino
    )


def _has_composefs_root_mount() -> bool:
    try:
        with _PROC_MOUNTINFO_PATH.open("r", encoding="utf-8", errors="replace") as f:
            content = f.read(_MAX_MOUNTINFO_BYTES)
    except OSError:
        return False
    for raw_line in content.splitlines():
        left, separator, right = raw_line.partition(" - ")
        if not separator:
            continue
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or len(right_fields) < 2:
            continue
        if left_fields[4] != "/":
            continue
        fstype, source = right_fields[0], right_fields[1]
        if fstype == "composefs":
            return True
        if fstype == "overlay" and (
            source == "composefs"
            or source.startswith(("composefs:", "transient:composefs="))
        ):
            return True
    return False


def _immutable_host_rejection_reason() -> str | None:
    try:
        ostree_booted = _OSTREE_BOOTED_PATH.exists() or (
            _OSTREE_DIR_PATH.is_dir() and _is_distinct_mountpoint(_SYSROOT_PATH)
        )
    except OSError:
        ostree_booted = False
    if ostree_booted:
        return (
            "versionlock helper is disabled on Fedora Atomic and OSTree hosts "
            "to prevent configuration drift with 'rpm-ostree'"
        )
    try:
        composefs_bootc = (
            _BOOTC_RUNTIME_PATH.exists()
            or (
                _SYSROOT_COMPOSEFS_PATH.is_dir()
                and _is_distinct_mountpoint(_SYSROOT_PATH)
            )
            or _has_composefs_root_mount()
        )
    except OSError:
        composefs_bootc = False
    if composefs_bootc:
        return (
            "versionlock helper is disabled on native composefs bootc hosts "
            "to prevent configuration drift with the OS image"
        )
    try:
        usr_readonly = bool(_statvfs(_USR_PATH).f_flag & _ST_RDONLY)
    except OSError:
        usr_readonly = False
    if usr_readonly:
        return "versionlock helper is disabled because '/usr' is mounted read-only"
    return None


def _lock_directory(descriptor: int) -> None:
    """Serialize concurrent root helper read-modify-write operations."""
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError as exc:
        if exc.errno not in {errno.ENOSYS, errno.EOPNOTSUPP}:
            raise


def _open_trusted_directory(directory: str) -> int:
    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor = os.open(directory, flags)
    try:
        directory_status = os.fstat(descriptor)
        if not stat.S_ISDIR(directory_status.st_mode):
            raise OSError("configuration parent is not a directory")
        if directory_status.st_uid != 0:
            raise PermissionError("configuration parent is not owned by root")
        if directory_status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError(
                "configuration parent is writable by a non-root group or user"
            )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _read_existing_packages(directory_descriptor: int) -> list[dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        file_descriptor = os.open(_TARGET_FILENAME, flags, dir_fd=directory_descriptor)
    except FileNotFoundError:
        return []

    try:
        file_status = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_status.st_mode):
            raise ValueError("versionlock.toml must be a regular file, not a symlink")
        if file_status.st_uid != 0:
            raise PermissionError("versionlock.toml is not owned by root")
        if file_status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError(
                "versionlock.toml is writable by a non-root group or user"
            )
        if file_status.st_size > _MAX_VERSIONLOCK_BYTES:
            raise ValueError("versionlock.toml exceeds maximum supported size")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_descriptor, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_VERSIONLOCK_BYTES:
                raise ValueError("versionlock.toml exceeds maximum supported size")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(file_descriptor)

    text = raw_bytes.decode("utf-8")
    if not text.strip():
        return []
    data = tomllib.loads(text)
    if not isinstance(data, dict):
        raise ValueError("versionlock.toml root must be a TOML table")
    schema_version = data.get("version")
    if not isinstance(schema_version, str) or (
        schema_version != _SUPPORTED_SCHEMA_VERSION
    ):
        raise ValueError(
            f"unsupported versionlock.toml schema version {schema_version!r}"
        )
    packages = data.get("packages", [])
    if not isinstance(packages, list):
        raise ValueError("versionlock.toml `packages` field must be an array")
    validated: list[dict[str, Any]] = []
    for entry in packages:
        if not isinstance(entry, dict):
            raise ValueError("versionlock.toml contains a non-table package entry")
        validated.append(dict(entry))
    return validated


def _toml_string(value: str) -> str:
    if _has_disallowed_control(value):
        raise ValueError("TOML value contains disallowed control characters")
    return json.dumps(value, ensure_ascii=False)


def _serialize_packages(packages: list[dict[str, Any]]) -> bytes:
    lines: list[str] = [f'version = "{_SUPPORTED_SCHEMA_VERSION}"', ""]
    for entry in packages:
        raw_name = entry.get("name")
        raw_comment = entry.get("comment", "")
        raw_conditions = entry.get("conditions", [])
        if (
            not isinstance(raw_name, str)
            or not raw_name
            or not isinstance(raw_comment, str)
            or not isinstance(raw_conditions, list)
        ):
            raise ValueError("cannot serialize malformed versionlock entry")
        lines.append("[[packages]]")
        lines.append(f"name = {_toml_string(raw_name)}")
        if raw_comment:
            lines.append(f"comment = {_toml_string(raw_comment)}")
        for cond in raw_conditions:
            if not isinstance(cond, dict):
                raise ValueError("cannot serialize non-table condition")
            cond_key = cond.get("key")
            cond_cmp = cond.get("comparator")
            cond_val = cond.get("value")
            if (
                not isinstance(cond_key, str)
                or not isinstance(cond_cmp, str)
                or not isinstance(cond_val, str)
            ):
                raise ValueError("cannot serialize non-string condition field")
            lines.append("[[packages.conditions]]")
            lines.append(f"key = {_toml_string(cond_key)}")
            lines.append(f"comparator = {_toml_string(cond_cmp)}")
            lines.append(f"value = {_toml_string(cond_val)}")
        lines.append("")
    rendered = "\n".join(lines).rstrip() + "\n"
    tomllib.loads(rendered)
    return rendered.encode("utf-8")


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(payload):
        chunk = os.write(descriptor, view[written:])
        if chunk <= 0:
            raise OSError("short write while writing versionlock configuration")
        written += chunk


def _atomic_write_packages(
    directory_descriptor: int, packages: list[dict[str, Any]]
) -> None:
    payload = _serialize_packages(packages)
    tmp_name = f".{_TARGET_FILENAME}.{secrets.token_hex(16)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    temp_fd: int | None = None
    temp_exists = False
    try:
        temp_fd = os.open(tmp_name, flags, 0o600, dir_fd=directory_descriptor)
        temp_exists = True
        os.fchown(temp_fd, 0, 0)
        _write_all(temp_fd, payload)
        os.fsync(temp_fd)
        os.fchmod(temp_fd, 0o644)
        os.fsync(temp_fd)
        os.close(temp_fd)
        temp_fd = None
        os.replace(
            tmp_name,
            _TARGET_FILENAME,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
        )
        temp_exists = False
        os.fsync(directory_descriptor)
    finally:
        if temp_fd is not None:
            with contextlib.suppress(OSError):
                os.close(temp_fd)
        if temp_exists:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=directory_descriptor)


def _validate_add_exclude_args(
    name: str, evr: str, arch: str, comment: str
) -> tuple[str, str, str, str]:
    if not isinstance(name, str) or _has_disallowed_control(name):
        raise ValueError(f"invalid package name: {name!r}")
    clean_name = name.strip()
    if not _PACKAGE_NAME_PATTERN.fullmatch(clean_name):
        raise ValueError(f"invalid package name: {name!r}")
    if not isinstance(evr, str) or _has_disallowed_control(evr):
        raise ValueError(f"invalid EVR value: {evr!r}")
    clean_evr = evr.strip()
    if not _EVR_VALUE_PATTERN.fullmatch(clean_evr):
        raise ValueError(f"invalid EVR value: {evr!r}")
    if not isinstance(arch, str) or _has_disallowed_control(arch):
        raise ValueError(f"invalid architecture: {arch!r}")
    clean_arch = arch.strip()
    if clean_arch and not _ARCH_VALUE_PATTERN.fullmatch(clean_arch):
        raise ValueError(f"invalid architecture: {arch!r}")
    if not isinstance(comment, str) or _has_disallowed_control(comment):
        raise ValueError("comment must be single-line UTF-8 text <= 512 chars")
    clean_comment = comment.strip()
    if len(clean_comment) > _MAX_COMMENT_LENGTH:
        raise ValueError("comment must be single-line UTF-8 text <= 512 chars")
    return clean_name, clean_evr, clean_arch, clean_comment


def _condition_signature(cond: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(cond.get("key", "") or ""),
        str(cond.get("comparator", "") or ""),
        str(cond.get("value", "") or ""),
    )


def add_versionlock(
    name: str,
    evr: str,
    *,
    arch: str = "",
    comment: str = "",
    target_dir: str = _TARGET_DIRECTORY,
) -> int:
    if os.geteuid() != 0:
        return _fail("must be run as root", 1)
    rejection = _immutable_host_rejection_reason()
    if rejection is not None:
        return _fail(rejection, 1)
    try:
        clean_name, clean_evr, clean_arch, clean_comment = _validate_add_exclude_args(
            name, evr, arch, comment
        )
    except ValueError as exc:
        return _fail(str(exc), 2)

    new_conditions: list[dict[str, str]] = [
        {"key": "evr", "comparator": "=", "value": clean_evr}
    ]
    if clean_arch:
        new_conditions.append({"key": "arch", "comparator": "=", "value": clean_arch})
    wanted_sigs = tuple(_condition_signature(c) for c in new_conditions)

    dir_fd: int | None = None
    try:
        dir_fd = _open_trusted_directory(target_dir)
        _lock_directory(dir_fd)
        packages = _read_existing_packages(dir_fd)
        for existing in packages:
            if existing.get("name") != clean_name:
                continue
            existing_sigs = tuple(
                _condition_signature(c)
                for c in existing.get("conditions", [])
                if isinstance(c, dict)
            )
            if existing_sigs == wanted_sigs:
                print(f"Versionlock already exists for {clean_name} = {clean_evr}.")
                return 0
        entry: dict[str, Any] = {
            "name": clean_name,
            "conditions": new_conditions,
        }
        if clean_comment:
            entry["comment"] = clean_comment
        packages.append(entry)
        _atomic_write_packages(dir_fd, packages)
    except (OSError, PermissionError, ValueError, tomllib.TOMLDecodeError) as exc:
        return _fail(f"could not update versionlock.toml: {exc}", 1)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    print(f"Added versionlock rule: {clean_name} (evr = {clean_evr})")
    return 0


def exclude_versionlock(
    name: str,
    evr: str,
    *,
    arch: str = "",
    comment: str = "",
    target_dir: str = _TARGET_DIRECTORY,
) -> int:
    if os.geteuid() != 0:
        return _fail("must be run as root", 1)
    rejection = _immutable_host_rejection_reason()
    if rejection is not None:
        return _fail(rejection, 1)
    try:
        clean_name, clean_evr, clean_arch, clean_comment = _validate_add_exclude_args(
            name, evr, arch, comment
        )
    except ValueError as exc:
        return _fail(str(exc), 2)

    dir_fd: int | None = None
    try:
        dir_fd = _open_trusted_directory(target_dir)
        _lock_directory(dir_fd)
        packages = _read_existing_packages(dir_fd)
        # Match libdnf5 VersionlockExcludeCommand: merge into existing
        # exclude-only entry for the same package when no arch restriction
        # differs, otherwise append a new entry.
        merged = False
        if not clean_arch:
            for existing in packages:
                if existing.get("name") != clean_name:
                    continue
                conds = existing.get("conditions", [])
                if not isinstance(conds, list) or not conds:
                    continue
                if any(
                    not isinstance(c, dict)
                    or c.get("key") != "evr"
                    or c.get("comparator") != "!="
                    for c in conds
                ):
                    continue
                if any(c.get("value") == clean_evr for c in conds):
                    print(
                        f"Versionlock exclude already exists for {clean_name} != {clean_evr}."
                    )
                    return 0
                conds.append({"key": "evr", "comparator": "!=", "value": clean_evr})
                if clean_comment and not existing.get("comment"):
                    existing["comment"] = clean_comment
                merged = True
                break

        if not merged:
            new_conditions: list[dict[str, str]] = [
                {"key": "evr", "comparator": "!=", "value": clean_evr}
            ]
            if clean_arch:
                new_conditions.append(
                    {"key": "arch", "comparator": "=", "value": clean_arch}
                )
            wanted_sigs = tuple(_condition_signature(c) for c in new_conditions)
            for existing in packages:
                if existing.get("name") != clean_name:
                    continue
                existing_sigs = tuple(
                    _condition_signature(c)
                    for c in existing.get("conditions", [])
                    if isinstance(c, dict)
                )
                if existing_sigs == wanted_sigs:
                    print(
                        f"Versionlock exclude already exists for {clean_name} != {clean_evr}."
                    )
                    return 0
            entry: dict[str, Any] = {
                "name": clean_name,
                "conditions": new_conditions,
            }
            if clean_comment:
                entry["comment"] = clean_comment
            packages.append(entry)

        _atomic_write_packages(dir_fd, packages)
    except (OSError, PermissionError, ValueError, tomllib.TOMLDecodeError) as exc:
        return _fail(f"could not update versionlock.toml: {exc}", 1)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    print(f"Added versionlock exclude rule: {clean_name} (evr != {clean_evr})")
    return 0


def delete_versionlock(
    name: str,
    *,
    evr: str = "",
    index: int | None = None,
    target_dir: str = _TARGET_DIRECTORY,
) -> int:
    if os.geteuid() != 0:
        return _fail("must be run as root", 1)
    rejection = _immutable_host_rejection_reason()
    if rejection is not None:
        return _fail(rejection, 1)

    if not isinstance(name, str) or _has_disallowed_control(name):
        return _fail(f"invalid package name/pattern: {name!r}", 2)
    clean_name = name.strip()
    if not _DELETE_NAME_PATTERN.fullmatch(clean_name):
        return _fail(f"invalid package name/pattern: {name!r}", 2)
    if not isinstance(evr, str) or _has_disallowed_control(evr):
        return _fail(f"invalid EVR value: {evr!r}", 2)
    clean_evr = evr.strip()
    if clean_evr and not _EVR_VALUE_PATTERN.fullmatch(clean_evr):
        return _fail(f"invalid EVR value: {evr!r}", 2)
    if index is not None and (
        isinstance(index, bool) or not isinstance(index, int) or index < 0
    ):
        return _fail("rule index must be a non-negative integer", 2)

    dir_fd: int | None = None
    try:
        dir_fd = _open_trusted_directory(target_dir)
        _lock_directory(dir_fd)
        packages = _read_existing_packages(dir_fd)
        if not packages:
            print("No versionlock rules are configured.")
            return 0

        if index is not None:
            if index >= len(packages):
                return _fail(f"versionlock rule index {index} is out of range", 1)
            if packages[index].get("name") != clean_name:
                return _fail(
                    f"versionlock rule {index} does not match {clean_name!r}; refusing stale deletion",
                    1,
                )
            updated = [entry for idx, entry in enumerate(packages) if idx != index]
        elif clean_evr:
            updated = []
            for entry in packages:
                if entry.get("name") != clean_name:
                    updated.append(entry)
                    continue
                conds = entry.get("conditions", [])
                if not isinstance(conds, list):
                    updated.append(entry)
                    continue
                remaining_conds = [
                    c
                    for c in conds
                    if not (
                        isinstance(c, dict)
                        and c.get("key") == "evr"
                        and c.get("value") == clean_evr
                    )
                ]
                # If removing that EVR condition left no EVR condition (e.g. only arch),
                # drop the entire entry rather than leaving an orphaned arch-only rule.
                if any(
                    isinstance(c, dict) and c.get("key") != "arch"
                    for c in remaining_conds
                ):
                    new_entry = dict(entry)
                    new_entry["conditions"] = remaining_conds
                    updated.append(new_entry)
        else:
            updated = [entry for entry in packages if entry.get("name") != clean_name]

        if len(updated) == len(packages) and updated == packages:
            print(f"No matching versionlock rules found for {clean_name}.")
            return 0

        _atomic_write_packages(dir_fd, updated)
    except (OSError, PermissionError, ValueError, tomllib.TOMLDecodeError) as exc:
        return _fail(f"could not update versionlock.toml: {exc}", 1)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    print(f"Removed matching versionlock rule(s) for {clean_name}.")
    return 0


def clear_versionlocks(*, target_dir: str = _TARGET_DIRECTORY) -> int:
    if os.geteuid() != 0:
        return _fail("must be run as root", 1)
    rejection = _immutable_host_rejection_reason()
    if rejection is not None:
        return _fail(rejection, 1)

    dir_fd: int | None = None
    try:
        dir_fd = _open_trusted_directory(target_dir)
        _lock_directory(dir_fd)
        _read_existing_packages(dir_fd)
        _atomic_write_packages(dir_fd, [])
    except (OSError, PermissionError, ValueError, tomllib.TOMLDecodeError) as exc:
        return _fail(f"could not clear versionlock.toml: {exc}", 1)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    print("Cleared all DNF5 versionlock rules.")
    return 0


def _handle_termination(signum, _frame) -> None:
    raise SystemExit(128 + signum)


def main(argv: Sequence[str] | None = None) -> int:
    signal.signal(signal.SIGTERM, _handle_termination)
    signal.signal(signal.SIGINT, _handle_termination)
    if isinstance(argv, (str, bytes, bytearray)):
        return _fail("arguments must be provided as a sequence", 2)
    parser = argparse.ArgumentParser(
        prog="dendro-versionlock-helper",
        description="Constrained privileged helper for /etc/dnf/versionlock.toml.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    add_cmd = subcommands.add_parser("add", help="add one EVR lock rule")
    add_cmd.add_argument("package_name", metavar="PACKAGE")
    add_cmd.add_argument("evr", metavar="EVR")
    add_cmd.add_argument("--arch", default="", help="optional architecture constraint")
    add_cmd.add_argument("--comment", default="", help="optional comment")

    excl_cmd = subcommands.add_parser("exclude", help="add one EVR exclude rule")
    excl_cmd.add_argument("package_name", metavar="PACKAGE")
    excl_cmd.add_argument("evr", metavar="EVR")
    excl_cmd.add_argument("--arch", default="", help="optional architecture constraint")
    excl_cmd.add_argument("--comment", default="", help="optional comment")

    del_cmd = subcommands.add_parser("delete", help="remove matching rule(s)")
    del_cmd.add_argument("package_name", metavar="PACKAGE")
    del_cmd.add_argument("--evr", default="", help="optional EVR filter")
    del_cmd.add_argument("--index", type=int, default=None, help="optional rule index")

    subcommands.add_parser("clear", help="clear all versionlock rules")

    arguments = parser.parse_args(argv)
    if arguments.command == "add":
        return add_versionlock(
            arguments.package_name,
            arguments.evr,
            arch=arguments.arch,
            comment=arguments.comment,
            target_dir=_TARGET_DIRECTORY,
        )
    if arguments.command == "exclude":
        return exclude_versionlock(
            arguments.package_name,
            arguments.evr,
            arch=arguments.arch,
            comment=arguments.comment,
            target_dir=_TARGET_DIRECTORY,
        )
    if arguments.command == "delete":
        return delete_versionlock(
            arguments.package_name,
            evr=arguments.evr,
            index=arguments.index,
            target_dir=_TARGET_DIRECTORY,
        )
    if arguments.command == "clear":
        return clear_versionlocks(target_dir=_TARGET_DIRECTORY)
    return _fail("unsupported operation")


if __name__ == "__main__":
    raise SystemExit(main())
