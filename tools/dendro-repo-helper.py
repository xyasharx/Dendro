#!/usr/bin/python3
"""Perform one constrained RPM repository-file operation as root.

This helper is not a package-manager command runner. It accepts only two fixed
operations:

* ``delete <absolute .repo file>`` removes one validated file directly below a
  supported repository directory.
* ``add <generated filename>`` reads one bounded UTF-8 repository definition
  from standard input, validates a deliberately small allowlist of DNF5
  repository options, rejects duplicate repository IDs, and atomically creates
  a new root-owned file below ``/etc/yum.repos.d`` without overwriting one.

The unprivileged GUI downloads remote content before this helper is launched.
Consequently, the helper never performs network I/O, invokes DNF, invokes a
shell, or accepts an arbitrary executable or command line.
"""

from __future__ import annotations

import argparse
import configparser
import contextlib
import errno
import fcntl
import os
import re
import secrets
import signal
import stat
import sys
from collections.abc import Sequence
from os import ST_RDONLY as _ST_RDONLY
from os import statvfs as _statvfs
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

_ALLOWED_DIRECTORIES = (
    "/etc/yum.repos.d",
    "/etc/dnf/repos.d",
)
# The configured DNF5 defaults are scanned for repository-ID collisions before
# adding a file. DNF5 can be configured with a custom reposdir, which is owned
# by the system administrator and cannot safely be inferred by this fixed helper.
_KNOWN_REPOSITORY_DIRECTORIES = (
    "/etc/yum.repos.d",
    "/etc/dnf/repos.d",
    "/etc/distro.repos.d",
    "/usr/share/dnf5/repos.d",
)
_ADD_DIRECTORY = "/etc/yum.repos.d"
_OSTREE_BOOTED_PATH = Path("/run/ostree-booted")
_OSTREE_DIR_PATH = Path("/ostree")
_BOOTC_RUNTIME_PATH = Path("/run/bootc")
_SYSROOT_PATH = Path("/sysroot")
_SYSROOT_COMPOSEFS_PATH = Path("/sysroot/composefs")
_PROC_MOUNTINFO_PATH = Path("/proc/self/mountinfo")
_USR_PATH = "/usr"
_MAX_MOUNTINFO_BYTES = 128 * 1024
_MAX_CONFIGURATION_BYTES = 256 * 1024
_MAX_EXISTING_REPOSITORY_FILE_BYTES = 1024 * 1024
_MAX_REPOSITORY_SECTIONS = 64
_REPOSITORY_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,255}$")
_ADD_FILENAME_PATTERN = re.compile(r"^dendro-[a-z0-9][a-z0-9._-]{0,120}\.repo$")
_INTEGER_PATTERN = re.compile(r"^[0-9]+$")
_METADATA_EXPIRE_PATTERN = re.compile(
    r"^(?:-1|never|[0-9]+(?:[smhdw])?)$", re.IGNORECASE
)
_URL_LIST_SPLIT_PATTERN = re.compile(r"[\s,]+")
_EXISTING_SECTION_PATTERN = re.compile(r"^\[([^\r\n\]]+)\](?:\s*(?:[#;].*)?)?$")

# These options cover direct COPR files and ordinary signed third-party DNF5
# repositories. Deliberately excluding proxy credentials, local TLS paths,
# plugin controls, and arbitrary global options keeps a downloaded .repo file
# from becoming a carrier for unrelated privileged DNF configuration.
_ALLOWED_REPOSITORY_OPTIONS = frozenset(
    {
        "baseurl",
        "cost",
        "enabled",
        "enabled_metadata",
        "excludepkgs",
        "gpgcheck",
        "gpgkey",
        "includepkgs",
        "metadata_expire",
        "metalink",
        "mirrorlist",
        "module_hotfixes",
        "name",
        "pkg_gpgcheck",
        "priority",
        "repo_gpgcheck",
        "skip_if_unavailable",
        "type",
    }
)
_BOOLEAN_OPTIONS = frozenset(
    {
        "enabled",
        "enabled_metadata",
        "gpgcheck",
        "module_hotfixes",
        "pkg_gpgcheck",
        "repo_gpgcheck",
        "skip_if_unavailable",
    }
)
_INTEGER_OPTIONS = frozenset({"cost", "priority"})
_PACKAGE_FILTER_OPTIONS = frozenset({"includepkgs", "excludepkgs"})
_ALLOWED_REPOSITORY_TYPES = frozenset({"rpm-md", "rpm", "repomd", "rpmmd", "yum"})

__all__ = (
    "add_repository_file",
    "delete_repository_file",
    "main",
)


def _fail(message: str, exit_code: int = 2) -> int:
    print(f"dendro-repo-helper: {message}", file=sys.stderr)
    return exit_code


def _is_distinct_mountpoint(path: Path) -> bool:
    """Return True when ``path`` sits on a different device than its parent."""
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
    """Return True when ``/`` is mounted from a native ``composefs`` source."""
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
    """Reject execution on OSTree / Fedora Atomic and read-only ``/usr`` hosts.

    This duplicates the unprivileged GUI check inside the root helper so a
    direct Polkit invocation cannot modify ``/etc/yum.repos.d`` on an image-mode
    host, including when a volatile ``usroverlay`` or ``bootc usr-overlay``
    makes ``/usr`` temporarily writable.
    """
    try:
        ostree_booted = _OSTREE_BOOTED_PATH.exists() or (
            _OSTREE_DIR_PATH.is_dir() and _is_distinct_mountpoint(_SYSROOT_PATH)
        )
    except OSError:
        ostree_booted = False
    if ostree_booted:
        return (
            "repository helper is disabled on Fedora Atomic and OSTree hosts "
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
            "repository helper is disabled on native composefs bootc hosts "
            "to prevent configuration drift with the OS image"
        )
    try:
        usr_readonly = bool(_statvfs(_USR_PATH).f_flag & _ST_RDONLY)
    except OSError:
        usr_readonly = False
    if usr_readonly:
        return "repository helper is disabled because '/usr' is mounted read-only"
    return None


def _validate_target(value: str) -> tuple[str, str]:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)
    ):
        raise ValueError(
            "repository file path must be non-empty text without control characters"
        )
    path = PurePosixPath(value)
    if not path.is_absolute() or path.suffix.casefold() != ".repo":
        raise ValueError("target must be an absolute .repo file")
    if path.name in {"", ".", ".."}:
        raise ValueError("target must name a repository file")
    parent = str(path.parent)
    if parent not in _ALLOWED_DIRECTORIES:
        raise ValueError(
            "target must be directly inside /etc/yum.repos.d or /etc/dnf/repos.d"
        )
    if str(path) != value:
        raise ValueError("target path must already be normalized")
    return parent, path.name


def _validate_add_filename(value: str) -> str:
    if not isinstance(value, str) or not _ADD_FILENAME_PATTERN.fullmatch(value):
        raise ValueError("target filename must be a Dendro-generated .repo filename")
    return value


def _lock_directory(descriptor: int) -> None:
    """Serialize concurrent ``add`` operations for duplicate-ID safety."""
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
            raise OSError("repository parent is not a directory")
        if directory_status.st_uid != 0:
            raise PermissionError("repository parent is not owned by root")
        if directory_status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError(
                "repository parent is writable by a non-root group or user"
            )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _is_disallowed_control(character: str, *, allow_newlines: bool = False) -> bool:
    codepoint = ord(character)
    if codepoint < 32:
        allowed = "\t\r\n" if allow_newlines else "\t"
        return character not in allowed
    return 0x7F <= codepoint <= 0x9F


def _validate_https_url(value: str, label: str) -> None:
    if not value or len(value) > 4096:
        raise ValueError(f"{label} must be a non-empty HTTPS URL")
    if any(
        character.isspace() or _is_disallowed_control(character) for character in value
    ):
        raise ValueError(f"{label} contains whitespace or control characters")
    if any(character in value for character in ("\\", "<", ">", '"', "'", "`", ",")):
        raise ValueError(f"{label} contains unsupported URL characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} is malformed: {exc}") from exc
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise ValueError(f"{label} must use HTTPS and include a hostname")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError(f"{label} must not contain credentials or a fragment")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{label} has an invalid port")


def _validate_url_list(value: str, label: str) -> None:
    # Match libdnf5 OptionStringList, which splits baseurl and gpgkey on commas
    # as well as whitespace and unquotes quoted tokens.
    if '"' in value or "'" in value:
        raise ValueError(f"{label} must not quote URL entries")
    values = [item for item in _URL_LIST_SPLIT_PATTERN.split(value.strip()) if item]
    if not values:
        raise ValueError(f"{label} must contain at least one HTTPS URL")
    for item in values:
        _validate_https_url(item, label)


def _parse_boolean(value: str, label: str) -> bool:
    normalized = value.strip().casefold()
    if normalized in {"1", "yes", "true", "on"}:
        return True
    if normalized in {"0", "no", "false", "off"}:
        return False
    raise ValueError(f"{label} must be a boolean value")


def _validate_integer(value: str, label: str) -> None:
    normalized = value.strip()
    if not _INTEGER_PATTERN.fullmatch(normalized):
        raise ValueError(f"{label} must be a non-negative integer")
    if int(normalized) > 2_147_483_647:
        raise ValueError(f"{label} exceeds DNF5's supported integer range")


def _validate_name(value: str, section: str) -> None:
    if not value or len(value) > 512:
        raise ValueError(f"{section}.name must contain between 1 and 512 characters")
    if any(_is_disallowed_control(character) for character in value):
        raise ValueError(f"{section}.name contains a control character")


def _validate_package_filter(value: str, label: str) -> None:
    if not value or len(value) > 4096:
        raise ValueError(f"{label} must contain between 1 and 4096 characters")
    if any(_is_disallowed_control(character) for character in value):
        raise ValueError(f"{label} contains a control character")


def _validate_libdnf5_line_structure(text: str) -> None:
    """Reject INI constructs where Python's configparser and libdnf5 diverge.

    libdnf5's ``IniParser`` treats ``#`` and ``;`` as comments only in column 0,
    treats any indented non-empty line as a continuation of the previous option
    value, and accepts ``:`` as a key/value separator. Rejecting indented lines
    and requiring explicit ``=`` assignments ensures the raw text written to
    disk has the exact same structure that ``RawConfigParser`` validated.
    """
    for line_number, raw_line in enumerate(text.split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if raw_line[0].isspace():
            raise ValueError(
                f"line {line_number} must not be indented (continuation and indented comment lines are rejected)"
            )
        if raw_line[0] in {"#", ";"}:
            continue
        if raw_line.startswith("["):
            if not raw_line.rstrip().endswith("]"):
                raise ValueError(
                    f"line {line_number} contains an invalid section header"
                )
            if stripped.casefold() == "[default]":
                raise ValueError(
                    "repository configuration must not define a DEFAULT section"
                )
            continue
        equals_index = raw_line.find("=")
        colon_index = raw_line.find(":")
        if equals_index <= 0 or (0 <= colon_index < equals_index):
            raise ValueError(f"line {line_number} must use 'option=value' syntax")


def _parse_repository_configuration(payload: bytes) -> tuple[bytes, tuple[str, ...]]:
    """Return canonical bytes and new repository IDs for a safe repo definition."""
    if not payload:
        raise ValueError("repository configuration is empty")
    if len(payload) > _MAX_CONFIGURATION_BYTES:
        raise ValueError(
            f"repository configuration exceeds {_MAX_CONFIGURATION_BYTES // 1024} KiB"
        )
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("repository configuration is not valid UTF-8") from exc
    if not text.strip():
        raise ValueError("repository configuration is empty")
    if "\x00" in text or any(
        _is_disallowed_control(character, allow_newlines=True) for character in text
    ):
        raise ValueError(
            "repository configuration contains unsupported control characters"
        )
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    _validate_libdnf5_line_structure(text)

    parser = configparser.RawConfigParser(
        interpolation=None,
        strict=True,
        empty_lines_in_values=False,
        delimiters=("=",),
        comment_prefixes=("#", ";"),
    )
    # libdnf5's ConfigRepo matches option names case-sensitively in lowercase;
    # preserving exact case prevents e.g. ``GPGCHECK=1`` from satisfying this
    # validator while libdnf5 silently ignores the unknown uppercase option.
    parser.optionxform = str  # type: ignore[assignment]
    try:
        parser.read_string(text)
    except (configparser.Error, ValueError) as exc:
        raise ValueError(f"repository configuration is not valid INI: {exc}") from exc

    if parser.defaults():
        raise ValueError("repository configuration must not define a DEFAULT section")
    sections = parser.sections()
    if not sections:
        raise ValueError("repository configuration contains no repository sections")
    if len(sections) > _MAX_REPOSITORY_SECTIONS:
        raise ValueError(
            f"repository configuration contains more than {_MAX_REPOSITORY_SECTIONS} sections"
        )
    normalized_section_ids = [section.casefold() for section in sections]
    if len(set(normalized_section_ids)) != len(normalized_section_ids):
        raise ValueError("repository configuration contains duplicate repository IDs")

    for section in sections:
        if section.casefold() == "main":
            raise ValueError(
                "repository configuration must not define a [main] section"
            )
        if section.casefold() == "default":
            raise ValueError(
                "repository configuration must not define a DEFAULT section"
            )
        if not _REPOSITORY_ID_PATTERN.fullmatch(section):
            raise ValueError(
                f"repository ID {section!r} contains unsupported characters"
            )
        options = dict(parser.items(section, raw=True))
        unsupported = sorted(set(options).difference(_ALLOWED_REPOSITORY_OPTIONS))
        if unsupported:
            raise ValueError(
                f"repository {section!r} contains unsupported option(s): {', '.join(unsupported)}"
            )
        for option_name, option_value in options.items():
            if "\n" in option_value or "\r" in option_value:
                raise ValueError(
                    f"repository option {option_name!r} in {section!r} must be a single line"
                )

        baseurl_value = options.get("baseurl", "").strip()
        metalink_value = options.get("metalink", "").strip()
        mirrorlist_value = options.get("mirrorlist", "").strip()
        if not any((baseurl_value, metalink_value, mirrorlist_value)):
            raise ValueError(
                f"repository {section!r} must define baseurl, metalink, or mirrorlist"
            )
        if baseurl_value:
            _validate_url_list(baseurl_value, f"{section}.baseurl")
        if metalink_value:
            _validate_https_url(metalink_value, f"{section}.metalink")
        if mirrorlist_value:
            _validate_https_url(mirrorlist_value, f"{section}.mirrorlist")

        for option_name in _BOOLEAN_OPTIONS.intersection(options):
            _parse_boolean(options[option_name], f"{section}.{option_name}")
        for option_name in _INTEGER_OPTIONS.intersection(options):
            _validate_integer(options[option_name], f"{section}.{option_name}")
        for option_name in _PACKAGE_FILTER_OPTIONS.intersection(options):
            _validate_package_filter(options[option_name], f"{section}.{option_name}")

        if "name" in options:
            _validate_name(options["name"], section)
        if (
            "type" in options
            and options["type"].strip().casefold() not in _ALLOWED_REPOSITORY_TYPES
        ):
            raise ValueError(f"{section}.type must be an rpm-md alias")
        if "metadata_expire" in options and not _METADATA_EXPIRE_PATTERN.fullmatch(
            options["metadata_expire"].strip()
        ):
            raise ValueError(f"{section}.metadata_expire has an unsupported value")
        if "gpgkey" in options:
            _validate_url_list(options["gpgkey"].strip(), f"{section}.gpgkey")

        signature_options = tuple(
            name for name in ("gpgcheck", "pkg_gpgcheck") if name in options
        )
        if not signature_options:
            raise ValueError(
                f"repository {section!r} must explicitly enable package signature verification"
            )
        for option_name in signature_options:
            if not _parse_boolean(options[option_name], f"{section}.{option_name}"):
                raise ValueError(
                    f"repository {section!r} must keep {option_name} enabled"
                )

    if not text.endswith("\n"):
        text += "\n"
    return text.encode("utf-8"), tuple(sections)


def _validated_repository_configuration(payload: bytes) -> bytes:
    """Compatibility seam used by tests and the add operation."""
    return _parse_repository_configuration(payload)[0]


def _read_bounded_regular_file(directory_descriptor: int, filename: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(filename, flags, dir_fd=directory_descriptor)
    try:
        file_status = os.fstat(descriptor)
        if not stat.S_ISREG(file_status.st_mode):
            raise ValueError(
                f"existing repository entry {filename!r} is not a regular file"
            )
        if file_status.st_uid != 0:
            raise ValueError(
                f"existing repository file {filename!r} is not owned by root"
            )
        if file_status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(
                f"existing repository file {filename!r} is writable by a non-root group or user"
            )
        if file_status.st_size > _MAX_EXISTING_REPOSITORY_FILE_BYTES:
            raise ValueError(f"existing repository file {filename!r} exceeds 1 MiB")
        chunks: list[bytes] = []
        remaining = _MAX_EXISTING_REPOSITORY_FILE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        if len(content) > _MAX_EXISTING_REPOSITORY_FILE_BYTES:
            raise ValueError(f"existing repository file {filename!r} exceeds 1 MiB")
        return content
    finally:
        os.close(descriptor)


def _repository_ids_from_existing_file(payload: bytes, filename: str) -> set[str]:
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"existing repository file {filename!r} is not valid UTF-8"
        ) from exc
    if "\x00" in text:
        raise ValueError(f"existing repository file {filename!r} contains NUL bytes")
    # Match libdnf5 IniParser section headers directly so existing host .repo
    # files with indented continuation comments or non-configparser quirks still
    # report every defined repository section ID.
    sections: set[str] = set()
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not raw_line or raw_line[0].isspace() or raw_line[0] in {"#", ";"}:
            continue
        match = _EXISTING_SECTION_PATTERN.match(raw_line)
        if match is None:
            continue
        section = match.group(1).strip().casefold()
        if section and section != "main":
            sections.add(section)
    return sections


def _existing_repository_ids(directory_descriptor: int) -> set[str]:
    repository_ids: set[str] = set()
    for filename in sorted(os.listdir(directory_descriptor)):
        if not filename.casefold().endswith(".repo"):
            continue
        payload = _read_bounded_regular_file(directory_descriptor, filename)
        repository_ids.update(_repository_ids_from_existing_file(payload, filename))
    return repository_ids


def _find_duplicate_repository_ids(
    new_repository_ids: tuple[str, ...], primary_descriptor: int
) -> set[str]:
    existing_ids = _existing_repository_ids(primary_descriptor)
    for directory in _KNOWN_REPOSITORY_DIRECTORIES:
        if directory == _ADD_DIRECTORY:
            continue
        descriptor: int | None = None
        try:
            descriptor = _open_trusted_directory(directory)
        except FileNotFoundError:
            continue
        try:
            existing_ids.update(_existing_repository_ids(descriptor))
        finally:
            if descriptor is not None:
                os.close(descriptor)
    new_ids = {repository_id.casefold() for repository_id in new_repository_ids}
    return new_ids.intersection(existing_ids)


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise OSError("short write while creating repository configuration")
        offset += written


def _read_bounded_stream(stream, max_bytes: int) -> bytes:
    """Read up to ``max_bytes + 1`` bytes, looping cleanly on short reads."""
    limit = max_bytes + 1
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        chunk = stream.read(min(65536, limit - total))
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise ValueError("repository configuration stream must yield bytes")
        data = bytes(chunk)
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)


def delete_repository_file(value: str) -> int:
    if os.geteuid() != 0:
        return _fail("must be run as root", 1)
    rejection = _immutable_host_rejection_reason()
    if rejection is not None:
        return _fail(rejection, 1)

    try:
        directory, filename = _validate_target(value)
    except ValueError as exc:
        return _fail(str(exc))

    descriptor: int | None = None
    try:
        descriptor = _open_trusted_directory(directory)
        target_status = os.stat(filename, dir_fd=descriptor, follow_symlinks=False)
        is_symlink = stat.S_ISLNK(target_status.st_mode)
        if not (stat.S_ISREG(target_status.st_mode) or is_symlink):
            return _fail("target is not a regular file or symbolic link", 1)
        if target_status.st_uid != 0:
            return _fail("target is not owned by root", 1)
        # A symbolic link's own mode is always 0777 on Linux and does not govern
        # access, so the group/other-writable check applies only to regular files.
        if not is_symlink and target_status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return _fail("target is writable by a non-root group or user", 1)

        # unlink with dir_fd removes the directory entry validated above. It
        # does not follow a final symlink and cannot escape the opened parent.
        os.unlink(filename, dir_fd=descriptor)
        fsync_fn = getattr(os, "fsync", None)
        if callable(fsync_fn):
            with contextlib.suppress(OSError):
                fsync_fn(descriptor)
    except FileNotFoundError:
        return _fail("target repository file does not exist", 1)
    except (OSError, PermissionError) as exc:
        return _fail(f"could not delete repository file: {exc}", 1)
    finally:
        if descriptor is not None:
            os.close(descriptor)

    print(f"Deleted repository configuration: {directory}/{filename}")
    return 0


def add_repository_file(filename: str, stream=None) -> int:
    """Atomically create one new validated repository configuration file."""
    if os.geteuid() != 0:
        return _fail("must be run as root", 1)
    rejection = _immutable_host_rejection_reason()
    if rejection is not None:
        return _fail(rejection, 1)
    try:
        destination = _validate_add_filename(filename)
        input_stream = stream if stream is not None else sys.stdin.buffer
        payload, repository_ids = _parse_repository_configuration(
            _read_bounded_stream(input_stream, _MAX_CONFIGURATION_BYTES)
        )
    except (AttributeError, OSError, ValueError) as exc:
        return _fail(f"invalid repository configuration: {exc}")

    directory_descriptor: int | None = None
    temporary_descriptor: int | None = None
    temporary_name = f".{destination}.{secrets.token_hex(16)}.tmp"
    temporary_exists = False
    installed = False
    try:
        directory_descriptor = _open_trusted_directory(_ADD_DIRECTORY)
        _lock_directory(directory_descriptor)
        duplicate_ids = _find_duplicate_repository_ids(
            repository_ids, directory_descriptor
        )
        if duplicate_ids:
            joined_ids = ", ".join(sorted(duplicate_ids))
            return _fail(
                f"repository ID already exists; refusing to shadow it: {joined_ids}", 1
            )

        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        temporary_descriptor = os.open(
            temporary_name, flags, 0o600, dir_fd=directory_descriptor
        )
        temporary_exists = True
        os.fchown(temporary_descriptor, 0, 0)
        _write_all(temporary_descriptor, payload)
        os.fsync(temporary_descriptor)
        # Keep the temporary content private until all bytes are durable; make
        # the installed configuration conventionally readable only immediately
        # before the atomic link into the repository directory.
        os.fchmod(temporary_descriptor, 0o644)
        os.fsync(temporary_descriptor)
        os.close(temporary_descriptor)
        temporary_descriptor = None

        # linkat creates the destination atomically and fails rather than
        # replacing an existing .repo file. The temporary name stays inside
        # the opened trusted directory throughout the operation.
        os.link(
            temporary_name,
            destination,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        installed = True
        with contextlib.suppress(OSError):
            os.unlink(temporary_name, dir_fd=directory_descriptor)
        temporary_exists = False
        os.fsync(directory_descriptor)
    except FileExistsError:
        return _fail(
            "a repository configuration for this address already exists; refusing to overwrite it",
            1,
        )
    except (OSError, PermissionError, ValueError) as exc:
        return _fail(f"could not create repository configuration: {exc}", 1)
    finally:
        if temporary_descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(temporary_descriptor)
        if temporary_exists and directory_descriptor is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary_name, dir_fd=directory_descriptor)
        if directory_descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(directory_descriptor)

    if not installed:
        return _fail("repository configuration was not installed", 1)
    print(f"Installed repository configuration: {_ADD_DIRECTORY}/{destination}")
    return 0


def _handle_termination(signum, _frame) -> None:
    raise SystemExit(128 + signum)


def main(argv: Sequence[str] | None = None) -> int:
    signal.signal(signal.SIGTERM, _handle_termination)
    signal.signal(signal.SIGINT, _handle_termination)
    if isinstance(argv, (str, bytes, bytearray)):
        return _fail("arguments must be provided as a sequence", 2)
    parser = argparse.ArgumentParser(
        prog="dendro-repo-helper",
        description="Narrow privileged helper for adding or deleting one Dendro repository configuration file.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    delete = subcommands.add_parser("delete", help="delete one validated .repo file")
    delete.add_argument("repository_file", metavar="FILE")
    add = subcommands.add_parser(
        "add", help="install one validated .repo file from standard input"
    )
    add.add_argument("destination_filename", metavar="FILENAME")
    arguments = parser.parse_args(argv)

    if arguments.command == "delete":
        return delete_repository_file(arguments.repository_file)
    if arguments.command == "add":
        return add_repository_file(arguments.destination_filename)
    return _fail("unsupported operation")


if __name__ == "__main__":
    raise SystemExit(main())
