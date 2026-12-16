# dendro/core/versionlock.py
"""Read-only parser, matcher, and canonical serializer for DNF5 versionlock.toml.

DNF5 integrates versionlock directly into ``libdnf5`` via
``/etc/dnf/versionlock.toml`` using ``version = "1.0"``, ``[[packages]]``
entries (with shell-glob ``name`` matching and optional ``comment``), and
``[[packages.conditions]]`` tables (combined with logical AND within an entry,
and logical OR across entries).  Upstream ``libdnf5`` supports condition keys
``epoch``, ``evr``, and ``arch`` and comparators ``=``, ``==``, ``<``, ``<=``,
``>``, ``>=``, ``!=``, and ``<>``.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Final

from dendro.core.package_types import (
    PackageInfo,
    _normalise_rpm_epoch,
    compare_rpm_evr,
)

DEFAULT_VERSIONLOCK_PATH: Final[str] = "/etc/dnf/versionlock.toml"
SUPPORTED_VERSIONLOCK_VERSION: Final[str] = "1.0"
MAX_VERSIONLOCK_BYTES: Final[int] = 1024 * 1024

VALID_CONDITION_KEYS: Final[frozenset[str]] = frozenset({"epoch", "evr", "arch"})
VALID_COMPARATORS: Final[frozenset[str]] = frozenset(
    {"=", "==", "<", "<=", ">", ">=", "!=", "<>"}
)
ARCH_VALID_COMPARATORS: Final[frozenset[str]] = frozenset({"=", "==", "!=", "<>"})
EXCLUDE_COMPARATORS: Final[frozenset[str]] = frozenset({"!=", "<>"})

PACKAGE_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,254}$"
)
PACKAGE_SPEC_DELETE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?!-)[A-Za-z0-9*?\[\]._+:~-]{1,255}$"
)
EVR_VALUE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,254}$"
)
ARCH_VALUE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_]{1,64}$")
MAX_COMMENT_LENGTH: Final[int] = 512

__all__ = (
    "ARCH_VALID_COMPARATORS",
    "ARCH_VALUE_PATTERN",
    "DEFAULT_VERSIONLOCK_PATH",
    "EVR_VALUE_PATTERN",
    "EXCLUDE_COMPARATORS",
    "MAX_COMMENT_LENGTH",
    "MAX_VERSIONLOCK_BYTES",
    "PACKAGE_NAME_PATTERN",
    "PACKAGE_SPEC_DELETE_PATTERN",
    "SUPPORTED_VERSIONLOCK_VERSION",
    "VALID_COMPARATORS",
    "VALID_CONDITION_KEYS",
    "VersionlockCondition",
    "VersionlockRule",
    "VersionlockSnapshot",
    "format_package_evr",
    "load_versionlock_snapshot",
    "package_evr_string",
    "parse_versionlock_toml",
    "serialize_versionlock_toml",
    "split_evr_string",
    "summarize_package_versionlocks",
    "validate_delete_mutation_inputs",
    "validate_lock_mutation_inputs",
)


def _has_disallowed_control(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 32 or (0x7F <= code <= 0x9F):
            return True
    return False


def split_evr_string(evr: str) -> tuple[str, str, str]:
    """Split ``[epoch:]version[-release]`` into ``(epoch, version, release)``."""
    raw = evr.strip()
    if ":" in raw:
        epoch_raw, remainder = raw.split(":", 1)
        epoch = _normalise_rpm_epoch(epoch_raw)
    else:
        epoch = "0"
        remainder = raw
    if "-" in remainder:
        version, release = remainder.rsplit("-", 1)
    else:
        version, release = remainder, ""
    return epoch, version, release


def format_package_evr(epoch: str, version: str, release: str = "") -> str:
    """Format canonical ``epoch:version[-release]`` string matching DNF5 versionlock."""
    ep = _normalise_rpm_epoch(epoch)
    ver = version.strip()
    rel = release.strip()
    if not ver:
        return ""
    if rel and "-" not in ver:
        return f"{ep}:{ver}-{rel}"
    return f"{ep}:{ver}"


def package_evr_string(pkg: PackageInfo) -> str:
    """Return canonical ``epoch:version-release`` string matching DNF5 versionlock."""
    return format_package_evr(pkg.epoch, pkg.version, pkg.release)


def _compare_values(cmp_sign: int, comparator: str) -> bool:
    if comparator in {"=", "=="}:
        return cmp_sign == 0
    if comparator in {"!=", "<>"}:
        return cmp_sign != 0
    if comparator == "<":
        return cmp_sign < 0
    if comparator == "<=":
        return cmp_sign <= 0
    if comparator == ">":
        return cmp_sign > 0
    if comparator == ">=":
        return cmp_sign >= 0
    return False


@dataclass(frozen=True, slots=True)
class VersionlockCondition:
    """One condition table inside ``[[packages.conditions]]``."""

    key: str
    comparator: str
    value: str
    is_valid: bool = True
    errors: tuple[str, ...] = ()

    @classmethod
    def from_raw(cls, raw: Any) -> VersionlockCondition:
        if not isinstance(raw, dict):
            return cls(
                key="",
                comparator="",
                value="",
                is_valid=False,
                errors=("condition entry is not a table",),
            )
        raw_key = raw.get("key")
        raw_comparator = raw.get("comparator")
        raw_value = raw.get("value")
        type_errors: list[str] = []
        if raw_key is not None and not isinstance(raw_key, str):
            type_errors.append("condition key must be a string")
        if raw_comparator is not None and not isinstance(raw_comparator, str):
            type_errors.append("condition comparison operator must be a string")
        if raw_value is not None and not isinstance(raw_value, str):
            type_errors.append("condition value must be a string")
        if type_errors:
            return cls(
                key=raw_key.strip() if isinstance(raw_key, str) else "",
                comparator=(
                    raw_comparator.strip() if isinstance(raw_comparator, str) else ""
                ),
                value=raw_value.strip() if isinstance(raw_value, str) else "",
                is_valid=False,
                errors=tuple(type_errors),
            )
        key = (raw_key or "").strip()
        comparator = (raw_comparator or "").strip()
        value = (raw_value or "").strip()
        return cls.validated(key, comparator, value)

    @classmethod
    def validated(cls, key: str, comparator: str, value: str) -> VersionlockCondition:
        errors: list[str] = []
        if not key:
            errors.append("missing condition key")
        elif key not in VALID_CONDITION_KEYS:
            errors.append(f'invalid condition key "{key}"')

        if not comparator:
            errors.append("missing condition comparison operator")
        elif comparator not in VALID_COMPARATORS:
            errors.append(f'invalid condition comparison operator "{comparator}"')

        if not value:
            errors.append("missing condition value")

        if not errors:
            if key == "epoch":
                if not (value.isascii() and value.isdigit()):
                    errors.append(
                        "epoch condition value needs to be an unsigned integer"
                    )
            elif key == "arch" and comparator not in ARCH_VALID_COMPARATORS:
                errors.append(
                    '"arch" condition only supports "=" and "!=" comparison operators'
                )

        return cls(
            key=key,
            comparator=comparator,
            value=value,
            is_valid=not errors,
            errors=tuple(errors),
        )

    @property
    def is_exclude(self) -> bool:
        return self.comparator in EXCLUDE_COMPARATORS

    def format_human(self) -> str:
        base = f"{self.key} {self.comparator} {self.value}".strip()
        if not self.is_valid and self.errors:
            return f"{base} ({'; '.join(self.errors)})"
        return base

    def matches_package(self, pkg: PackageInfo) -> bool:
        if not self.is_valid:
            return False

        if self.key == "epoch":
            try:
                pkg_epoch_int = int(_normalise_rpm_epoch(pkg.epoch))
                rule_epoch = int(self.value)
            except ValueError:
                return False
            diff = (
                -1
                if pkg_epoch_int < rule_epoch
                else (1 if pkg_epoch_int > rule_epoch else 0)
            )
            return _compare_values(diff, self.comparator)

        if self.key == "arch":
            pkg_arch = pkg.arch.strip()
            if not pkg_arch:
                return False
            if "*" in self.value or "?" in self.value or "[" in self.value:
                matched = fnmatchcase(pkg_arch, self.value)
            else:
                matched = pkg_arch == self.value
            return not matched if self.is_exclude else matched

        if self.key == "evr":
            if not pkg.version.strip():
                return False
            pkg_epoch_str = _normalise_rpm_epoch(pkg.epoch)
            pkg_ver = pkg.version.strip()
            pkg_rel = pkg.release.strip()
            if self.comparator in {"=", "==", "!=", "<>"} and (
                "*" in self.value or "?" in self.value or "[" in self.value
            ):
                full_evr = (
                    f"{pkg_epoch_str}:{pkg_ver}-{pkg_rel}"
                    if pkg_rel
                    else f"{pkg_epoch_str}:{pkg_ver}"
                )
                short_evr = f"{pkg_ver}-{pkg_rel}" if pkg_rel else pkg_ver
                rule_has_epoch = ":" in self.value
                matched = (
                    fnmatchcase(full_evr, self.value)
                    if rule_has_epoch
                    else (
                        fnmatchcase(short_evr, self.value)
                        or fnmatchcase(full_evr, self.value)
                    )
                )
                return not matched if self.is_exclude else matched

            rule_ep, rule_ver, rule_rel = split_evr_string(self.value)
            if not rule_rel and pkg_rel:
                cmp_sign = compare_rpm_evr(
                    (pkg_epoch_str, pkg_ver, ""), (rule_ep, rule_ver, "")
                )
            else:
                cmp_sign = compare_rpm_evr(
                    (pkg_epoch_str, pkg_ver, pkg_rel),
                    (rule_ep, rule_ver, rule_rel),
                )
            return _compare_values(cmp_sign, self.comparator)

        return False


@dataclass(frozen=True, slots=True)
class VersionlockRule:
    """One ``[[packages]]`` entry in ``/etc/dnf/versionlock.toml``."""

    index: int
    name: str
    comment: str = ""
    conditions: tuple[VersionlockCondition, ...] = ()
    is_valid: bool = True
    errors: tuple[str, ...] = ()

    @classmethod
    def from_raw(cls, index: int, raw: Any) -> VersionlockRule:
        if not isinstance(raw, dict):
            return cls(
                index=index,
                name="",
                comment="",
                conditions=(),
                is_valid=False,
                errors=("package rule entry is not a table",),
            )
        name_raw = raw.get("name")
        comment_raw = raw.get("comment")
        raw_conditions = raw.get("conditions", [])
        errors: list[str] = []
        if name_raw is None:
            name = ""
            errors.append("missing package name")
        elif not isinstance(name_raw, str):
            name = ""
            errors.append("package name must be a string")
        else:
            name = name_raw.strip()
            if not name:
                errors.append("missing package name")
        if comment_raw is None:
            comment = ""
        elif not isinstance(comment_raw, str):
            comment = ""
            errors.append("package comment must be a string")
        else:
            comment = comment_raw.strip()
        if not isinstance(raw_conditions, list):
            errors.append("conditions field must be an array of tables")
            conditions: tuple[VersionlockCondition, ...] = ()
        else:
            conditions = tuple(
                VersionlockCondition.from_raw(item) for item in raw_conditions
            )
            if not conditions:
                errors.append("missing package conditions")
        if any(not cond.is_valid for cond in conditions):
            errors.append("contains invalid condition")
        return cls(
            index=index,
            name=name,
            comment=comment,
            conditions=conditions,
            is_valid=not errors,
            errors=tuple(errors),
        )

    def matches_package_name(self, package_name: str) -> bool:
        if not self.name or not package_name:
            return False
        return fnmatchcase(package_name, self.name)

    def matches_package(self, pkg: PackageInfo) -> bool:
        """Return True when ``pkg`` satisfies this rule's name glob and all conditions."""
        if not self.is_valid or not self.matches_package_name(pkg.name):
            return False
        if not self.conditions:
            return False
        return all(cond.matches_package(pkg) for cond in self.conditions)

    def applies_to_package(self, pkg: PackageInfo) -> bool:
        """Return True when this valid rule governs ``pkg`` (lock or exclude)."""
        if not self.is_valid or not self.matches_package_name(pkg.name):
            return False
        arch_conditions = [c for c in self.conditions if c.key == "arch"]
        if arch_conditions and pkg.arch.strip():
            return all(cond.matches_package(pkg) for cond in arch_conditions)
        return True

    @property
    def rule_kind(self) -> str:
        """Return ``'invalid'``, ``'exclude'``, ``'lock'``, or ``'range'``."""
        if not self.is_valid or not self.conditions:
            return "invalid"
        non_arch = [cond for cond in self.conditions if cond.key != "arch"]
        if non_arch and all(cond.is_exclude for cond in non_arch):
            return "exclude"
        if all(cond.is_exclude for cond in self.conditions):
            return "exclude"
        if any(cond.comparator in {"=", "=="} for cond in self.conditions):
            return "lock"
        return "range"

    def summary_text(self) -> str:
        if not self.conditions:
            return "(no conditions)"
        return " AND ".join(cond.format_human() for cond in self.conditions)


@dataclass(frozen=True, slots=True)
class VersionlockSnapshot:
    """Parsed state of ``/etc/dnf/versionlock.toml``."""

    path: str = DEFAULT_VERSIONLOCK_PATH
    exists: bool = False
    schema_version: str = SUPPORTED_VERSIONLOCK_VERSION
    rules: tuple[VersionlockRule, ...] = ()
    parse_error: str = ""
    unreadable: bool = False
    unreadable_reason: str = ""

    @property
    def valid_rules(self) -> tuple[VersionlockRule, ...]:
        return tuple(rule for rule in self.rules if rule.is_valid)

    def rules_for_package(self, pkg: PackageInfo) -> tuple[VersionlockRule, ...]:
        """Return all rules targeting ``pkg.name`` (including invalid warnings)."""
        matched: list[VersionlockRule] = []
        for rule in self.rules:
            if not rule.matches_package_name(pkg.name):
                continue
            arch_conditions = [
                cond for cond in rule.conditions if cond.key == "arch" and cond.is_valid
            ]
            if (
                arch_conditions
                and pkg.arch.strip()
                and not all(cond.matches_package(pkg) for cond in arch_conditions)
            ):
                continue
            matched.append(rule)
        return tuple(matched)

    def matching_rules(self, package_name: str) -> tuple[VersionlockRule, ...]:
        """Return all rules whose package-name glob matches ``package_name``."""
        return tuple(
            rule for rule in self.rules if rule.matches_package_name(package_name)
        )

    def is_package_locked(self, pkg: PackageInfo) -> bool:
        """Return True if at least one valid rule governs ``pkg``."""
        return any(rule.applies_to_package(pkg) for rule in self.rules)


def summarize_package_versionlocks(
    snapshot: VersionlockSnapshot, package_name: str
) -> tuple[bool, str]:
    """Return ``(is_locked, summary)`` for ``package_name`` against ``snapshot``."""
    matching = snapshot.matching_rules(package_name)
    if not matching:
        return False, ""
    valid_present = any(rule.is_valid for rule in matching)
    summary = "; ".join(f"{rule.name}: {rule.summary_text()}" for rule in matching)
    return valid_present, summary


def parse_versionlock_toml(
    content: str,
    *,
    path: str = DEFAULT_VERSIONLOCK_PATH,
) -> VersionlockSnapshot:
    """Parse ``versionlock.toml`` text using Python's standard ``tomllib``."""
    if not isinstance(content, str):
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error="Versionlock content must be text.",
        )
    stripped = content.strip()
    if not stripped:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
        )
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error=f"Invalid TOML syntax: {exc}",
        )
    if not isinstance(data, dict):
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error="Versionlock file root must be a TOML table.",
        )

    raw_version = data.get("version")
    if raw_version is None:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error='Missing required top-level `version = "1.0"` key.',
        )
    if not isinstance(raw_version, str) or raw_version != SUPPORTED_VERSIONLOCK_VERSION:
        schema_version = raw_version if isinstance(raw_version, str) else ""
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version=schema_version,
            rules=(),
            parse_error=(
                f"Unsupported versionlock schema version {raw_version!r} "
                f'(expected "{SUPPORTED_VERSIONLOCK_VERSION}").'
            ),
        )
    schema_version = raw_version

    raw_packages = data.get("packages", [])
    if not isinstance(raw_packages, list):
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version=schema_version,
            rules=(),
            parse_error="`packages` must be a TOML array of tables (`[[packages]]`).",
        )

    rules = tuple(
        VersionlockRule.from_raw(idx, entry) for idx, entry in enumerate(raw_packages)
    )
    return VersionlockSnapshot(
        path=path,
        exists=True,
        schema_version=schema_version,
        rules=rules,
    )


def load_versionlock_snapshot(
    path: str = DEFAULT_VERSIONLOCK_PATH,
) -> VersionlockSnapshot:
    """Read and parse ``/etc/dnf/versionlock.toml`` safely without elevated privileges."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return VersionlockSnapshot(
            path=path if isinstance(path, str) else "",
            exists=False,
            schema_version="",
            rules=(),
            parse_error="Invalid versionlock path.",
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return VersionlockSnapshot(
            path=path,
            exists=False,
            schema_version=SUPPORTED_VERSIONLOCK_VERSION,
            rules=(),
        )
    except PermissionError as exc:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            unreadable=True,
            unreadable_reason=exc.strerror or "Permission denied",
        )
    except OSError as exc:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error=exc.strerror or str(exc),
        )

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return VersionlockSnapshot(
                path=path,
                exists=True,
                schema_version="",
                rules=(),
                parse_error="Versionlock path is not a regular file.",
            )
        if st.st_size > MAX_VERSIONLOCK_BYTES:
            return VersionlockSnapshot(
                path=path,
                exists=True,
                schema_version="",
                rules=(),
                parse_error=(
                    f"Versionlock file exceeds maximum supported size "
                    f"({MAX_VERSIONLOCK_BYTES} bytes)."
                ),
            )
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_VERSIONLOCK_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    except PermissionError as exc:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            unreadable=True,
            unreadable_reason=exc.strerror or "Permission denied",
        )
    except OSError as exc:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error=exc.strerror or str(exc),
        )
    finally:
        os.close(fd)

    if len(raw) > MAX_VERSIONLOCK_BYTES:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error=(
                f"Versionlock file exceeds maximum supported size "
                f"({MAX_VERSIONLOCK_BYTES} bytes)."
            ),
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return VersionlockSnapshot(
            path=path,
            exists=True,
            schema_version="",
            rules=(),
            parse_error=f"Versionlock file is not valid UTF-8: {exc}",
        )
    return parse_versionlock_toml(text, path=path)


def _toml_basic_string(value: str) -> str:
    if _has_disallowed_control(value):
        raise ValueError("TOML string contains disallowed control characters")
    return json.dumps(value, ensure_ascii=False)


def serialize_versionlock_toml(rules: Sequence[VersionlockRule]) -> str:
    """Serialize ``rules`` into canonical DNF5 ``versionlock.toml`` text."""
    lines: list[str] = [f'version = "{SUPPORTED_VERSIONLOCK_VERSION}"', ""]
    for rule in rules:
        if not isinstance(rule.name, str) or not rule.name:
            raise ValueError("Cannot serialize versionlock rule with empty name")
        lines.append("[[packages]]")
        lines.append(f"name = {_toml_basic_string(rule.name)}")
        if rule.comment:
            lines.append(f"comment = {_toml_basic_string(rule.comment)}")
        for cond in rule.conditions:
            lines.append("[[packages.conditions]]")
            lines.append(f"key = {_toml_basic_string(cond.key)}")
            lines.append(f"comparator = {_toml_basic_string(cond.comparator)}")
            lines.append(f"value = {_toml_basic_string(cond.value)}")
        lines.append("")
    rendered = "\n".join(lines).rstrip() + "\n"
    tomllib.loads(rendered)
    return rendered


def validate_lock_mutation_inputs(
    package_name: str,
    evr: str,
    *,
    arch: str = "",
    comment: str = "",
) -> tuple[str, str, str, str]:
    """Client-side validation for ``add`` / ``exclude`` helper invocations."""
    if not all(isinstance(field, str) for field in (package_name, evr, arch, comment)):
        raise ValueError("Versionlock inputs must be text")
    if (
        _has_disallowed_control(package_name)
        or _has_disallowed_control(evr)
        or _has_disallowed_control(arch)
        or _has_disallowed_control(comment)
    ):
        raise ValueError("Versionlock inputs must not contain control characters")
    clean_name = package_name.strip()
    if not PACKAGE_NAME_PATTERN.fullmatch(clean_name):
        raise ValueError(f"Invalid RPM package name: {package_name!r}")
    clean_evr = evr.strip()
    if not EVR_VALUE_PATTERN.fullmatch(clean_evr):
        raise ValueError(f"Invalid RPM EVR value: {evr!r}")
    clean_arch = arch.strip()
    if clean_arch and not ARCH_VALUE_PATTERN.fullmatch(clean_arch):
        raise ValueError(f"Invalid RPM architecture: {arch!r}")
    clean_comment = comment.strip()
    if len(clean_comment) > MAX_COMMENT_LENGTH:
        raise ValueError("Versionlock comment must be single-line text <= 512 chars")
    return clean_name, clean_evr, clean_arch, clean_comment


def validate_delete_mutation_inputs(
    package_name: str,
    *,
    evr: str = "",
    index: int | None = None,
) -> tuple[str, str, int | None]:
    """Client-side validation for ``delete`` helper invocations."""
    if not isinstance(package_name, str) or not isinstance(evr, str):
        raise ValueError("Versionlock inputs must be text")
    if _has_disallowed_control(package_name) or _has_disallowed_control(evr):
        raise ValueError("Versionlock inputs must not contain control characters")
    clean_name = package_name.strip()
    if not PACKAGE_SPEC_DELETE_PATTERN.fullmatch(clean_name):
        raise ValueError(f"Invalid package name/pattern: {package_name!r}")
    clean_evr = evr.strip()
    if clean_evr and not EVR_VALUE_PATTERN.fullmatch(clean_evr):
        raise ValueError(f"Invalid RPM EVR value: {evr!r}")
    if index is not None and (
        isinstance(index, bool) or not isinstance(index, int) or index < 0
    ):
        raise ValueError("Rule index must be a non-negative integer")
    return clean_name, clean_evr, index
