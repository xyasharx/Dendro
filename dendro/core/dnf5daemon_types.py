# dendro/core/dnf5daemon_types.py
"""Typed constants, exceptions, DTOs, and validation helpers for DNF5 D-Bus."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag, StrEnum
from functools import cmp_to_key
from types import MappingProxyType
from typing import Any, Final

from dendro.core.host_environment import sanitize_display_text
from dendro.core.i18n import format_byte_size, format_number, tr
from dendro.core.package_types import (
    AvailableUpdateInfo,
    HistoryPackageChange,
    _normalise_rpm_epoch,
    compare_rpm_evr,
    split_rpm_nevra,
)

SERVICE_NAME = "org.rpm.dnf.v0"
ROOT_PATH = "/org/rpm/dnf/v0"
SESSION_MANAGER_INTERFACE = "org.rpm.dnf.v0.SessionManager"
BASE_INTERFACE = "org.rpm.dnf.v0.Base"
GOAL_INTERFACE = "org.rpm.dnf.v0.Goal"
RPM_INTERFACE = "org.rpm.dnf.v0.rpm.Rpm"
REPOSITORY_INTERFACE = "org.rpm.dnf.v0.rpm.Repo"
GROUP_INTERFACE = "org.rpm.dnf.v0.comps.Group"
ADVISORY_INTERFACE = "org.rpm.dnf.v0.Advisory"
OFFLINE_INTERFACE = "org.rpm.dnf.v0.Offline"
HISTORY_INTERFACE = "org.rpm.dnf.v0.History"

TRANSACTION_ERROR = "org.rpm.dnf.v0.rpm.Rpm.TransactionError"

WRITE_TO_FD_FINISHED_SIGNAL = "write_to_fd_finished"

# The daemon asks its client whether an OpenPGP repository key may be imported
# before repository metadata is trusted.  ``Session::wait_for_key_confirmation``
# blocks the calling D-Bus method for up to five minutes waiting for that
# answer and then fails the whole repository load, so a client that ignores the
# signal leaves the user watching a spinner until the daemon gives up.
KEY_IMPORT_REQUEST_SIGNAL = "repo_key_import_request"
KEY_IMPORTED_SIGNAL = "repo_key_imported"
AUTOMATIC_KEY_IMPORT_PREFERENCE = "security/import_repository_keys_automatically"

# D-Bus defaults to a short (~25 second) client-side reply timeout, whereas a
# package transaction can legitimately download or process packages for much
# longer. This finite 32-bit millisecond ceiling represents "no practical
# client-side timeout" while keeping server errors, Polkit cancellation, and
# DNF transaction completion as the authoritative terminal signals.
NO_CLIENT_SIDE_TIMEOUT_MS = 2_147_483_647


class DNFProblemRule(IntEnum):
    """Broken solver rule codes from ``libdnf5::ProblemRules``."""

    RULE_DISTUPGRADE = 1
    RULE_INFARCH = 2
    RULE_UPDATE = 3
    RULE_JOB = 4
    RULE_JOB_UNSUPPORTED = 5
    RULE_JOB_NOTHING_PROVIDES_DEP = 6
    RULE_JOB_UNKNOWN_PACKAGE = 7
    RULE_JOB_PROVIDED_BY_SYSTEM = 8
    RULE_PKG = 9
    RULE_BEST_1 = 10
    RULE_BEST_2 = 11
    RULE_PKG_NOT_INSTALLABLE_1 = 12
    RULE_PKG_NOT_INSTALLABLE_2 = 13
    RULE_PKG_NOT_INSTALLABLE_3 = 14
    RULE_PKG_NOT_INSTALLABLE_4 = 15
    RULE_PKG_NOTHING_PROVIDES_DEP = 16
    RULE_PKG_SAME_NAME = 17
    RULE_PKG_CONFLICTS = 18
    RULE_PKG_OBSOLETES = 19
    RULE_PKG_INSTALLED_OBSOLETES = 20
    RULE_PKG_IMPLICIT_OBSOLETES = 21
    RULE_PKG_REQUIRES = 22
    RULE_PKG_SELF_CONFLICT = 23
    RULE_YUMOBS = 24
    RULE_UNKNOWN = 25
    RULE_PKG_REMOVAL_OF_PROTECTED = 26
    RULE_PKG_REMOVAL_OF_RUNNING_KERNEL = 27
    RULE_MODULE_DISTUPGRADE = 28
    RULE_MODULE_INFARCH = 29
    RULE_MODULE_UPDATE = 30
    RULE_MODULE_JOB = 31
    RULE_MODULE_JOB_UNSUPPORTED = 32
    RULE_MODULE_JOB_NOTHING_PROVIDES_DEP = 33
    RULE_MODULE_JOB_UNKNOWN_PACKAGE = 34
    RULE_MODULE_JOB_PROVIDED_BY_SYSTEM = 35
    RULE_MODULE_PKG = 36
    RULE_MODULE_BEST_1 = 37
    RULE_MODULE_BEST_2 = 38
    RULE_MODULE_PKG_NOT_INSTALLABLE_1 = 39
    RULE_MODULE_PKG_NOT_INSTALLABLE_2 = 40
    RULE_MODULE_PKG_NOT_INSTALLABLE_3 = 41
    RULE_MODULE_PKG_NOT_INSTALLABLE_4 = 42
    RULE_MODULE_PKG_NOTHING_PROVIDES_DEP = 43
    RULE_MODULE_PKG_SAME_NAME = 44
    RULE_MODULE_PKG_CONFLICTS = 45
    RULE_MODULE_PKG_OBSOLETES = 46
    RULE_MODULE_PKG_INSTALLED_OBSOLETES = 47
    RULE_MODULE_PKG_IMPLICIT_OBSOLETES = 48
    RULE_MODULE_PKG_REQUIRES = 49
    RULE_MODULE_PKG_SELF_CONFLICT = 50
    RULE_MODULE_YUMOBS = 51
    RULE_MODULE_UNKNOWN = 52
    RULE_PKG_INSTALLED_CONFLICTS = 53
    RULE_PKG_INSTALLED_REQUIRES = 54
    RULE_PKG_BROKEN_DEPS_OF_PROTECTED = 55


class DNFGoalProblem(IntFlag):
    """Bitmask flags from ``libdnf5::GoalProblem``."""

    NO_PROBLEM = 0
    SOLVER_ERROR = 1 << 0
    NOT_FOUND = 1 << 1
    EXCLUDED = 1 << 2
    ONLY_SRC = 1 << 3
    NOT_FOUND_IN_REPOSITORIES = 1 << 4
    NOT_INSTALLED = 1 << 5
    NOT_INSTALLED_FOR_ARCHITECTURE = 1 << 6
    HINT_ICASE = 1 << 7
    HINT_ALTERNATIVES = 1 << 8
    INSTALLED_LOWEST_VERSION = 1 << 9
    INSTALLED_IN_DIFFERENT_VERSION = 1 << 10
    NOT_AVAILABLE = 1 << 11
    ALREADY_INSTALLED = 1 << 12
    SOLVER_PROBLEM_STRICT_RESOLVEMENT = 1 << 13
    WRITE_DEBUG = 1 << 14
    UNSUPPORTED_ACTION = 1 << 15
    MULTIPLE_STREAMS = 1 << 16
    EXCLUDED_VERSIONLOCK = 1 << 17
    MODULE_SOLVER_ERROR_DEFAULTS = 1 << 18
    MODULE_SOLVER_ERROR_LATEST = 1 << 19
    MODULE_SOLVER_ERROR = 1 << 20
    MODULE_CANNOT_SWITH_STREAMS = 1 << 21
    EXTRA = 1 << 22
    MALFORMED = 1 << 23
    NOT_FOUND_DEBUGINFO = 1 << 24
    NOT_FOUND_DEBUGSOURCE = 1 << 25
    MERGE_ERROR = 1 << 26
    NOT_FOUND_IN_ADVISORIES = 1 << 27
    OVERLIMIT_INSTALLONLY = 1 << 28


class DNFGoalAction(IntEnum):
    """Action identifiers from ``libdnf5::GoalAction``."""

    INSTALL = 0
    INSTALL_OR_REINSTALL = 1
    INSTALL_VIA_PROVIDE = 2
    INSTALL_BY_COMPS = 3
    REINSTALL = 4
    UPGRADE = 5
    UPGRADE_MINIMAL = 6
    UPGRADE_ALL = 7
    UPGRADE_ALL_MINIMAL = 8
    DISTRO_SYNC = 9
    DISTRO_SYNC_ALL = 10
    DOWNGRADE = 11
    REMOVE = 12
    RESOLVE = 13
    REASON_CHANGE = 14
    ENABLE = 15
    DISABLE = 16
    RESET = 17
    REPLAY_PARSE = 18
    REPLAY_INSTALL = 19
    REPLAY_REMOVE = 20
    REPLAY_UPGRADE = 21
    REPLAY_REINSTALL = 22
    REPLAY_REASON_CHANGE = 23
    REPLAY_REASON_OVERRIDE = 24
    REVERT_COMPS_UPGRADE = 25
    INSTALL_DEBUG = 26
    MERGE = 27


_PROTECTED_REMOVAL_RULES: Final[frozenset[int]] = frozenset(
    {
        DNFProblemRule.RULE_PKG_REMOVAL_OF_PROTECTED,
        DNFProblemRule.RULE_PKG_REMOVAL_OF_RUNNING_KERNEL,
        DNFProblemRule.RULE_PKG_BROKEN_DEPS_OF_PROTECTED,
    }
)
_SOLVER_PROBLEM_MASK: Final[int] = int(
    DNFGoalProblem.SOLVER_ERROR
    | DNFGoalProblem.SOLVER_PROBLEM_STRICT_RESOLVEMENT
    | DNFGoalProblem.MODULE_SOLVER_ERROR_DEFAULTS
    | DNFGoalProblem.MODULE_SOLVER_ERROR_LATEST
    | DNFGoalProblem.MODULE_SOLVER_ERROR
)
_NON_SOLVER_STATE_MASK: Final[int] = int(
    DNFGoalProblem.NOT_FOUND
    | DNFGoalProblem.EXCLUDED
    | DNFGoalProblem.ONLY_SRC
    | DNFGoalProblem.NOT_FOUND_IN_REPOSITORIES
    | DNFGoalProblem.NOT_INSTALLED
    | DNFGoalProblem.NOT_INSTALLED_FOR_ARCHITECTURE
    | DNFGoalProblem.HINT_ICASE
    | DNFGoalProblem.HINT_ALTERNATIVES
    | DNFGoalProblem.INSTALLED_LOWEST_VERSION
    | DNFGoalProblem.INSTALLED_IN_DIFFERENT_VERSION
    | DNFGoalProblem.NOT_AVAILABLE
    | DNFGoalProblem.ALREADY_INSTALLED
    | DNFGoalProblem.UNSUPPORTED_ACTION
    | DNFGoalProblem.EXCLUDED_VERSIONLOCK
    | DNFGoalProblem.MALFORMED
    | DNFGoalProblem.NOT_FOUND_DEBUGINFO
    | DNFGoalProblem.NOT_FOUND_DEBUGSOURCE
    | DNFGoalProblem.NOT_FOUND_IN_ADVISORIES
)


@dataclass(frozen=True, slots=True)
class DnfSolverProblemRule:
    """One broken solver rule emitted inside ``solver_problems``."""

    rule: int
    elements: tuple[str, ...] = ()
    message: str = ""

    @property
    def rule_enum(self) -> DNFProblemRule | None:
        """Return matching :class:`DNFProblemRule` or ``None`` for newer daemon codes."""
        try:
            return DNFProblemRule(self.rule)
        except ValueError:
            return None

    @property
    def involves_protected_package(self) -> bool:
        """Whether this rule blocks removal or breakage of a protected system package."""
        return self.rule in _PROTECTED_REMOVAL_RULES


@dataclass(frozen=True, slots=True)
class DnfTransactionProblem:
    """Structured diagnostic from ``org.rpm.dnf.v0.Goal.get_transaction_problems()``."""

    action: int
    problem: int
    spec: str = ""
    additional_data: tuple[str, ...] = ()
    to_repo_ids: tuple[str, ...] = ()
    solver_problems: tuple[tuple[DnfSolverProblemRule, ...], ...] = ()
    message: str = ""

    @property
    def action_enum(self) -> DNFGoalAction | None:
        """Return matching :class:`DNFGoalAction` or ``None`` for unknown codes."""
        try:
            return DNFGoalAction(self.action)
        except ValueError:
            return None

    @property
    def involves_protected_package(self) -> bool:
        """Whether any nested solver rule cites a protected package or running kernel."""
        return any(
            rule.involves_protected_package
            for group in self.solver_problems
            for rule in group
        )

    @property
    def is_solver_conflict(self) -> bool:
        """Whether this problem stems from dependency/module conflict resolution."""
        return bool(self.problem & _SOLVER_PROBLEM_MASK)

    @property
    def is_lookup_missing_or_noop(self) -> bool:
        """Whether this entry is solely a package lookup/exclusion/noop diagnostic."""
        return bool(self.problem & _NON_SOLVER_STATE_MASK) and not (
            self.problem & _SOLVER_PROBLEM_MASK
        )


class Dnf5DaemonError(RuntimeError):
    """Base error with a user-facing title and actionable detail."""

    def __init__(self, title: str, detail: str, *, dbus_name: str = "") -> None:
        super().__init__(detail)
        self.title = title
        self.detail = detail
        self.dbus_name = dbus_name


class Dnf5DaemonUnavailable(Dnf5DaemonError):
    """The Fedora service or the permitted system-bus connection is absent."""


class Dnf5DaemonCallError(Dnf5DaemonError):
    """A structured D-Bus method call failed."""


class Dnf5DaemonUnsupportedError(Dnf5DaemonCallError):
    """The installed daemon does not expose the requested D-Bus interface or method."""


class Dnf5DaemonValidationError(Dnf5DaemonError):
    """The frontend rejected an invalid request before contacting the daemon."""


class Dnf5DaemonPlanError(Dnf5DaemonError):
    """The caller attempted an invalid or stale resolved-plan transition."""


class Dnf5DaemonResolutionError(Dnf5DaemonError):
    """DNF's solver rejected a requested package transaction."""

    def __init__(
        self,
        detail: str,
        problems: Sequence[str],
        *,
        allow_erasing_attempted: bool = False,
        structured_problems: Sequence[DnfTransactionProblem] = (),
    ) -> None:
        super().__init__(tr("Unable to resolve transaction"), detail)
        self.problems = tuple(problems)
        self.allow_erasing_attempted = bool(allow_erasing_attempted)
        self.structured_problems = tuple(structured_problems)

    @property
    def requires_protected_removal(self) -> bool:
        """Whether resolution failed because a protected package or kernel is affected."""
        return any(item.involves_protected_package for item in self.structured_problems)

    @property
    def is_allow_erasing_actionable(self) -> bool:
        """Whether retrying with ``allow_erasing=True`` can reasonably help.

        Returns ``True`` when no structured diagnostics exist (string fallback)
        or when at least one diagnostic represents a solver conflict rather than
        solely missing/excluded/protected-only problems.
        """
        if not self.structured_problems:
            return True
        if any(item.is_solver_conflict for item in self.structured_problems):
            return not all(
                item.involves_protected_package
                for item in self.structured_problems
                if item.is_solver_conflict
            )
        return not all(
            item.is_lookup_missing_or_noop for item in self.structured_problems
        )


@dataclass(frozen=True, slots=True)
class DbusInt64:
    """Explicit signed 64-bit integer (``x``) for D-Bus ``a{sv}`` variants.

    Options declared as ``int64`` in ``dnf5daemon-server`` (such as
    ``History.list``'s ``limit`` and ``since``) strictly require ``INT64``
    (``x``) inside ``a{sv}`` maps, whereas bare Python ``int`` option values
    marshal as signed 32-bit ``INT32`` (``i``) unless wrapped in
    ``DbusInt64``.
    """

    value: int

    def __post_init__(self) -> None:
        if isinstance(self.value, bool) or not isinstance(self.value, int):
            raise TypeError(
                f"DbusInt64 requires an integer value, got {type(self.value).__name__}."
            )
        normalized = int(self.value)
        if normalized < -(2**63) or normalized >= 2**63:
            raise ValueError(
                f"DbusInt64 value {normalized} is out of signed 64-bit range."
            )
        object.__setattr__(self, "value", normalized)


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else str(value) if value is not None else ""


def _size_attribute(value: Any) -> int:
    """Read one D-Bus size field, treating anything unusable as "unknown"."""
    if isinstance(value, (bool, float)) or value is None:
        return 0
    try:
        size = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return max(0, size)


def _signed_size(size_bytes: int) -> str:
    """Format a signed byte count for a disk-change summary."""
    if size_bytes == 0:
        return tr("no change")
    sign = "+" if size_bytes > 0 else "-"
    return f"{sign}{format_byte_size(abs(size_bytes))}"


def _has_control_char(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _normalise_specs(values: Sequence[str], action: str) -> tuple[str, ...]:
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise Dnf5DaemonValidationError(
            tr("Invalid package specification"),
            f"The {action} request must be a sequence of package specifications.",
        )
    result: list[str] = []
    seen: set[str] = set()
    if len(values) > 10_000:
        raise Dnf5DaemonValidationError(
            tr("Too many package changes"),
            tr("The {action} request contains more than 10,000 entries.").format(
                action=action
            ),
        )
    for raw in values:
        if not isinstance(raw, str):
            raise Dnf5DaemonValidationError(
                tr("Invalid package specification"),
                tr("A {action} request is not text.").format(action=action),
            )
        if not raw or raw != raw.strip():
            raise Dnf5DaemonValidationError(
                tr("Invalid package specification"),
                tr(
                    "Package specifications cannot be empty or have leading/trailing whitespace: {value}"
                ).format(value=repr(raw)),
            )
        if len(raw) > 4096:
            raise Dnf5DaemonValidationError(
                tr("Invalid package specification"),
                tr("A package specification exceeds 4096 characters."),
            )
        if _has_control_char(raw):
            raise Dnf5DaemonValidationError(
                tr("Invalid package specification"),
                tr("Package specifications cannot contain control characters."),
            )
        if raw not in seen:
            seen.add(raw)
            result.append(raw)
    return tuple(result)


_RELEASEVER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$"
)
SYSTEM_UPGRADE_MODES: Final[frozenset[str]] = frozenset({"distrosync", "upgrade"})


def _normalise_releasever(value: str) -> str:
    if not isinstance(value, str):
        raise Dnf5DaemonValidationError(
            tr("Invalid target Fedora release"),
            tr("Target release version must be text."),
        )
    if not value:
        return ""
    if value != value.strip():
        raise Dnf5DaemonValidationError(
            tr("Invalid target Fedora release"),
            tr("Target release version cannot have leading or trailing whitespace."),
        )
    if _has_control_char(value):
        raise Dnf5DaemonValidationError(
            tr("Invalid target Fedora release"),
            tr("Target release version cannot contain control characters."),
        )
    if (
        ".." in value
        or "/" in value
        or "\\" in value
        or not _RELEASEVER_PATTERN.fullmatch(value)
    ):
        raise Dnf5DaemonValidationError(
            tr("Invalid target Fedora release"),
            tr(
                "Target release version must be a Fedora release identifier such as 45, 46, or rawhide."
            ),
        )
    return value


def _normalise_repository_id(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 255
    ):
        raise Dnf5DaemonValidationError(
            tr("Invalid repository ID"),
            tr("Repository IDs must be non-empty text no longer than 255 characters."),
        )
    if _has_control_char(value):
        raise Dnf5DaemonValidationError(
            tr("Invalid repository ID"),
            tr("Repository IDs cannot contain control characters."),
        )
    return value


def _looks_like_local_rpm(spec: str) -> bool:
    return os.path.isabs(spec) and spec.casefold().endswith(".rpm")


def _require_sequence(value: Any, label: str) -> Sequence[Any]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise Dnf5DaemonCallError(
            tr("DNF5 daemon returned invalid data"),
            tr("Expected {label} to be an array.").format(label=label),
        )
    return value


def _single_line(value: Any, *, max_length: int = 1024) -> str:
    """Flatten an external D-Bus string into one bounded, printable line."""
    return sanitize_display_text(str(value or ""), max_length=max_length)


_INBOUND_PACKAGE_ACTIONS: Final[frozenset[str]] = frozenset(
    {"install", "reinstall", "upgrade", "downgrade"}
)


def _inbound_package_names(items: Sequence[TransactionItem]) -> set[str]:
    """Names that this transaction installs or re-installs."""
    return {
        item.name.casefold()
        for item in items
        if not item.is_skipped
        and item.action.strip().casefold() in _INBOUND_PACKAGE_ACTIONS
        and item.name
    }


def _is_effective_removal(item: TransactionItem, inbound_names: set[str]) -> bool:
    """Report whether an item really leaves its package name uninstalled."""
    if not item.is_removal:
        return False
    if item.action.casefold() == "remove":
        return True
    return item.name.casefold() not in inbound_names


def _normalise_spec_repo_ids(
    raw: Mapping[str, Sequence[str]] | None,
    specs: tuple[str, ...],
    *,
    action: str = "install",
) -> Mapping[str, tuple[str, ...]]:
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise Dnf5DaemonValidationError(
            tr("Invalid repository selection"),
            tr("Per-package repository constraints must be a mapping."),
        )
    if not raw:
        return MappingProxyType({})
    spec_set = set(specs)
    normalised: dict[str, tuple[str, ...]] = {}
    for spec, repo_values in raw.items():
        clean_spec = _normalise_specs((spec,), action)[0]
        if clean_spec not in spec_set:
            detail = (
                tr(
                    "Repository constraints may only be set for packages queued for installation."
                )
                if action == "install"
                else (
                    f"Repository constraints for {action} may only be set for "
                    "queued packages."
                )
            )
            raise Dnf5DaemonValidationError(
                tr("Invalid repository selection"),
                detail,
            )
        if _looks_like_local_rpm(clean_spec):
            detail = (
                tr("Local RPM file installations cannot be scoped to a repository.")
                if action == "install"
                else f"Local RPM {action} requests cannot be scoped to a repository."
            )
            raise Dnf5DaemonValidationError(
                tr("Invalid repository selection"),
                detail,
            )
        if isinstance(repo_values, (str, bytes, bytearray)) or not isinstance(
            repo_values, Sequence
        ):
            raise Dnf5DaemonValidationError(
                tr("Invalid repository selection"),
                tr("Each package repository constraint must be a sequence of IDs."),
            )
        cleaned_repos = tuple(
            dict.fromkeys(_normalise_repository_id(repo_id) for repo_id in repo_values)
        )
        if cleaned_repos:
            normalised[clean_spec] = cleaned_repos
    return MappingProxyType(normalised)


def _normalise_install_repo_ids(
    raw: Mapping[str, Sequence[str]] | None,
    installs: tuple[str, ...],
) -> Mapping[str, tuple[str, ...]]:
    return _normalise_spec_repo_ids(raw, installs, action="install")


@dataclass(frozen=True, slots=True)
class TransactionRequest:
    """The complete intent presented to DNF for one atomic resolution."""

    installs: tuple[str, ...] = ()
    removals: tuple[str, ...] = ()
    upgrades: tuple[str, ...] = ()
    upgrade_all: bool = False
    reinstalls: tuple[str, ...] = ()
    downgrades: tuple[str, ...] = ()
    distro_syncs: tuple[str, ...] = ()
    system_upgrade_releasever: str = ""
    system_upgrade_mode: str = "distrosync"
    allow_erasing: bool = False
    install_repo_ids: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    upgrade_repo_ids: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    distro_sync_repo_ids: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )

    @property
    def is_system_upgrade(self) -> bool:
        """Whether this request targets a major release upgrade via ``Rpm.system_upgrade``."""
        return bool(self.system_upgrade_releasever)

    def validate(self) -> None:
        """Re-validate invariants for callers bypassing dataclass construction."""
        self.__post_init__()

    def __post_init__(self) -> None:
        installs = _normalise_specs(self.installs, "install")
        removals = _normalise_specs(self.removals, "remove")
        upgrades = _normalise_specs(self.upgrades, "upgrade")
        reinstalls = _normalise_specs(self.reinstalls, "reinstall")
        downgrades = _normalise_specs(self.downgrades, "downgrade")
        distro_syncs = _normalise_specs(self.distro_syncs, "distro-sync")
        releasever = _normalise_releasever(self.system_upgrade_releasever)
        if not isinstance(self.system_upgrade_mode, str):
            raise Dnf5DaemonValidationError(
                tr("Invalid system upgrade mode"),
                tr(
                    "System release upgrades only support 'distrosync' or 'upgrade' mode."
                ),
            )
        upgrade_mode = self.system_upgrade_mode.strip().casefold() or "distrosync"
        if upgrade_mode not in SYSTEM_UPGRADE_MODES:
            raise Dnf5DaemonValidationError(
                tr("Invalid system upgrade mode"),
                tr(
                    "System release upgrades only support 'distrosync' or 'upgrade' mode."
                ),
            )

        if (
            not installs
            and not removals
            and not upgrades
            and not self.upgrade_all
            and not reinstalls
            and not downgrades
            and not distro_syncs
            and not releasever
        ):
            raise Dnf5DaemonValidationError(
                tr("No package changes requested"),
                tr(
                    "Select at least one package action before resolving a transaction."
                ),
            )
        if releasever and (
            installs
            or removals
            or upgrades
            or self.upgrade_all
            or reinstalls
            or downgrades
            or distro_syncs
        ):
            raise Dnf5DaemonValidationError(
                tr("Conflicting system release upgrade request"),
                tr(
                    "A Fedora release upgrade cannot be combined with individual package actions."
                ),
            )
        if self.upgrade_all and upgrades:
            raise Dnf5DaemonValidationError(
                tr("Conflicting upgrade request"),
                tr(
                    "A full system upgrade cannot be combined with a selective upgrade list."
                ),
            )

        action_sets = (
            set(installs),
            set(removals),
            set(upgrades),
            set(reinstalls),
            set(downgrades),
            set(distro_syncs),
        )
        seen_specs: set[str] = set()
        conflict_set: set[str] = set()
        for bucket in action_sets:
            conflict_set.update(seen_specs & bucket)
            seen_specs.update(bucket)
        conflicts = sorted(conflict_set)
        if conflicts:
            raise Dnf5DaemonValidationError(
                tr("Conflicting package actions"),
                tr(
                    "The same package specification appears in incompatible actions: {conflicts}"
                ).format(conflicts=", ".join(conflicts)),
            )

        install_repo_ids = _normalise_spec_repo_ids(
            self.install_repo_ids, installs, action="install"
        )
        upgrade_repo_ids = _normalise_spec_repo_ids(
            self.upgrade_repo_ids, upgrades, action="upgrade"
        )
        distro_sync_repo_ids = _normalise_spec_repo_ids(
            self.distro_sync_repo_ids, distro_syncs, action="distro-sync"
        )

        object.__setattr__(self, "installs", installs)
        object.__setattr__(self, "removals", removals)
        object.__setattr__(self, "upgrades", upgrades)
        object.__setattr__(self, "upgrade_all", bool(self.upgrade_all))
        object.__setattr__(self, "reinstalls", reinstalls)
        object.__setattr__(self, "downgrades", downgrades)
        object.__setattr__(self, "distro_syncs", distro_syncs)
        object.__setattr__(self, "system_upgrade_releasever", releasever)
        object.__setattr__(self, "system_upgrade_mode", upgrade_mode)
        object.__setattr__(self, "allow_erasing", bool(self.allow_erasing))
        object.__setattr__(self, "install_repo_ids", install_repo_ids)
        object.__setattr__(self, "upgrade_repo_ids", upgrade_repo_ids)
        object.__setattr__(self, "distro_sync_repo_ids", distro_sync_repo_ids)

    @classmethod
    def from_values(
        cls,
        *,
        installs: Sequence[str] = (),
        removals: Sequence[str] = (),
        upgrades: Sequence[str] = (),
        upgrade_all: bool = False,
        reinstalls: Sequence[str] = (),
        downgrades: Sequence[str] = (),
        distro_syncs: Sequence[str] = (),
        system_upgrade_releasever: str = "",
        system_upgrade_mode: str = "distrosync",
        allow_erasing: bool = False,
        install_repo_ids: Mapping[str, Sequence[str]] | None = None,
        upgrade_repo_ids: Mapping[str, Sequence[str]] | None = None,
        distro_sync_repo_ids: Mapping[str, Sequence[str]] | None = None,
    ) -> TransactionRequest:
        def _coerce_repo_map(
            raw_map: Mapping[str, Sequence[str]] | None,
        ) -> dict[str, tuple[str, ...]]:
            result: dict[str, tuple[str, ...]] = {}
            if raw_map is None:
                return result
            if not isinstance(raw_map, Mapping):
                raise Dnf5DaemonValidationError(
                    tr("Invalid repository selection"),
                    tr("Per-package repository constraints must be a mapping."),
                )
            for spec, repos in raw_map.items():
                if isinstance(repos, (str, bytes, bytearray)) or not isinstance(
                    repos, Sequence
                ):
                    raise Dnf5DaemonValidationError(
                        tr("Invalid repository selection"),
                        tr(
                            "Each package repository constraint must be a sequence of IDs."
                        ),
                    )
                result[spec] = tuple(repos)
            return result

        return cls(
            _normalise_specs(installs, "install"),
            _normalise_specs(removals, "remove"),
            _normalise_specs(upgrades, "upgrade"),
            bool(upgrade_all),
            _normalise_specs(reinstalls, "reinstall"),
            _normalise_specs(downgrades, "downgrade"),
            _normalise_specs(distro_syncs, "distro-sync"),
            system_upgrade_releasever,
            system_upgrade_mode,
            bool(allow_erasing),
            _coerce_repo_map(install_repo_ids),
            _coerce_repo_map(upgrade_repo_ids),
            _coerce_repo_map(distro_sync_repo_ids),
        )


@dataclass(frozen=True, slots=True)
class TransactionItem:
    """One structured item returned by ``Goal.resolve``."""

    object_type: str
    action: str
    reason: str
    attributes: Mapping[str, Any]
    package: Mapping[str, Any]

    @property
    def name(self) -> str:
        candidate = (
            self.package.get("name")
            or self.package.get("groupid")
            or self.package.get("id")
        )
        return str(candidate) if candidate is not None else "unknown item"

    @property
    def nevra(self) -> str:
        """Return the best complete identity available in the documented fields."""
        name = self.name
        version = str(self.package.get("version") or "")
        release = str(self.package.get("release") or "")
        arch = str(self.package.get("arch") or "")
        epoch = _normalise_rpm_epoch(self.package.get("epoch"))
        if not version:
            return name
        evr = f"{epoch}:" if epoch != "0" else ""
        evr += version
        if release:
            evr += f"-{release}"
        return f"{name}-{evr}.{arch}" if arch else f"{name}-{evr}"

    @property
    def install_size_bytes(self) -> int:
        """Return the installed size the daemon reported, or 0 when absent."""
        return _size_attribute(self.package.get("install_size"))

    @property
    def download_size_bytes(self) -> int:
        """Return the download size the daemon reported, or 0 when absent."""
        return _size_attribute(self.package.get("download_size"))

    @property
    def is_removal(self) -> bool:
        return self.action.casefold() in {"remove", "replaced"}

    @property
    def is_skipped(self) -> bool:
        return (
            self.object_type.strip().casefold() == "skipped"
            or self.action.strip().casefold() == "skipped"
        )

    @property
    def is_group_or_environment(self) -> bool:
        return self.object_type.strip().casefold() in {"group", "environment"}

    @property
    def action_label(self) -> str:
        labels = {
            "install": tr("Install"),
            "upgrade": tr("Upgrade"),
            "downgrade": tr("Downgrade"),
            "remove": tr("Remove"),
            "reinstall": tr("Reinstall"),
            "replaced": tr("Replace"),
            "reason_change": tr("Change reason"),
            "reason change": tr("Change reason"),
            "skipped": tr("Skipped"),
        }
        return labels.get(self.action.casefold(), self.action.replace("_", " ").title())


@dataclass(frozen=True, slots=True)
class TransactionPlanBreakdown:
    """Typed action counts across one resolved ``TransactionPlan``."""

    upgrades: int = 0
    downgrades: int = 0
    installs: int = 0
    reinstalls: int = 0
    removals: int = 0
    obsoletes: int = 0
    replaced_paired: int = 0
    groups: int = 0
    skipped: int = 0

    @property
    def effective_removals(self) -> int:
        return self.removals + self.obsoletes

    @property
    def effective_additions(self) -> int:
        return self.installs + self.upgrades + self.reinstalls + self.downgrades


def _is_obsolete_item(item: TransactionItem, inbound_names: set[str]) -> bool:
    return item.action.casefold() == "replaced" and _is_effective_removal(
        item, inbound_names
    )


def _system_upgrade_item_sort_key(
    item: TransactionItem, inbound_names: set[str]
) -> tuple[int, str]:
    action = item.action.casefold()
    if item.is_group_or_environment:
        return (6, item.nevra.casefold())
    if action == "remove":
        return (0, item.nevra.casefold())
    if _is_obsolete_item(item, inbound_names):
        return (1, item.nevra.casefold())
    if action == "downgrade":
        return (2, item.nevra.casefold())
    if action == "install":
        return (3, item.nevra.casefold())
    if action == "reinstall":
        return (4, item.nevra.casefold())
    if action == "upgrade":
        return (5, item.nevra.casefold())
    if action == "replaced":
        return (7, item.nevra.casefold())
    return (8, item.nevra.casefold())


@dataclass(slots=True)
class TransactionPlan:
    """An unforgeable-in-process capability for one daemon-backed plan."""

    token: str
    session_path: str
    request: TransactionRequest
    items: tuple[TransactionItem, ...]
    resolver_result: int
    warnings: tuple[str, ...]
    critical_removals: tuple[str, ...]
    _closed: bool = field(default=False, repr=False)

    @property
    def has_critical_system_removal(self) -> bool:
        return bool(self.critical_removals)

    @property
    def has_changes(self) -> bool:
        return any(not item.is_skipped for item in self.items)

    @property
    def install_size_delta_bytes(self) -> int:
        """Net change in installed size, in bytes, across the active items."""
        total = 0
        for item in self.items:
            if item.is_skipped:
                continue
            size = item.install_size_bytes
            if item.is_removal:
                total -= size
            elif item.action.strip().casefold() in _INBOUND_PACKAGE_ACTIONS:
                total += size
        return total

    @property
    def download_size_total_bytes(self) -> int:
        """Bytes the daemon reported it must download for the active items."""
        return sum(
            item.download_size_bytes
            for item in self.items
            if not item.is_skipped
            and item.action.strip().casefold() in _INBOUND_PACKAGE_ACTIONS
        )

    def categorized_names(self) -> tuple[list[str], list[str], list[str]]:
        installs: list[str] = []
        removals: list[str] = []
        upgrades: list[str] = []
        inbound_names = _inbound_package_names(self.items)
        for item in self.items:
            if item.is_skipped:
                continue
            action = item.action.casefold()
            if action in {"install", "reinstall"}:
                installs.append(item.nevra)
            elif action in {"upgrade", "downgrade"}:
                upgrades.append(item.nevra)
            elif _is_effective_removal(item, inbound_names):
                removals.append(item.nevra)
        return installs, removals, upgrades

    def grouped_names(
        self,
    ) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
        """Return ``(installs, removals, upgrades, reinstalls, downgrades)``."""
        installs: list[str] = []
        removals: list[str] = []
        upgrades: list[str] = []
        reinstalls: list[str] = []
        downgrades: list[str] = []
        inbound_names = _inbound_package_names(self.items)
        for item in self.items:
            if item.is_skipped:
                continue
            action = item.action.casefold()
            if action == "install":
                installs.append(item.nevra)
            elif action == "reinstall":
                reinstalls.append(item.nevra)
            elif action == "upgrade":
                upgrades.append(item.nevra)
            elif action == "downgrade":
                downgrades.append(item.nevra)
            elif _is_effective_removal(item, inbound_names):
                removals.append(item.nevra)
        return installs, removals, upgrades, reinstalls, downgrades

    def obsolete_names(self) -> list[str]:
        """Return packages replaced without a same-name inbound replacement."""
        inbound_names = _inbound_package_names(self.items)
        return [
            item.nevra
            for item in self.items
            if not item.is_skipped and _is_obsolete_item(item, inbound_names)
        ]

    def summary_breakdown(self) -> TransactionPlanBreakdown:
        """Compute semantic package and group counts across the plan."""
        inbound_names = _inbound_package_names(self.items)
        upgrades = 0
        downgrades = 0
        installs = 0
        reinstalls = 0
        removals = 0
        obsoletes = 0
        replaced_paired = 0
        groups = 0
        skipped = 0
        for item in self.items:
            if item.is_skipped:
                skipped += 1
                continue
            if item.is_group_or_environment:
                groups += 1
                continue
            action = item.action.casefold()
            if action == "upgrade":
                upgrades += 1
            elif action == "downgrade":
                downgrades += 1
            elif action == "install":
                installs += 1
            elif action == "reinstall":
                reinstalls += 1
            elif action == "remove":
                removals += 1
            elif action == "replaced":
                if _is_effective_removal(item, inbound_names):
                    obsoletes += 1
                else:
                    replaced_paired += 1
        return TransactionPlanBreakdown(
            upgrades=upgrades,
            downgrades=downgrades,
            installs=installs,
            reinstalls=reinstalls,
            removals=removals,
            obsoletes=obsoletes,
            replaced_paired=replaced_paired,
            groups=groups,
            skipped=skipped,
        )

    def _format_preview_item(
        self, item: TransactionItem, inbound_names: set[str]
    ) -> str:
        if _is_obsolete_item(item, inbound_names):
            label = tr("Obsolete")
        elif item.is_group_or_environment:
            obj = (
                tr("Environment")
                if item.object_type.strip().casefold() == "environment"
                else tr("Group")
            )
            label = f"{obj} {item.action_label}"
        else:
            label = item.action_label
        return f"  {label}: {item.nevra} ({item.reason})"

    def preview_text(self) -> str:
        """Stable, locale-safe display text derived from DNF's typed output."""
        inbound_names = _inbound_package_names(self.items)
        lines = [
            tr(
                "DNF5 daemon resolved this transaction. No change has been executed yet."
            ),
        ]
        if self.request.is_system_upgrade:
            lines.append(
                tr("Target Fedora release: {releasever} (mode: {mode})").format(
                    releasever=self.request.system_upgrade_releasever,
                    mode=self.request.system_upgrade_mode,
                )
            )
            lines.append(
                tr(
                    "Major release upgrades stage offline and apply during the next system restart."
                )
            )
        lines.append("")

        if self.warnings:
            lines.append(tr("Resolver notices:"))
            lines.extend(f"  - {warning}" for warning in self.warnings)
            lines.append("")

        active_items = tuple(item for item in self.items if not item.is_skipped)
        skipped_items = tuple(item for item in self.items if item.is_skipped)
        if not active_items:
            lines.append(tr("No package changes are required."))
        else:
            if self.request.is_system_upgrade:
                breakdown = self.summary_breakdown()
                lines.append(tr("Upgrade summary:"))
                lines.append(
                    "  "
                    + tr(
                        "Upgrades: {upgrades}  Downgrades: {downgrades}  Installs: {installs}  Removals: {removals}  Obsoletes: {obsoletes}"
                    ).format(
                        upgrades=format_number(breakdown.upgrades),
                        downgrades=format_number(breakdown.downgrades),
                        installs=format_number(breakdown.installs),
                        removals=format_number(breakdown.removals),
                        obsoletes=format_number(breakdown.obsoletes),
                    )
                )
                if (
                    breakdown.groups
                    or breakdown.reinstalls
                    or breakdown.replaced_paired
                ):
                    lines.append(
                        "  "
                        + tr(
                            "Reinstalls: {reinstalls}  Groups/Environments: {groups}  Replaced old versions: {replaced}"
                        ).format(
                            reinstalls=format_number(breakdown.reinstalls),
                            groups=format_number(breakdown.groups),
                            replaced=format_number(breakdown.replaced_paired),
                        )
                    )
                lines.append("")
                ordered_items = tuple(
                    sorted(
                        active_items,
                        key=lambda item: _system_upgrade_item_sort_key(
                            item, inbound_names
                        ),
                    )
                )
            else:
                ordered_items = active_items

            lines.append(tr("Resolved package changes:"))
            lines.extend(
                self._format_preview_item(item, inbound_names) for item in ordered_items
            )
            lines.append("")
            lines.append(
                "  "
                + tr("Download: {download}  Disk change: {disk}").format(
                    download=format_byte_size(self.download_size_total_bytes),
                    disk=_signed_size(self.install_size_delta_bytes),
                )
            )
        if skipped_items:
            lines.append("")
            lines.append(tr("Skipped items:"))
            lines.extend(
                self._format_preview_item(item, inbound_names) for item in skipped_items
            )
        return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class TransactionExecutionResult:
    """Terminal result reported after ``Goal.do_transaction`` returns."""

    completed_signal_received: bool
    completed_successfully: bool


@dataclass(frozen=True, slots=True)
class DnfRepository:
    """Repository information requested from the daemon, not parsed from host files."""

    identifier: str
    name: str
    enabled: bool
    baseurl: str
    repo_file: str
    urls: tuple[str, ...] = ()
    baseurls: tuple[str, ...] = ()
    metalink: str = ""
    mirrorlist: str = ""


@dataclass(frozen=True, slots=True)
class DnfPackageRecord:
    """A bounded package record returned by the daemon's read-only RPM API."""

    name: str
    version: str
    release: str
    arch: str
    repository: str
    summary: str = ""
    size_bytes: int = 0
    epoch: str = "0"
    is_installed: bool = False
    from_repository: str = ""
    download_size_bytes: int = 0
    build_time: int = 0

    @property
    def name_arch(self) -> str:
        """Return DNF's architecture-qualified selector for this package."""
        return f"{self.name}.{self.arch}" if self.name and self.arch else self.name

    @property
    def evr_tuple(self) -> tuple[str, str, str]:
        """Return normalized ``(epoch, version, release)``."""
        return (_normalise_rpm_epoch(self.epoch), self.version, self.release)

    @property
    def evr(self) -> str:
        """Return formatted ``[epoch:]version-release``."""
        epoch = _normalise_rpm_epoch(self.epoch)
        vr = f"{self.version}-{self.release}" if self.release else self.version
        return f"{epoch}:{vr}" if epoch != "0" and vr else vr

    @property
    def full_nevra(self) -> str:
        """Return exact ``name-[epoch:]version-release.arch`` selector."""
        if not all((self.name, self.version, self.release, self.arch)):
            return self.name_arch
        return f"{self.name}-{self.evr}.{self.arch}"


@dataclass(frozen=True, slots=True)
class PackageRepoVersions:
    """Installed and repository package versions resolved for one package."""

    package_name: str
    arch: str
    installed: tuple[DnfPackageRecord, ...] = ()
    available: tuple[DnfPackageRecord, ...] = ()
    downgrades: tuple[DnfPackageRecord, ...] = ()
    sync_target: DnfPackageRecord | None = None
    sync_needed: bool = False
    sync_direction: str = ""


def _compare_records_desc(a: DnfPackageRecord, b: DnfPackageRecord) -> int:
    cmp_evr = compare_rpm_evr(a.evr_tuple, b.evr_tuple)
    if cmp_evr != 0:
        return -cmp_evr
    if a.repository != b.repository:
        return -1 if a.repository < b.repository else 1
    return 0


def build_package_repo_versions(
    records: Sequence[DnfPackageRecord],
    *,
    package_name: str,
    arch: str = "",
    installed_evr: tuple[str, str, str] | None = None,
) -> PackageRepoVersions:
    """Build sorted downgrade candidates and distro-sync state from daemon records."""
    exact_name = [record for record in records if record.name == package_name]
    normalized_arch = arch.strip()

    installed_records: list[DnfPackageRecord] = []
    available_records: list[DnfPackageRecord] = []
    for record in exact_name:
        if normalized_arch and record.arch != normalized_arch:
            continue
        repo_norm = record.repository.lstrip("@").casefold()
        if record.is_installed or repo_norm == "system":
            installed_records.append(record)
        else:
            available_records.append(record)

    # Rare packaging transitions change an RPM between native arch and noarch.
    if not available_records and normalized_arch and normalized_arch != "noarch":
        available_records = [
            record
            for record in exact_name
            if record.arch == "noarch"
            and not (
                record.is_installed
                or record.repository.lstrip("@").casefold() == "system"
            )
        ]

    installed_sorted = sorted(installed_records, key=cmp_to_key(_compare_records_desc))
    available_sorted = sorted(available_records, key=cmp_to_key(_compare_records_desc))

    deduped_available: list[DnfPackageRecord] = []
    seen_candidates: set[tuple[str, str]] = set()
    for record in available_sorted:
        candidate_key = (record.full_nevra, record.repository)
        if candidate_key not in seen_candidates:
            seen_candidates.add(candidate_key)
            deduped_available.append(record)

    ref_evr: tuple[str, str, str] | None = None
    if installed_evr is not None:
        ref_evr = (
            _normalise_rpm_epoch(installed_evr[0]),
            installed_evr[1],
            installed_evr[2],
        )
    elif installed_sorted:
        ref_evr = installed_sorted[0].evr_tuple

    downgrades = tuple(
        record
        for record in deduped_available
        if ref_evr is not None and compare_rpm_evr(record.evr_tuple, ref_evr) < 0
    )

    sync_target = deduped_available[0] if deduped_available else None
    sync_needed = False
    sync_direction = ""
    if sync_target is not None and ref_evr is not None:
        cmp_sync = compare_rpm_evr(sync_target.evr_tuple, ref_evr)
        if cmp_sync > 0:
            sync_needed = True
            sync_direction = "upgrade"
        elif cmp_sync < 0:
            sync_needed = True
            sync_direction = "downgrade"
        else:
            sync_direction = "match"

    return PackageRepoVersions(
        package_name=package_name,
        arch=normalized_arch,
        installed=tuple(installed_sorted),
        available=tuple(deduped_available),
        downgrades=downgrades,
        sync_target=sync_target,
        sync_needed=sync_needed,
        sync_direction=sync_direction,
    )


COMPS_PACKAGE_TYPE_CONDITIONAL: Final[int] = 1 << 0
COMPS_PACKAGE_TYPE_DEFAULT: Final[int] = 1 << 1
COMPS_PACKAGE_TYPE_MANDATORY: Final[int] = 1 << 2
COMPS_PACKAGE_TYPE_OPTIONAL: Final[int] = 1 << 3

DEFAULT_COMPS_GROUP_ATTRIBUTES: Final[tuple[str, ...]] = (
    "groupid",
    "name",
    "description",
    "translated_name",
    "translated_description",
    "order_int",
    "langonly",
    "uservisible",
    "default",
    "installed",
    "reason",
    "repos",
    "packages",
)

LEGACY_COMPS_GROUP_ATTRIBUTES: Final[tuple[str, ...]] = (
    "groupid",
    "name",
    "description",
    "installed",
    "uservisible",
    "repos",
    "packages",
)

MINIMAL_COMPS_GROUP_ATTRIBUTES: Final[tuple[str, ...]] = (
    "groupid",
    "name",
    "description",
)


@dataclass(frozen=True, slots=True)
class DnfCompsPackage:
    """One package member returned inside ``org.rpm.dnf.v0.comps.Group.list``."""

    name: str
    package_type: int = 0
    condition: str = ""

    @property
    def is_mandatory(self) -> bool:
        """Whether ``libdnf5::comps::PackageType::MANDATORY`` is set."""
        return bool(self.package_type & COMPS_PACKAGE_TYPE_MANDATORY)

    @property
    def is_default(self) -> bool:
        """Whether ``libdnf5::comps::PackageType::DEFAULT`` is set."""
        return bool(self.package_type & COMPS_PACKAGE_TYPE_DEFAULT)

    @property
    def is_optional(self) -> bool:
        """Whether ``libdnf5::comps::PackageType::OPTIONAL`` is set."""
        return bool(self.package_type & COMPS_PACKAGE_TYPE_OPTIONAL)

    @property
    def is_conditional(self) -> bool:
        """Whether ``libdnf5::comps::PackageType::CONDITIONAL`` is set."""
        return bool(self.package_type & COMPS_PACKAGE_TYPE_CONDITIONAL)

    @property
    def type_tier(self) -> str:
        """Normalized membership tier: mandatory, default, optional, or conditional."""
        if self.is_mandatory:
            return "mandatory"
        if self.is_default:
            return "default"
        if self.is_optional:
            return "optional"
        if self.is_conditional:
            return "conditional"
        return "default"


@dataclass(frozen=True, slots=True)
class DnfCompsGroup:
    """One Fedora Comps group returned by ``org.rpm.dnf.v0.comps.Group.list``."""

    groupid: str
    name: str = ""
    installed: bool = False
    uservisible: bool = False
    repos: tuple[str, ...] = ()
    packages: tuple[DnfCompsPackage, ...] = ()
    description: str = ""
    translated_name: str = ""
    translated_description: str = ""
    order_int: int = 0
    langonly: str = ""
    is_default: bool = False
    reason: str = ""

    @property
    def display_name(self) -> str:
        """Prefer daemon-localized name, falling back to canonical name or id."""
        return self.translated_name.strip() or self.name.strip() or self.groupid.strip()

    @property
    def display_description(self) -> str:
        """Prefer daemon-localized description, falling back to canonical text."""
        return self.translated_description.strip() or self.description.strip()

    def packages_by_tier(self, tier: str) -> tuple[DnfCompsPackage, ...]:
        """Return group packages whose normalized ``type_tier`` equals ``tier``."""
        normalized = tier.strip().lower()
        return tuple(pkg for pkg in self.packages if pkg.type_tier == normalized)


@dataclass(frozen=True, slots=True)
class DnfHistoryTransaction:
    """One transaction record returned by ``org.rpm.dnf.v0.History.list``."""

    transaction_id: int
    command_line: str
    start_time: int
    end_time: int
    status: str
    altered_count: int
    actions: tuple[str, ...] = ()
    packages: tuple[HistoryPackageChange, ...] = ()
    user_id: int | None = None
    releasever: str = ""
    comment: str = ""


@dataclass(frozen=True, slots=True)
class RecentPackageChange:
    """One package entry returned by ``org.rpm.dnf.v0.History.recent_changes``."""

    change_type: str  # "installed" | "removed" | "upgraded" | "downgraded"
    name: str
    arch: str = ""
    evr: str = ""
    original_evr: str = ""
    original_arch: str = ""
    summary: str = ""
    repo_id: str = ""
    reason: str = ""
    transaction_time: int = 0
    advisories: tuple[str, ...] = ()

    @property
    def name_arch(self) -> str:
        if self.name and self.arch:
            return f"{self.name}.{self.arch}"
        return self.name


@dataclass(frozen=True, slots=True)
class RecentChangesSummary:
    """Typed changeset returned by ``org.rpm.dnf.v0.History.recent_changes``."""

    installed: tuple[RecentPackageChange, ...] = ()
    removed: tuple[RecentPackageChange, ...] = ()
    upgraded: tuple[RecentPackageChange, ...] = ()
    downgraded: tuple[RecentPackageChange, ...] = ()

    @property
    def all_changes(self) -> tuple[RecentPackageChange, ...]:
        combined = [
            *self.upgraded,
            *self.installed,
            *self.downgraded,
            *self.removed,
        ]
        combined.sort(
            key=lambda item: (-item.transaction_time, item.name.casefold(), item.arch)
        )
        return tuple(combined)

    @property
    def total_count(self) -> int:
        return (
            len(self.installed)
            + len(self.removed)
            + len(self.upgraded)
            + len(self.downgraded)
        )

    @property
    def advisory_package_count(self) -> int:
        return sum(1 for item in self.all_changes if item.advisories)


@dataclass(frozen=True, slots=True)
class ReverseTransactionPreview:
    """Approximate inverse transaction request derived from a recorded diff."""

    request: TransactionRequest
    reversible_count: int
    skipped_items: tuple[str, ...] = ()


def _is_installonly_kernel_name(name: str) -> bool:
    normalized = name.strip().casefold()
    if normalized in _NON_INSTALLONLY_KERNEL_NAMES:
        return False
    return normalized == "kernel" or normalized.startswith("kernel-")


def _collect_reverse_specs(
    packages: Sequence[HistoryPackageChange],
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
]:
    installs: list[str] = []
    removals: list[str] = []
    upgrades: list[str] = []
    downgrades: list[str] = []
    skipped: list[str] = []
    assigned_specs: dict[str, str] = {}

    def _add(bucket_name: str, bucket: list[str], spec: str, pkg_label: str) -> None:
        cleaned = spec.strip()
        if not cleaned:
            return
        existing_bucket = assigned_specs.get(cleaned)
        if existing_bucket is not None:
            if existing_bucket != bucket_name:
                skipped.append(pkg_label)
            return
        assigned_specs[cleaned] = bucket_name
        bucket.append(cleaned)

    for pkg in packages:
        name = pkg.name.strip()
        if not name:
            continue
        label = pkg.name_arch or name
        if name.casefold() == "gpg-pubkey":
            skipped.append(f"{label} ({pkg.action})" if pkg.action else label)
            continue
        action_cf = pkg.action.strip().casefold()
        if action_cf == "install":
            spec = (
                (pkg.nevra or pkg.name_arch or name)
                if _is_installonly_kernel_name(name) and pkg.evr
                else (pkg.name_arch or name)
            )
            _add("remove", removals, spec, f"{label} ({pkg.action})")
        elif action_cf in {"remove", "erase"}:
            spec = pkg.nevra or pkg.name_arch or name
            _add("install", installs, spec, f"{label} ({pkg.action})")
        elif action_cf in {"upgrade", "update"}:
            spec = pkg.original_nevra if pkg.original_evr else (pkg.name_arch or name)
            _add("downgrade", downgrades, spec, f"{label} ({pkg.action})")
        elif action_cf == "downgrade":
            spec = pkg.original_nevra if pkg.original_evr else (pkg.name_arch or name)
            _add("upgrade", upgrades, spec, f"{label} ({pkg.action})")
        else:
            skipped.append(f"{label} ({pkg.action})" if pkg.action else label)

    return (
        tuple(installs),
        tuple(removals),
        tuple(upgrades),
        tuple(downgrades),
        tuple(skipped),
    )


def can_build_reverse_transaction(
    packages: Sequence[HistoryPackageChange],
) -> bool:
    """Return True when ``packages`` has at least one reversible package delta."""
    installs, removals, upgrades, downgrades, _skipped = _collect_reverse_specs(
        packages
    )
    return bool(installs or removals or upgrades or downgrades)


def build_reverse_transaction_preview(
    packages: Sequence[HistoryPackageChange],
) -> ReverseTransactionPreview:
    """Construct an approximate inverse ``TransactionRequest`` from history deltas."""
    installs, removals, upgrades, downgrades, skipped = _collect_reverse_specs(packages)
    total = len(installs) + len(removals) + len(upgrades) + len(downgrades)
    if total == 0:
        raise Dnf5DaemonValidationError(
            tr("No reversible package actions"),
            tr(
                "This transaction does not contain any reversible install, remove, upgrade, or downgrade package changes."
            ),
        )
    request = TransactionRequest.from_values(
        installs=installs,
        removals=removals,
        upgrades=upgrades,
        downgrades=downgrades,
    )
    return ReverseTransactionPreview(
        request=request,
        reversible_count=total,
        skipped_items=skipped,
    )


_ADVISORY_SEVERITY_ORDER: Final[Mapping[str, int]] = MappingProxyType(
    {
        "critical": 0,
        "important": 1,
        "high": 2,
        "moderate": 3,
        "medium": 3,
        "low": 4,
        "bugfix": 6,
        "enhancement": 6,
        "newpackage": 6,
        "none": 7,
    }
)


@dataclass(frozen=True, slots=True)
class SecurityAdvisory:
    """One security advisory as the daemon reports it."""

    advisory_id: str
    title: str
    advisory_type: str
    severity: str
    affected_packages: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    bugzilla_ids: tuple[str, ...] = ()
    description: str = ""

    @property
    def affects_installed_packages(self) -> bool:
        """True when at least one affected package is installed and outdated."""
        return bool(self.affected_packages)

    @property
    def is_security(self) -> bool:
        """True when this advisory represents a security update."""
        return self.advisory_type.strip().casefold() in {"", "security"}

    @property
    def severity_key(self) -> int:
        """Normalised severity for sorting: critical first, unknown last."""
        return _ADVISORY_SEVERITY_ORDER.get(self.severity.strip().casefold(), 5)


def _format_evr_string(epoch: str, version: str, release: str) -> str:
    evr = f"{version}-{release}" if version and release else version or release
    norm_epoch = _normalise_rpm_epoch(epoch)
    return f"{norm_epoch}:{evr}" if evr and norm_epoch != "0" else evr


def _record_full_nevra(record: Any) -> str:
    existing = getattr(record, "full_nevra", "")
    if isinstance(existing, str) and existing:
        return existing
    name = str(getattr(record, "name", "") or "").strip()
    version = str(getattr(record, "version", "") or "").strip()
    release = str(getattr(record, "release", "") or "").strip()
    arch = str(getattr(record, "arch", "") or "").strip()
    if not all((name, version, release, arch)):
        return str(
            getattr(record, "name_arch", "")
            or (f"{name}.{arch}" if name and arch else name)
        )
    epoch = _normalise_rpm_epoch(getattr(record, "epoch", "0"))
    evr = f"{epoch}:{version}" if epoch != "0" else version
    return f"{name}-{evr}-{release}.{arch}"


def build_available_updates_map(
    updates: Sequence[Any],
    advisories: Sequence[SecurityAdvisory] = (),
) -> dict[str, AvailableUpdateInfo]:
    """Cross-reference upgrade candidates with security advisories."""
    security_advisories = [
        adv for adv in advisories if adv.is_security and adv.affected_packages
    ]
    exact_nevra_map: dict[str, list[SecurityAdvisory]] = {}
    name_arch_map: dict[
        tuple[str, str], list[tuple[SecurityAdvisory, tuple[str, str, str]]]
    ] = {}
    name_only_map: dict[str, list[tuple[SecurityAdvisory, tuple[str, str, str]]]] = {}

    for adv in security_advisories:
        for nevra in adv.affected_packages:
            cleaned_nevra = nevra.strip()
            if not cleaned_nevra:
                continue
            exact_nevra_map.setdefault(cleaned_nevra, []).append(adv)
            parsed = split_rpm_nevra(cleaned_nevra)
            if parsed is not None:
                pkg_name, pkg_epoch, pkg_ver, pkg_rel, pkg_arch = parsed
                evr = (pkg_epoch, pkg_ver, pkg_rel)
                name_arch_map.setdefault((pkg_name, pkg_arch), []).append((adv, evr))
                name_only_map.setdefault(pkg_name, []).append((adv, evr))

    updates_map: dict[str, AvailableUpdateInfo] = {}
    for update in updates:
        name = str(getattr(update, "name", "") or "").strip()
        version = str(getattr(update, "version", "") or "").strip()
        release = str(getattr(update, "release", "") or "").strip()
        arch = str(getattr(update, "arch", "") or "").strip()
        epoch = str(getattr(update, "epoch", "0") or "0").strip()
        repository = str(getattr(update, "repository", "") or "") or "Updates"
        name_arch = str(
            getattr(update, "name_arch", "")
            or (f"{name}.{arch}" if name and arch else name)
        )
        full_nevra = _record_full_nevra(update)
        update_evr = getattr(update, "evr_tuple", None) or (
            _normalise_rpm_epoch(epoch),
            version,
            release,
        )

        matched: dict[str, SecurityAdvisory] = {}
        for adv in exact_nevra_map.get(full_nevra, ()):
            matched[adv.advisory_id] = adv

        candidates = (
            name_arch_map.get((name, arch), ()) if arch else name_only_map.get(name, ())
        )
        for adv, adv_evr in candidates:
            if compare_rpm_evr(update_evr, adv_evr) >= 0:
                matched[adv.advisory_id] = adv

        best = (
            min(matched.values(), key=lambda adv: (adv.severity_key, adv.advisory_id))
            if matched
            else None
        )
        updates_map[name_arch] = AvailableUpdateInfo(
            name=name,
            new_version=version,
            new_release=release,
            arch=arch,
            epoch=epoch,
            repository=repository,
            is_security=best is not None,
            advisory_id=best.advisory_id if best is not None else "",
            advisory_severity=best.severity.strip() if best is not None else "",
        )
    return updates_map


def advisory_affected_targets(
    advisories: Sequence[SecurityAdvisory],
) -> dict[str, tuple[SecurityAdvisory, tuple[str, str, str], str]]:
    """Map affected ``name.arch`` keys to ``(best_advisory, evr_tuple, display_ver)``."""
    targets: dict[str, tuple[SecurityAdvisory, tuple[str, str, str], str]] = {}
    for advisory in advisories:
        for nevra in advisory.affected_packages:
            parsed = split_rpm_nevra(nevra.strip())
            if parsed is None:
                continue
            pkg_name, pkg_epoch, pkg_ver, pkg_rel, pkg_arch = parsed
            name_arch = f"{pkg_name}.{pkg_arch}" if pkg_arch else pkg_name
            evr = (pkg_epoch, pkg_ver, pkg_rel)
            display_ver = _format_evr_string(pkg_epoch, pkg_ver, pkg_rel)
            existing = targets.get(name_arch)
            if existing is None:
                targets[name_arch] = (advisory, evr, display_ver)
                continue
            prev_adv, prev_evr, prev_disp = existing
            cmp_evr = compare_rpm_evr(evr, prev_evr)
            best_adv = min(
                (prev_adv, advisory),
                key=lambda item: (item.severity_key, item.advisory_id),
            )
            best_evr = evr if cmp_evr > 0 else prev_evr
            best_disp = display_ver if cmp_evr > 0 else prev_disp
            targets[name_arch] = (best_adv, best_evr, best_disp)
    return targets


@dataclass(frozen=True, slots=True)
class RepositoryKeyPrompt:
    """One OpenPGP key the daemon wants to trust, before any decision is made."""

    session_path: str
    key_id: str
    fingerprint: str
    key_url: str
    user_ids: tuple[str, ...] = ()


VALID_OFFLINE_FINISH_ACTIONS: Final[frozenset[str]] = frozenset({"reboot", "poweroff"})


class OfflineTransactionPhase(StrEnum):
    """Normalized ``org.rpm.dnf.v0.Offline`` transaction lifecycle phases."""

    NONE = "none"
    READY = "ready"
    DOWNLOAD_COMPLETE = "download-complete"
    DOWNLOAD_INCOMPLETE = "download-incomplete"
    TRANSACTION_INCOMPLETE = "transaction-incomplete"
    INVALIDATED = "invalidated"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class OfflineTransactionStatus:
    """Typed snapshot returned by ``org.rpm.dnf.v0.Offline.get_status``."""

    pending: bool
    status: str = ""
    phase: OfflineTransactionPhase = OfflineTransactionPhase.NONE
    cachedir: str = ""
    target_releasever: str = ""
    system_releasever: str = ""
    verb: str = ""
    cmd_line: str = ""
    poweroff_after: bool = False
    module_platform_id: str = ""

    @property
    def has_state(self) -> bool:
        """Whether the daemon holds a scheduled, pre-staged, or incomplete state."""
        return self.pending or self.phase is not OfflineTransactionPhase.NONE

    @property
    def is_scheduled_for_boot(self) -> bool:
        """Whether ``/system-update`` is currently armed for the next boot."""
        return self.pending or self.phase is OfflineTransactionPhase.READY

    @property
    def is_pre_staged(self) -> bool:
        """Whether packages are downloaded and tested but not yet scheduled."""
        return (
            not self.pending and self.phase is OfflineTransactionPhase.DOWNLOAD_COMPLETE
        )

    @property
    def is_incomplete(self) -> bool:
        """Whether a prior download or boot transaction ended incompletely."""
        return self.phase in {
            OfflineTransactionPhase.DOWNLOAD_INCOMPLETE,
            OfflineTransactionPhase.TRANSACTION_INCOMPLETE,
        }

    @property
    def is_invalidated(self) -> bool:
        """Whether a prepared transaction was invalidated by system changes."""
        return self.phase is OfflineTransactionPhase.INVALIDATED

    @property
    def finish_action(self) -> str:
        """Post-update finish action (``'poweroff'`` or ``'reboot'``)."""
        return "poweroff" if self.poweroff_after else "reboot"


VALID_CACHE_CLEAN_TYPES: Final[frozenset[str]] = frozenset(
    {"all", "packages", "metadata", "dbcache", "expire-cache"}
)


def _normalise_cache_clean_type(cache_type: str) -> str:
    if not isinstance(cache_type, str):
        raise Dnf5DaemonValidationError(
            tr("Invalid cache clean mode"),
            tr("Cache clean mode must be a valid DNF5 cache type string."),
        )
    normalized = cache_type.strip().casefold()
    if normalized not in VALID_CACHE_CLEAN_TYPES:
        raise Dnf5DaemonValidationError(
            tr("Invalid cache clean mode"),
            tr(
                "Unsupported cache clean mode: {cache_type!r}. "
                "Expected one of: all, packages, metadata, dbcache, expire-cache."
            ).format(cache_type=cache_type),
        )
    return normalized


def _normalise_transaction_comment(comment: str | None) -> str:
    if comment is None:
        return "Dendro"
    if not isinstance(comment, str):
        raise Dnf5DaemonValidationError(
            tr("Invalid transaction comment"),
            tr("Transaction comment must be text."),
        )
    if "\x00" in comment:
        raise Dnf5DaemonValidationError(
            tr("Invalid transaction comment"),
            tr("Transaction comment cannot contain null bytes."),
        )
    cleaned = _single_line(comment, max_length=500)
    return cleaned or "Dendro"


def _normalise_offline_finish_action(action: str) -> str:
    if not isinstance(action, str):
        raise Dnf5DaemonValidationError(
            tr("Invalid finish action"),
            tr("Offline finish action must be text ('reboot' or 'poweroff')."),
        )
    normalized = action.strip().casefold()
    if normalized not in VALID_OFFLINE_FINISH_ACTIONS:
        raise Dnf5DaemonValidationError(
            tr("Invalid finish action"),
            tr(
                "Unsupported offline finish action: {action!r}. Expected 'reboot' or 'poweroff'."
            ).format(action=action),
        )
    return normalized


_NON_INSTALLONLY_KERNEL_NAMES: Final[frozenset[str]] = frozenset(
    {
        "kernel-headers",
        "kernel-cross-headers",
        "kernel-tools",
        "kernel-tools-libs",
        "kernel-tools-libs-devel",
        "kernel-doc",
        "kernel-srpm-macros",
        "kernel-rpm-macros",
        "kernel-abi-stablelists",
        "kernel-selftests-internal",
    }
)

_KNOWN_INSTALLONLY_KERNEL_NAMES: Final[frozenset[str]] = frozenset(
    {
        "kernel",
        "kernel-core",
        "kernel-modules",
        "kernel-modules-core",
        "kernel-modules-extra",
        "kernel-modules-internal",
        "kernel-devel",
        "kernel-devel-matched",
        "kernel-uki-virt",
        "kernel-debug",
        "kernel-debug-core",
        "kernel-debug-modules",
        "kernel-debug-modules-core",
        "kernel-debug-modules-extra",
        "kernel-debug-modules-internal",
        "kernel-debug-devel",
        "kernel-debug-devel-matched",
        "kernel-debug-uki-virt",
        "kernel-rt",
        "kernel-rt-core",
        "kernel-rt-modules",
        "kernel-rt-modules-core",
        "kernel-rt-modules-extra",
        "kernel-rt-devel",
        "kernel-pae",
        "kernel-pae-core",
        "kernel-pae-modules",
        "kernel-pae-modules-core",
        "kernel-pae-devel",
        "kernel-lpae",
        "kernel-lpae-core",
        "kernel-lpae-modules",
        "kernel-lpae-modules-core",
        "kernel-lpae-devel",
        "kernel-16k",
        "kernel-16k-core",
        "kernel-16k-modules",
        "kernel-16k-modules-core",
        "kernel-16k-devel",
    }
)

_KERNEL_VARIANTS: Final[tuple[str, ...]] = ("debug", "rt", "lpae", "PAE", "16k")


def _coerce_nonnegative_int(value: Any) -> int:
    return _size_attribute(value)


def _coerce_provides(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        text = value.strip()
        return (text,) if text else ()
    if isinstance(value, (list, tuple, set, frozenset)):
        items: list[str] = []
        for entry in value:
            text = _as_text(entry).strip()
            if text:
                items.append(text)
        if isinstance(value, (set, frozenset)):
            items.sort()
        return tuple(items)
    return ()


def _has_installonly_provide(provides: Sequence[str]) -> bool:
    for entry in provides:
        lowered = entry.casefold()
        if lowered.startswith(("installonlypkg(", "multiversion(kernel")):
            return True
    return False


def _detect_kernel_variant(name: str, vr_arch: str, provides: Sequence[str]) -> str:
    uname_prefix = f"kernel-uname-r = {vr_arch}+".casefold()
    for entry in provides:
        stripped = entry.strip()
        lowered = stripped.casefold()
        if lowered.startswith(uname_prefix):
            return stripped[len(uname_prefix) :].strip()
    lowered_name = name.casefold()
    for variant in _KERNEL_VARIANTS:
        token = f"-{variant.casefold()}"
        if lowered_name == f"kernel{token}" or lowered_name.startswith(
            f"kernel{token}-"
        ):
            return variant
    return ""


@dataclass(frozen=True, slots=True)
class InstalledKernelPackage:
    """One installed installonly kernel RPM record."""

    name: str
    epoch: str
    version: str
    release: str
    arch: str
    install_size_bytes: int = 0
    install_time: int = 0
    from_repo_id: str = ""
    reason: str = ""
    provides: tuple[str, ...] = ()

    @property
    def evr_tuple(self) -> tuple[str, str, str]:
        return (_normalise_rpm_epoch(self.epoch), self.version, self.release)

    @property
    def evr(self) -> str:
        epoch = _normalise_rpm_epoch(self.epoch)
        vr = f"{self.version}-{self.release}" if self.release else self.version
        return f"{epoch}:{vr}" if epoch != "0" and vr else vr

    @property
    def vr_arch(self) -> str:
        vr = f"{self.version}-{self.release}" if self.release else self.version
        return f"{vr}.{self.arch}" if self.arch else vr

    @property
    def nevra(self) -> str:
        return (
            f"{self.name}-{self.evr}.{self.arch}"
            if self.arch
            else f"{self.name}-{self.evr}"
        )


@dataclass(frozen=True, slots=True)
class KernelReleaseGroup:
    """Installed kernel packages grouped by release ID and flavor variant."""

    release_id: str
    version: str
    release: str
    arch: str
    variant: str
    evr_tuple: tuple[str, str, str]
    packages: tuple[InstalledKernelPackage, ...]
    total_size_bytes: int
    install_time: int
    is_running: bool = False
    is_latest: bool = False

    @property
    def is_removable(self) -> bool:
        """Whether this kernel group can be queued for removal (never the running kernel)."""
        return not self.is_running

    @property
    def package_names(self) -> tuple[str, ...]:
        return tuple(pkg.name for pkg in self.packages)

    @property
    def removal_specs(self) -> tuple[str, ...]:
        return tuple(pkg.nevra for pkg in self.packages)


@dataclass(frozen=True, slots=True)
class InstalledKernelsInventory:
    """Running-kernel-aware inventory of installed multi-version kernel releases."""

    running_kernel: str
    running_kernel_matched: bool
    groups: tuple[KernelReleaseGroup, ...]
    total_size_bytes: int

    def older_removable_groups(
        self, keep_latest: int = 2
    ) -> tuple[KernelReleaseGroup, ...]:
        """Return older non-running, non-latest kernel groups beyond ``keep_latest``."""
        if isinstance(keep_latest, bool):
            raise TypeError("keep_latest must be an integer, not bool.")
        try:
            keep = max(1, int(keep_latest))
        except OverflowError as exc:
            raise ValueError("keep_latest is out of range.") from exc
        kept_per_lane: dict[tuple[str, str], int] = {}
        removable: list[KernelReleaseGroup] = []
        for group in self.groups:
            lane = (group.arch, group.variant)
            kept = kept_per_lane.get(lane, 0)
            if group.is_running or group.is_latest or kept < keep:
                kept_per_lane[lane] = kept + 1
                continue
            removable.append(group)
        return tuple(removable)


def build_installed_kernels_inventory(
    raw_records: Sequence[Mapping[str, Any]],
    *,
    running_release: str | None = None,
) -> InstalledKernelsInventory:
    """Group installed installonly ``kernel*`` RPM records and protect the running kernel."""
    if running_release is None:
        try:
            running = os.uname().release.strip()
        except OSError:
            running = ""
    else:
        running = running_release.strip()

    parsed: list[InstalledKernelPackage] = []
    evrs_by_name_arch: dict[tuple[str, str], set[tuple[str, str, str]]] = {}

    for raw in raw_records:
        if not isinstance(raw, Mapping):
            continue
        name = _as_text(raw.get("name", "")).strip()
        version = _as_text(raw.get("version", "")).strip()
        release = _as_text(raw.get("release", "")).strip()
        arch = _as_text(raw.get("arch", "")).strip()
        if not name or not version or not release or not arch:
            continue
        epoch = _normalise_rpm_epoch(_as_text(raw.get("epoch", "")).strip())
        provides = _coerce_provides(raw.get("provides"))
        pkg = InstalledKernelPackage(
            name=name,
            epoch=epoch,
            version=version,
            release=release,
            arch=arch,
            install_size_bytes=_coerce_nonnegative_int(
                raw.get("install_size", raw.get("size_bytes", 0))
            ),
            install_time=_coerce_nonnegative_int(raw.get("install_time", 0)),
            from_repo_id=_as_text(raw.get("from_repo_id", "")).strip(),
            reason=_as_text(raw.get("reason", "")).strip(),
            provides=provides,
        )
        parsed.append(pkg)
        evrs_by_name_arch.setdefault((name.casefold(), arch.casefold()), set()).add(
            pkg.evr_tuple
        )

    grouped: dict[str, list[InstalledKernelPackage]] = {}
    group_meta: dict[str, tuple[str, str, str, str, tuple[str, str, str]]] = {}

    for pkg in parsed:
        name_cf = pkg.name.casefold()
        has_provide = _has_installonly_provide(pkg.provides)
        if name_cf in _NON_INSTALLONLY_KERNEL_NAMES and not has_provide:
            continue
        multi_installed = (
            len(evrs_by_name_arch.get((name_cf, pkg.arch.casefold()), ())) > 1
        )
        known_kernel_pkg = name_cf in _KNOWN_INSTALLONLY_KERNEL_NAMES
        if not (has_provide or multi_installed or known_kernel_pkg):
            continue

        variant = _detect_kernel_variant(pkg.name, pkg.vr_arch, pkg.provides)
        release_id = f"{pkg.vr_arch}+{variant}" if variant else pkg.vr_arch
        grouped.setdefault(release_id, []).append(pkg)
        group_meta.setdefault(
            release_id,
            (pkg.version, pkg.release, pkg.arch, variant, pkg.evr_tuple),
        )

    running_cf = running.casefold()
    running_uname_provide = f"kernel-uname-r = {running}".casefold() if running else ""

    preliminary: list[KernelReleaseGroup] = []
    for release_id, pkgs in grouped.items():
        version, release, arch, variant, evr_tuple = group_meta[release_id]
        sorted_pkgs = tuple(sorted(pkgs, key=lambda item: (item.name, item.nevra)))
        is_running = bool(
            running
            and (
                release_id.casefold() == running_cf
                or any(
                    entry.strip().casefold() == running_uname_provide
                    for pkg in sorted_pkgs
                    for entry in pkg.provides
                )
            )
        )
        preliminary.append(
            KernelReleaseGroup(
                release_id=release_id,
                version=version,
                release=release,
                arch=arch,
                variant=variant,
                evr_tuple=evr_tuple,
                packages=sorted_pkgs,
                total_size_bytes=sum(pkg.install_size_bytes for pkg in sorted_pkgs),
                install_time=max((pkg.install_time for pkg in sorted_pkgs), default=0),
                is_running=is_running,
                is_latest=False,
            )
        )

    def _compare_groups_desc(a: KernelReleaseGroup, b: KernelReleaseGroup) -> int:
        cmp_evr = compare_rpm_evr(a.evr_tuple, b.evr_tuple)
        if cmp_evr != 0:
            return -cmp_evr
        if a.install_time != b.install_time:
            return -1 if a.install_time > b.install_time else 1
        if a.release_id != b.release_id:
            return -1 if a.release_id > b.release_id else 1
        return 0

    preliminary.sort(key=cmp_to_key(_compare_groups_desc))
    seen_lanes: set[tuple[str, str]] = set()
    final_groups: list[KernelReleaseGroup] = []
    for group in preliminary:
        lane = (group.arch, group.variant)
        is_latest = lane not in seen_lanes
        seen_lanes.add(lane)
        final_groups.append(
            KernelReleaseGroup(
                release_id=group.release_id,
                version=group.version,
                release=group.release,
                arch=group.arch,
                variant=group.variant,
                evr_tuple=group.evr_tuple,
                packages=group.packages,
                total_size_bytes=group.total_size_bytes,
                install_time=group.install_time,
                is_running=group.is_running,
                is_latest=is_latest,
            )
        )

    return InstalledKernelsInventory(
        running_kernel=running,
        running_kernel_matched=any(group.is_running for group in final_groups),
        groups=tuple(final_groups),
        total_size_bytes=sum(group.total_size_bytes for group in final_groups),
    )


__all__ = [
    "ADVISORY_INTERFACE",
    "AUTOMATIC_KEY_IMPORT_PREFERENCE",
    "BASE_INTERFACE",
    "COMPS_PACKAGE_TYPE_CONDITIONAL",
    "COMPS_PACKAGE_TYPE_DEFAULT",
    "COMPS_PACKAGE_TYPE_MANDATORY",
    "COMPS_PACKAGE_TYPE_OPTIONAL",
    "DEFAULT_COMPS_GROUP_ATTRIBUTES",
    "GOAL_INTERFACE",
    "GROUP_INTERFACE",
    "HISTORY_INTERFACE",
    "KEY_IMPORTED_SIGNAL",
    "KEY_IMPORT_REQUEST_SIGNAL",
    "LEGACY_COMPS_GROUP_ATTRIBUTES",
    "MINIMAL_COMPS_GROUP_ATTRIBUTES",
    "NO_CLIENT_SIDE_TIMEOUT_MS",
    "OFFLINE_INTERFACE",
    "REPOSITORY_INTERFACE",
    "ROOT_PATH",
    "RPM_INTERFACE",
    "SERVICE_NAME",
    "SESSION_MANAGER_INTERFACE",
    "SYSTEM_UPGRADE_MODES",
    "TRANSACTION_ERROR",
    "VALID_CACHE_CLEAN_TYPES",
    "VALID_OFFLINE_FINISH_ACTIONS",
    "WRITE_TO_FD_FINISHED_SIGNAL",
    "DNFGoalAction",
    "DNFGoalProblem",
    "DNFProblemRule",
    "DbusInt64",
    "Dnf5DaemonCallError",
    "Dnf5DaemonError",
    "Dnf5DaemonPlanError",
    "Dnf5DaemonResolutionError",
    "Dnf5DaemonUnavailable",
    "Dnf5DaemonUnsupportedError",
    "Dnf5DaemonValidationError",
    "DnfCompsGroup",
    "DnfCompsPackage",
    "DnfHistoryTransaction",
    "DnfPackageRecord",
    "DnfRepository",
    "DnfSolverProblemRule",
    "DnfTransactionProblem",
    "HistoryPackageChange",
    "InstalledKernelPackage",
    "InstalledKernelsInventory",
    "KernelReleaseGroup",
    "OfflineTransactionPhase",
    "OfflineTransactionStatus",
    "PackageRepoVersions",
    "RecentChangesSummary",
    "RecentPackageChange",
    "RepositoryKeyPrompt",
    "ReverseTransactionPreview",
    "SecurityAdvisory",
    "TransactionExecutionResult",
    "TransactionItem",
    "TransactionPlan",
    "TransactionPlanBreakdown",
    "TransactionRequest",
    "_as_text",
    "_inbound_package_names",
    "_is_effective_removal",
    "_looks_like_local_rpm",
    "_normalise_cache_clean_type",
    "_normalise_offline_finish_action",
    "_normalise_releasever",
    "_normalise_repository_id",
    "_normalise_specs",
    "_normalise_transaction_comment",
    "_require_sequence",
    "_signed_size",
    "_single_line",
    "_size_attribute",
    "advisory_affected_targets",
    "build_available_updates_map",
    "build_installed_kernels_inventory",
    "build_package_repo_versions",
    "build_reverse_transaction_preview",
    "can_build_reverse_transaction",
    "format_byte_size",
]
