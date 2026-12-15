# dendro/core/backend_parsers.py
"""Pure parsing and normalization helpers for RPM/DNF CLI and daemon records."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from dendro.core.dnf5daemon import DnfHistoryTransaction
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import PackagePhysicalAnatomy
from dendro.core.package_types import (
    FileVerificationResult,
    HistoryEntry,
    HistoryPackageChange,
    PackageInfo,
    PackageState,
    _normalise_rpm_epoch,
    split_rpm_nevra,
)
from dendro.core.taxonomy import ClassificationDecision, TaxonomyInputScope

LOGGER = logging.getLogger(__name__)

# Precompiled regular expression used by changelog inspection.
CVE_REGEX_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE
)
# Validate RPM and DNF package names before external query output changes model state.
RPM_PACKAGE_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+~-]*"
)
# RPM stores imported signing keys as ``gpg-pubkey`` pseudo-package records.
RPM_DATABASE_PSEUDO_PACKAGE_NAMES: Final[frozenset[str]] = frozenset({"gpg-pubkey"})

# DNF5's query formatter preserves literal control characters and expands list
# values such as ``%{provides}`` with embedded newlines.
REMOTE_QUERY_FIELD_SEPARATOR: Final[str] = "\x1f"
REMOTE_QUERY_RECORD_SEPARATOR: Final[str] = "\x1e"

# C-locale file state annotations appended by upstream ``rpm -V`` (``stateStr``
# in ``lib/verify.cc``). Hardcoded rather than looked up dynamically because
# ``PackageVerifyWorker`` runs ``rpm`` under ``LC_ALL=C`` regardless of the
# parent GUI process locale.
_RPM_VERIFY_STATE_ANNOTATIONS: Final[frozenset[str]] = frozenset(
    {
        "not installed",
        "net shared",
        "wrong color",
        "replaced",
        "no state",
        "unknown state",
    }
)

# C-locale ``strerror`` suffixes appended by ``rpm -V`` when ``lstat()`` fails
# with ``errno != ENOENT`` (for example ``(Permission denied)`` on root-only
# paths inspected by an unprivileged user). Keeping the full POSIX/Linux set in
# C-locale English avoids stripping legitimate parenthesized filename tokens
# such as ``/usr/share/doc/foo (1)`` while remaining independent of parent locale.
_RPM_VERIFY_ERROR_ANNOTATIONS: Final[frozenset[str]] = frozenset(
    {
        ".lib section in a.out corrupted",
        "Accessing a corrupted shared library",
        "Address already in use",
        "Address family not supported by protocol",
        "Advertise error",
        "Argument list too long",
        "Attempting to link in too many shared libraries",
        "Bad address",
        "Bad file descriptor",
        "Bad font file format",
        "Bad message",
        "Block device required",
        "Broken pipe",
        "Can not access a needed shared library",
        "Cannot allocate memory",
        "Cannot assign requested address",
        "Cannot exec a shared library directly",
        "Cannot send after transport endpoint shutdown",
        "Channel number out of range",
        "Communication error on send",
        "Connection refused",
        "Connection reset by peer",
        "Connection timed out",
        "Destination address required",
        "Device not a stream",
        "Device or resource busy",
        "Directory not empty",
        "Disk quota exceeded",
        "Exchange full",
        "Exec format error",
        "File descriptor in bad state",
        "File exists",
        "File name too long",
        "File too large",
        "Function not implemented",
        "Host is down",
        "Identifier removed",
        "Illegal seek",
        "Inappropriate ioctl for device",
        "Input/output error",
        "Interrupted system call",
        "Interrupted system call should be restarted",
        "Invalid argument",
        "Invalid cross-device link",
        "Invalid exchange",
        "Invalid or incomplete multibyte or wide character",
        "Invalid request code",
        "Invalid request descriptor",
        "Invalid slot",
        "Is a directory",
        "Is a named type file",
        "Key has been revoked",
        "Key has expired",
        "Key was rejected by service",
        "Level 2 halted",
        "Level 2 not synchronized",
        "Level 3 halted",
        "Level 3 reset",
        "Link has been severed",
        "Link number out of range",
        "Machine is not on the network",
        "Message too long",
        "Multihop attempted",
        "Name not unique on network",
        "Network dropped connection on reset",
        "Network is down",
        "Network is unreachable",
        "No CSI structure available",
        "No XENIX semaphores available",
        "No anode",
        "No buffer space available",
        "No child processes",
        "No data available",
        "No locks available",
        "No medium found",
        "No message of desired type",
        "No route to host",
        "No space left on device",
        "No such device",
        "No such device or address",
        "No such file or directory",
        "No such process",
        "Not a XENIX named type file",
        "Not a directory",
        "Numerical argument out of domain",
        "Numerical result out of range",
        "Object is remote",
        "Operation already in progress",
        "Operation canceled",
        "Operation not permitted",
        "Operation not possible due to RF-kill",
        "Operation not supported",
        "Operation now in progress",
        "Out of streams resources",
        "Owner died",
        "Package not installed",
        "Permission denied",
        "Protocol driver not attached",
        "Protocol error",
        "Protocol family not supported",
        "Protocol not available",
        "Protocol not supported",
        "Protocol wrong type for socket",
        "RFS specific error",
        "Read-only file system",
        "Remote I/O error",
        "Remote address changed",
        "Required key not available",
        "Resource deadlock avoided",
        "Resource temporarily unavailable",
        "Socket operation on non-socket",
        "Socket type not supported",
        "Software caused connection abort",
        "Srmount error",
        "Stale file handle",
        "State not recoverable",
        "Streams pipe error",
        "Structure needs cleaning",
        "Text file busy",
        "Timer expired",
        "Too many levels of symbolic links",
        "Too many links",
        "Too many open files",
        "Too many open files in system",
        "Too many references: cannot splice",
        "Too many users",
        "Transport endpoint is already connected",
        "Transport endpoint is not connected",
        "Value too large for defined data type",
        "Wrong medium type",
    }
)

_RPM_VERIFY_KNOWN_ANNOTATIONS: Final[frozenset[str]] = (
    _RPM_VERIFY_ERROR_ANNOTATIONS | _RPM_VERIFY_STATE_ANNOTATIONS
)
_RPM_VERIFY_KNOWN_ANNOTATIONS_ALT: Final[str] = "|".join(
    re.escape(note)
    for note in sorted(_RPM_VERIFY_KNOWN_ANNOTATIONS, key=len, reverse=True)
)
_RPM_VERIFY_SUFFIX_PATTERN: Final[str] = (
    rf"(?P<annotations>(?:\s+\((?:{_RPM_VERIFY_KNOWN_ANNOTATIONS_ALT})\)){{1,2}})"
)
_RPM_VERIFY_ANNOTATION_CAPTURE_RE: Final[re.Pattern[str]] = re.compile(
    r"\s+\(([^()]+)\)"
)

RPM_VERIFY_MISSING_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"^missing\s+(?:(?P<markers>[a-z]+)\s+)?(?P<path>/.*?){_RPM_VERIFY_SUFFIX_PATTERN}?$"
)
RPM_VERIFY_CHANGED_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"^(?P<flags>[.SM5DLUGTP?]{{8,9}})\s+(?:(?P<markers>[a-z]+)\s+)?(?P<path>/.*?){_RPM_VERIFY_SUFFIX_PATTERN}?$"
)


def parse_rpm_verify_line(line: str) -> FileVerificationResult | None:
    """Parse one C-locale ``rpm -V`` output line into structured verification state."""
    cleaned = line.rstrip("\r\n")
    missing_match = RPM_VERIFY_MISSING_PATTERN.fullmatch(cleaned)
    if missing_match is not None:
        markers = missing_match.group("markers") or ""
        annotations_raw = missing_match.group("annotations") or ""
        notes = tuple(_RPM_VERIFY_ANNOTATION_CAPTURE_RE.findall(annotations_raw))
        has_lstat_error = any(note in _RPM_VERIFY_ERROR_ANNOTATIONS for note in notes)
        return FileVerificationResult(
            path=missing_match.group("path"),
            status_flags="unreadable" if has_lstat_error else "missing",
            is_config="c" in markers,
            is_missing=not has_lstat_error,
            size_differs=False,
            mode_differs=False,
            digest_differs=False,
            mtime_differs=False,
            raw_line=line,
            annotation="; ".join(notes),
            is_unreadable=has_lstat_error,
        )

    changed_match = RPM_VERIFY_CHANGED_PATTERN.fullmatch(cleaned)
    if changed_match is None:
        return None

    flags = changed_match.group("flags")
    markers = changed_match.group("markers") or ""
    annotations_raw = changed_match.group("annotations") or ""
    notes = tuple(_RPM_VERIFY_ANNOTATION_CAPTURE_RE.findall(annotations_raw))
    readfail_only = "?" in flags and not any(ch in flags for ch in "SM5DLUGTP")
    return FileVerificationResult(
        path=changed_match.group("path"),
        status_flags=flags,
        is_config="c" in markers,
        is_missing=False,
        size_differs="S" in flags,
        mode_differs="M" in flags,
        digest_differs="5" in flags,
        mtime_differs="T" in flags,
        raw_line=line,
        annotation="; ".join(notes),
        is_unreadable=readfail_only,
    )


# Normalized reasons matching ``PackageQuery::filter_userinstalled`` exclusions
# in libdnf5 (DEPENDENCY and WEAK_DEPENDENCY).
_NON_USERINSTALLED_REASONS: Final[frozenset[str]] = frozenset({"dependency", "weak"})


def classification_package_fields(decision: ClassificationDecision) -> dict[str, Any]:
    """Adapt immutable taxonomy output to legacy :class:`PackageInfo` fields."""
    return {
        "parent_pillar": decision.parent_pillar,
        "sub_category": decision.sub_category,
        "primary_category": decision.primary_category,
        "classification_confidence": decision.confidence,
        "classification_evidence": decision.evidence.value,
        "classification_input_scope": decision.input_scope.value,
        "classification_rationale": list(decision.rationale),
        "secondary_tags": list(decision.secondary_tags),
        "functional_categories": {
            category: list(sources)
            for category, sources in decision.functional_categories
        },
        "classification_leaf_rationale": decision.leaf_rationale,
        "classification_role_candidates": [
            {
                "rule": c.rule,
                "archetype": c.archetype,
                "primary_category": c.primary_category,
                "evidence": c.evidence,
                "rationale": c.rationale,
            }
            for c in decision.role_candidates
        ],
        **dict(decision.flags),
    }


def _classify_local_rpm_manifest(
    name: str,
    summary: str,
    description: str,
    directories: Sequence[str],
    provides: Sequence[str],
    basenames: Sequence[str],
    *,
    file_paths: Sequence[str] | None = None,
    file_modes: Sequence[int | None] | None = None,
    file_linktos: Sequence[str] | None = None,
    file_flags: Sequence[int | None] | None = None,
    anatomy: PackagePhysicalAnatomy | None = None,
    source_rpm: str = "",
    requires: Sequence[str] = (),
    supplements: Sequence[str] = (),
    enhances: Sequence[str] = (),
    architecture: str = "",
    version: str = "",
    release: str = "",
) -> ClassificationDecision | None:
    """Classify a local RPM without letting taxonomy failure hide its header."""
    try:
        if anatomy is None:
            if file_paths is not None or any(b.startswith("/") for b in basenames):
                anatomy = PackagePhysicalAnatomy.from_file_paths(
                    file_paths if file_paths is not None else basenames,
                    provides,
                    dirnames=directories,
                    file_modes=file_modes,
                    file_linktos=file_linktos,
                    file_flags=file_flags,
                    supplements=supplements,
                    enhances=enhances,
                )
            else:
                anatomy = PackagePhysicalAnatomy.from_manifest_data(
                    directories,
                    provides,
                    basenames,
                    supplements=supplements,
                    enhances=enhances,
                )
        return ProductionTaxonomyEngine.classify(
            name=name,
            summary=summary,
            description=description,
            anatomy=anatomy,
            desktop_entry_files=sorted(anatomy.provided_desktop_ids),
            provides=list(provides),
            source_rpm=source_rpm,
            requires=requires,
            input_scope=TaxonomyInputScope.LOCAL_RPM_MANIFEST,
            architecture=architecture,
            version=version,
            release=release,
        )
    except Exception:
        LOGGER.warning(
            "Local RPM taxonomy classification failed for %r; retaining header inspection.",
            name,
            exc_info=True,
        )
        return None


@dataclass(frozen=True, slots=True)
class _RemotePackageRecord:
    """One normalized remote-query result, including optional RPM facts."""

    name: str
    version: str
    release: str
    arch: str
    repository: str
    size_bytes: int
    summary: str
    epoch: str = "0"
    description: str = ""
    group: str = ""
    source_rpm: str = ""
    vendor: str = ""
    license: str = ""
    url: str = ""
    provides: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    requires_pre: tuple[str, ...] = ()
    recommends: tuple[str, ...] = ()
    suggests: tuple[str, ...] = ()
    enhances: tuple[str, ...] = ()
    supplements: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    obsoletes: tuple[str, ...] = ()
    files: tuple[str, ...] = ()


def _is_dnf5_binary(dnf_binary: str) -> bool:
    """Return whether the preferred executable is the DNF5 CLI contract."""
    return os.path.basename(dnf_binary).startswith("dnf5") or os.path.basename(
        os.path.realpath(dnf_binary)
    ).startswith("dnf5")


def _parse_dnf_package_identity_output(output: str, query_name: str) -> set[str]:
    """Parse exact installed RPM identities from a fixed DNF query format."""
    package_nevras: set[str] = set()
    for raw_line in output.splitlines():
        if not raw_line:
            continue
        fields = raw_line.split("\x1f")
        if len(fields) != 5:
            raise RuntimeError(
                f"{query_name} returned an invalid package-identity record: {raw_line}"
            )
        name, raw_epoch, version, release, arch = (field.strip() for field in fields)
        if name in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
            continue
        if (
            RPM_PACKAGE_NAME_PATTERN.fullmatch(name) is None
            or not version
            or not release
            or not arch
        ):
            raise RuntimeError(
                f"{query_name} returned an invalid package-identity record: {raw_line}"
            )
        package_nevras.add(
            PackageInfo(
                name=name,
                version=version,
                release=release,
                arch=arch,
                epoch=_normalise_rpm_epoch(raw_epoch),
                state=PackageState.INSTALLED,
            ).full_nevra
        )
    return package_nevras


def _normalize_install_reason(raw_reason: object) -> str:
    """Normalize DNF5 ``reason`` strings to stable canonical tokens."""
    norm = str(raw_reason or "").strip().casefold()
    if norm == "user":
        return "user"
    if norm == "dependency":
        return "dependency"
    if norm in ("weak dependency", "weak"):
        return "weak"
    if norm == "group":
        return "group"
    if norm in ("external user", "external"):
        return "external"
    return ""


def _parse_install_reasons_fd_records(
    records: Sequence[Mapping[str, Any]],
) -> tuple[set[str], dict[str, str]]:
    """Extract user-installed NEVRAs and full install-reason map from ``Rpm.list_fd``."""
    user_pkg_nevras: set[str] = set()
    install_reasons: dict[str, str] = {}
    for raw in records:
        if not isinstance(raw, Mapping):
            raise RuntimeError("DNF5 daemon returned a non-map package record.")
        name = str(raw.get("name") or "").strip()
        if name in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
            continue
        version = str(raw.get("version") or "").strip()
        release = str(raw.get("release") or "").strip()
        arch = str(raw.get("arch") or "").strip()
        if (
            RPM_PACKAGE_NAME_PATTERN.fullmatch(name) is None
            or not version
            or not release
            or not arch
        ):
            raise RuntimeError(
                f"DNF5 daemon returned an invalid installed package record: {raw!r}"
            )
        nevra = PackageInfo(
            name=name,
            version=version,
            release=release,
            arch=arch,
            epoch=_normalise_rpm_epoch(raw.get("epoch", "")),
            state=PackageState.INSTALLED,
        ).full_nevra
        norm_reason = _normalize_install_reason(raw.get("reason"))
        if norm_reason:
            install_reasons[nevra] = norm_reason
        if norm_reason not in _NON_USERINSTALLED_REASONS:
            user_pkg_nevras.add(nevra)
    return user_pkg_nevras, install_reasons


def _parse_userinstalled_fd_records(records: Sequence[Mapping[str, Any]]) -> set[str]:
    """Extract user-installed NEVRAs from ``Rpm.list_fd`` installed JSON records."""
    return _parse_install_reasons_fd_records(records)[0]


def _clean_remote_text(value: Any) -> str:
    text = str(value or "").strip()
    return "" if text == "(none)" else text


def _parse_remote_list_field(raw_value: Any, *, field_name: str) -> tuple[str, ...]:
    if isinstance(raw_value, str):
        return tuple(line.strip() for line in raw_value.splitlines() if line.strip())
    if isinstance(raw_value, Sequence) and not isinstance(
        raw_value, (bytes, bytearray)
    ):
        return tuple(
            str(item).strip()
            for item in raw_value
            if item is not None and str(item).strip()
        )
    if raw_value is None:
        return ()
    raise RuntimeError(
        f"DNF5 daemon returned a package record with invalid {field_name}."
    )


def _parse_remote_package_records(
    output: str,
    *,
    includes_provides: bool,
    includes_extended: bool = False,
) -> tuple[_RemotePackageRecord, ...]:
    """Parse fixed DNF query output without guessing list-valued boundaries."""
    has_provides = includes_provides or includes_extended
    raw_records = (
        output.split(REMOTE_QUERY_RECORD_SEPARATOR)
        if has_provides
        else output.splitlines()
    )
    records: list[_RemotePackageRecord] = []
    expected_fields = 17 if includes_extended else (8 if includes_provides else 7)
    for raw_record in raw_records:
        if not raw_record:
            continue
        fields = raw_record.split(REMOTE_QUERY_FIELD_SEPARATOR)
        if len(fields) != expected_fields:
            if has_provides and len(fields) > expected_fields:
                raise RuntimeError(
                    "DNF repoquery returned an unsafe capability-list record."
                )
            raise RuntimeError("DNF repoquery returned a malformed package record.")

        if includes_extended:
            (
                name,
                raw_epoch,
                version,
                release,
                arch,
                repository,
                raw_size,
                summary,
                description,
                group,
                source_rpm,
                vendor,
                license_str,
                url,
                raw_provides,
                raw_requires,
                raw_files,
            ) = fields
        else:
            name, version, release, arch, repository, raw_size, summary = fields[:7]
            raw_epoch = ""
            description = ""
            group = ""
            source_rpm = ""
            vendor = ""
            license_str = ""
            url = ""
            raw_provides = fields[7] if includes_provides else ""
            raw_requires = ""
            raw_files = ""

        name, version, release, arch = (
            field.strip() for field in (name, version, release, arch)
        )
        if not all((name, version, release, arch)):
            raise RuntimeError(
                "DNF repoquery returned a package record with missing identity fields."
            )
        try:
            size_bytes = int(raw_size.strip())
        except ValueError as exc:
            raise RuntimeError(
                "DNF repoquery returned a package record with an invalid size."
            ) from exc
        if size_bytes < 0:
            raise RuntimeError(
                "DNF repoquery returned a package record with a negative size."
            )

        provides = (
            tuple(line.strip() for line in raw_provides.split("\n") if line.strip())
            if has_provides
            else ()
        )
        requires = tuple(
            line.strip() for line in raw_requires.split("\n") if line.strip()
        )
        files = tuple(line.strip() for line in raw_files.split("\n") if line.strip())

        records.append(
            _RemotePackageRecord(
                name=name,
                version=version,
                release=release,
                arch=arch,
                repository=repository.strip(),
                size_bytes=size_bytes,
                summary=_clean_remote_text(summary),
                epoch=_normalise_rpm_epoch(raw_epoch),
                description=_clean_remote_text(description),
                group=_clean_remote_text(group),
                source_rpm=_clean_remote_text(source_rpm),
                vendor=_clean_remote_text(vendor),
                license=_clean_remote_text(license_str),
                url=_clean_remote_text(url),
                provides=provides,
                requires=requires,
                files=files,
            )
        )
    return tuple(records)


def _parse_remote_fd_records(
    raw_records: Sequence[Mapping[str, Any]],
) -> tuple[_RemotePackageRecord, ...]:
    """Validate and convert ``Rpm.list_fd`` JSON records into remote candidates."""
    records: list[_RemotePackageRecord] = []
    for raw in raw_records:
        if not isinstance(raw, Mapping):
            raise RuntimeError("DNF5 daemon returned a malformed package record.")
        name = str(raw.get("name") or "").strip()
        version = str(raw.get("version") or "").strip()
        release = str(raw.get("release") or "").strip()
        arch = str(raw.get("arch") or "").strip()
        if not all((name, version, release, arch)):
            raise RuntimeError(
                "DNF5 daemon returned a package record with missing identity fields."
            )
        raw_size = raw.get("install_size", 0)
        if isinstance(raw_size, (bool, float)):
            raise RuntimeError(
                "DNF5 daemon returned a package record with an invalid size."
            )
        try:
            size_bytes = int(raw_size or 0)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                "DNF5 daemon returned a package record with an invalid size."
            ) from exc
        if size_bytes < 0:
            raise RuntimeError(
                "DNF5 daemon returned a package record with a negative size."
            )

        provides = _parse_remote_list_field(
            raw.get("provides", ()), field_name="provides"
        )
        requires = _parse_remote_list_field(
            raw.get("requires", ()), field_name="requires"
        )
        requires_pre = _parse_remote_list_field(
            raw.get("requires_pre", ()), field_name="requires_pre"
        )
        recommends = _parse_remote_list_field(
            raw.get("recommends", ()), field_name="recommends"
        )
        suggests = _parse_remote_list_field(
            raw.get("suggests", ()), field_name="suggests"
        )
        enhances = _parse_remote_list_field(
            raw.get("enhances", ()), field_name="enhances"
        )
        supplements = _parse_remote_list_field(
            raw.get("supplements", ()), field_name="supplements"
        )
        conflicts = _parse_remote_list_field(
            raw.get("conflicts", ()), field_name="conflicts"
        )
        obsoletes = _parse_remote_list_field(
            raw.get("obsoletes", ()), field_name="obsoletes"
        )
        files = _parse_remote_list_field(raw.get("files", ()), field_name="files")

        records.append(
            _RemotePackageRecord(
                name=name,
                version=version,
                release=release,
                arch=arch,
                repository=str(
                    raw.get("repo_id", raw.get("repository", "")) or ""
                ).strip(),
                size_bytes=size_bytes,
                summary=str(raw.get("summary") or "").strip(),
                epoch=_normalise_rpm_epoch(raw.get("epoch", "")),
                description=str(raw.get("description") or "").strip(),
                group=str(raw.get("group") or "").strip(),
                source_rpm=str(raw.get("sourcerpm") or "").strip(),
                vendor=str(raw.get("vendor") or "").strip(),
                license=str(raw.get("license") or "").strip(),
                url=str(raw.get("url") or "").strip(),
                provides=provides,
                requires=requires,
                requires_pre=requires_pre,
                recommends=recommends,
                suggests=suggests,
                enhances=enhances,
                supplements=supplements,
                conflicts=conflicts,
                obsoletes=obsoletes,
                files=files,
            )
        )
    return tuple(records)


def _format_history_action(actions: Sequence[str], status_text: str) -> str:
    actions_text = ", ".join(actions)
    if actions_text and status_text.casefold() in {"", "ok"}:
        return actions_text
    if actions_text:
        return f"{actions_text} ({status_text})"
    return status_text or "Recorded"


def _history_entry_from_daemon_transaction(
    tx: DnfHistoryTransaction,
) -> HistoryEntry:
    """Adapt one D-Bus ``History.list`` transaction to a UI ``HistoryEntry``."""
    try:
        date_time = (
            datetime.fromtimestamp(tx.start_time, tz=UTC)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M:%S")
        )
    except (OSError, OverflowError, ValueError) as exc:
        raise RuntimeError(
            f"DNF5 daemon returned an unsupported start time for transaction {tx.transaction_id}."
        ) from exc

    status_text = tx.status.strip()
    action = _format_history_action(tx.actions, status_text)

    return HistoryEntry(
        id=tx.transaction_id,
        command_line=tx.command_line,
        date_time=date_time,
        action=action,
        altered_count=tx.altered_count,
        return_code=0,
        packages=tx.packages,
        user_id=tx.user_id,
        releasever=tx.releasever,
        comment=tx.comment,
        status=status_text,
    )


def _parse_dnf5_history_json(output: str) -> list[HistoryEntry]:
    """Parse DNF5's documented machine-readable history-list response."""
    try:
        records = json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"dnf5 history returned invalid JSON: {exc.msg}.") from exc
    except RecursionError as exc:
        raise RuntimeError(
            "dnf5 history returned invalid JSON: nesting depth exceeded."
        ) from exc

    if not isinstance(records, list):
        raise RuntimeError(
            "dnf5 history returned a JSON document that is not a transaction list."
        )

    entries: list[HistoryEntry] = []
    seen_ids: set[int] = set()
    for position, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise RuntimeError(
                f"dnf5 history returned an invalid JSON record at position {position}."
            )

        transaction_id = record.get("id")
        start_time = record.get("start_time")
        altered_count = record.get("altered_count", 0)
        command_line = record.get("command_line", "")
        status = record.get("status", "")

        if (
            isinstance(transaction_id, bool)
            or not isinstance(transaction_id, int)
            or transaction_id < 1
            or transaction_id in seen_ids
        ):
            raise RuntimeError(
                f"dnf5 history returned an invalid transaction ID at position {position}."
            )
        if (
            isinstance(start_time, bool)
            or not isinstance(start_time, int)
            or start_time < 0
        ):
            raise RuntimeError(
                f"dnf5 history returned an invalid start time for transaction {transaction_id}."
            )
        if (
            isinstance(altered_count, bool)
            or not isinstance(altered_count, int)
            or altered_count < 0
        ):
            raise RuntimeError(
                f"dnf5 history returned an invalid altered-package count for transaction {transaction_id}."
            )
        if command_line is None:
            command_line = ""
        if status is None:
            status = ""
        if not isinstance(command_line, str) or not isinstance(status, str):
            raise RuntimeError(
                f"dnf5 history returned invalid text fields for transaction {transaction_id}."
            )

        raw_user_id = record.get("user_id")
        user_id = (
            raw_user_id
            if isinstance(raw_user_id, int)
            and not isinstance(raw_user_id, bool)
            and raw_user_id >= 0
            else None
        )
        raw_releasever = record.get("releasever", "")
        releasever = raw_releasever.strip() if isinstance(raw_releasever, str) else ""
        raw_comment = record.get("comment", "")
        comment = raw_comment.strip() if isinstance(raw_comment, str) else ""

        raw_actions = record.get("actions")
        actions_list = (
            [
                str(item).strip()
                for item in raw_actions
                if item is not None and str(item).strip()
            ]
            if isinstance(raw_actions, list)
            else []
        )
        status_text = status.strip()
        action_text = _format_history_action(actions_list, status_text)

        try:
            date_time = (
                datetime.fromtimestamp(start_time, tz=UTC)
                .astimezone()
                .strftime("%Y-%m-%d %H:%M:%S")
            )
        except (OSError, OverflowError, ValueError) as exc:
            raise RuntimeError(
                f"dnf5 history returned an unsupported start time for transaction {transaction_id}."
            ) from exc

        seen_ids.add(transaction_id)
        entries.append(
            HistoryEntry(
                id=transaction_id,
                command_line=command_line,
                date_time=date_time,
                action=action_text,
                altered_count=altered_count,
                return_code=0,
                user_id=user_id,
                releasever=releasever,
                comment=comment,
                status=status_text,
            )
        )
    return entries


_CLI_INFO_ACTION_ORDER: Final[dict[str, int]] = {
    "upgrade": 0,
    "install": 1,
    "downgrade": 2,
    "reinstall": 3,
    "remove": 4,
    "replaced": 5,
}


def _parse_dnf5_history_info_json(
    output: str,
) -> tuple[HistoryPackageChange, ...]:
    """Parse DNF5's ``dnf5 history info <id> --json`` response into package changes."""
    try:
        records = json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"dnf5 history info returned invalid JSON: {exc.msg}."
        ) from exc
    except RecursionError as exc:
        raise RuntimeError(
            "dnf5 history info returned invalid JSON: nesting depth exceeded."
        ) from exc
    if not isinstance(records, list):
        raise RuntimeError(
            "dnf5 history info returned a JSON document that is not a list."
        )
    if not records:
        return ()
    first = records[0]
    if not isinstance(first, dict):
        raise RuntimeError("dnf5 history info returned an invalid transaction entry.")

    raw_packages = first.get("packages", ())
    if not isinstance(raw_packages, list):
        raise RuntimeError("dnf5 history info returned invalid package data.")

    parsed_packages: list[HistoryPackageChange] = []
    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        nevra = str(pkg.get("nevra") or "").strip()
        action = str(pkg.get("action") or "").strip()
        reason = str(pkg.get("reason") or "").strip()
        repo_id = str(pkg.get("repository") or pkg.get("repo_id") or "").strip()
        parts = split_rpm_nevra(nevra)
        if parts is not None:
            name, epoch, version, release, arch = parts
            vr = f"{version}-{release}" if release else version
            evr = f"{epoch}:{vr}" if epoch not in {"", "0"} else vr
        else:
            name = nevra
            arch = ""
            evr = ""
        if not name:
            continue
        # ``dnf5 history info --json`` emits standalone ``Replaced`` items in
        # addition to ``Upgrade``/``Downgrade``; capture ``original_evr`` cleanly
        # by keeping Replaced items indexed or skipping duplicate Replaced after folding.
        parsed_packages.append(
            HistoryPackageChange(
                name=name,
                arch=arch,
                evr=evr,
                repo_id=repo_id,
                action=action,
                reason=reason,
            )
        )

    replaced_evrs: dict[tuple[str, str], str] = {}
    for pkg in parsed_packages:
        if pkg.action.strip().casefold() == "replaced" and pkg.evr:
            replaced_evrs.setdefault((pkg.name, pkg.arch), pkg.evr)
    upgraded_or_downgraded: set[tuple[str, str]] = {
        (pkg.name, pkg.arch)
        for pkg in parsed_packages
        if pkg.action.strip().casefold() in {"upgrade", "downgrade"}
    }
    normalized: list[HistoryPackageChange] = []
    for pkg in parsed_packages:
        action_cf = pkg.action.strip().casefold()
        # Only omit Replaced rows that fold into a matching Upgrade/Downgrade;
        # preserve cross-package Obsoletes/Replaced entries.
        if action_cf == "replaced" and (pkg.name, pkg.arch) in upgraded_or_downgraded:
            continue
        original_evr = pkg.original_evr
        if action_cf in {"upgrade", "downgrade"} and not original_evr:
            original_evr = replaced_evrs.get((pkg.name, pkg.arch), "")
        normalized.append(
            HistoryPackageChange(
                name=pkg.name,
                arch=pkg.arch,
                evr=pkg.evr,
                original_evr=original_evr,
                repo_id=pkg.repo_id,
                action=pkg.action,
                reason=pkg.reason,
            )
        )

    normalized.sort(
        key=lambda pkg: (
            _CLI_INFO_ACTION_ORDER.get(pkg.action.strip().casefold(), 99),
            pkg.name.casefold(),
            pkg.arch.casefold(),
        )
    )
    return tuple(normalized)


def _dnf5_json_option_is_unsupported(
    result: subprocess.CompletedProcess[str],
) -> bool:
    """Recognize only an old CLI rejecting the machine-readable option."""
    diagnostic = f"{result.stdout}\n{result.stderr}".casefold()
    return "--json" in diagnostic and any(
        marker in diagnostic
        for marker in ("unknown argument", "unknown option", "unrecognized option")
    )


__all__ = (
    "CVE_REGEX_PATTERN",
    "REMOTE_QUERY_FIELD_SEPARATOR",
    "REMOTE_QUERY_RECORD_SEPARATOR",
    "RPM_DATABASE_PSEUDO_PACKAGE_NAMES",
    "RPM_PACKAGE_NAME_PATTERN",
    "RPM_VERIFY_CHANGED_PATTERN",
    "RPM_VERIFY_MISSING_PATTERN",
    "_RemotePackageRecord",
    "_classify_local_rpm_manifest",
    "_dnf5_json_option_is_unsupported",
    "_history_entry_from_daemon_transaction",
    "_is_dnf5_binary",
    "_normalize_install_reason",
    "_parse_dnf5_history_info_json",
    "_parse_dnf5_history_json",
    "_parse_dnf_package_identity_output",
    "_parse_install_reasons_fd_records",
    "_parse_remote_fd_records",
    "_parse_remote_package_records",
    "_parse_userinstalled_fd_records",
    "classification_package_fields",
    "parse_rpm_verify_line",
)
