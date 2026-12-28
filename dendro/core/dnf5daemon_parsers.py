# dendro/core/dnf5daemon_parsers.py
"""Response parsers for DNF5 daemon D-Bus method calls and signals."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Any, Final

from dendro.core.dnf5daemon_transport import _unwrap_dbus_value
from dendro.core.dnf5daemon_types import (
    COMPS_PACKAGE_TYPE_CONDITIONAL,
    COMPS_PACKAGE_TYPE_DEFAULT,
    COMPS_PACKAGE_TYPE_MANDATORY,
    COMPS_PACKAGE_TYPE_OPTIONAL,
    TRANSACTION_ERROR,
    Dnf5DaemonCallError,
    Dnf5DaemonUnsupportedError,
    DnfCompsGroup,
    DnfCompsPackage,
    DNFGoalAction,
    DNFGoalProblem,
    DnfHistoryTransaction,
    DnfPackageRecord,
    DNFProblemRule,
    DnfSolverProblemRule,
    DnfTransactionProblem,
    HistoryPackageChange,
    OfflineTransactionPhase,
    OfflineTransactionStatus,
    RecentChangesSummary,
    RecentPackageChange,
    RepositoryKeyPrompt,
    SecurityAdvisory,
    TransactionItem,
    TransactionRequest,
    _as_text,
    _require_sequence,
    _size_attribute,
)
from dendro.core.host_environment import sanitize_display_text
from dendro.core.package_types import _normalise_rpm_epoch

_HISTORY_ACTION_KEYS: Final[tuple[tuple[str, str], ...]] = (
    ("installed", "Install"),
    ("removed", "Remove"),
    ("upgraded", "Upgrade"),
    ("downgraded", "Downgrade"),
    ("reinstalled", "Reinstall"),
)

_HISTORY_PACKAGE_ACTION_ORDER: Final[Mapping[str, int]] = MappingProxyType(
    {
        "upgrade": 0,
        "install": 1,
        "downgrade": 2,
        "reinstall": 3,
        "remove": 4,
    }
)


def _unwrap_or_call_error(value: Any, *, title: str, source: str) -> Any:
    try:
        return _unwrap_dbus_value(value)
    except ValueError as exc:
        raise Dnf5DaemonCallError(
            title,
            f"{source} returned a deeply nested or invalid D-Bus value: {exc}",
        ) from exc


def _key_import_prompt(arguments: tuple[Any, ...]) -> RepositoryKeyPrompt:
    """Decode ``(session_path, key_id, user_ids, fingerprint, url, timestamp)``."""
    if len(arguments) < 5:
        raise ValueError(
            "repo_key_import_request carried "
            f"{len(arguments)} argument(s), expected at least five."
        )
    session_path = arguments[0]
    if not isinstance(session_path, str) or not session_path:
        raise ValueError("repo_key_import_request has no session object path.")
    raw_user_ids = arguments[2]
    if isinstance(raw_user_ids, str):
        user_ids: tuple[str, ...] = (raw_user_ids,) if raw_user_ids else ()
    elif isinstance(raw_user_ids, (bytes, bytearray, Mapping)) or not isinstance(
        raw_user_ids, Sequence
    ):
        user_ids = ()
    else:
        user_ids = tuple(str(value) for value in raw_user_ids if value)
    return RepositoryKeyPrompt(
        session_path=session_path,
        key_id=str(arguments[1] or ""),
        fingerprint=str(arguments[3] or ""),
        key_url=str(arguments[4] or ""),
        user_ids=user_ids,
    )


def _key_import_arguments(arguments: tuple[Any, ...]) -> tuple[str, str, str]:
    """Compact ``(session_path, key_id, fingerprint)`` view of a key prompt."""
    prompt = _key_import_prompt(arguments)
    return prompt.session_path, prompt.key_id, prompt.fingerprint or prompt.key_url


def _parse_transaction_item(raw: Any) -> TransactionItem:
    values = _require_sequence(raw, "transaction item")
    if len(values) != 5:
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid data",
            "A transaction item does not have five fields.",
        )
    object_type, action, reason, attributes, package = values
    if not isinstance(attributes, Mapping) or not isinstance(package, Mapping):
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid data",
            "A transaction item has invalid attributes or package metadata.",
        )
    if not all(isinstance(value, str) for value in (object_type, action, reason)):
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid data",
            "A transaction item has a missing object type, action, or reason.",
        )
    if not object_type.strip():
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid data",
            "A transaction item has a missing object type, action, or reason.",
        )
    attribute_data = {
        str(key): _unwrap_or_call_error(
            value,
            title="DNF5 daemon returned invalid data",
            source="Goal.resolve",
        )
        for key, value in attributes.items()
    }
    if object_type.strip().casefold() == "skipped":
        normalized_action = action.strip() or "Skipped"
        raw_skipped_reason = attribute_data.get("reason_skipped")
        skipped_reason = (
            raw_skipped_reason.strip().replace("_", " ")
            if isinstance(raw_skipped_reason, str) and raw_skipped_reason.strip()
            else "skipped by resolver"
        )
        normalized_reason = reason.strip() or skipped_reason
    else:
        if not action.strip() or not reason.strip():
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid data",
                "A transaction item has a missing object type, action, or reason.",
            )
        normalized_action = action
        normalized_reason = reason
    package_data = {
        str(key): _unwrap_or_call_error(
            value,
            title="DNF5 daemon returned invalid data",
            source="Goal.resolve",
        )
        for key, value in package.items()
    }
    identity = next(
        (
            package_data.get(field)
            for field in ("name", "groupid", "id")
            if package_data.get(field)
        ),
        None,
    )
    if not isinstance(identity, str) or not identity.strip():
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid data",
            "A transaction item is missing its package or group identity.",
        )
    return TransactionItem(
        object_type=object_type,
        action=normalized_action,
        reason=normalized_reason,
        attributes=attribute_data,
        package=package_data,
    )


def _advisory_affected_packages(raw: Any) -> tuple[str, ...]:
    """Return NEVRAs from this advisory that are installed and outdated."""
    affected: list[str] = []
    for collection in _require_sequence(raw, "advisory collections"):
        if not isinstance(collection, Mapping):
            continue
        for package in _require_sequence(
            collection.get("packages", ()), "advisory packages"
        ):
            if not isinstance(package, Mapping):
                continue
            applicability = _as_text(package.get("applicability", "")).casefold()
            if applicability != "available":
                continue
            nevra = _as_text(package.get("nevra", "")).strip()
            if nevra:
                affected.append(nevra)
    return tuple(affected)


def _advisory_references(raw: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split advisory references into CVE ids and Bugzilla ids."""
    cves: list[str] = []
    bugzillas: list[str] = []
    for reference in _require_sequence(raw, "advisory references"):
        if not isinstance(reference, Mapping):
            continue
        identifier = _as_text(reference.get("id", "")).strip()
        kind = _as_text(reference.get("type", "")).strip().casefold()
        if not identifier:
            continue
        if kind == "cve":
            cves.append(identifier)
        elif kind == "bugzilla":
            bugzillas.append(identifier)
    return tuple(cves), tuple(bugzillas)


def _parse_advisories(response: tuple[Any, ...]) -> tuple[SecurityAdvisory, ...]:
    """Validate and convert the ``Advisory.list`` reply into advisory records."""
    if len(response) != 1:
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid advisory data",
            "Advisory.list did not return exactly one array.",
        )
    advisories: list[SecurityAdvisory] = []
    for raw in _require_sequence(response[0], "advisories"):
        if not isinstance(raw, Mapping):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid advisory data",
                "Advisory.list returned a non-map item.",
            )
        advisory_id = _as_text(raw.get("advisoryid", "")).strip()
        if not advisory_id:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid advisory data",
                "An advisory is missing its identifier.",
            )
        affected = _advisory_affected_packages(raw.get("collections", ()))
        cves, bugzillas = _advisory_references(raw.get("references", ()))
        advisories.append(
            SecurityAdvisory(
                advisory_id=advisory_id,
                title=_as_text(raw.get("title", "")).strip(),
                advisory_type=_as_text(raw.get("type", "")).strip(),
                severity=_as_text(raw.get("severity", "")).strip(),
                affected_packages=affected,
                cve_ids=cves,
                bugzilla_ids=bugzillas,
                description=_as_text(raw.get("description", "")).strip(),
            )
        )
    actionable = [item for item in advisories if item.affects_installed_packages]
    actionable.sort(key=lambda item: (item.severity_key, item.advisory_id))
    return tuple(actionable)


def _extract_repository_urls(raw: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Extract display URL and all declared source URLs from ``Repo.list``."""
    collected: list[str] = []
    raw_baseurl = raw.get("baseurl")
    if isinstance(raw_baseurl, str):
        candidate = raw_baseurl.strip()
        if candidate:
            collected.append(candidate)
    elif isinstance(raw_baseurl, Sequence) and not isinstance(
        raw_baseurl, (bytes, bytearray)
    ):
        for entry in raw_baseurl:
            if not isinstance(entry, str):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned invalid repositories",
                    "Repository.list returned a baseurl entry that is not text.",
                )
            candidate = entry.strip()
            if candidate:
                collected.append(candidate)
    elif raw_baseurl is not None:
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid repositories",
            "Repository.list returned a baseurl value that is neither text nor a string array.",
        )

    for key in ("metalink", "mirrorlist"):
        raw_value = raw.get(key)
        if raw_value is None:
            continue
        if not isinstance(raw_value, str):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid repositories",
                f"Repository.list returned a {key} value that is not text.",
            )
        candidate = raw_value.strip()
        if candidate:
            collected.append(candidate)

    deduplicated = tuple(dict.fromkeys(collected))
    primary = deduplicated[0] if deduplicated else ""
    return primary, deduplicated


def _parse_package_records(
    response: tuple[Any, ...], label: str
) -> tuple[DnfPackageRecord, ...]:
    if len(response) != 1:
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid package data",
            f"Rpm.list did not return exactly one array for {label}.",
        )

    records: list[DnfPackageRecord] = []
    for raw in _require_sequence(response[0], label):
        if not isinstance(raw, Mapping):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                f"Rpm.list returned a non-map item for {label}.",
            )
        name = _as_text(raw.get("name", "")).strip()
        epoch = _normalise_rpm_epoch(raw.get("epoch"))
        version = _as_text(raw.get("version", "")).strip()
        release = _as_text(raw.get("release", "")).strip()
        arch = _as_text(raw.get("arch", "")).strip()
        if not name or not version or not release or not arch:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                f"An {label} item is missing its name, version, release, or architecture.",
            )
        raw_size = raw.get("install_size", raw.get("download_size", 0))
        if isinstance(raw_size, (bool, float)):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                f"An {label} item has an invalid package size.",
            )
        try:
            size_bytes = int(raw_size or 0)
        except (TypeError, ValueError, OverflowError) as exc:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                f"An {label} item has an invalid package size.",
            ) from exc
        if size_bytes < 0:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                f"An {label} item has a negative package size.",
            )
        download_size_bytes = _size_attribute(raw.get("download_size", 0))
        build_time = _size_attribute(raw.get("buildtime", 0))
        records.append(
            DnfPackageRecord(
                name=name,
                version=version,
                release=release,
                arch=arch,
                repository=_as_text(
                    raw.get("repo_id", raw.get("repository", ""))
                ).strip(),
                epoch=epoch,
                summary=_as_text(raw.get("summary", "")).strip(),
                size_bytes=size_bytes,
                is_installed=bool(raw.get("is_installed", False)),
                from_repository=_as_text(
                    raw.get("from_repo_id", raw.get("from_repo", ""))
                ).strip(),
                download_size_bytes=download_size_bytes,
                build_time=build_time,
            )
        )
    return tuple(records)


def _reject_non_standard_json_constant(value: str) -> Any:
    """Reject NaN/Infinity/-Infinity: not valid JSON and unsafe to deserialize."""
    raise ValueError(f"Non-standard JSON constant is not allowed: {value}")


def _parse_fd_package_json_line(line: str) -> dict[str, Any]:
    """Decode one NDJSON package record emitted by ``Rpm.list_fd``."""
    try:
        payload = json.loads(line, parse_constant=_reject_non_standard_json_constant)
    except (ValueError, RecursionError) as exc:
        # ValueError covers JSONDecodeError and the parse_constant rejection.
        raise ValueError(f"Invalid package JSON line from DNF5 daemon: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("DNF5 daemon package stream item is not a JSON object.")
    return payload


def _parse_int_field(
    raw_value: Any,
    *,
    field_name: str,
    minimum: int = 0,
    title: str = "DNF5 daemon returned invalid history data",
    source: str = "History.list",
) -> int:
    if isinstance(raw_value, (bool, float)) or raw_value is None:
        raise Dnf5DaemonCallError(
            title,
            f"{source} returned an invalid {field_name}.",
        )
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise Dnf5DaemonCallError(
            title,
            f"{source} returned a non-integer {field_name}.",
        ) from exc
    if parsed < minimum:
        raise Dnf5DaemonCallError(
            title,
            f"{source} returned an out-of-range {field_name}.",
        )
    return parsed


def _assemble_optional_evr(
    raw_pkg: Mapping[str, Any],
    *,
    title: str = "DNF5 daemon returned invalid history data",
    source: str = "History.list",
) -> str:
    evr = _as_text(
        _unwrap_or_call_error(raw_pkg.get("evr", ""), title=title, source=source)
    ).strip()
    if evr:
        return evr
    version = _as_text(
        _unwrap_or_call_error(raw_pkg.get("version", ""), title=title, source=source)
    ).strip()
    if not version:
        return ""
    release = _as_text(
        _unwrap_or_call_error(raw_pkg.get("release", ""), title=title, source=source)
    ).strip()
    epoch = _normalise_rpm_epoch(
        _unwrap_or_call_error(raw_pkg.get("epoch", ""), title=title, source=source)
    )
    vr = f"{version}-{release}" if release else version
    if epoch != "0":
        return f"{epoch}:{vr}"
    return vr


def _parse_history_package_change(
    raw_pkg: Any,
    *,
    bucket_name: str,
    default_action: str,
) -> HistoryPackageChange | None:
    if isinstance(raw_pkg, str):
        name = raw_pkg.strip()
        return HistoryPackageChange(name=name, action=default_action) if name else None
    if not isinstance(raw_pkg, Mapping):
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid history data",
            f"History.list returned a non-map package item in {bucket_name}.",
        )

    def _unwrap(value: Any) -> Any:
        return _unwrap_or_call_error(
            value,
            title="DNF5 daemon returned invalid history data",
            source="History.list",
        )

    name = _as_text(_unwrap(raw_pkg.get("name", ""))).strip()
    if not name:
        return None
    arch = _as_text(_unwrap(raw_pkg.get("arch", ""))).strip()
    evr = _assemble_optional_evr(raw_pkg)
    original_evr = _as_text(_unwrap(raw_pkg.get("original_evr", ""))).strip()
    repo_id = sanitize_display_text(
        _as_text(
            _unwrap(raw_pkg.get("repo_id", raw_pkg.get("repository", "")))
        ).strip(),
        max_length=256,
    )
    action = _as_text(_unwrap(raw_pkg.get("action", ""))).strip() or default_action
    reason = _as_text(_unwrap(raw_pkg.get("reason", ""))).strip()
    return HistoryPackageChange(
        name=name,
        arch=arch,
        evr=evr,
        original_evr=original_evr,
        repo_id=repo_id,
        action=action,
        reason=reason,
    )


def _parse_history_transactions(
    response: tuple[Any, ...],
) -> tuple[DnfHistoryTransaction, ...]:
    """Validate and convert ``History.list`` output into typed history transactions."""
    if len(response) != 1:
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid history data",
            "History.list did not return exactly one array.",
        )

    transactions: list[DnfHistoryTransaction] = []
    for raw in _require_sequence(response[0], "history transactions"):
        if not isinstance(raw, Mapping):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid history data",
                "History.list returned a non-map item.",
            )
        tx_id = _parse_int_field(raw.get("id"), field_name="transaction id", minimum=1)
        start_time = _parse_int_field(
            raw.get("start", 0), field_name="start timestamp", minimum=0
        )
        end_time = _parse_int_field(
            raw.get("end", start_time), field_name="end timestamp", minimum=0
        )

        def _unwrap_hist(value: Any) -> Any:
            return _unwrap_or_call_error(
                value,
                title="DNF5 daemon returned invalid history data",
                source="History.list",
            )

        command_line = (
            sanitize_display_text(
                _as_text(_unwrap_hist(raw.get("description", ""))).strip(),
                max_length=1024,
            )
            or "System Action"
        )
        status = sanitize_display_text(
            _as_text(_unwrap_hist(raw.get("status", ""))).strip(),
            max_length=128,
        )
        raw_user_id = _unwrap_hist(raw.get("user_id"))
        user_id: int | None = None
        if raw_user_id is not None:
            user_id = _parse_int_field(raw_user_id, field_name="user id", minimum=0)
        releasever = sanitize_display_text(
            _as_text(_unwrap_hist(raw.get("releasever", ""))).strip(),
            max_length=64,
        )
        comment = sanitize_display_text(
            _as_text(_unwrap_hist(raw.get("comment", ""))).strip(),
            max_length=512,
        )

        altered_count = 0
        actions: list[str] = []
        packages: list[HistoryPackageChange] = []
        has_package_lists = False
        for key, label in _HISTORY_ACTION_KEYS:
            bucket = raw.get(key)
            if bucket is None:
                continue
            has_package_lists = True
            items = _require_sequence(bucket, f"history {key}")
            if items:
                parsed_count = 0
                for raw_pkg in items:
                    parsed_pkg = _parse_history_package_change(
                        raw_pkg, bucket_name=key, default_action=label
                    )
                    if parsed_pkg is not None:
                        packages.append(parsed_pkg)
                        parsed_count += 1
                if parsed_count:
                    altered_count += parsed_count
                    actions.append(label)

        if not has_package_lists and "altered" in raw:
            altered_count = _parse_int_field(
                raw.get("altered"), field_name="altered count", minimum=0
            )

        packages.sort(
            key=lambda pkg: (
                _HISTORY_PACKAGE_ACTION_ORDER.get(pkg.action.strip().casefold(), 99),
                pkg.name.casefold(),
                pkg.arch.casefold(),
            )
        )

        transactions.append(
            DnfHistoryTransaction(
                transaction_id=tx_id,
                command_line=command_line,
                start_time=start_time,
                end_time=end_time,
                status=status,
                altered_count=altered_count,
                actions=tuple(actions),
                packages=tuple(packages),
                user_id=user_id,
                releasever=releasever,
                comment=comment,
            )
        )

    transactions.sort(key=lambda tx: tx.transaction_id, reverse=True)
    return tuple(transactions)


def _parse_recent_change_bucket(
    raw_items: Any,
    *,
    change_type: str,
) -> tuple[RecentPackageChange, ...]:
    items = _require_sequence(raw_items, f"recent_changes {change_type}")
    parsed: list[RecentPackageChange] = []

    def _unwrap_recent(value: Any) -> Any:
        return _unwrap_or_call_error(
            value,
            title="DNF5 daemon returned invalid recent changes",
            source="History.recent_changes",
        )

    for raw_item in items:
        if not isinstance(raw_item, Mapping):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid recent changes",
                f"History.recent_changes returned a non-map item in {change_type}.",
            )
        name = _as_text(_unwrap_recent(raw_item.get("name", ""))).strip()
        if not name:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid recent changes",
                f"History.recent_changes item in {change_type} is missing its package name.",
            )
        arch = _as_text(_unwrap_recent(raw_item.get("arch", ""))).strip()
        evr = _assemble_optional_evr(
            raw_item,
            title="DNF5 daemon returned invalid recent changes",
            source="History.recent_changes",
        )
        original_evr = _as_text(
            _unwrap_recent(raw_item.get("original_evr", ""))
        ).strip()
        original_arch = _as_text(
            _unwrap_recent(raw_item.get("original_arch", ""))
        ).strip()
        summary = sanitize_display_text(
            _as_text(_unwrap_recent(raw_item.get("summary", ""))).strip(),
            max_length=512,
        )
        from_repo = sanitize_display_text(
            _as_text(_unwrap_recent(raw_item.get("from_repo_id", ""))).strip(),
            max_length=256,
        )
        repo_id = from_repo or sanitize_display_text(
            _as_text(
                _unwrap_recent(raw_item.get("repo_id", raw_item.get("repository", "")))
            ).strip(),
            max_length=256,
        )
        reason = _as_text(_unwrap_recent(raw_item.get("reason", ""))).strip()
        raw_tx_time = _unwrap_recent(raw_item.get("transaction_time"))
        tx_time = (
            _parse_int_field(
                raw_tx_time,
                field_name="transaction timestamp",
                minimum=0,
                title="DNF5 daemon returned invalid recent changes",
                source="History.recent_changes",
            )
            if raw_tx_time is not None
            else 0
        )
        raw_advisories = _unwrap_recent(raw_item.get("advisories"))
        advisories: tuple[str, ...] = ()
        if raw_advisories is not None:
            adv_seq = _require_sequence(
                raw_advisories, f"recent_changes {change_type} advisories"
            )
            advisories = tuple(
                dict.fromkeys(
                    adv_id
                    for adv_id in (
                        _as_text(_unwrap_recent(item)).strip() for item in adv_seq
                    )
                    if adv_id
                )
            )
        parsed.append(
            RecentPackageChange(
                change_type=change_type,
                name=name,
                arch=arch,
                evr=evr,
                original_evr=original_evr,
                original_arch=original_arch,
                summary=summary,
                repo_id=repo_id,
                reason=reason,
                transaction_time=tx_time,
                advisories=advisories,
            )
        )
    parsed.sort(
        key=lambda item: (
            -item.transaction_time,
            item.name.casefold(),
            item.arch.casefold(),
        )
    )
    return tuple(parsed)


def _parse_recent_changes(response: tuple[Any, ...]) -> RecentChangesSummary:
    """Validate and convert ``History.recent_changes`` output into typed changes."""
    if len(response) != 1 or not isinstance(response[0], Mapping):
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid recent changes",
            "History.recent_changes did not return a single changeset map.",
        )
    changeset = response[0]
    buckets: dict[str, tuple[RecentPackageChange, ...]] = {}
    for key in ("installed", "removed", "upgraded", "downgraded"):
        raw_bucket = changeset.get(key)
        buckets[key] = (
            _parse_recent_change_bucket(raw_bucket, change_type=key)
            if raw_bucket is not None
            else ()
        )
    return RecentChangesSummary(
        installed=buckets["installed"],
        removed=buckets["removed"],
        upgraded=buckets["upgraded"],
        downgraded=buckets["downgraded"],
    )


_COMPS_PACKAGE_TYPE_LABELS: Final[Mapping[str, int]] = MappingProxyType(
    {
        "conditional": COMPS_PACKAGE_TYPE_CONDITIONAL,
        "default": COMPS_PACKAGE_TYPE_DEFAULT,
        "mandatory": COMPS_PACKAGE_TYPE_MANDATORY,
        "optional": COMPS_PACKAGE_TYPE_OPTIONAL,
    }
)
_COMPS_PACKAGE_TYPE_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"[,|+\s]+")


def _parse_comps_package_type(raw_type: Any) -> int:
    """Decode ``libdnf5::comps::PackageType`` bitmasks or string tier names."""
    if isinstance(raw_type, (bool, float)) or raw_type is None:
        return 0
    if isinstance(raw_type, int):
        return max(0, int(raw_type))
    if isinstance(raw_type, str):
        text = raw_type.strip().lower()
        if not text:
            return 0
        if text.isascii() and text.isdigit():
            try:
                return int(text)
            except ValueError:
                return 0
        flags = 0
        for token in _COMPS_PACKAGE_TYPE_SPLIT_RE.split(text):
            flags |= _COMPS_PACKAGE_TYPE_LABELS.get(token, 0)
        return flags
    try:
        return max(0, int(raw_type or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _parse_comps_groups(response: tuple[Any, ...]) -> tuple[DnfCompsGroup, ...]:
    """Decode ``org.rpm.dnf.v0.comps.Group.list`` output into typed groups."""
    if len(response) != 1:
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid group data",
            "comps.Group.list did not return exactly one array.",
        )

    def _unwrap_group(value: Any) -> Any:
        return _unwrap_or_call_error(
            value,
            title="DNF5 daemon returned invalid group data",
            source="comps.Group.list",
        )

    groups: list[DnfCompsGroup] = []
    for raw in _require_sequence(response[0], "comps groups"):
        if not isinstance(raw, Mapping):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid group data",
                "comps.Group.list returned a non-map item.",
            )
        groupid = _as_text(_unwrap_group(raw.get("groupid", ""))).strip()
        if not groupid:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid group data",
                "A comps group entry is missing its groupid.",
            )
        name = _as_text(_unwrap_group(raw.get("name", ""))).strip()
        description = _as_text(_unwrap_group(raw.get("description", ""))).strip()
        translated_name = _as_text(
            _unwrap_group(raw.get("translated_name", ""))
        ).strip()
        translated_description = _as_text(
            _unwrap_group(raw.get("translated_description", ""))
        ).strip()
        raw_order_int = _unwrap_group(raw.get("order_int", 0))
        if isinstance(raw_order_int, (bool, float)) or raw_order_int is None:
            order_int = 0
        else:
            try:
                order_int = int(raw_order_int or 0)
            except (TypeError, ValueError, OverflowError):
                order_int = 0
        langonly = _as_text(_unwrap_group(raw.get("langonly", ""))).strip()
        is_default = bool(_unwrap_group(raw.get("default", False)))
        reason = _as_text(_unwrap_group(raw.get("reason", ""))).strip()
        installed = bool(_unwrap_group(raw.get("installed", False)))
        uservisible = bool(_unwrap_group(raw.get("uservisible", False)))

        raw_repos = _unwrap_group(raw.get("repos", ()))
        repos: list[str] = []
        if raw_repos is not None:
            for repo_entry in _require_sequence(raw_repos, "comps group repos"):
                repo_id = _as_text(_unwrap_group(repo_entry)).strip()
                if repo_id:
                    repos.append(repo_id)

        raw_packages = _unwrap_group(raw.get("packages", ()))
        packages: list[DnfCompsPackage] = []
        if raw_packages is not None:
            for pkg_entry in _require_sequence(raw_packages, "comps group packages"):
                if isinstance(pkg_entry, str):
                    pkg_name = pkg_entry.strip()
                    if pkg_name:
                        packages.append(DnfCompsPackage(name=pkg_name))
                    continue
                if not isinstance(pkg_entry, Mapping):
                    raise Dnf5DaemonCallError(
                        "DNF5 daemon returned invalid group data",
                        "A comps group package entry is not a map.",
                    )
                pkg_name = _as_text(_unwrap_group(pkg_entry.get("name", ""))).strip()
                if not pkg_name:
                    continue
                raw_type = _unwrap_group(pkg_entry.get("type", 0))
                package_type = _parse_comps_package_type(raw_type)
                condition = _as_text(
                    _unwrap_group(pkg_entry.get("condition", ""))
                ).strip()
                packages.append(
                    DnfCompsPackage(
                        name=pkg_name,
                        package_type=package_type,
                        condition=condition,
                    )
                )

        groups.append(
            DnfCompsGroup(
                groupid=groupid,
                name=name,
                installed=installed,
                uservisible=uservisible,
                repos=tuple(repos),
                packages=tuple(packages),
                description=description,
                translated_name=translated_name,
                translated_description=translated_description,
                order_int=order_int,
                langonly=langonly,
                is_default=is_default,
                reason=reason,
            )
        )
    return tuple(groups)


_OFFLINE_TEST_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"offline\s+rpm\s+transaction\s+test\s+failed\s+with\s+code\s+(-?\d+)\.?",
    re.IGNORECASE | re.ASCII,
)

# Maps ``libdnf5::base::Transaction::TransactionRunResult`` integer values to
# clear explanations when ``dnf5daemon-server`` throws ``ERROR_TRANSACTION``
# without detailed RPM test problem lines (see rpm-software-management/dnf5#2416).
_TRANSACTION_RUN_RESULT_DETAILS: Final[Mapping[int, tuple[str, str]]] = (
    MappingProxyType(
        {
            1: (
                "This transaction has already been run (code 1: ERROR_RERUN).",
                "Resolve a fresh transaction plan and try staging again.",
            ),
            2: (
                "Dependency resolution problems remained in the transaction (code 2: ERROR_RESOLVE).",
                "Discard this plan, refresh package metadata, and resolve again before staging.",
            ),
            3: (
                "Failed to obtain the RPM transaction lock because another package operation is in progress (code 3: ERROR_LOCK).",
                "Wait for other package managers or background updates to finish, then resolve and stage this transaction again.",
            ),
            4: (
                "The RPM pre-transaction check failed (code 4: ERROR_CHECK).",
                "",
            ),
            5: (
                "The RPM transaction test failed (code 5: ERROR_RPM_RUN).",
                "",
            ),
            6: (
                "Package OpenPGP signature verification failed (code 6: ERROR_GPG_CHECK).",
                "Verify that the required repository signing keys are imported and trusted, or inspect the local RPM package signature before staging again.",
            ),
            7: (
                "Installed system packages changed after this transaction plan was resolved (code 7: ERROR_SYSTEM_CHANGED).",
                "Refresh package metadata in Dendro and resolve a new transaction plan before staging again.",
            ),
        }
    )
)


def _offline_rpm_diagnostic_guidance(request: TransactionRequest | None) -> str:
    if request is not None and request.is_system_upgrade:
        terminal_hint = (
            "Check available disk space with 'df -h', or run "
            f"'sudo dnf5 system-upgrade download --releasever={request.system_upgrade_releasever}' "
            "in a terminal to inspect the exact RPM test error."
        )
    elif request is not None and request.upgrade_all:
        terminal_hint = (
            "Check available disk space with 'df -h', or run 'sudo dnf5 upgrade --offline' "
            "in a terminal to inspect the exact RPM test error."
        )
    else:
        terminal_hint = (
            "Check available disk space with 'df -h', or test the equivalent operation with "
            "'dnf5' ('--offline') in a terminal to inspect the exact RPM test error."
        )
    return (
        "Fedora's DNF5 daemon does not currently report individual RPM test failures "
        "over D-Bus. Common causes include insufficient free disk space on '/' or '/boot', "
        "file conflicts between packages, or RPM-level dependency errors.\n\n"
        f"{terminal_hint}"
    )


def _format_offline_transaction_error(
    error: Dnf5DaemonCallError,
    request: TransactionRequest | None = None,
) -> Dnf5DaemonCallError:
    """Enrich opaque ``Goal.do_transaction(offline=True)`` RPM test errors."""
    if isinstance(error, Dnf5DaemonUnsupportedError):
        return error

    raw_detail = (error.detail or "").strip()
    code_match = _OFFLINE_TEST_CODE_RE.search(raw_detail)
    is_transaction_error = error.dbus_name == TRANSACTION_ERROR
    if not is_transaction_error and code_match is None:
        return error

    non_empty_lines = [line for line in raw_detail.splitlines() if line.strip()]
    if len(non_empty_lines) > 1:
        return Dnf5DaemonCallError(
            "Offline transaction staging failed",
            "The daemon's offline RPM transaction test failed. "
            "No transaction was scheduled for the next boot.\n\n"
            f"{raw_detail}",
            dbus_name=error.dbus_name,
        )

    code: int | None = None
    if code_match is not None:
        try:
            code = int(code_match.group(1))
        except ValueError:
            code = None
    if code is not None:
        summary, specific_guidance = _TRANSACTION_RUN_RESULT_DETAILS.get(
            code,
            (
                f"The daemon's offline RPM transaction test failed (code {code}).",
                "",
            ),
        )
        guidance = specific_guidance or _offline_rpm_diagnostic_guidance(request)
    else:
        lowered = raw_detail.casefold()
        if (
            "transaction lock" in lowered
            or "another transaction is in progress" in lowered
        ):
            summary = "Failed to obtain the RPM transaction lock because another package operation is in progress."
            guidance = (
                "Wait for other package managers or background updates to finish, "
                "then resolve and stage this transaction again."
            )
        elif "signature verification failed" in lowered or "openpgp" in lowered:
            summary = "Package OpenPGP signature verification failed."
            guidance = (
                "Verify that the required repository signing keys are imported and trusted, "
                "or inspect the local RPM package signature before staging again."
            )
        elif "system repository has changed" in lowered:
            summary = "Installed system packages changed after this transaction plan was resolved."
            guidance = (
                "Refresh package metadata in Dendro and resolve a new transaction plan "
                "before staging again."
            )
        else:
            summary = "The RPM transaction test failed during offline staging."
            guidance = _offline_rpm_diagnostic_guidance(request)

    paragraphs = [
        f"{summary} No transaction was scheduled for the next boot.",
        guidance,
    ]
    if raw_detail:
        paragraphs.append(f"Daemon message: {raw_detail}")

    return Dnf5DaemonCallError(
        "Offline transaction staging failed",
        "\n\n".join(paragraphs),
        dbus_name=error.dbus_name,
    )


def _offline_status_phase(raw_status: str, *, pending: bool) -> OfflineTransactionPhase:
    normalized = raw_status.strip().casefold()
    if not normalized:
        return (
            OfflineTransactionPhase.READY if pending else OfflineTransactionPhase.NONE
        )
    if normalized == "ready" or (normalized == "pending" and pending):
        return OfflineTransactionPhase.READY
    if normalized == "download-complete":
        return OfflineTransactionPhase.DOWNLOAD_COMPLETE
    if normalized == "download-incomplete":
        return OfflineTransactionPhase.DOWNLOAD_INCOMPLETE
    if normalized == "transaction-incomplete":
        return OfflineTransactionPhase.TRANSACTION_INCOMPLETE
    if normalized == "invalidated":
        return OfflineTransactionPhase.INVALIDATED
    return OfflineTransactionPhase.UNKNOWN


def _parse_offline_status(response: Sequence[Any]) -> OfflineTransactionStatus:
    """Validate and decode ``org.rpm.dnf.v0.Offline.get_status()``."""
    if (
        len(response) != 2
        or not isinstance(response[0], bool)
        or not isinstance(response[1], Mapping)
    ):
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid offline status",
            "Offline.get_status did not return a pending flag and a status map.",
        )

    pending = response[0]
    unwrapped = {
        str(key): _unwrap_or_call_error(
            value,
            title="DNF5 daemon returned invalid offline status",
            source="Offline.get_status",
        )
        for key, value in response[1].items()
    }
    raw_status = sanitize_display_text(
        _as_text(unwrapped.get("status")), max_length=120
    )
    phase = _offline_status_phase(raw_status, pending=pending)
    return OfflineTransactionStatus(
        pending=pending,
        status=raw_status,
        phase=phase,
        cachedir=sanitize_display_text(
            _as_text(unwrapped.get("cachedir")), max_length=512
        ),
        target_releasever=sanitize_display_text(
            _as_text(unwrapped.get("target_releasever")), max_length=64
        ),
        system_releasever=sanitize_display_text(
            _as_text(unwrapped.get("system_releasever")), max_length=64
        ),
        verb=sanitize_display_text(_as_text(unwrapped.get("verb")), max_length=64),
        cmd_line=sanitize_display_text(
            _as_text(unwrapped.get("cmd_line")), max_length=512
        ),
        poweroff_after=unwrapped.get("poweroff_after") is True,
        module_platform_id=sanitize_display_text(
            _as_text(unwrapped.get("module_platform_id")), max_length=128
        ),
    )


def _parse_offline_action_result(method_label: str, response: Sequence[Any]) -> None:
    """Validate ``(b success, s error_msg)`` returned by ``Offline.*`` mutations."""
    if len(response) != 2 or not isinstance(response[0], bool):
        raise Dnf5DaemonCallError(
            "DNF5 daemon returned invalid offline operation result",
            f"{method_label} did not return a boolean success flag and diagnostic message.",
        )
    if not response[0]:
        detail = sanitize_display_text(_as_text(response[1]), max_length=512)
        raise Dnf5DaemonCallError(
            f"Could not {method_label}",
            detail or f"The DNF5 daemon rejected {method_label}.",
        )


_SOLVER_RULE_TEMPLATES: Final[Mapping[int, tuple[int, str]]] = MappingProxyType(
    {
        DNFProblemRule.RULE_DISTUPGRADE: (
            1,
            "{0} does not belong to a distupgrade repository",
        ),
        DNFProblemRule.RULE_INFARCH: (2, "{0} from {1} has inferior architecture"),
        DNFProblemRule.RULE_UPDATE: (0, "problem with installed package"),
        DNFProblemRule.RULE_JOB: (0, "conflicting requests"),
        DNFProblemRule.RULE_JOB_UNSUPPORTED: (0, "unsupported request"),
        DNFProblemRule.RULE_JOB_NOTHING_PROVIDES_DEP: (
            1,
            "nothing provides requested {0}",
        ),
        DNFProblemRule.RULE_JOB_UNKNOWN_PACKAGE: (1, "package {0} does not exist"),
        DNFProblemRule.RULE_JOB_PROVIDED_BY_SYSTEM: (
            1,
            "{0} is provided by the system",
        ),
        DNFProblemRule.RULE_PKG: (0, "some dependency problem"),
        DNFProblemRule.RULE_BEST_1: (
            1,
            "cannot install the best update candidate for package {0}",
        ),
        DNFProblemRule.RULE_BEST_2: (
            0,
            "cannot install the best candidate for the job",
        ),
        DNFProblemRule.RULE_PKG_NOT_INSTALLABLE_1: (
            2,
            "package {0} from {1} is filtered out by modular filtering",
        ),
        DNFProblemRule.RULE_PKG_NOT_INSTALLABLE_2: (
            2,
            "package {0} from {1} does not have a compatible architecture",
        ),
        DNFProblemRule.RULE_PKG_NOT_INSTALLABLE_3: (
            2,
            "package {0} from {1} is not installable",
        ),
        DNFProblemRule.RULE_PKG_NOT_INSTALLABLE_4: (
            2,
            "package {0} from {1} is filtered out by exclude filtering",
        ),
        DNFProblemRule.RULE_PKG_NOTHING_PROVIDES_DEP: (
            3,
            "nothing provides {0} needed by {1} from {2}",
        ),
        DNFProblemRule.RULE_PKG_SAME_NAME: (
            4,
            "cannot install both {0} from {1} and {2} from {3}",
        ),
        DNFProblemRule.RULE_PKG_CONFLICTS: (
            5,
            "package {0} from {1} conflicts with {2} provided by {3} from {4}",
        ),
        DNFProblemRule.RULE_PKG_INSTALLED_CONFLICTS: (
            4,
            "installed package {0} conflicts with {1} provided by {2} from {3}",
        ),
        DNFProblemRule.RULE_PKG_OBSOLETES: (
            5,
            "package {0} from {1} obsoletes {2} provided by {3} from {4}",
        ),
        DNFProblemRule.RULE_PKG_INSTALLED_OBSOLETES: (
            4,
            "installed package {0} obsoletes {1} provided by {2} from {3}",
        ),
        DNFProblemRule.RULE_PKG_IMPLICIT_OBSOLETES: (
            5,
            "package {0} from {1} implicitly obsoletes {2} provided by {3} from {4}",
        ),
        DNFProblemRule.RULE_PKG_REQUIRES: (
            3,
            "package {1} from {2} requires {0}, but none of the providers can be installed",
        ),
        DNFProblemRule.RULE_PKG_INSTALLED_REQUIRES: (
            2,
            "installed package {1} requires {0}, but none of the providers can be installed",
        ),
        DNFProblemRule.RULE_PKG_SELF_CONFLICT: (
            3,
            "package {0} from {1} conflicts with {2} provided by itself",
        ),
        DNFProblemRule.RULE_YUMOBS: (
            5,
            "both package {0} from {1} and {3} from {4} obsolete {2}",
        ),
        DNFProblemRule.RULE_MODULE_DISTUPGRADE: (
            1,
            "module {0} does not belong to a distupgrade repository",
        ),
        DNFProblemRule.RULE_MODULE_INFARCH: (1, "module {0} has inferior architecture"),
        DNFProblemRule.RULE_MODULE_UPDATE: (1, "problem with installed module {0}"),
        DNFProblemRule.RULE_MODULE_JOB: (0, "conflicting requests"),
        DNFProblemRule.RULE_MODULE_JOB_UNSUPPORTED: (0, "unsupported request"),
        DNFProblemRule.RULE_MODULE_JOB_NOTHING_PROVIDES_DEP: (
            1,
            "nothing provides requested {0}",
        ),
        DNFProblemRule.RULE_MODULE_JOB_UNKNOWN_PACKAGE: (
            1,
            "module {0} does not exist",
        ),
        DNFProblemRule.RULE_MODULE_JOB_PROVIDED_BY_SYSTEM: (
            1,
            "{0} is provided by the system",
        ),
        DNFProblemRule.RULE_MODULE_PKG: (0, "some dependency problem"),
        DNFProblemRule.RULE_MODULE_BEST_1: (
            1,
            "cannot install the best update candidate for module {0}",
        ),
        DNFProblemRule.RULE_MODULE_BEST_2: (
            0,
            "cannot install the best candidate for the job",
        ),
        DNFProblemRule.RULE_MODULE_PKG_NOT_INSTALLABLE_1: (1, "module {0} is disabled"),
        DNFProblemRule.RULE_MODULE_PKG_NOT_INSTALLABLE_2: (
            1,
            "module {0} does not have a compatible architecture",
        ),
        DNFProblemRule.RULE_MODULE_PKG_NOT_INSTALLABLE_3: (
            1,
            "module {0} is not installable",
        ),
        DNFProblemRule.RULE_MODULE_PKG_NOT_INSTALLABLE_4: (1, "module {0} is disabled"),
        DNFProblemRule.RULE_MODULE_PKG_NOTHING_PROVIDES_DEP: (
            2,
            "nothing provides {0} needed by module {1}",
        ),
        DNFProblemRule.RULE_MODULE_PKG_SAME_NAME: (
            2,
            "cannot install both modules {0} and {1}",
        ),
        DNFProblemRule.RULE_MODULE_PKG_CONFLICTS: (
            3,
            "module {0} conflicts with {1} provided by {2}",
        ),
        DNFProblemRule.RULE_MODULE_PKG_OBSOLETES: (
            3,
            "module {0} obsoletes {1} provided by {2}",
        ),
        DNFProblemRule.RULE_MODULE_PKG_INSTALLED_OBSOLETES: (
            3,
            "installed module {0} obsoletes {1} provided by {2}",
        ),
        DNFProblemRule.RULE_MODULE_PKG_IMPLICIT_OBSOLETES: (
            3,
            "module {0} implicitly obsoletes {1} provided by {2}",
        ),
        DNFProblemRule.RULE_MODULE_PKG_REQUIRES: (
            2,
            "module {1} requires {0}, but none of the providers can be installed",
        ),
        DNFProblemRule.RULE_MODULE_PKG_SELF_CONFLICT: (
            2,
            "module {1} conflicts with {0} provided by itself",
        ),
        DNFProblemRule.RULE_MODULE_YUMOBS: (
            3,
            "both module {0} and {2} obsolete {1}",
        ),
    }
)

_PROTECTED_RULE_PREFIXES: Final[Mapping[int, str]] = MappingProxyType(
    {
        DNFProblemRule.RULE_PKG_REMOVAL_OF_PROTECTED: (
            "The operation would result in removing the following protected packages: {}"
        ),
        DNFProblemRule.RULE_PKG_REMOVAL_OF_RUNNING_KERNEL: (
            "The operation would result in removing of running kernel: {}"
        ),
        DNFProblemRule.RULE_PKG_BROKEN_DEPS_OF_PROTECTED: (
            "The operation would result in broken dependencies for the following protected packages: {}"
        ),
    }
)

_GOAL_ACTION_NAMES: Final[Mapping[int, str]] = MappingProxyType(
    {
        DNFGoalAction.INSTALL: "install",
        DNFGoalAction.INSTALL_OR_REINSTALL: "install",
        DNFGoalAction.INSTALL_VIA_PROVIDE: "install",
        DNFGoalAction.INSTALL_BY_COMPS: "group install",
        DNFGoalAction.REINSTALL: "reinstall",
        DNFGoalAction.UPGRADE: "upgrade",
        DNFGoalAction.UPGRADE_MINIMAL: "upgrade-minimal",
        DNFGoalAction.UPGRADE_ALL: "upgrade",
        DNFGoalAction.UPGRADE_ALL_MINIMAL: "upgrade-minimal",
        DNFGoalAction.DISTRO_SYNC: "distro-sync",
        DNFGoalAction.DISTRO_SYNC_ALL: "distro-sync",
        DNFGoalAction.DOWNGRADE: "downgrade",
        DNFGoalAction.REMOVE: "remove",
        DNFGoalAction.RESOLVE: "resolve",
        DNFGoalAction.REASON_CHANGE: "reason change",
        DNFGoalAction.ENABLE: "module enable",
        DNFGoalAction.DISABLE: "module disable",
        DNFGoalAction.RESET: "module reset",
        DNFGoalAction.REPLAY_PARSE: "replay parse",
        DNFGoalAction.REPLAY_INSTALL: "replay install",
        DNFGoalAction.REPLAY_REMOVE: "replay remove",
        DNFGoalAction.REPLAY_UPGRADE: "replay upgrade",
        DNFGoalAction.REPLAY_REINSTALL: "replay reinstall",
        DNFGoalAction.REPLAY_REASON_CHANGE: "replay reason change",
        DNFGoalAction.REPLAY_REASON_OVERRIDE: "replay reason override",
        DNFGoalAction.REVERT_COMPS_UPGRADE: "revert group upgrade",
        DNFGoalAction.INSTALL_DEBUG: "debuginfo install",
        DNFGoalAction.MERGE: "merge",
    }
)


def _format_solver_rule(rule_code: int, elements: Sequence[str]) -> str:
    """Format one ``libdnf5::ProblemRules`` rule entry with strict bounds checks."""
    clean = [sanitize_display_text(_as_text(item), max_length=256) for item in elements]
    non_empty = [item for item in clean if item]
    if rule_code in {DNFProblemRule.RULE_UNKNOWN, DNFProblemRule.RULE_MODULE_UNKNOWN}:
        return non_empty[0] if non_empty else "unknown solver problem"
    if rule_code in _PROTECTED_RULE_PREFIXES:
        joined = ", ".join(non_empty) or "unknown package"
        return _PROTECTED_RULE_PREFIXES[rule_code].format(joined)

    entry = _SOLVER_RULE_TEMPLATES.get(rule_code)
    if entry is not None:
        expected_arity, template = entry
        if len(clean) >= expected_arity:
            return template.format(*clean[:expected_arity])

    if non_empty:
        return f"Solver rule {rule_code}: {', '.join(non_empty)}"
    return f"Solver rule {rule_code}"


def _format_solver_problems(
    groups: Sequence[Sequence[DnfSolverProblemRule]],
) -> str:
    """Format ``Goal.get_transaction_problems()[*]['solver_problems']`` cleanly."""
    if not groups:
        return ""
    lines: list[str] = []
    for index, group in enumerate(groups, start=1):
        lines.append(f"Problem {index}:")
        for idx, rule in enumerate(group):
            prefix = "  - " if idx == 0 else "    - "
            lines.append(f"{prefix}{rule.message}")
    return "\n".join(lines)


def _format_goal_problem(
    action: int,
    problem: int,
    *,
    spec: str,
    additional_data: Sequence[str],
    to_repo_ids: Sequence[str],
    solver_problems: Sequence[Sequence[DnfSolverProblemRule]],
) -> str:
    """Format a structured ``Goal.get_transaction_problems()`` entry for display."""
    clean_spec = sanitize_display_text(spec, max_length=512)
    clean_extra = [
        text
        for item in additional_data
        if (text := sanitize_display_text(item, max_length=256))
    ]
    clean_repos = [
        text
        for repo in to_repo_ids
        if (text := sanitize_display_text(repo, max_length=128))
    ]
    action_name = _GOAL_ACTION_NAMES.get(action, f"action {action}")
    solver_text = _format_solver_problems(solver_problems)

    if problem & DNFGoalProblem.SOLVER_ERROR:
        return solver_text or "Transaction dependency resolution failed."
    if problem & DNFGoalProblem.SOLVER_PROBLEM_STRICT_RESOLVEMENT:
        return solver_text or "Strict dependency resolution failed."
    if problem & DNFGoalProblem.MODULE_SOLVER_ERROR:
        return (
            f"Modular dependency problems:\n{solver_text}"
            if solver_text
            else "Modular dependency problems occurred."
        )
    if problem & DNFGoalProblem.MODULE_SOLVER_ERROR_LATEST:
        return (
            f"Modular dependency problems with the latest modules:\n{solver_text}"
            if solver_text
            else "Modular dependency problems with the latest modules."
        )
    if problem & DNFGoalProblem.MODULE_SOLVER_ERROR_DEFAULTS:
        return (
            f"Modular dependency problems with the defaults:\n{solver_text}"
            if solver_text
            else "Modular dependency problems with the defaults."
        )
    if problem & DNFGoalProblem.NOT_FOUND:
        return (
            f"No match for argument: {clean_spec}"
            if clean_spec
            else "No matching package was found."
        )
    if problem & DNFGoalProblem.NOT_FOUND_IN_REPOSITORIES:
        repos = ", ".join(clean_repos) or "selected repositories"
        return f"No match for argument '{clean_spec}' in repositories '{repos}'"
    if problem & DNFGoalProblem.NOT_FOUND_IN_ADVISORIES:
        return (
            f"No match for argument '{clean_spec}' in selected advisories"
            if clean_spec
            else "No match in selected advisories"
        )
    if problem & DNFGoalProblem.NOT_FOUND_DEBUGINFO:
        return f"No debuginfo package match for argument: {clean_spec}"
    if problem & DNFGoalProblem.NOT_FOUND_DEBUGSOURCE:
        return f"No debugsource package match for argument: {clean_spec}"
    if problem & DNFGoalProblem.NOT_INSTALLED:
        return f"Packages for argument '{clean_spec}' available, but not installed."
    if problem & DNFGoalProblem.NOT_INSTALLED_FOR_ARCHITECTURE:
        return f"Packages for argument '{clean_spec}' available, but installed for a different architecture."
    if problem & DNFGoalProblem.ONLY_SRC:
        return f"Argument '{clean_spec}' matches only source packages."
    if problem & DNFGoalProblem.EXCLUDED:
        return f"Argument '{clean_spec}' matches only excluded packages."
    if problem & DNFGoalProblem.EXCLUDED_VERSIONLOCK:
        return f"Argument '{clean_spec}' matches only packages excluded by versionlock."
    if problem & DNFGoalProblem.HINT_ICASE:
        hint = clean_extra[0] if clean_extra else clean_spec
        return f"Maybe you meant: {hint}"
    if problem & DNFGoalProblem.HINT_ALTERNATIVES:
        alts = ", ".join(clean_extra)
        return f"Alternatives for '{clean_spec}': {alts}" if alts else clean_spec
    if problem & DNFGoalProblem.INSTALLED_LOWEST_VERSION:
        pkg = clean_extra[0] if clean_extra else clean_spec
        return f'The lowest available version of the "{pkg}" package is already installed, cannot downgrade it.'
    if problem & DNFGoalProblem.INSTALLED_IN_DIFFERENT_VERSION:
        if action == DNFGoalAction.REINSTALL and clean_extra:
            return (
                f"Installed packages for argument '{clean_spec}' are not available in repositories "
                f"in the same version, available versions: {', '.join(clean_extra)}, cannot reinstall."
            )
        return f"Packages for argument '{clean_spec}' installed and available, but in a different version."
    if problem & DNFGoalProblem.NOT_AVAILABLE:
        return f"Packages for argument '{clean_spec}' installed, but not available."
    if problem & DNFGoalProblem.ALREADY_INSTALLED:
        pkg = clean_extra[0] if clean_extra else clean_spec
        if action == DNFGoalAction.REASON_CHANGE and clean_extra:
            return f'Package "{clean_spec}" is already installed with reason "{clean_extra[0]}".'
        return f'Package "{pkg}" is already installed.'
    if problem & DNFGoalProblem.UNSUPPORTED_ACTION:
        return f'{action_name} action for argument "{clean_spec}" is not supported.'
    if problem & DNFGoalProblem.MULTIPLE_STREAMS:
        return f"Unable to resolve argument '{clean_spec}': multiple non-enabled module streams matched."
    if problem & DNFGoalProblem.MODULE_CANNOT_SWITH_STREAMS:
        return f"The operation would result in switching module '{clean_spec}' stream."
    if problem & DNFGoalProblem.OVERLIMIT_INSTALLONLY:
        return (
            f"Installonly package limit reached while resolving '{clean_spec}'."
            if clean_spec
            else "Installonly package limit reached."
        )
    if problem & DNFGoalProblem.MALFORMED:
        return (
            f"Malformed specification: {clean_spec}"
            if clean_spec
            else "Malformed request."
        )
    if problem & DNFGoalProblem.MERGE_ERROR:
        return f"Transaction merge failed: {', '.join(clean_extra) or clean_spec}"
    if problem & DNFGoalProblem.EXTRA:
        return f"Unexpected extra element in transaction: {clean_spec}"
    if solver_text:
        return solver_text
    if clean_spec:
        return (
            f"Transaction problem ({action_name}, code {problem}) for '{clean_spec}'."
        )
    return f"Transaction problem ({action_name}, code {problem})."


def _parse_solver_problems(
    raw_groups: Any,
) -> tuple[tuple[DnfSolverProblemRule, ...], ...]:
    if raw_groups is None:
        return ()
    groups_seq = _require_sequence(raw_groups, "solver_problems")
    parsed_groups: list[tuple[DnfSolverProblemRule, ...]] = []
    for raw_group in groups_seq:
        rules_seq = _require_sequence(raw_group, "solver problem group")
        parsed_rules: list[DnfSolverProblemRule] = []
        for raw_rule in rules_seq:
            pair = _require_sequence(raw_rule, "solver problem rule")
            if (
                len(pair) != 2
                or isinstance(pair[0], bool)
                or not isinstance(pair[0], int)
            ):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned invalid transaction problems",
                    "A solver problem rule entry did not contain (rule_code, elements).",
                )
            rule_code = int(pair[0])
            raw_elements = _require_sequence(pair[1], "solver rule elements")
            elements = tuple(
                sanitize_display_text(_as_text(item), max_length=256)
                for item in raw_elements
            )
            parsed_rules.append(
                DnfSolverProblemRule(
                    rule=rule_code,
                    elements=elements,
                    message=_format_solver_rule(rule_code, elements),
                )
            )
        if parsed_rules:
            parsed_groups.append(tuple(parsed_rules))
    return tuple(parsed_groups)


def _parse_transaction_problems(raw_problems: Any) -> tuple[DnfTransactionProblem, ...]:
    """Validate and decode ``org.rpm.dnf.v0.Goal.get_transaction_problems()``."""
    entries = _require_sequence(raw_problems, "transaction problems")
    parsed: list[DnfTransactionProblem] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid transaction problems",
                "Goal.get_transaction_problems returned a non-mapping entry.",
            )
        unwrapped = {
            str(key): _unwrap_or_call_error(
                val,
                title="DNF5 daemon returned invalid transaction problems",
                source="Goal.get_transaction_problems",
            )
            for key, val in entry.items()
        }
        action = unwrapped.get("action")
        problem = unwrapped.get("problem")
        if (
            isinstance(action, bool)
            or not isinstance(action, int)
            or action < 0
            or isinstance(problem, bool)
            or not isinstance(problem, int)
            or problem < 0
        ):
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid transaction problems",
                "A Goal.get_transaction_problems entry is missing integer 'action' or 'problem'.",
            )
        spec = sanitize_display_text(_as_text(unwrapped.get("spec")), max_length=512)
        raw_extra = unwrapped.get("additional_data")
        additional_data = (
            tuple(
                sanitize_display_text(_as_text(item), max_length=256)
                for item in _require_sequence(raw_extra, "additional_data")
            )
            if raw_extra is not None
            else ()
        )
        raw_settings = unwrapped.get("goal_job_settings")
        to_repo_ids: tuple[str, ...] = ()
        if isinstance(raw_settings, Mapping):
            raw_repos = raw_settings.get("to_repo_ids")
            if raw_repos is not None:
                to_repo_ids = tuple(
                    sanitize_display_text(_as_text(item), max_length=128)
                    for item in _require_sequence(raw_repos, "to_repo_ids")
                )
        solver_problems = _parse_solver_problems(unwrapped.get("solver_problems"))
        message = _format_goal_problem(
            int(action),
            int(problem),
            spec=spec,
            additional_data=additional_data,
            to_repo_ids=to_repo_ids,
            solver_problems=solver_problems,
        )
        parsed.append(
            DnfTransactionProblem(
                action=int(action),
                problem=int(problem),
                spec=spec,
                additional_data=additional_data,
                to_repo_ids=to_repo_ids,
                solver_problems=solver_problems,
                message=message,
            )
        )
    return tuple(parsed)


def _format_problem_summaries(
    problems: Sequence[DnfTransactionProblem],
) -> tuple[str, ...]:
    """Extract clean ordered display messages from structured transaction problems."""
    messages: list[str] = []
    for item in problems:
        text = item.message.strip()
        if text:
            messages.append(text)
    return tuple(messages)


__all__ = [
    "_advisory_affected_packages",
    "_advisory_references",
    "_extract_repository_urls",
    "_format_offline_transaction_error",
    "_format_problem_summaries",
    "_key_import_arguments",
    "_key_import_prompt",
    "_offline_rpm_diagnostic_guidance",
    "_parse_advisories",
    "_parse_comps_groups",
    "_parse_fd_package_json_line",
    "_parse_history_transactions",
    "_parse_offline_action_result",
    "_parse_offline_status",
    "_parse_package_records",
    "_parse_recent_changes",
    "_parse_transaction_item",
    "_parse_transaction_problems",
]
