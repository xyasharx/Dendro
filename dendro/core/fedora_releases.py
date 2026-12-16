# dendro/core/fedora_releases.py
"""Detect the running Fedora release and discover upgrade targets safely.

Current release metadata comes strictly from local read-only ``os-release``
files (or informational daemon offline status when running inside Flatpak).
Available target releases are fetched over HTTPS from Fedora's public Bodhi and
``releases.json`` feeds in a background worker, falling back deterministically to
local ``N+1`` / ``N+2`` / ``rawhide`` suggestions whenever offline or blocked.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from typing import Any, Final
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.dnf5daemon_types import (
    Dnf5DaemonValidationError,
    OfflineTransactionStatus,
    _normalise_releasever,
)
from dendro.core.host_environment import (
    OS_RELEASE_PATHS,
    HostEnvironmentProbe,
    SystemHostEnvironmentProbe,
    parse_os_release,
    sanitize_display_text,
)
from dendro.core.http_utils import (
    HttpsOnlyRedirectHandler,
    build_strict_https_opener,
    read_bounded_stream,
)
from dendro.core.i18n import tr
from dendro.core.process_utils import is_running_in_flatpak
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

FLATPAK_HOST_OS_RELEASE_PATH: Final[str] = "/run/host/os-release"
FLATPAK_HOST_OS_RELEASE_PATHS: Final[tuple[str, ...]] = (
    FLATPAK_HOST_OS_RELEASE_PATH,
    "/run/host/etc/os-release",
    "/run/host/usr/lib/os-release",
)
BODHI_RELEASES_URL: Final[str] = (
    "https://bodhi.fedoraproject.org/releases/"
    "?state=current&state=frozen&state=pending&rows_per_page=100"
)
BODHI_SINGLE_RELEASE_URL_TEMPLATE: Final[str] = (
    "https://bodhi.fedoraproject.org/releases/F{version}"
)
FEDORA_RELEASES_JSON_URL: Final[str] = "https://fedoraproject.org/releases.json"

MAX_BODHI_PAGES: Final[int] = 5
MAX_RELEASE_METADATA_BYTES: Final[int] = 2 * 1024 * 1024
MAX_REDIRECT_BODY_BYTES: Final[int] = 64 * 1024
MAX_REDIRECTS: Final[int] = 3
NETWORK_TIMEOUT_SECONDS: Final[float] = 6.0
NETWORK_TOTAL_TIMEOUT_SECONDS: Final[float] = 10.0
SUPPORT_ENDING_SOON_DAYS: Final[int] = 30

_SAFE_RELEASEVER_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$", re.ASCII
)
_NUMERIC_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^(\d+)(?:\b.*)?$", re.ASCII)
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$", re.ASCII)
_PRERELEASE_TAG_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:beta|alpha|rc\d*|test|branched)\b", re.IGNORECASE | re.ASCII
)
_BYTES_OR_STR: Final[tuple[type[Any], ...]] = (str, bytes, bytearray, memoryview)
_MAX_BODHI_ENTRIES: Final[int] = MAX_BODHI_PAGES * 200
_monotonic = time.monotonic


def _is_ascii_digits(value: str) -> bool:
    return bool(value) and value.isascii() and value.isdigit()


def parse_iso_support_date(raw_value: str) -> date | None:
    """Parse a strict ISO 8601 ``YYYY-MM-DD`` date from ``os-release`` or Bodhi."""
    if not isinstance(raw_value, str):
        return None
    cleaned = sanitize_display_text(raw_value, max_length=32).strip()
    if not _ISO_DATE_RE.fullmatch(cleaned):
        return None
    try:
        return date.fromisoformat(cleaned)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class CurrentFedoraRelease:
    """Informational snapshot of the running host release."""

    distro_id: str = ""
    version_id: str = ""
    pretty_name: str = ""
    variant_id: str = ""
    support_end: str = ""
    support_end_source: str = ""
    is_archived_upstream: bool = False

    @property
    def is_fedora(self) -> bool:
        return self.distro_id.casefold() == "fedora"

    @property
    def is_rawhide(self) -> bool:
        return self.version_id.casefold() == "rawhide"

    @property
    def numeric_version(self) -> int | None:
        return int(self.version_id) if _is_ascii_digits(self.version_id) else None

    @property
    def support_end_date(self) -> date | None:
        return parse_iso_support_date(self.support_end)

    @property
    def display_label(self) -> str:
        if self.pretty_name:
            return self.pretty_name
        if self.version_id:
            return tr("Fedora Linux {version}").format(version=self.version_id)
        return tr("Fedora Linux (release unknown)")

    def with_upstream_support_info(
        self,
        *,
        support_end: str = "",
        is_archived: bool = False,
    ) -> CurrentFedoraRelease:
        """Return an updated snapshot enriched with upstream Bodhi EOL metadata.

        Local ``SUPPORT_END`` from ``os-release`` remains authoritative when set
        so the displayed date matches ``hostnamectl`` immediately; upstream
        Bodhi ``eol`` fills in the date whenever local ``os-release`` omits it.
        """
        merged_archived = self.is_archived_upstream or bool(is_archived)
        parsed_upstream = parse_iso_support_date(support_end)
        if self.support_end_date is not None or parsed_upstream is None:
            if merged_archived == self.is_archived_upstream:
                return self
            return replace(self, is_archived_upstream=merged_archived)
        return replace(
            self,
            support_end=parsed_upstream.isoformat(),
            support_end_source="bodhi",
            is_archived_upstream=merged_archived,
        )


@dataclass(frozen=True, slots=True)
class FedoraSupportStatus:
    """Evaluated support lifecycle state for the currently installed OS."""

    state: str  # "supported", "ending_soon", "eol", "rolling", "unknown"
    tone: str  # "ok", "warn", "error", "info"
    support_end: str = ""
    days_remaining: int | None = None
    source: str = ""
    is_archived: bool = False


def evaluate_current_release_support(
    current: CurrentFedoraRelease,
    *,
    today: date | None = None,
) -> FedoraSupportStatus:
    """Evaluate OS support status using ``os-release(5)`` ``SUPPORT_END`` semantics.

    Per ``os-release(5)``, ``SUPPORT_END`` specifies the first day on which
    support is *not* provided, so ``today >= support_end`` indicates EOL.
    """
    active_today = today if today is not None else datetime.now(UTC).astimezone().date()
    parsed_date = current.support_end_date

    if current.is_rawhide and parsed_date is None and not current.is_archived_upstream:
        return FedoraSupportStatus(
            state="rolling",
            tone="info",
            source=current.support_end_source,
        )

    if parsed_date is not None:
        days = (parsed_date - active_today).days
        iso_date = parsed_date.isoformat()
        if days <= 0 or current.is_archived_upstream:
            return FedoraSupportStatus(
                state="eol",
                tone="error",
                support_end=iso_date,
                days_remaining=days,
                source=current.support_end_source,
                is_archived=current.is_archived_upstream,
            )
        if days <= SUPPORT_ENDING_SOON_DAYS:
            return FedoraSupportStatus(
                state="ending_soon",
                tone="warn",
                support_end=iso_date,
                days_remaining=days,
                source=current.support_end_source,
            )
        return FedoraSupportStatus(
            state="supported",
            tone="ok",
            support_end=iso_date,
            days_remaining=days,
            source=current.support_end_source,
        )

    if current.is_archived_upstream:
        return FedoraSupportStatus(
            state="eol",
            tone="error",
            source=current.support_end_source or "bodhi",
            is_archived=True,
        )

    return FedoraSupportStatus(
        state="unknown",
        tone="info",
        source=current.support_end_source,
    )


@dataclass(frozen=True, slots=True)
class FedoraTargetRelease:
    """One candidate Fedora target ``$releasever`` for ``Rpm.system_upgrade``."""

    releasever: str
    label: str
    status: str
    status_badge: str
    detail: str
    eol: str = ""
    is_prerelease: bool = False


@dataclass(frozen=True, slots=True)
class FedoraReleaseDiscoveryResult:
    """Outcome of online + local Fedora target release discovery."""

    targets: tuple[FedoraTargetRelease, ...]
    source: str  # "online" or "local"
    notice: str = ""
    current_support_end: str = ""
    current_release_archived: bool = False


def detect_current_fedora_release(
    probe: HostEnvironmentProbe | None = None,
    *,
    in_flatpak: bool | None = None,
    offline_status: OfflineTransactionStatus | None = None,
) -> CurrentFedoraRelease:
    """Read host ``os-release`` metadata safely without touching capability gates."""
    active_probe = probe if probe is not None else SystemHostEnvironmentProbe()
    sandboxed = is_running_in_flatpak() if in_flatpak is None else bool(in_flatpak)
    candidate_paths = FLATPAK_HOST_OS_RELEASE_PATHS if sandboxed else OS_RELEASE_PATHS

    fields: dict[str, str] = {}
    for path in candidate_paths:
        content = active_probe.read_bounded_text(path, 64 * 1024)
        if content:
            fields = parse_os_release(content)
            break

    distro_id = sanitize_display_text(fields.get("ID", ""), max_length=32).lower()
    version_id = sanitize_display_text(fields.get("VERSION_ID", ""), max_length=32)
    pretty_name = sanitize_display_text(fields.get("PRETTY_NAME", ""), max_length=120)
    variant_id = sanitize_display_text(fields.get("VARIANT_ID", ""), max_length=48)
    parsed_support_end = parse_iso_support_date(fields.get("SUPPORT_END", ""))
    support_end = parsed_support_end.isoformat() if parsed_support_end else ""
    support_end_source = "os-release" if support_end else ""

    if (
        not version_id
        and offline_status is not None
        and offline_status.system_releasever
    ):
        version_id = sanitize_display_text(
            offline_status.system_releasever, max_length=32
        )
        if not distro_id:
            distro_id = "fedora"

    return CurrentFedoraRelease(
        distro_id=distro_id,
        version_id=version_id,
        pretty_name=pretty_name,
        variant_id=variant_id,
        support_end=support_end,
        support_end_source=support_end_source,
    )


def validate_target_releasever(
    target_releasever: str, current: CurrentFedoraRelease
) -> tuple[str, str, str]:
    """Validate a target ``$releasever`` and return ``(normalized, error, warning)``."""
    stripped = target_releasever.strip() if isinstance(target_releasever, str) else ""
    if not stripped:
        return "", tr("Select or enter a target Fedora release version."), ""
    try:
        normalized = _normalise_releasever(stripped)
    except (Dnf5DaemonValidationError, ValueError) as exc:
        detail = getattr(exc, "detail", str(exc))
        return "", detail, ""

    if current.version_id and normalized.casefold() == current.version_id.casefold():
        return (
            normalized,
            tr(
                "Target release {target} matches the currently running system version. "
                "Choose a newer Fedora release."
            ).format(target=normalized),
            "",
        )

    if (
        current.numeric_version is not None
        and _is_ascii_digits(normalized)
        and int(normalized) < current.numeric_version
    ):
        return (
            normalized,
            tr(
                "Target release {target} is older than the running Fedora {current}. "
                "DNF5 system release upgrades only move forward."
            ).format(target=normalized, current=current.version_id),
            "",
        )

    warning = ""
    if normalized.casefold() == "rawhide":
        warning = tr(
            "Fedora Rawhide is the rolling development branch and can experience "
            "frequent breakage or dependency churn."
        )
    elif (
        current.numeric_version is not None
        and _is_ascii_digits(normalized)
        and int(normalized) - current.numeric_version > 2
    ):
        warning = tr(
            "Jumping more than two Fedora releases in a single step is untested upstream; "
            "consider upgrading sequentially (N+1 or N+2)."
        )
    return normalized, "", warning


def _fedora_numbered_release_label(version: str) -> str:
    """Return the consistent localized display name for a numbered Fedora OS."""
    return tr("Fedora Linux {version}").format(version=version)


def build_local_fallback_targets(
    current: CurrentFedoraRelease,
) -> tuple[FedoraTargetRelease, ...]:
    """Build deterministic N+1, N+2, and Rawhide candidates from local OS info."""
    if current.is_rawhide:
        return ()
    if current.numeric_version is None:
        return ()
    n = current.numeric_version
    return (
        FedoraTargetRelease(
            releasever=str(n + 1),
            label=_fedora_numbered_release_label(str(n + 1)),
            status="suggested",
            status_badge=tr("Next Release"),
            detail=tr("Standard next major Fedora release upgrade target (N+1)."),
            is_prerelease=False,
        ),
        FedoraTargetRelease(
            releasever=str(n + 2),
            label=_fedora_numbered_release_label(str(n + 2)),
            status="branched",
            status_badge=tr("N+2 / Branched"),
            detail=tr(
                "Two-release jump or upcoming branched Fedora release (if available on mirrors)."
            ),
            is_prerelease=True,
        ),
        FedoraTargetRelease(
            releasever="rawhide",
            label=tr("Fedora Rawhide"),
            status="rawhide",
            status_badge=tr("Development"),
            detail=tr(
                "Rolling development branch; intended for testing and early adopters."
            ),
            is_prerelease=True,
        ),
    )


def _target_sort_key(target: FedoraTargetRelease) -> tuple[int, int, int, str]:
    tier_order = {
        "stable": 0,
        "suggested": 1,
        "beta": 2,
        "branched": 3,
        "rawhide": 4,
    }.get(target.status, 5)
    is_numeric = 0 if _is_ascii_digits(target.releasever) else 1
    numeric = int(target.releasever) if _is_ascii_digits(target.releasever) else 999_999
    return (is_numeric, numeric, tier_order, target.releasever.casefold())


def merge_canonical_upgrade_targets(
    targets: Sequence[FedoraTargetRelease],
    current: CurrentFedoraRelease,
) -> tuple[FedoraTargetRelease, ...]:
    """Ensure ``N+1``, ``N+2``, and ``rawhide`` stay available alongside online results.

    Bodhi omits ``rawhide`` (it does not manage Rawhide updates) and may omit
    ``N+2`` before branching, while ``releases.json`` omits both ``rawhide`` and
    un-composed ``N+2`` branches. Online metadata stays authoritative for every
    releasever it provides; missing canonical candidates are merged in without
    re-introducing archived versions older than the lowest active stable target.
    """
    candidates: dict[str, FedoraTargetRelease] = {}
    for target in targets:
        key = target.releasever.casefold()
        if key and key not in candidates:
            candidates[key] = target

    if not current.is_rawhide and current.numeric_version is not None:
        stable_versions = [
            int(target.releasever)
            for target in candidates.values()
            if _is_ascii_digits(target.releasever) and target.status == "stable"
        ]
        min_stable = min(stable_versions) if stable_versions else None
        for fallback in build_local_fallback_targets(current):
            key = fallback.releasever.casefold()
            if key in candidates:
                continue
            if (
                _is_ascii_digits(fallback.releasever)
                and min_stable is not None
                and int(fallback.releasever) < min_stable
            ):
                continue
            candidates[key] = fallback

    return tuple(sorted(candidates.values(), key=_target_sort_key))


def _is_valid_candidate_version(version: str, current: CurrentFedoraRelease) -> bool:
    if not version or not _SAFE_RELEASEVER_RE.fullmatch(version):
        return False
    if ".." in version:
        return False
    is_rawhide = version.casefold() == "rawhide"
    is_digits = _is_ascii_digits(version)
    if not is_digits and not is_rawhide:
        return False
    if current.version_id and version.casefold() == current.version_id.casefold():
        return False
    if (
        current.numeric_version is not None
        and is_digits
        and int(version) <= current.numeric_version
    ):
        return False
    return not (current.is_rawhide and is_digits)


def _parse_bodhi_entry_fields(
    entry: Mapping[str, Any],
) -> tuple[str, str, str, str, str] | None:
    """Return ``(version, state, eol_iso, name, long_name)`` for a Fedora entry."""
    id_prefix = str(entry.get("id_prefix") or "").strip().upper()
    if id_prefix != "FEDORA":
        return None
    raw_version = sanitize_display_text(
        str(entry.get("version") or ""), max_length=32
    ).strip()
    if not raw_version:
        return None
    version = (
        raw_version.lower() if raw_version.casefold() == "rawhide" else raw_version
    )
    state = str(entry.get("state") or "").strip().casefold()
    parsed_eol = parse_iso_support_date(str(entry.get("eol") or ""))
    eol_iso = parsed_eol.isoformat() if parsed_eol is not None else ""
    name = sanitize_display_text(str(entry.get("name") or ""), max_length=32).strip()
    long_name = sanitize_display_text(
        str(entry.get("long_name") or ""), max_length=80
    ).strip()
    return (version, state, eol_iso, name, long_name)


def parse_bodhi_current_release_support(
    payload: Any, current: CurrentFedoraRelease
) -> tuple[str, bool, bool]:
    """Extract ``(eol_iso, is_archived, matched)`` for ``current`` from Bodhi JSON."""
    if not current.version_id or not isinstance(payload, Mapping):
        return ("", False, False)

    entries: list[Mapping[str, Any]] = []
    raw_releases = payload.get("releases")
    if not isinstance(raw_releases, _BYTES_OR_STR) and isinstance(
        raw_releases, Sequence
    ):
        entries = [entry for entry in raw_releases if isinstance(entry, Mapping)]
    elif "version" in payload:
        entries = [payload]

    target_version = current.version_id.casefold()
    preferred_name = f"f{target_version}" if target_version != "rawhide" else "rawhide"
    fallback_match: tuple[str, bool] | None = None

    for entry in entries:
        parsed = _parse_bodhi_entry_fields(entry)
        if parsed is None:
            continue
        version, state, eol_iso, name, _long_name = parsed
        if version.casefold() != target_version:
            continue
        is_archived = state == "archived"
        if name.casefold() == preferred_name:
            return (eol_iso, is_archived, True)
        if fallback_match is None or (eol_iso and not fallback_match[0]):
            fallback_match = (eol_iso, is_archived)

    if fallback_match is not None:
        return (fallback_match[0], fallback_match[1], True)
    return ("", False, False)


def parse_bodhi_releases(
    payload: Any, current: CurrentFedoraRelease
) -> tuple[FedoraTargetRelease, ...]:
    """Parse Fedora releases from Bodhi's ``/releases/`` JSON payload."""
    if not isinstance(payload, Mapping):
        return ()
    raw_releases = payload.get("releases")
    if isinstance(raw_releases, _BYTES_OR_STR) or not isinstance(
        raw_releases, Sequence
    ):
        return ()

    candidates: dict[str, FedoraTargetRelease] = {}
    for entry in raw_releases:
        if not isinstance(entry, Mapping):
            continue
        parsed = _parse_bodhi_entry_fields(entry)
        if parsed is None:
            continue
        version, state, eol, name, long_name = parsed
        if not _is_valid_candidate_version(version, current):
            continue
        if state not in {"current", "frozen", "pending"}:
            continue

        if version == "rawhide":
            label = long_name or tr("Fedora Rawhide")
            status = "rawhide"
            status_badge = tr("Development")
            detail = tr(
                "Rolling development branch reported by Fedora Bodhi (unstable)."
            )
            is_prerelease = True
        elif state == "current":
            label = _fedora_numbered_release_label(version)
            status = "stable"
            status_badge = tr("Stable")
            detail = (
                tr("Supported stable release (EOL {eol}).").format(eol=eol)
                if eol
                else tr("Supported stable Fedora release.")
            )
            is_prerelease = False
        elif state == "frozen":
            label = _fedora_numbered_release_label(version)
            status = "beta"
            status_badge = tr("Beta / Freeze")
            detail = tr("Pre-release milestone currently in Fedora release freeze.")
            is_prerelease = True
        else:
            label = _fedora_numbered_release_label(version)
            status = "branched"
            status_badge = tr("Branched")
            detail = tr("Upcoming branched Fedora release prior to final release.")
            is_prerelease = True

        candidate = FedoraTargetRelease(
            releasever=version,
            label=label,
            status=status,
            status_badge=status_badge,
            detail=detail,
            eol=eol,
            is_prerelease=is_prerelease,
        )
        existing = candidates.get(version)
        preferred_name = "rawhide" if version == "rawhide" else f"f{version.casefold()}"
        replace_existing = existing is None or (
            existing.is_prerelease and not candidate.is_prerelease
        )
        if (
            not replace_existing
            and existing is not None
            and existing.is_prerelease == candidate.is_prerelease
        ):
            replace_existing = bool(candidate.eol and not existing.eol) or (
                name.casefold() == preferred_name
                and bool(candidate.eol or not existing.eol)
            )
        if replace_existing:
            candidates[version] = candidate

    return tuple(sorted(candidates.values(), key=_target_sort_key))


def parse_fedora_releases_json(
    payload: Any, current: CurrentFedoraRelease
) -> tuple[FedoraTargetRelease, ...]:
    """Parse Fedora targets from ``https://fedoraproject.org/releases.json``."""
    if isinstance(payload, _BYTES_OR_STR) or not isinstance(payload, Sequence):
        return ()

    candidates: dict[str, FedoraTargetRelease] = {}
    for entry in payload:
        if not isinstance(entry, Mapping):
            continue
        raw_version = sanitize_display_text(
            str(entry.get("version") or ""), max_length=48
        ).strip()
        if not raw_version:
            continue
        lowered = raw_version.casefold()
        if lowered == "rawhide":
            version = "rawhide"
            is_prerelease = True
        else:
            match = _NUMERIC_PREFIX_RE.match(raw_version)
            if match is None:
                continue
            version = match.group(1)
            is_prerelease = _PRERELEASE_TAG_RE.search(raw_version) is not None
        if not _is_valid_candidate_version(version, current):
            continue

        if version == "rawhide":
            candidate = FedoraTargetRelease(
                releasever="rawhide",
                label=tr("Fedora Rawhide"),
                status="rawhide",
                status_badge=tr("Development"),
                detail=tr("Rolling development branch reported by Fedora metadata."),
                is_prerelease=True,
            )
        elif is_prerelease:
            candidate = FedoraTargetRelease(
                releasever=version,
                label=_fedora_numbered_release_label(version),
                status="beta",
                status_badge=tr("Beta / Pre-release"),
                detail=tr(
                    "Pre-release build ({raw}) listed in Fedora release metadata."
                ).format(raw=raw_version),
                is_prerelease=True,
            )
        else:
            candidate = FedoraTargetRelease(
                releasever=version,
                label=_fedora_numbered_release_label(version),
                status="stable",
                status_badge=tr("Stable"),
                detail=tr("Official Fedora release listed in Fedora release metadata."),
                is_prerelease=False,
            )

        existing = candidates.get(version)
        if existing is None or (existing.is_prerelease and not candidate.is_prerelease):
            candidates[version] = candidate

    return tuple(sorted(candidates.values(), key=_target_sort_key))


class _HTTPSOnlyRedirectHandler(HttpsOnlyRedirectHandler):
    """Allow at most ``MAX_REDIRECTS`` HTTPS redirects without credential leakage."""

    def __init__(self, cancellation: threading.Event, deadline: float) -> None:
        super().__init__(
            cancellation=cancellation,
            deadline=deadline,
            clock=lambda: _monotonic(),
            max_redirects=MAX_REDIRECTS,
            max_redirect_body_bytes=MAX_REDIRECT_BODY_BYTES,
            strip_sensitive_headers=True,
            on_cancelled=lambda: URLError(
                "Release metadata request cancelled or timed out"
            ),
            on_timeout=lambda: URLError(
                "Release metadata request cancelled or timed out"
            ),
            on_too_many_redirects=lambda: URLError("Too many HTTP redirects"),
        )


def _fetch_https_json(
    url: str,
    *,
    cancellation: threading.Event | None = None,
    deadline: float | None = None,
) -> Any:
    """Download and parse bounded UTF-8 JSON over HTTPS with strict verification."""
    if not isinstance(url, str) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"Unsupported URL scheme for release metadata: {url!r}")
    parsed = urlsplit(url)
    _ = parsed.port
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise ValueError(f"Unsupported URL scheme for release metadata: {url!r}")
    if any(ch.isspace() for ch in parsed.netloc):
        raise ValueError(f"Malformed URL for release metadata: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            "Refusing release metadata URL containing embedded credentials"
        )

    cancel_ev = cancellation if cancellation is not None else threading.Event()
    if cancel_ev.is_set():
        raise RuntimeError("Cancelled")

    now = _monotonic()
    effective_deadline = (
        deadline if deadline is not None else now + NETWORK_TOTAL_TIMEOUT_SECONDS
    )
    remaining = effective_deadline - now
    if remaining <= 0:
        raise TimeoutError("Timed out reading Fedora release metadata")
    socket_timeout = min(NETWORK_TIMEOUT_SECONDS, max(0.1, remaining))

    opener = build_strict_https_opener(
        _HTTPSOnlyRedirectHandler(cancel_ev, effective_deadline)
    )
    request = Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "Dendro",
        },
        method="GET",
    )
    with opener.open(request, timeout=socket_timeout) as response:
        status = getattr(response, "status", 200)
        if isinstance(status, int) and not isinstance(status, bool) and status != 200:
            raise URLError(f"Unexpected HTTP status {status}")
        final_parsed = urlsplit(str(getattr(response, "geturl", lambda: url)()))
        if final_parsed.scheme.casefold() != "https" or not final_parsed.hostname:
            raise URLError("Redirected outside HTTPS")
        headers = getattr(response, "headers", None)
        raw_length = headers.get("Content-Length") if headers is not None else None
        if isinstance(raw_length, str) and raw_length.strip():
            stripped_len = raw_length.strip()
            if (
                _is_ascii_digits(stripped_len)
                and int(stripped_len) > MAX_RELEASE_METADATA_BYTES
            ):
                raise ValueError("Fedora release metadata exceeded size limit")
        raw_bytes = read_bounded_stream(
            response,
            max_bytes=MAX_RELEASE_METADATA_BYTES,
            chunk_size=32 * 1024,
            cancellation=cancel_ev,
            deadline=effective_deadline,
            clock=lambda: _monotonic(),
            on_cancelled=lambda: RuntimeError("Cancelled"),
            on_timeout=lambda: TimeoutError(
                "Timed out reading Fedora release metadata"
            ),
            on_overflow=lambda: ValueError(
                "Fedora release metadata exceeded size limit"
            ),
        )
    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except RecursionError as exc:
        raise ValueError("Fedora release metadata JSON is too deeply nested") from exc


def _fetch_bodhi_releases_payload(
    fetcher: Callable[[str], Any],
    *,
    cancellation: threading.Event,
) -> Any:
    """Fetch Bodhi releases, following bounded pagination if ``pages > 1``."""
    payload = fetcher(BODHI_RELEASES_URL)
    if not isinstance(payload, Mapping):
        return payload

    raw_releases = payload.get("releases")
    total_pages = payload.get("pages")
    if (
        isinstance(raw_releases, _BYTES_OR_STR)
        or not isinstance(raw_releases, Sequence)
        or not isinstance(total_pages, int)
        or isinstance(total_pages, bool)
        or total_pages <= 1
    ):
        return payload

    combined = list(raw_releases[:_MAX_BODHI_ENTRIES])
    page_limit = min(total_pages, MAX_BODHI_PAGES)
    separator = "&" if "?" in BODHI_RELEASES_URL else "?"
    for page in range(2, page_limit + 1):
        if cancellation.is_set() or len(combined) >= _MAX_BODHI_ENTRIES:
            break
        try:
            next_payload = fetcher(f"{BODHI_RELEASES_URL}{separator}page={page}")
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError):
            break
        if not isinstance(next_payload, Mapping):
            break
        more_releases = next_payload.get("releases")
        if isinstance(more_releases, _BYTES_OR_STR) or not isinstance(
            more_releases, Sequence
        ):
            break
        remaining_slots = _MAX_BODHI_ENTRIES - len(combined)
        combined.extend(more_releases[:remaining_slots])
    return {**payload, "releases": combined}


def discover_fedora_releases(
    current: CurrentFedoraRelease,
    *,
    cancellation: threading.Event | None = None,
    json_fetcher: Callable[[str], Any] | None = None,
) -> FedoraReleaseDiscoveryResult:
    """Fetch upstream Fedora targets with deterministic local fallback."""
    cancel_ev = cancellation if cancellation is not None else threading.Event()
    if json_fetcher is not None:
        bodhi_fetcher = json_fetcher
        releases_fetcher = json_fetcher
    else:
        bodhi_deadline = _monotonic() + NETWORK_TOTAL_TIMEOUT_SECONDS

        def bodhi_fetcher(target_url: str) -> Any:
            return _fetch_https_json(
                target_url, cancellation=cancel_ev, deadline=bodhi_deadline
            )

        def releases_fetcher(target_url: str) -> Any:
            return _fetch_https_json(target_url, cancellation=cancel_ev)

    current_support_end = ""
    current_release_archived = False

    if not cancel_ev.is_set():
        try:
            bodhi_payload = _fetch_bodhi_releases_payload(
                bodhi_fetcher, cancellation=cancel_ev
            )
            targets = parse_bodhi_releases(bodhi_payload, current)
            current_support_end, current_release_archived, matched = (
                parse_bodhi_current_release_support(bodhi_payload, current)
            )
            if (
                not matched
                and not current.support_end
                and current.is_fedora
                and current.numeric_version is not None
                and not cancel_ev.is_set()
            ):
                try:
                    single_payload = bodhi_fetcher(
                        BODHI_SINGLE_RELEASE_URL_TEMPLATE.format(
                            version=current.numeric_version
                        )
                    )
                    current_support_end, current_release_archived, _ = (
                        parse_bodhi_current_release_support(single_payload, current)
                    )
                except (
                    HTTPError,
                    URLError,
                    TimeoutError,
                    OSError,
                    ValueError,
                    RuntimeError,
                ):
                    pass
            if targets:
                return FedoraReleaseDiscoveryResult(
                    targets=merge_canonical_upgrade_targets(targets, current),
                    source="online",
                    notice=tr("Loaded available Fedora releases from Bodhi metadata."),
                    current_support_end=current_support_end,
                    current_release_archived=current_release_archived,
                )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError):
            pass

    if not cancel_ev.is_set():
        try:
            releases_payload = releases_fetcher(FEDORA_RELEASES_JSON_URL)
            targets = parse_fedora_releases_json(releases_payload, current)
            if targets:
                return FedoraReleaseDiscoveryResult(
                    targets=merge_canonical_upgrade_targets(targets, current),
                    source="online",
                    notice=tr(
                        "Loaded available Fedora releases from Fedora release metadata."
                    ),
                    current_support_end=current_support_end,
                    current_release_archived=current_release_archived,
                )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, RuntimeError):
            pass

    fallback = build_local_fallback_targets(current)
    notice = (
        tr(
            "Online Fedora release metadata could not be reached; showing local release suggestions."
        )
        if fallback
        else tr(
            "Online Fedora release metadata could not be reached; enter the target release version manually."
        )
    )
    return FedoraReleaseDiscoveryResult(
        targets=fallback,
        source="local",
        notice=notice,
        current_support_end=current_support_end,
        current_release_archived=current_release_archived,
    )


class FedoraReleasesSignals(QObject):
    """Typed signal emitted when target release discovery finishes."""

    loaded = pyqtSignal(object)


class FedoraReleasesQueryWorker(ShutdownSafeRunnable):
    """Background worker discovering available Fedora target releases."""

    def __init__(
        self,
        current_release: CurrentFedoraRelease,
        *,
        json_fetcher: Callable[[str], Any] | None = None,
    ) -> None:
        super().__init__()
        self.signals = FedoraReleasesSignals()
        self._current_release = current_release
        self._json_fetcher = json_fetcher
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        result = discover_fedora_releases(
            self._current_release,
            cancellation=self._is_cancelled,
            json_fetcher=self._json_fetcher,
        )
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(result)


__all__ = (
    "BODHI_RELEASES_URL",
    "BODHI_SINGLE_RELEASE_URL_TEMPLATE",
    "FEDORA_RELEASES_JSON_URL",
    "FLATPAK_HOST_OS_RELEASE_PATH",
    "FLATPAK_HOST_OS_RELEASE_PATHS",
    "SUPPORT_ENDING_SOON_DAYS",
    "CurrentFedoraRelease",
    "FedoraReleaseDiscoveryResult",
    "FedoraReleasesQueryWorker",
    "FedoraReleasesSignals",
    "FedoraSupportStatus",
    "FedoraTargetRelease",
    "build_local_fallback_targets",
    "detect_current_fedora_release",
    "discover_fedora_releases",
    "evaluate_current_release_support",
    "merge_canonical_upgrade_targets",
    "parse_bodhi_current_release_support",
    "parse_bodhi_releases",
    "parse_fedora_releases_json",
    "parse_iso_support_date",
    "validate_target_releasever",
)
