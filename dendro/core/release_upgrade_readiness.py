"""Read-only preflight/readiness checks for Fedora system release upgrades.

This module collects best-effort safeguards before a release-upgrade plan is
staged. It never mutates DNF state, never runs privileged commands, and never
treats remote content as instructions. Checks are intentionally conservative:
when a fact cannot be verified (for example inside a Flatpak sandbox without
host filesystem access), the report marks that check as unavailable rather than
claiming success.
"""

from __future__ import annotations

import contextlib
import logging
import math
import os
import shutil
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.dnf5daemon_types import (
    Dnf5DaemonError,
    DnfRepository,
    TransactionPlan,
)
from dendro.core.fedora_releases import (
    FEDORA_RELEASES_JSON_URL,
    CurrentFedoraRelease,
)
from dendro.core.host_environment import (
    HostEnvironment,
    sanitize_display_text,
)
from dendro.core.http_utils import (
    HttpsOnlyRedirectHandler,
    build_strict_https_opener,
)
from dendro.core.i18n import tr
from dendro.core.process_utils import is_running_in_flatpak
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

NETWORK_PROBE_URL: Final[str] = FEDORA_RELEASES_JSON_URL
NETWORK_PROBE_TIMEOUT_SECONDS: Final[float] = 6.0
NETWORK_PROBE_TOTAL_TIMEOUT_SECONDS: Final[float] = 10.0
MAX_NETWORK_PROBE_BYTES: Final[int] = 64 * 1024
LOGGER = logging.getLogger(__name__)

# DNF5 offline/system-upgrade default storage locations (normal installroot).
# state/datadir:   /usr/lib/sysimage/libdnf5/offline
# packages/destdir: /var/lib/dnf/offline
_DEFAULT_DISK_PATHS: Final[tuple[tuple[str, str], ...]] = (
    ("/var/lib/dnf", "DNF package cache / offline download storage"),
    ("/usr/lib/sysimage/libdnf5", "DNF offline transaction state"),
    ("/", "Root filesystem"),
    ("/boot", "Boot filesystem (kernel/initramfs updates)"),
)

_FEDORA_OFFICIAL_REPO_IDS: Final[frozenset[str]] = frozenset(
    {
        "fedora",
        "fedora-cisco-openh264",
        "fedora-debuginfo",
        "fedora-source",
        "updates",
        "updates-debuginfo",
        "updates-source",
        "updates-testing",
        "updates-testing-debuginfo",
        "updates-testing-source",
        "updates-archive",
        "updates-archive-debuginfo",
        "updates-archive-source",
        "rawhide",
        "rawhide-debuginfo",
        "rawhide-source",
        "fedora-modular",
        "fedora-modular-debuginfo",
        "fedora-modular-source",
        "updates-modular",
        "updates-modular-debuginfo",
        "updates-modular-source",
        "updates-testing-modular",
        "updates-testing-modular-debuginfo",
        "updates-testing-modular-source",
    }
)

_FEDORA_OFFICIAL_DOMAINS: Final[tuple[str, ...]] = ("fedoraproject.org",)
_RPMFUSION_DOMAINS: Final[tuple[str, ...]] = ("rpmfusion.org",)


class ReadinessSeverity(StrEnum):
    """Severity for one release-upgrade readiness finding."""

    OK = "ok"
    INFO = "info"
    WARNING = "warning"
    BLOCKER = "blocker"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ReadinessFinding:
    """One user-visible readiness finding."""

    severity: ReadinessSeverity
    title: str
    detail: str
    guidance: str = ""


@dataclass(frozen=True, slots=True)
class RepoRiskSummary:
    """Classification of one configured DNF repository."""

    repo_id: str
    name: str
    enabled: bool
    origin: str  # "fedora" | "third_party" | "unknown"
    url_hint: str = ""
    repo_file: str = ""


@dataclass(frozen=True, slots=True)
class DiskSpaceCheck:
    """Available-space measurement for one relevant filesystem path."""

    path: str
    label: str
    available_bytes: int | None
    total_bytes: int | None = None
    mount_point: str = ""
    error: str = ""


@dataclass(frozen=True, slots=True)
class PlanRepoImpact:
    """Third-party/removal impact extracted from a resolved transaction plan."""

    third_party_package_nevras: tuple[str, ...] = ()
    removed_package_nevras: tuple[str, ...] = ()
    replaced_package_nevras: tuple[str, ...] = ()
    downgraded_package_nevras: tuple[str, ...] = ()
    total_third_party_count: int | None = None
    total_removed_count: int | None = None
    total_replaced_count: int | None = None
    total_downgraded_count: int | None = None


@dataclass(frozen=True, slots=True)
class ReleaseUpgradeReadinessReport:
    """Structured readiness report shown before a release-upgrade plan is staged."""

    target_releasever: str
    findings: tuple[ReadinessFinding, ...]
    repo_summaries: tuple[RepoRiskSummary, ...] = ()
    disk_checks: tuple[DiskSpaceCheck, ...] = ()
    plan_impact: PlanRepoImpact | None = None
    network_probe_url: str = ""
    network_available: bool | None = None

    @property
    def has_blockers(self) -> bool:
        return any(f.severity is ReadinessSeverity.BLOCKER for f in self.findings)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is ReadinessSeverity.WARNING)

    @property
    def blocker_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is ReadinessSeverity.BLOCKER)

    @property
    def enabled_third_party_repos(self) -> tuple[RepoRiskSummary, ...]:
        return tuple(
            r for r in self.repo_summaries if r.enabled and r.origin == "third_party"
        )

    @property
    def enabled_unknown_repos(self) -> tuple[RepoRiskSummary, ...]:
        return tuple(
            r for r in self.repo_summaries if r.enabled and r.origin == "unknown"
        )


def _safe_text(value: object, *, max_length: int = 300) -> str:
    if not isinstance(value, str):
        value = str(value or "")
    return sanitize_display_text(value, max_length=max_length).strip()


def _normalize_repo_id(repo_id: str) -> str:
    return _safe_text(repo_id, max_length=200).casefold().strip()


def _coerce_optional_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _url_host(url: str) -> str:
    if not isinstance(url, str):
        return ""
    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return ""
    return (host or "").casefold().rstrip(".")


def _host_matches_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _host_matches_any(host: str, domains: tuple[str, ...]) -> bool:
    return any(_host_matches_domain(host, domain) for domain in domains)


def classify_repo_origin(repo: DnfRepository) -> str:
    """Classify a DNF repository as Fedora-official, third-party, or unknown.

    Heuristic only: uses repo id and configured URLs/metalink/mirrorlist.
    Unknown is returned when there is no URL evidence and the id is not in the
    known Fedora set, so callers can surface it conservatively.
    """

    repo_id = _normalize_repo_id(repo.identifier)
    if repo_id in _FEDORA_OFFICIAL_REPO_IDS:
        return "fedora"

    urls: list[str] = [
        candidate
        for candidate in (*repo.urls, *repo.baseurls)
        if isinstance(candidate, str) and candidate.strip()
    ]
    if repo.metalink:
        urls.append(repo.metalink)
    if repo.mirrorlist:
        urls.append(repo.mirrorlist)
    if repo.baseurl:
        urls.append(repo.baseurl)

    saw_fedora = False
    saw_other = False
    for url in urls:
        host = _url_host(url)
        if not host:
            lowered = (url or "").strip()
            if lowered:
                # Non-URL/local source (e.g. file:// with empty host, or path).
                saw_other = True
            continue
        if _host_matches_any(host, _RPMFUSION_DOMAINS):
            saw_other = True
            continue
        if _host_matches_any(host, _FEDORA_OFFICIAL_DOMAINS):
            saw_fedora = True
        else:
            # A non-Fedora host is not official Fedora.
            saw_other = True

    if saw_fedora and not saw_other:
        return "fedora"
    if saw_other:
        return "third_party"
    # No URL evidence and not a known Fedora id (e.g. custom local repo id).
    return "unknown"


def summarize_repositories(
    repositories: Sequence[DnfRepository],
) -> tuple[RepoRiskSummary, ...]:
    summaries: list[RepoRiskSummary] = []
    for repo in repositories:
        origin = classify_repo_origin(repo)
        url_hint = ""
        for candidate in (*repo.urls, *repo.baseurls):
            if isinstance(candidate, str) and candidate.strip():
                url_hint = _safe_text(candidate, max_length=200)
                break
        if not url_hint:
            url_hint = _safe_text(
                repo.metalink or repo.mirrorlist or repo.baseurl, max_length=200
            )
        summaries.append(
            RepoRiskSummary(
                repo_id=_safe_text(repo.identifier, max_length=200),
                name=_safe_text(repo.name, max_length=200),
                enabled=bool(repo.enabled),
                origin=origin,
                url_hint=url_hint,
                repo_file=_safe_text(repo.repo_file, max_length=300),
            )
        )
    return tuple(summaries)


def _repo_risk_findings(summaries: Sequence[RepoRiskSummary]) -> list[ReadinessFinding]:
    findings: list[ReadinessFinding] = []
    enabled_third_party = [
        r for r in summaries if r.enabled and r.origin == "third_party"
    ]
    enabled_unknown = [r for r in summaries if r.enabled and r.origin == "unknown"]
    disabled_third_party = [
        r for r in summaries if not r.enabled and r.origin == "third_party"
    ]

    if enabled_third_party:
        names = ", ".join(r.repo_id for r in enabled_third_party[:8])
        if len(enabled_third_party) > 8:
            names = f"{names}, …"
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.WARNING,
                title=tr("Third-party repositories are enabled"),
                detail=tr(
                    "{count} enabled non-Fedora repository/repositories may affect the upgrade: {names}. "
                    "Third-party packages can block dependency resolution or replace Fedora packages."
                ).format(count=len(enabled_third_party), names=names),
                guidance=tr(
                    "Review these repositories before resolving. If the upgrade fails because of them, "
                    "retry with problematic repositories disabled temporarily (--disablerepo=...) or "
                    "remove conflicting third-party packages, then re-enable the repository after the upgrade."
                ),
            )
        )
    else:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.OK,
                title=tr("No enabled third-party repositories detected"),
                detail=tr(
                    "Enabled repositories appear to be Fedora-official based on their configured IDs/URLs."
                ),
            )
        )

    if enabled_unknown:
        names = ", ".join(r.repo_id for r in enabled_unknown[:8])
        if len(enabled_unknown) > 8:
            names = f"{names}, …"
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.INFO,
                title=tr("Some enabled repositories could not be classified"),
                detail=tr(
                    "{count} enabled repository/repositories could not be confirmed as Fedora-official: {names}. "
                    "They may be local or custom repositories."
                ).format(count=len(enabled_unknown), names=names),
                guidance=tr(
                    "Confirm these repositories provide packages compatible with the target Fedora release."
                ),
            )
        )

    if disabled_third_party:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.INFO,
                title=tr("Disabled third-party repositories present"),
                detail=tr(
                    "{count} third-party repository/repositories are configured but disabled. "
                    "Installed packages from those repositories can still affect the upgrade."
                ).format(count=len(disabled_third_party)),
            )
        )
    return findings


def _check_disk_space(
    *,
    in_flatpak: bool,
    disk_usage_fn: Callable[[str], Any] = shutil.disk_usage,
    exists_fn: Callable[[str], bool] = os.path.exists,
) -> tuple[DiskSpaceCheck, ...]:
    if in_flatpak:
        return ()

    checks: list[DiskSpaceCheck] = []
    seen_mount_devices: set[int] = set()
    use_real_fs = disk_usage_fn is shutil.disk_usage and exists_fn is os.path.exists
    for path, label in _DEFAULT_DISK_PATHS:
        if path != "/" and not exists_fn(path):
            # Skip optional paths (like /boot) when absent.
            if path == "/boot":
                continue
            # For expected DNF paths that don't exist yet, check their parent.
            probe_path = path
            while probe_path and probe_path != "/" and not exists_fn(probe_path):
                probe_path = os.path.dirname(probe_path)
            path_to_probe = probe_path or "/"
        else:
            path_to_probe = path

        try:
            usage = disk_usage_fn(path_to_probe)
            available = int(usage.free)
            total = int(usage.total)
        except OSError as exc:
            checks.append(
                DiskSpaceCheck(
                    path=path,
                    label=label,
                    available_bytes=None,
                    total_bytes=None,
                    error=_safe_text(str(exc), max_length=200),
                )
            )
            continue

        # Deduplicate by filesystem identity when probing the real host filesystem.
        st_dev: int | None = None
        if use_real_fs:
            try:
                st_dev = int(os.stat(path_to_probe).st_dev)
            except OSError:
                st_dev = None
        if st_dev is not None and st_dev in seen_mount_devices and path != "/":
            # Same filesystem as one already reported; keep /boot separate only if different.
            continue
        if st_dev is not None:
            seen_mount_devices.add(st_dev)

        mount_point = path_to_probe
        if use_real_fs:
            # Best-effort mount-point display.
            with contextlib.suppress(OSError):
                mount_point = os.path.realpath(path_to_probe)

        checks.append(
            DiskSpaceCheck(
                path=path,
                label=label,
                available_bytes=available,
                total_bytes=total,
                mount_point=mount_point,
            )
        )
    return tuple(checks)


def _disk_space_findings(
    checks: Sequence[DiskSpaceCheck],
    *,
    in_flatpak: bool,
    required_download_bytes: int | None = None,
    required_install_delta_bytes: int | None = None,
) -> list[ReadinessFinding]:
    findings: list[ReadinessFinding] = []
    if in_flatpak:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.UNAVAILABLE,
                title=tr("Disk space could not be verified from Flatpak"),
                detail=tr(
                    "Dendro is running inside a Flatpak sandbox and cannot read host filesystem free space. "
                    "The DNF5 daemon will still check space during download/transaction, but you should verify manually before staging."
                ),
                guidance=tr(
                    "On the host, check free space for /var/lib/dnf (download cache), /usr/lib/sysimage/libdnf5 (offline state), /, and /boot. "
                    "Example: df -h / /var/lib/dnf /usr/lib/sysimage/libdnf5 /boot"
                ),
            )
        )
        return findings

    if not checks:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.UNAVAILABLE,
                title=tr("Disk space could not be determined"),
                detail=tr("No filesystem paths could be probed for available space."),
                guidance=tr(
                    "Check free space manually with: df -h / /var/lib/dnf /usr/lib/sysimage/libdnf5 /boot"
                ),
            )
        )
        return findings

    # Find the check that corresponds to download storage (/var/lib/dnf) and root.
    download_check = next((c for c in checks if c.path == "/var/lib/dnf"), None)
    root_check = next((c for c in checks if c.path == "/"), None)
    boot_check = next((c for c in checks if c.path == "/boot"), None)
    state_check = next(
        (c for c in checks if c.path == "/usr/lib/sysimage/libdnf5"), None
    )

    def _fmt_gib(value: int) -> str:
        gib = value / (1024**3)
        return f"{gib:.1f} GiB"

    # Report the measured values.
    measured_lines: list[str] = []
    for disk_check in checks:
        if disk_check.available_bytes is None:
            measured_lines.append(
                f"{disk_check.path}: {tr('unavailable')} ({disk_check.error})"
            )
        else:
            measured_lines.append(
                f"{disk_check.path}: {_fmt_gib(disk_check.available_bytes)} {tr('available')}"
            )
    detail = "; ".join(measured_lines)

    extra_install = (
        required_install_delta_bytes
        if (
            isinstance(required_install_delta_bytes, int)
            and not isinstance(required_install_delta_bytes, bool)
            and required_install_delta_bytes > 0
        )
        else 0
    )

    # Evaluate against known plan sizes when available.
    if required_download_bytes is not None and required_download_bytes > 0:
        # The download goes to /var/lib/dnf (or same filesystem). Use that check if present.
        relevant = download_check or root_check
        needed = required_download_bytes
        if relevant and relevant.available_bytes is not None:
            available = relevant.available_bytes
            shares_root = (
                download_check is None
                or root_check is None
                or (
                    bool(download_check.mount_point)
                    and download_check.mount_point == root_check.mount_point
                )
            )
            install_reserve = extra_install if shares_root else 0
            # Add conservative headroom for metadata/temp files and install growth.
            headroom = max(2 * 1024**3, int(needed * 0.20), install_reserve)
            if available < needed:
                findings.append(
                    ReadinessFinding(
                        severity=ReadinessSeverity.BLOCKER,
                        title=tr("Not enough free space for the download"),
                        detail=tr(
                            "The resolved plan needs to download about {needed}, but only {available} is available on {path}. {details}"
                        ).format(
                            needed=_fmt_gib(needed),
                            available=_fmt_gib(available),
                            path=relevant.path,
                            details=detail,
                        ),
                        guidance=tr(
                            "Free disk space before staging. You can remove old cached packages (dnf clean packages), "
                            "old kernels, or other large files. Do not manually delete DNF offline transaction directories."
                        ),
                    )
                )
                return findings
            if available < (needed + headroom):
                findings.append(
                    ReadinessFinding(
                        severity=ReadinessSeverity.WARNING,
                        title=tr("Disk space is tight for this upgrade"),
                        detail=tr(
                            "The resolved plan needs to download about {needed} (plus temporary space). "
                            "Only {available} is available on {path}. {details}"
                        ).format(
                            needed=_fmt_gib(needed),
                            available=_fmt_gib(available),
                            path=relevant.path,
                            details=detail,
                        ),
                        guidance=tr(
                            "Consider freeing extra space before staging. A release upgrade may need room for downloads, "
                            "installed packages, and boot images."
                        ),
                    )
                )
            else:
                findings.append(
                    ReadinessFinding(
                        severity=ReadinessSeverity.OK,
                        title=tr(
                            "Enough disk space appears available for the download"
                        ),
                        detail=tr(
                            "Download size is about {needed}; {available} is available on {path}. {details}"
                        ).format(
                            needed=_fmt_gib(needed),
                            available=_fmt_gib(available),
                            path=relevant.path,
                            details=detail,
                        ),
                    )
                )
        else:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.UNAVAILABLE,
                    title=tr("Could not compare download size to free space"),
                    detail=tr(
                        "The resolved plan needs to download about {needed}, but free space could not be measured. {details}"
                    ).format(needed=_fmt_gib(needed), details=detail),
                    guidance=tr(
                        "Check free space manually with: df -h / /var/lib/dnf /usr/lib/sysimage/libdnf5 /boot"
                    ),
                )
            )
    else:
        # No plan size known (pre-resolve). Give a general check.
        low: list[tuple[DiskSpaceCheck, int]] = []
        for space_check in checks:
            if space_check.available_bytes is None:
                continue
            # /boot < 300 MiB gets its own dedicated warning below; avoid duplicating it.
            if (
                space_check.path == "/boot"
                and space_check.available_bytes < 300 * 1024 * 1024
            ):
                continue
            # Warn below 5 GiB on the download/root filesystem; 1 GiB on /boot.
            threshold = 1 * 1024**3 if space_check.path == "/boot" else 5 * 1024**3
            if space_check.available_bytes < threshold:
                low.append((space_check, threshold))
        if low:
            low.sort(key=lambda item: (item[0].available_bytes or 0) / item[1])
            low_check, _low_threshold = low[0]
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.WARNING,
                    title=tr("Low free disk space detected"),
                    detail=tr(
                        "{path} has only {available} available. A Fedora release upgrade can require several GiB for downloads and installed packages. {details}"
                    ).format(
                        path=low_check.path,
                        available=_fmt_gib(low_check.available_bytes or 0),
                        details=detail,
                    ),
                    guidance=tr(
                        "Free disk space before downloading. Check df -h / /var/lib/dnf /usr/lib/sysimage/libdnf5 /boot and remove unneeded files/caches."
                    ),
                )
            )
        else:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.INFO,
                    title=tr("Disk space (preliminary)"),
                    detail=tr(
                        "Available space was measured before resolving the full plan: {details}. "
                        "The exact download/install requirement is known after plan resolution."
                    ).format(details=detail),
                    guidance=tr(
                        "Ensure enough free space for the download and for installed package growth (release upgrades often need several GiB)."
                    ),
                )
            )

    # /boot-specific warning (even when download space is fine).
    if (
        boot_check
        and boot_check.available_bytes is not None
        and boot_check.available_bytes < 300 * 1024 * 1024
    ):
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.WARNING,
                title=tr("Limited /boot space"),
                detail=tr(
                    "/boot has only {available} available. Kernel/initramfs updates during the upgrade may need more room."
                ).format(available=_fmt_gib(boot_check.available_bytes)),
                guidance=tr("Remove old kernels or free /boot space before upgrading."),
            )
        )

    # State/download path inaccessible.
    for path_check in (download_check, state_check):
        if path_check is None:
            continue
        if path_check.available_bytes is None and path_check.error:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.INFO,
                    title=tr("Could not check {path}").format(path=path_check.path),
                    detail=tr("{label}: {error}").format(
                        label=path_check.label, error=path_check.error
                    ),
                    guidance=tr(
                        "Verify this path is accessible and has enough free space on the host."
                    ),
                )
            )
    return findings


def _probe_network(
    *,
    in_flatpak: bool,
    url: str = NETWORK_PROBE_URL,
    timeout_seconds: float = NETWORK_PROBE_TIMEOUT_SECONDS,
    total_timeout_seconds: float = NETWORK_PROBE_TOTAL_TIMEOUT_SECONDS,
    opener_builder: Callable[..., Any] = build_strict_https_opener,
    redirect_handler_cls: type[HttpsOnlyRedirectHandler] = HttpsOnlyRedirectHandler,
    request_cls: type[Request] = Request,
    clock: Callable[[], float] = time.monotonic,
    cancellation: threading.Event | None = None,
) -> ReadinessFinding:
    if in_flatpak:
        return ReadinessFinding(
            severity=ReadinessSeverity.UNAVAILABLE,
            title=tr("Network availability could not be verified from Flatpak"),
            detail=tr(
                "Dendro is running inside a Flatpak sandbox without direct network access. "
                "The DNF5 daemon performs the actual download on the host and will report connectivity or mirror errors."
            ),
            guidance=tr(
                "Make sure the host has working network access to Fedora mirrors before starting the upgrade."
            ),
        )

    for label, candidate in (
        ("timeout_seconds", timeout_seconds),
        ("total_timeout_seconds", total_timeout_seconds),
    ):
        if (
            isinstance(candidate, bool)
            or not isinstance(candidate, (int, float))
            or not math.isfinite(candidate)
            or candidate <= 0
        ):
            raise ValueError(f"{label} must be a positive finite number")

    cancel_ev = cancellation if cancellation is not None else threading.Event()
    safe_url = _safe_text(url, max_length=240)
    try:
        if not isinstance(url, str) or any(
            ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url
        ):
            raise ValueError("Refusing malformed network probe URL")
        parsed = urlsplit(url)
        _ = parsed.port
        if parsed.scheme.casefold() != "https" or not parsed.hostname:
            raise ValueError("Refusing non-HTTPS network probe URL")
        if any(ch.isspace() for ch in parsed.netloc):
            raise ValueError("Refusing malformed network probe URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Refusing network probe URL containing credentials")
        if cancel_ev.is_set():
            raise RuntimeError("Network probe cancelled")

        now = clock()
        deadline = now + max(0.1, float(total_timeout_seconds))
        socket_timeout = min(float(timeout_seconds), max(0.1, deadline - now))
        redirect_handler = redirect_handler_cls(
            cancellation=cancel_ev,
            deadline=deadline,
            clock=clock,
            max_redirects=3,
            strip_sensitive_headers=True,
            on_cancelled=lambda: RuntimeError("Network probe cancelled"),
            on_too_many_redirects=lambda: URLError("Too many HTTPS redirects"),
            on_timeout=lambda: TimeoutError("Network probe timed out"),
        )
        opener = opener_builder(redirect_handler)
        req = request_cls(
            url, headers={"Accept": "application/json", "User-Agent": "Dendro"}
        )
        with opener.open(req, timeout=socket_timeout) as response:
            status = getattr(response, "status", 200)
            if (
                isinstance(status, int)
                and not isinstance(status, bool)
                and not (200 <= status < 300)
            ):
                raise URLError(f"Unexpected HTTP status {status}")
            final_parsed = urlsplit(str(getattr(response, "geturl", lambda: url)()))
            if final_parsed.scheme.casefold() != "https" or not final_parsed.hostname:
                raise URLError("Redirected outside HTTPS")
            # Read a bounded prefix to confirm the endpoint is reachable without
            # failing when the remote document exceeds MAX_NETWORK_PROBE_BYTES.
            remaining = MAX_NETWORK_PROBE_BYTES
            while remaining > 0:
                if cancel_ev.is_set():
                    raise RuntimeError("Network probe cancelled")
                if clock() > deadline:
                    raise TimeoutError("Network probe timed out")
                chunk = response.read(min(8192, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
    except RuntimeError:
        if cancel_ev.is_set():
            return ReadinessFinding(
                severity=ReadinessSeverity.UNAVAILABLE,
                title=tr("Network connectivity could not be confirmed"),
                detail=tr(
                    "Dendro could not reach {url} ({error}). The release upgrade download needs network access to Fedora mirrors and metadata."
                ).format(url=safe_url, error="cancelled"),
            )
        raise
    except (TimeoutError, URLError, HTTPError, OSError, ValueError) as exc:
        return ReadinessFinding(
            severity=ReadinessSeverity.WARNING,
            title=tr("Network connectivity could not be confirmed"),
            detail=tr(
                "Dendro could not reach {url} ({error}). The release upgrade download needs network access to Fedora mirrors and metadata."
            ).format(url=safe_url, error=_safe_text(str(exc), max_length=200)),
            guidance=tr(
                "Check the host network connection, DNS, VPN/proxy settings, and access to Fedora mirrors before resolving or staging the upgrade."
            ),
        )

    return ReadinessFinding(
        severity=ReadinessSeverity.OK,
        title=tr("Network connectivity confirmed (best effort)"),
        detail=tr(
            "Dendro reached {url} successfully. Individual DNF mirrors may still vary."
        ).format(url=safe_url),
    )


def _host_findings(
    environment: HostEnvironment | None,
    current_release: CurrentFedoraRelease | None,
) -> list[ReadinessFinding]:
    findings: list[ReadinessFinding] = []

    if environment is not None:
        if environment.is_atomic_ostree:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.BLOCKER,
                    title=tr(
                        "Atomic / rpm-ostree host is not supported by DNF system-upgrade"
                    ),
                    detail=tr(
                        "This host is an immutable OSTree/rpm-ostree system. Fedora DNF5 system-upgrade is for package-managed (mutable) Fedora systems."
                    ),
                    guidance=tr(
                        "Use rpm-ostree / bootc deployment upgrade tooling for this system instead of DNF system-upgrade."
                    ),
                )
            )
        elif environment.is_read_only_usr:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.BLOCKER,
                    title=tr(
                        "Read-only /usr host is not supported for DNF system-upgrade"
                    ),
                    detail=tr(
                        "This host has a read-only /usr and cannot be upgraded with DNF package transactions."
                    ),
                    guidance=tr(
                        "Use the image/deployment update mechanism provided by this OS."
                    ),
                )
            )
        elif environment.is_unbooted_container:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.BLOCKER,
                    title=tr(
                        "Unbooted container is not a supported system-upgrade target"
                    ),
                    detail=tr(
                        "Dendro is running in an unbooted container. DNF5 system-upgrade requires a booted Fedora host."
                    ),
                    guidance=tr("Run the release upgrade from the booted host system."),
                )
            )
        elif environment.is_flatpak:
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.INFO,
                    title=tr("Running inside Flatpak (host checks are limited)"),
                    detail=tr(
                        "Dendro can resolve/stage the upgrade through the host DNF5 daemon, but it cannot inspect host disk space or network directly from the sandbox."
                    ),
                    guidance=tr(
                        "Review host disk space and network manually before staging. After staging, verify the offline transaction status before rebooting."
                    ),
                )
            )

    if current_release is None or not current_release.is_fedora:
        distro = ""
        if current_release is not None:
            distro = current_release.pretty_name or current_release.distro_id
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.BLOCKER,
                title=tr("Fedora release upgrade is only supported on Fedora systems"),
                detail=tr(
                    "The current system was not detected as Fedora ({distro})."
                ).format(distro=distro or tr("unknown OS")),
                guidance=tr("Use the upgrade mechanism provided by your distribution."),
            )
        )
    elif current_release.is_rawhide:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.WARNING,
                title=tr("Rawhide is a rolling development branch"),
                detail=tr(
                    "This system is on Fedora Rawhide. A system-upgrade to a numbered release is unusual and may downgrade or conflict."
                ),
                guidance=tr(
                    "Confirm the target release is intentional before resolving."
                ),
            )
        )
    else:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.OK,
                title=tr("Host appears to be a Fedora RPM system"),
                detail=tr("Current system: {release}").format(
                    release=current_release.display_label
                ),
            )
        )

    return findings


def _target_findings(
    target_releasever: str,
    current_release: CurrentFedoraRelease | None,
) -> list[ReadinessFinding]:
    findings: list[ReadinessFinding] = []
    target = target_releasever.strip() if isinstance(target_releasever, str) else ""
    if not target:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.BLOCKER,
                title=tr("No target release selected"),
                detail=tr(
                    "Select a Fedora release target before resolving the upgrade plan."
                ),
            )
        )
        return findings

    if current_release is not None and current_release.version_id:
        if current_release.version_id.casefold() == target.casefold():
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.WARNING,
                    title=tr("Target is the same as the current release"),
                    detail=tr(
                        "The selected target ({target}) matches the current system release. DNF5 may report no upgrade is needed."
                    ).format(target=target),
                )
            )
        elif (
            current_release.numeric_version is not None
            and target.isascii()
            and target.isdigit()
            and int(target) < current_release.numeric_version
        ):
            findings.append(
                ReadinessFinding(
                    severity=ReadinessSeverity.WARNING,
                    title=tr("Target is older than the current release"),
                    detail=tr(
                        "Downgrading a Fedora release with system-upgrade is not a supported path and can break the system."
                    ),
                )
            )
    return findings


def analyze_plan_repo_impact(
    plan: TransactionPlan,
    repo_summaries: Sequence[RepoRiskSummary],
) -> PlanRepoImpact:
    """Summarize third-party / removal impact from a resolved plan.

    This uses only structured plan data. Repository origin is best-effort based
    on configured repo metadata; when a package's repo cannot be mapped, it is
    not labeled as third-party.
    """

    origin_by_id = {_normalize_repo_id(r.repo_id): r.origin for r in repo_summaries}
    third_party: list[str] = []
    removed: list[str] = []
    replaced: list[str] = []
    downgraded: list[str] = []

    seen_third: set[str] = set()
    for item in plan.items:
        if item.is_skipped:
            continue
        action = item.action.casefold()
        nevra = _safe_text(item.nevra, max_length=240)
        if action == "remove":
            removed.append(nevra)
        elif action == "replaced":
            replaced.append(nevra)
        elif action == "downgrade":
            downgraded.append(nevra)

        # Best-effort repo attribution. DNF5 daemon package maps may include
        # repo_id/repo/from_repo/repository depending on object type.
        repo_id = ""
        for key in ("repo_id", "from_repo", "repo", "repository", "from_repo_id"):
            raw = item.package.get(key)
            if isinstance(raw, str) and raw.strip():
                repo_id = _normalize_repo_id(raw)
                break
        if not repo_id:
            continue
        origin = origin_by_id.get(repo_id, "")
        if origin == "third_party" and action in {
            "install",
            "upgrade",
            "reinstall",
            "downgrade",
        }:
            key = nevra.casefold()
            if key not in seen_third:
                seen_third.add(key)
                display_repo = _safe_text(
                    item.package.get("repo_id") or item.package.get("repo") or repo_id,
                    max_length=120,
                )
                third_party.append(f"{nevra} ({display_repo})")

    # Bound output for UI safety while retaining exact totals for findings.
    def _cap(values: list[str], limit: int = 40) -> tuple[str, ...]:
        if len(values) <= limit:
            return tuple(values)
        return (*values[:limit], f"… (+{len(values) - limit} more)")

    return PlanRepoImpact(
        third_party_package_nevras=_cap(third_party),
        removed_package_nevras=_cap(removed),
        replaced_package_nevras=_cap(replaced),
        downgraded_package_nevras=_cap(downgraded),
        total_third_party_count=len(third_party),
        total_removed_count=len(removed),
        total_replaced_count=len(replaced),
        total_downgraded_count=len(downgraded),
    )


def plan_impact_findings(impact: PlanRepoImpact) -> list[ReadinessFinding]:
    findings: list[ReadinessFinding] = []
    if impact.third_party_package_nevras:
        sample = ", ".join(impact.third_party_package_nevras[:10])
        if len(impact.third_party_package_nevras) > 10:
            sample = f"{sample}, …"
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.WARNING,
                title=tr("Third-party packages are involved in this plan"),
                detail=tr(
                    "The resolved plan includes package actions from third-party repositories (examples: {sample})."
                ).format(sample=sample),
                guidance=tr(
                    "Verify these packages have builds for the target Fedora release. If they block the upgrade, "
                    "temporarily disable the repository or remove/replace the conflicting package, then retry."
                ),
            )
        )

    if impact.removed_package_nevras or impact.replaced_package_nevras:
        removed_count = (
            impact.total_removed_count
            if impact.total_removed_count is not None
            else len(impact.removed_package_nevras)
        )
        replaced_count = (
            impact.total_replaced_count
            if impact.total_replaced_count is not None
            else len(impact.replaced_package_nevras)
        )
        count = removed_count + replaced_count
        sample_items = list(impact.removed_package_nevras[:6]) + list(
            impact.replaced_package_nevras[:4]
        )
        sample = ", ".join(sample_items)
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.WARNING,
                title=tr("Packages will be removed or replaced"),
                detail=tr(
                    "{count} package(s) are scheduled for removal/replacement during the upgrade (examples: {sample})."
                ).format(count=count, sample=sample or tr("see plan details")),
                guidance=tr(
                    "Review removed packages carefully, especially drivers, kernel modules, security tools, and third-party packages you rely on."
                ),
            )
        )
    return findings


def recovery_guidance_findings(target_releasever: str = "") -> list[ReadinessFinding]:
    return [
        ReadinessFinding(
            severity=ReadinessSeverity.INFO,
            title=tr("Recovery and safety guidance"),
            detail=tr(
                "Before staging: make sure you have backups, enough disk space, and a stable power/network connection. "
                "After a successful download, Dendro/DNF5 stages the upgrade for the next boot (offline transaction) — rebooting is not the end of the workflow. "
                "After reboot, confirm the new release with 'cat /etc/fedora-release' and review 'dnf5 offline log --number=-1' if anything looks wrong."
            ),
            guidance=tr(
                "If the upgrade fails to resolve: fix repository/dependency issues, then retry. "
                "If a staged transaction is no longer wanted: cancel/clean it before downloading another one (dnf5 offline clean / Dendro 'Clean Staged Cache'). "
                "If the system boots back to the old release, inspect 'dnf5 offline log' before retrying."
            ),
        )
    ]


def assess_release_upgrade_readiness(
    *,
    current_release: CurrentFedoraRelease | None,
    target_releasever: str,
    environment: HostEnvironment | None,
    repositories: Sequence[DnfRepository] | None = None,
    plan: TransactionPlan | None = None,
    in_flatpak: bool | None = None,
    probe_network: bool = True,
    network_probe_fn: Callable[..., ReadinessFinding] = _probe_network,
    disk_usage_fn: Callable[[str], Any] = shutil.disk_usage,
    exists_fn: Callable[[str], bool] = os.path.exists,
    cancellation: threading.Event | None = None,
) -> ReleaseUpgradeReadinessReport:
    """Compute a best-effort readiness report for a release upgrade."""

    sandboxed = is_running_in_flatpak() if in_flatpak is None else bool(in_flatpak)
    findings: list[ReadinessFinding] = []
    findings.extend(_host_findings(environment, current_release))
    findings.extend(_target_findings(target_releasever, current_release))

    # Network (best effort).
    network_available: bool | None = None
    if probe_network:
        net_finding = (
            network_probe_fn(in_flatpak=sandboxed, cancellation=cancellation)
            if network_probe_fn is _probe_network
            else network_probe_fn(in_flatpak=sandboxed)
        )
        findings.append(net_finding)
        if net_finding.severity is ReadinessSeverity.OK:
            network_available = True
        elif net_finding.severity is ReadinessSeverity.UNAVAILABLE:
            network_available = None
        else:
            network_available = False

    # Disk space.
    required_download: int | None = None
    required_delta: int | None = None
    if plan is not None:
        required_download = _coerce_optional_int(
            getattr(plan, "download_size_total_bytes", None)
        )
        required_delta = _coerce_optional_int(
            getattr(plan, "install_size_delta_bytes", None)
        )
    disk_checks = _check_disk_space(
        in_flatpak=sandboxed,
        disk_usage_fn=disk_usage_fn,
        exists_fn=exists_fn,
    )
    findings.extend(
        _disk_space_findings(
            disk_checks,
            in_flatpak=sandboxed,
            required_download_bytes=required_download,
            required_install_delta_bytes=required_delta,
        )
    )

    # Repositories.
    repo_summaries: tuple[RepoRiskSummary, ...] = ()
    if repositories is not None:
        repo_summaries = summarize_repositories(repositories)
        findings.extend(_repo_risk_findings(repo_summaries))
    else:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.UNAVAILABLE,
                title=tr("Repository inventory not available"),
                detail=tr(
                    "Dendro could not load the DNF repository list for this check. Third-party repositories may still affect the upgrade."
                ),
                guidance=tr(
                    "Review enabled repositories in the Repositories dialog before upgrading."
                ),
            )
        )

    # Plan-specific impact.
    impact: PlanRepoImpact | None = None
    if plan is not None and repositories is not None:
        impact = analyze_plan_repo_impact(plan, repo_summaries)
        findings.extend(plan_impact_findings(impact))
    elif plan is not None:
        # Still report removals/replacements even without repo mapping.
        impact = analyze_plan_repo_impact(plan, ())
        findings.extend(plan_impact_findings(impact))

    # Recovery guidance (always).
    findings.extend(recovery_guidance_findings(target_releasever))

    return ReleaseUpgradeReadinessReport(
        target_releasever=_safe_text(target_releasever, max_length=64),
        findings=tuple(findings),
        repo_summaries=repo_summaries,
        disk_checks=disk_checks,
        plan_impact=impact,
        network_probe_url=NETWORK_PROBE_URL if probe_network else "",
        network_available=network_available,
    )


def assess_release_upgrade_plan_readiness(
    *,
    plan: TransactionPlan,
    current_release: CurrentFedoraRelease | None = None,
    target_releasever: str = "",
    environment: HostEnvironment | None = None,
    repo_summaries: Sequence[RepoRiskSummary] = (),
    in_flatpak: bool | None = None,
    disk_usage_fn: Callable[[str], Any] = shutil.disk_usage,
    exists_fn: Callable[[str], bool] = os.path.exists,
) -> ReleaseUpgradeReadinessReport:
    """Compute plan-specific readiness before staging a resolved release upgrade.

    This is used at the plan-review/staging gate where the resolved download
    size and package actions are known. Network is not re-probed here.
    """

    sandboxed = is_running_in_flatpak() if in_flatpak is None else bool(in_flatpak)
    target = target_releasever or plan.request.system_upgrade_releasever
    findings: list[ReadinessFinding] = []

    # Host/target context (lightweight).
    if environment is not None and environment.is_flatpak:
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.INFO,
                title=tr("Flatpak sandbox — host checks are limited"),
                detail=tr(
                    "This pre-stage review cannot directly inspect host disk space or network from the Flatpak sandbox. "
                    "Review the host manually before staging."
                ),
            )
        )

    # Disk space vs actual plan.
    required_download = _coerce_optional_int(
        getattr(plan, "download_size_total_bytes", None)
    )
    required_delta = _coerce_optional_int(
        getattr(plan, "install_size_delta_bytes", None)
    )
    disk_checks = _check_disk_space(
        in_flatpak=sandboxed,
        disk_usage_fn=disk_usage_fn,
        exists_fn=exists_fn,
    )
    findings.extend(
        _disk_space_findings(
            disk_checks,
            in_flatpak=sandboxed,
            required_download_bytes=required_download,
            required_install_delta_bytes=required_delta,
        )
    )

    # Repo/plan impact.
    if repo_summaries:
        findings.extend(_repo_risk_findings(repo_summaries))
        impact = analyze_plan_repo_impact(plan, repo_summaries)
        findings.extend(plan_impact_findings(impact))
    else:
        impact = analyze_plan_repo_impact(plan, ())
        findings.extend(plan_impact_findings(impact))
        findings.append(
            ReadinessFinding(
                severity=ReadinessSeverity.UNAVAILABLE,
                title=tr("Repository origin summary unavailable"),
                detail=tr(
                    "Dendro could not map plan packages to repository origins. Third-party repositories may still affect this upgrade."
                ),
                guidance=tr("Review enabled repositories before staging."),
            )
        )

    findings.extend(recovery_guidance_findings(target))
    return ReleaseUpgradeReadinessReport(
        target_releasever=_safe_text(target, max_length=64),
        findings=tuple(findings),
        repo_summaries=tuple(repo_summaries),
        disk_checks=disk_checks,
        plan_impact=impact,
        network_probe_url="",
        network_available=None,
    )


class ReleaseUpgradeReadinessSignals(QObject):
    """Terminal signal for one release-upgrade readiness assessment."""

    loaded = pyqtSignal(object)  # ReleaseUpgradeReadinessReport
    failed = pyqtSignal(str, str)


class ReleaseUpgradeReadinessWorker(ShutdownSafeRunnable):
    """Compute release-upgrade readiness off the UI thread."""

    def __init__(
        self,
        *,
        current_release: CurrentFedoraRelease | None,
        target_releasever: str,
        environment: HostEnvironment | None,
        dnf_client: Any = None,
        in_flatpak: bool | None = None,
        probe_network: bool = True,
    ) -> None:
        super().__init__()
        self.current_release = current_release
        self.target_releasever = target_releasever
        self.environment = environment
        self.dnf_client = dnf_client
        self.in_flatpak = in_flatpak
        self.probe_network = probe_network
        self.signals = ReleaseUpgradeReadinessSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            repositories = None
            if self.dnf_client is not None:
                try:
                    repositories = self.dnf_client.list_repositories()
                except (Dnf5DaemonError, OSError, RuntimeError, TimeoutError) as exc:
                    # Repo list is optional for the report; the report will
                    # include an "unavailable" finding.
                    LOGGER.debug(
                        "Skipping repository risk inventory during readiness check: %s",
                        exc,
                    )
                    repositories = None
            if self._is_cancelled.is_set():
                return
            report = assess_release_upgrade_readiness(
                current_release=self.current_release,
                target_releasever=self.target_releasever,
                environment=self.environment,
                repositories=repositories,
                plan=None,
                in_flatpak=self.in_flatpak,
                probe_network=self.probe_network,
                cancellation=self._is_cancelled,
            )
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    tr("Unable to check release-upgrade readiness"),
                    _safe_text(str(exc), max_length=300),
                )
            return
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(report)


__all__ = (
    "MAX_NETWORK_PROBE_BYTES",
    "NETWORK_PROBE_TIMEOUT_SECONDS",
    "NETWORK_PROBE_TOTAL_TIMEOUT_SECONDS",
    "NETWORK_PROBE_URL",
    "DiskSpaceCheck",
    "PlanRepoImpact",
    "ReadinessFinding",
    "ReadinessSeverity",
    "ReleaseUpgradeReadinessReport",
    "ReleaseUpgradeReadinessSignals",
    "ReleaseUpgradeReadinessWorker",
    "RepoRiskSummary",
    "analyze_plan_repo_impact",
    "assess_release_upgrade_plan_readiness",
    "assess_release_upgrade_readiness",
    "classify_repo_origin",
    "plan_impact_findings",
    "recovery_guidance_findings",
    "summarize_repositories",
)
