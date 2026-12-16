# dendro/core/system_manifest.py
"""Reproducible System Manifest collector and JSON / TOML / Kickstart serializers.

Gathers Dendro's explicit ``user_installed`` RPM inventory, active third-party
and COPR repository URLs from DNF5 daemon, Fedora Atomic ``rpm-ostreed``
layered deployment metadata, and installed Flatpak apps + remotes into a
portable, sanitized snapshot for backup, clean reinstalls, or bug reports.

Security invariants:
- Strictly read-only across DNF5 daemon, ``rpm-ostreed``, and Flatpak CLI;
  never parses host files directly with elevated privileges or triggers Polkit.
- ANSI escapes, control characters, Unicode line separators, bidi overrides,
  and surrogates are stripped or escaped across all untrusted repository
  metadata, URLs, and package fields before JSON, TOML, or Kickstart rendering
  so crafted metadata cannot inject extra Kickstart directives or TOML keys,
  and embedded URL credentials are never emitted.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import shlex
import threading
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import urlsplit

from PyQt6.QtCore import QCoreApplication, QObject, pyqtSignal

from dendro.core.backend_parsers import (
    RPM_DATABASE_PSEUDO_PACKAGE_NAMES,
    RPM_PACKAGE_NAME_PATTERN,
)
from dendro.core.dnf5daemon import Dnf5DaemonClient, Dnf5DaemonError, DnfRepository
from dendro.core.flatpak_common import (
    APP_ID_PATTERN,
    BRANCH_PATTERN,
    MAX_APP_ID_LENGTH,
    strip_ansi_escapes,
)
from dendro.core.flatpak_inventory import (
    FlatpakEntry,
    FlatpakInventoryError,
    load_flatpak_inventory,
)
from dendro.core.flatpak_remotes import (
    REMOTE_NAME_PATTERN,
    FlatpakRemote,
    load_flatpak_remotes,
)
from dendro.core.host_environment import (
    HostEnvironment,
    detect_host_environment,
    sanitize_display_text,
)
from dendro.core.i18n import tr
from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.repository_addition import COPR_HOST, detect_fedora_releasever
from dendro.core.rpmostree_status import RpmOstreeHostStatus
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

LOGGER = logging.getLogger(__name__)

MANIFEST_SCHEMA_VERSION: Final[int] = 1
COPR_DOWNLOAD_HOST: Final[str] = "download.copr.fedorainfracloud.org"
_COPR_HOSTS: Final[frozenset[str]] = frozenset({COPR_HOST, COPR_DOWNLOAD_HOST})
_ALLOWED_MANIFEST_URL_SCHEMES: Final[frozenset[str]] = frozenset({"https", "http"})

MAX_PACKAGE_NAME_LENGTH: Final[int] = 160
MAX_ARCH_LENGTH: Final[int] = 32
MAX_PACKAGE_SPEC_LENGTH: Final[int] = MAX_PACKAGE_NAME_LENGTH + 1 + MAX_ARCH_LENGTH
MAX_EVR_LENGTH: Final[int] = 96
MAX_REPO_ID_LENGTH: Final[int] = 160
MAX_URL_LENGTH: Final[int] = 2048
MAX_FLATPAK_REMOTE_LENGTH: Final[int] = 120
MAX_FLATPAK_BRANCH_LENGTH: Final[int] = 64
MAX_OSTREE_ITEM_LENGTH: Final[int] = 200
MAX_COPR_SLUG_LENGTH: Final[int] = 160
MAX_FILENAME_HOST_LENGTH: Final[int] = 63

INSTALLED_MANIFEST_PACKAGE_STATES: Final[frozenset[PackageState]] = frozenset(
    {
        PackageState.INSTALLED,
        PackageState.QUEUED_REMOVE,
        PackageState.QUEUED_UPGRADE,
        PackageState.QUEUED_REINSTALL,
        PackageState.QUEUED_DOWNGRADE,
        PackageState.QUEUED_DISTRO_SYNC,
    }
)

_STOCK_FEDORA_BASE_REPOS: Final[frozenset[str]] = frozenset(
    {
        "fedora",
        "fedora-cisco-openh264",
        "rawhide",
        "rawhide-modular",
        "updates",
        "updates-archive",
        "updates-testing",
    }
)
_STOCK_REPO_SUFFIXES: Final[tuple[str, ...]] = (
    "",
    "-debuginfo",
    "-source",
    "-modular",
    "-modular-debuginfo",
    "-modular-source",
)
_STOCK_FEDORA_REPO_IDS: Final[frozenset[str]] = frozenset(
    f"{base}{suffix}"
    for base in _STOCK_FEDORA_BASE_REPOS
    for suffix in _STOCK_REPO_SUFFIXES
)

_COPR_HUB_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z", re.ASCII
)
_COPR_OWNER_RE: Final[re.Pattern[str]] = re.compile(
    r"^@?[A-Za-z0-9][A-Za-z0-9._-]*\Z", re.ASCII
)
_COPR_PROJECT_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._:-]*\Z", re.ASCII
)
_COPR_SLUG_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?/)?"
    r"@?[A-Za-z0-9][A-Za-z0-9._-]*/"
    r"[A-Za-z0-9][A-Za-z0-9._:-]*\Z",
    re.ASCII,
)
_TOML_BARE_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]+\Z", re.ASCII)
_KS_REPO_ID_RE: Final[re.Pattern[str]] = re.compile(
    rf"^[A-Za-z0-9_][A-Za-z0-9._:@-]{{0,{MAX_REPO_ID_LENGTH - 1}}}\Z", re.ASCII
)
_KS_PACKAGE_RE: Final[re.Pattern[str]] = re.compile(
    rf"^(?=.{{1,{MAX_PACKAGE_NAME_LENGTH}}}\Z){RPM_PACKAGE_NAME_PATTERN.pattern}\Z",
    re.ASCII,
)
_KS_OSTREE_SPEC_RE: Final[re.Pattern[str]] = re.compile(
    rf"^[A-Za-z0-9][A-Za-z0-9._+~:-]{{0,{MAX_OSTREE_ITEM_LENGTH - 1}}}\Z", re.ASCII
)
_SAFE_MANIFEST_HOST_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]+")
_TOML_ESCAPES: Final[dict[str, str]] = {
    "\\": "\\\\",
    '"': '\\"',
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}

__all__ = (
    "COPR_DOWNLOAD_HOST",
    "COPR_HOST",
    "INSTALLED_MANIFEST_PACKAGE_STATES",
    "MANIFEST_SCHEMA_VERSION",
    "MAX_APP_ID_LENGTH",
    "MAX_ARCH_LENGTH",
    "MAX_COPR_SLUG_LENGTH",
    "MAX_EVR_LENGTH",
    "MAX_FLATPAK_BRANCH_LENGTH",
    "MAX_FLATPAK_REMOTE_LENGTH",
    "MAX_OSTREE_ITEM_LENGTH",
    "MAX_PACKAGE_NAME_LENGTH",
    "MAX_PACKAGE_SPEC_LENGTH",
    "MAX_REPO_ID_LENGTH",
    "MAX_URL_LENGTH",
    "ManifestExportOptions",
    "ManifestFlatpakApp",
    "ManifestFlatpakRemote",
    "ManifestPackageEntry",
    "ManifestRepoEntry",
    "ManifestRpmOstreeState",
    "SystemManifest",
    "SystemManifestSignals",
    "SystemManifestWorker",
    "build_rpm_ostree_manifest_state",
    "build_user_installed_entries",
    "classify_manifest_repository",
    "clean_manifest_text",
    "clean_manifest_url",
    "collect_system_manifest",
    "default_manifest_filename",
    "extract_copr_slug",
    "is_stock_fedora_repo_id",
    "manifest_to_dict",
    "render_manifest",
    "render_manifest_json",
    "render_manifest_kickstart",
    "render_manifest_toml",
)


@dataclass(frozen=True, slots=True)
class ManifestExportOptions:
    """User-selected sections to include in an exported manifest."""

    include_user_rpms: bool = True
    include_third_party_repos: bool = True
    include_rpm_ostree: bool = True
    include_flatpaks: bool = True


@dataclass(frozen=True, slots=True)
class ManifestPackageEntry:
    """One explicitly user-installed RPM entry."""

    name: str
    arch: str = ""
    evr: str = ""
    from_repo: str = ""


@dataclass(frozen=True, slots=True)
class ManifestRepoEntry:
    """One active third-party or COPR repository definition."""

    id: str
    name: str
    enabled: bool
    kind: str
    copr_slug: str = ""
    baseurl: str = ""
    metalink: str = ""
    mirrorlist: str = ""
    urls: tuple[str, ...] = ()
    repo_file: str = ""


@dataclass(frozen=True, slots=True)
class ManifestFlatpakRemote:
    """One configured Flatpak remote."""

    name: str
    title: str = ""
    url: str = ""
    scope: str = "system"
    disabled: bool = False


@dataclass(frozen=True, slots=True)
class ManifestFlatpakApp:
    """One installed Flatpak application."""

    application_id: str
    name: str = ""
    branch: str = ""
    origin: str = ""
    installation: str = "system"


@dataclass(frozen=True, slots=True)
class ManifestRpmOstreeState:
    """Fedora Atomic layered/overridden package state from ``rpm-ostreed``."""

    booted_version: str = ""
    origin: str = ""
    layered_packages: tuple[str, ...] = ()
    requested_local_packages: tuple[str, ...] = ()
    overridden_packages: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SystemManifest:
    """Complete immutable snapshot of host packages, repos, OSTree, and Flatpaks."""

    schema_version: int
    generated_at: str
    dendro_version: str
    host_os: str
    releasever: str
    architecture: str
    environment_kind: str
    user_installed_packages: tuple[ManifestPackageEntry, ...] = ()
    third_party_repos: tuple[ManifestRepoEntry, ...] = ()
    stock_repo_ids: tuple[str, ...] = ()
    rpm_ostree: ManifestRpmOstreeState | None = None
    flatpak_remotes: tuple[ManifestFlatpakRemote, ...] = ()
    flatpak_apps: tuple[ManifestFlatpakApp, ...] = ()
    notes: tuple[str, ...] = ()


def clean_manifest_text(value: str, *, max_length: int = 512) -> str:
    """Strip ANSI escapes, control/bidi/surrogate chars, and bound single-line length."""
    if not isinstance(value, str):
        return ""
    return sanitize_display_text(
        strip_ansi_escapes(value), max_length=max_length
    ).strip()


def _has_forbidden_url_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or ch == "\\":
            return True
        if unicodedata.category(ch) in {"Cf", "Cs", "Zl", "Zp"}:
            return True
    return False


def clean_manifest_url(
    url: str,
    *,
    allowed_schemes: frozenset[str] = _ALLOWED_MANIFEST_URL_SCHEMES,
) -> str:
    """Return ``url`` if it is a safe, credential-free HTTP(S) URL, else ``""``."""
    if not isinstance(url, str) or _has_forbidden_url_char(url):
        return ""
    cleaned = url.strip(" \t")
    if (
        not cleaned
        or len(cleaned) > MAX_URL_LENGTH
        or cleaned.startswith("-")
        or any(ch.isspace() for ch in cleaned)
    ):
        return ""
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return ""
    if parsed.scheme.casefold() not in allowed_schemes or not parsed.hostname:
        return ""
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        return ""
    if port is not None and not 1 <= port <= 65535:
        return ""
    return cleaned


def _clean_sorted_unique(items: Iterable[str], *, max_length: int) -> tuple[str, ...]:
    unique = {
        cleaned
        for raw in items
        if (cleaned := clean_manifest_text(raw, max_length=max_length))
    }
    return tuple(sorted(unique, key=str.casefold))


def _normalize_copr_owner(raw_owner: str) -> str:
    owner = raw_owner.strip()
    if owner.startswith("group_"):
        group_name = owner[len("group_") :]
        if not group_name:
            return ""
        owner = f"@{group_name}"
    if owner in {".", "..", "@.", "@.."} or not _COPR_OWNER_RE.fullmatch(owner):
        return ""
    return owner


def _format_copr_slug(owner: str, project: str, *, hub: str = "") -> str:
    norm_owner = _normalize_copr_owner(owner)
    norm_project = project.strip()
    if (
        not norm_owner
        or norm_project in {"", ".", ".."}
        or not _COPR_PROJECT_RE.fullmatch(norm_project)
    ):
        return ""
    norm_hub = hub.strip()
    if norm_hub and norm_hub.casefold() != COPR_HOST:
        if ".." in norm_hub or not _COPR_HUB_RE.fullmatch(norm_hub):
            return ""
        slug = f"{norm_hub}/{norm_owner}/{norm_project}"
    else:
        slug = f"{norm_owner}/{norm_project}"
    if len(slug) > MAX_COPR_SLUG_LENGTH:
        return ""
    return slug


def _is_valid_copr_slug(slug: str) -> bool:
    if (
        not isinstance(slug, str)
        or not slug
        or len(slug) > MAX_COPR_SLUG_LENGTH
        or not _COPR_SLUG_RE.fullmatch(slug)
    ):
        return False
    return not any(segment in {".", "..", "@.", "@.."} for segment in slug.split("/"))


def _url_hostname(url: str) -> str:
    cleaned = clean_manifest_url(url)
    if not cleaned:
        return ""
    try:
        return (urlsplit(cleaned).hostname or "").casefold()
    except ValueError:
        return ""


def _normalize_flatpak_scope(raw_scope: str) -> str:
    cleaned = clean_manifest_text(raw_scope, max_length=16).casefold()
    return "user" if cleaned == "user" else "system"


def is_stock_fedora_repo_id(repo_id: str) -> bool:
    """Return True for built-in Fedora distribution repositories."""
    if not isinstance(repo_id, str):
        return False
    return repo_id.strip().casefold() in _STOCK_FEDORA_REPO_IDS


def extract_copr_slug(repo: DnfRepository) -> str:
    """Extract ``owner/project`` (or ``@group/project`` / ``hub/owner/project``)."""
    repo_id = repo.identifier.strip()
    if repo_id.casefold().startswith("copr:"):
        parts = repo_id.split(":")
        # Typical format: copr:copr.fedorainfracloud.org:<owner>:<project>
        # Project directories may contain colons per dnf5-copr(8).
        if len(parts) >= 4:
            slug = _format_copr_slug(parts[2], ":".join(parts[3:]), hub=parts[1])
            if slug:
                return slug

    for candidate in (repo.baseurl, *repo.baseurls, *repo.urls):
        cleaned = clean_manifest_url(candidate)
        if not cleaned:
            continue
        try:
            parsed = urlsplit(cleaned)
        except ValueError:
            continue
        if (parsed.hostname or "").casefold() not in _COPR_HOSTS:
            continue
        segments = [seg for seg in parsed.path.split("/") if seg]
        if len(segments) >= 3 and segments[0] == "results":
            slug = _format_copr_slug(segments[1], segments[2])
            if slug:
                return slug
        if len(segments) >= 4 and segments[0] == "coprs" and segments[1] == "g":
            group = segments[2]
            if group and not group.startswith("@"):
                group = f"@{group}"
            slug = _format_copr_slug(group, segments[3])
            if slug:
                return slug
        if len(segments) >= 3 and segments[0] == "coprs" and segments[1] != "g":
            slug = _format_copr_slug(segments[1], segments[2])
            if slug:
                return slug
    return ""


def classify_manifest_repository(repo: DnfRepository) -> ManifestRepoEntry:
    """Convert a ``DnfRepository`` into a sanitized ``ManifestRepoEntry``."""
    repo_id = clean_manifest_text(repo.identifier, max_length=MAX_REPO_ID_LENGTH)
    repo_name = clean_manifest_text(repo.name, max_length=240) or repo_id
    copr_slug = extract_copr_slug(repo)

    clean_baseurls = tuple(
        url for item in repo.baseurls if (url := clean_manifest_url(item))
    )
    clean_primary_candidate = clean_manifest_url(repo.baseurl)
    clean_metalink = clean_manifest_url(repo.metalink)
    clean_mirrorlist = clean_manifest_url(repo.mirrorlist)
    clean_extra_urls = tuple(
        url for item in repo.urls if (url := clean_manifest_url(item))
    )
    clean_urls = tuple(
        dict.fromkeys(
            url
            for url in (
                *clean_baseurls,
                clean_primary_candidate,
                clean_metalink,
                clean_mirrorlist,
                *clean_extra_urls,
            )
            if url
        )
    )
    is_copr = (
        repo_id.casefold().startswith("copr:")
        or bool(copr_slug)
        or any(_url_hostname(url) in _COPR_HOSTS for url in clean_urls)
    )
    if is_copr:
        kind = "copr"
    elif is_stock_fedora_repo_id(repo_id):
        kind = "stock"
    else:
        kind = "third_party"

    primary_baseurl = (
        clean_baseurls[0]
        if clean_baseurls
        else (
            clean_primary_candidate
            if not clean_metalink and not clean_mirrorlist
            else ""
        )
    )

    return ManifestRepoEntry(
        id=repo_id,
        name=repo_name,
        enabled=bool(repo.enabled),
        kind=kind,
        copr_slug=copr_slug,
        baseurl=primary_baseurl,
        metalink=clean_metalink,
        mirrorlist=clean_mirrorlist,
        urls=clean_urls,
        repo_file=clean_manifest_text(repo.repo_file, max_length=260),
    )


def build_user_installed_entries(
    packages: Sequence[PackageInfo],
) -> tuple[ManifestPackageEntry, ...]:
    """Collect deduplicated explicit user-installed RPM entries."""
    deduped: dict[tuple[str, str], ManifestPackageEntry] = {}
    for pkg in packages:
        if (
            not pkg.is_user_installed
            or pkg.state not in INSTALLED_MANIFEST_PACKAGE_STATES
        ):
            continue
        name = clean_manifest_text(pkg.name, max_length=MAX_PACKAGE_NAME_LENGTH)
        if not name or name.casefold() in RPM_DATABASE_PSEUDO_PACKAGE_NAMES:
            continue
        arch = clean_manifest_text(pkg.arch, max_length=MAX_ARCH_LENGTH)
        evr = clean_manifest_text(pkg.evr, max_length=MAX_EVR_LENGTH)
        from_repo = clean_manifest_text(pkg.repository, max_length=128)
        key = (name.casefold(), arch.casefold())
        if key not in deduped:
            deduped[key] = ManifestPackageEntry(
                name=name,
                arch=arch,
                evr=evr,
                from_repo=from_repo,
            )
    return tuple(deduped[key] for key in sorted(deduped))


def build_rpm_ostree_manifest_state(
    status: RpmOstreeHostStatus | None,
) -> ManifestRpmOstreeState | None:
    """Convert ``RpmOstreeHostStatus`` into manifest fields when available."""
    if status is None:
        return None
    booted = status.booted
    return ManifestRpmOstreeState(
        booted_version=clean_manifest_text(booted.display_version, max_length=120),
        origin=clean_manifest_text(booted.origin, max_length=240),
        layered_packages=_clean_sorted_unique(
            (*booted.requested_packages, *booted.layered_packages),
            max_length=MAX_OSTREE_ITEM_LENGTH,
        ),
        requested_local_packages=_clean_sorted_unique(
            booted.requested_local_packages,
            max_length=MAX_OSTREE_ITEM_LENGTH,
        ),
        overridden_packages=_clean_sorted_unique(
            booted.overridden_packages,
            max_length=MAX_OSTREE_ITEM_LENGTH,
        ),
    )


def _close_quietly(client: object, *, resource: str) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            LOGGER.debug("Failed to close %s", resource, exc_info=True)


def collect_system_manifest(
    *,
    packages: Sequence[PackageInfo] = (),
    rpmostree_status: RpmOstreeHostStatus | None = None,
    repositories: Sequence[DnfRepository] | None = None,
    environment: HostEnvironment | None = None,
    dnf_client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    flatpak_remotes_loader: Callable[
        [Sequence[str]], tuple[FlatpakRemote, ...]
    ] = load_flatpak_remotes,
    flatpak_inventory_loader: Callable[[], Any] = load_flatpak_inventory,
    releasever_override: str | None = None,
    generated_at: str | None = None,
    cancel_event: threading.Event | None = None,
) -> SystemManifest:
    """Assemble a complete ``SystemManifest`` using read-only host interfaces."""
    env = environment or detect_host_environment()
    notes: list[str] = []

    def _is_cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    resolved_repos: tuple[DnfRepository, ...] = ()
    if not _is_cancelled():
        if repositories is not None:
            resolved_repos = tuple(repositories)
        elif env.supports_dnf5_daemon_queries:
            client: Dnf5DaemonClient | None = None
            try:
                client = dnf_client_factory()
                resolved_repos = client.list_repositories()
            except Dnf5DaemonError as exc:
                notes.append(
                    tr("Could not query DNF5 repositories: {detail}").format(
                        detail=clean_manifest_text(
                            exc.detail or exc.title, max_length=220
                        )
                    )
                )
            finally:
                if client is not None:
                    _close_quietly(client, resource="manifest DNF5 client")
        else:
            notes.append(
                tr(
                    "Active DNF5 repository list is unavailable in this host environment."
                )
            )

    third_party_by_id: dict[str, ManifestRepoEntry] = {}
    stock_by_id: dict[str, str] = {}
    for raw_repo in resolved_repos:
        entry = classify_manifest_repository(raw_repo)
        if not entry.enabled or not entry.id:
            continue
        id_key = entry.id.casefold()
        if entry.kind == "stock":
            stock_by_id.setdefault(id_key, entry.id)
        else:
            third_party_by_id.setdefault(id_key, entry)

    third_party_repos = sorted(
        third_party_by_id.values(),
        key=lambda item: (item.kind != "copr", item.id.casefold()),
    )
    stock_repo_ids = sorted(stock_by_id.values(), key=str.casefold)

    remotes_map: dict[tuple[str, str], ManifestFlatpakRemote] = {}
    apps_map: dict[tuple[str, str, str], ManifestFlatpakApp] = {}
    if not _is_cancelled():
        if env.supports_flatpak_management:
            try:
                loaded_remotes = flatpak_remotes_loader(("system", "user"))
            except FlatpakInventoryError as exc:
                notes.append(
                    tr("Flatpak remotes note: {detail}").format(
                        detail=clean_manifest_text(
                            exc.detail or str(exc), max_length=200
                        ),
                    )
                )
                loaded_remotes = ()
            for remote in loaded_remotes:
                r_name = clean_manifest_text(
                    remote.name, max_length=MAX_FLATPAK_REMOTE_LENGTH
                )
                if not r_name:
                    continue
                scope = _normalize_flatpak_scope(remote.installation)
                remotes_map[(scope, r_name.casefold())] = ManifestFlatpakRemote(
                    name=r_name,
                    title=clean_manifest_text(remote.title, max_length=200),
                    url=clean_manifest_url(remote.url),
                    scope=scope,
                    disabled=not bool(remote.enabled),
                )

            if not _is_cancelled():
                try:
                    inventory = flatpak_inventory_loader()
                except FlatpakInventoryError as exc:
                    notes.append(
                        tr("Flatpak applications unavailable: {detail}").format(
                            detail=clean_manifest_text(
                                exc.detail or str(exc), max_length=200
                            )
                        )
                    )
                    entries: Sequence[FlatpakEntry] = ()
                else:
                    entries = (
                        getattr(inventory, "entries", ())
                        if inventory is not None
                        else ()
                    )
                for app in entries:
                    if getattr(app, "kind", "app") != "app":
                        continue
                    app_id = clean_manifest_text(
                        app.application_id, max_length=MAX_APP_ID_LENGTH
                    )
                    if not app_id:
                        continue
                    inst = _normalize_flatpak_scope(app.installation)
                    branch = clean_manifest_text(
                        app.branch, max_length=MAX_FLATPAK_BRANCH_LENGTH
                    )
                    apps_map[(inst, app_id.casefold(), branch)] = ManifestFlatpakApp(
                        application_id=app_id,
                        name=clean_manifest_text(app.name, max_length=200),
                        branch=branch,
                        origin=clean_manifest_text(
                            app.origin, max_length=MAX_FLATPAK_REMOTE_LENGTH
                        ),
                        installation=inst,
                    )
        else:
            notes.append(
                tr(
                    "Flatpak apps and remotes cannot be queried from inside a Flatpak sandbox."
                )
            )

    app_version = ""
    if QCoreApplication.instance() is not None:
        app_version = clean_manifest_text(
            QCoreApplication.applicationVersion(), max_length=40
        )

    if releasever_override is not None:
        releasever = clean_manifest_text(releasever_override, max_length=32)
    elif _is_cancelled():
        releasever = ""
    else:
        releasever = clean_manifest_text(detect_fedora_releasever(), max_length=32)
    host_os = clean_manifest_text(env.os_pretty_name, max_length=160) or "Fedora Linux"
    cleaned_timestamp = (
        clean_manifest_text(generated_at, max_length=64)
        if generated_at is not None
        else ""
    )
    timestamp = (
        cleaned_timestamp or datetime.now(UTC).replace(microsecond=0).isoformat()
    )

    return SystemManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        generated_at=timestamp,
        dendro_version=app_version,
        host_os=host_os,
        releasever=releasever,
        architecture=clean_manifest_text(
            platform.machine(), max_length=MAX_ARCH_LENGTH
        ),
        environment_kind=env.kind.value,
        user_installed_packages=(
            () if _is_cancelled() else build_user_installed_entries(packages)
        ),
        third_party_repos=() if _is_cancelled() else tuple(third_party_repos),
        stock_repo_ids=() if _is_cancelled() else tuple(stock_repo_ids),
        rpm_ostree=(
            None
            if _is_cancelled()
            else build_rpm_ostree_manifest_state(rpmostree_status)
        ),
        flatpak_remotes=(
            ()
            if _is_cancelled()
            else tuple(remotes_map[key] for key in sorted(remotes_map))
        ),
        flatpak_apps=(
            () if _is_cancelled() else tuple(apps_map[key] for key in sorted(apps_map))
        ),
        notes=()
        if _is_cancelled()
        else tuple(dict.fromkeys(note for note in notes if note)),
    )


def manifest_to_dict(
    manifest: SystemManifest,
    options: ManifestExportOptions | None = None,
) -> dict[str, Any]:
    """Convert ``manifest`` into a JSON/TOML-serializable mapping."""
    opts = options or ManifestExportOptions()
    payload: dict[str, Any] = {
        "schema_version": manifest.schema_version,
        "generated_at": manifest.generated_at,
        "host": {
            "os": manifest.host_os,
            "releasever": manifest.releasever,
            "architecture": manifest.architecture,
            "environment": manifest.environment_kind,
            "dendro_version": manifest.dendro_version,
        },
        "rpm": {
            "stock_enabled_repos": list(manifest.stock_repo_ids),
            "third_party_repos": (
                [
                    {
                        "id": repo.id,
                        "name": repo.name,
                        "kind": repo.kind,
                        "copr_slug": repo.copr_slug,
                        "baseurl": repo.baseurl,
                        "metalink": repo.metalink,
                        "mirrorlist": repo.mirrorlist,
                        "urls": list(repo.urls),
                        "repo_file": repo.repo_file,
                    }
                    for repo in manifest.third_party_repos
                ]
                if opts.include_third_party_repos
                else []
            ),
            "user_installed": (
                list(
                    dict.fromkeys(pkg.name for pkg in manifest.user_installed_packages)
                )
                if opts.include_user_rpms
                else []
            ),
            "user_installed_details": (
                [
                    {
                        "name": pkg.name,
                        "arch": pkg.arch,
                        "evr": pkg.evr,
                        "from_repo": pkg.from_repo,
                    }
                    for pkg in manifest.user_installed_packages
                ]
                if opts.include_user_rpms
                else []
            ),
        },
    }
    if opts.include_rpm_ostree and manifest.rpm_ostree is not None:
        payload["rpm_ostree"] = {
            "booted_version": manifest.rpm_ostree.booted_version,
            "origin": manifest.rpm_ostree.origin,
            "layered_packages": list(manifest.rpm_ostree.layered_packages),
            "requested_local_packages": list(
                manifest.rpm_ostree.requested_local_packages
            ),
            "overridden_packages": list(manifest.rpm_ostree.overridden_packages),
        }
    if opts.include_flatpaks:
        payload["flatpak"] = {
            "remotes": [
                {
                    "name": remote.name,
                    "title": remote.title,
                    "url": remote.url,
                    "scope": remote.scope,
                    "disabled": remote.disabled,
                }
                for remote in manifest.flatpak_remotes
            ],
            "apps": [
                {
                    "application_id": app.application_id,
                    "name": app.name,
                    "branch": app.branch,
                    "origin": app.origin,
                    "installation": app.installation,
                }
                for app in manifest.flatpak_apps
            ],
        }
    if manifest.notes:
        payload["notes"] = list(manifest.notes)
    return payload


def render_manifest_json(
    manifest: SystemManifest,
    options: ManifestExportOptions | None = None,
) -> str:
    """Serialize ``manifest`` as formatted UTF-8 RFC 8259 JSON."""
    data = manifest_to_dict(manifest, options)
    return f"{json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)}\n"


def _toml_comment(text: str) -> str:
    # TOML 1.0/1.1 forbids control chars other than tab (U+0000..U+0008,
    # U+000A..U+001F, U+007F) and non-scalar surrogates inside comments.
    return f"# {clean_manifest_text(text, max_length=500)}"


def _toml_str(value: str) -> str:
    # Emit TOML 1.0 basic strings (compatible with Python's tomllib and TOML 1.1):
    # avoid TOML 1.1-only \e / \xHH escapes, escape C0 controls + DEL as \u00XX,
    # and replace unpaired UTF-16 surrogates (invalid Unicode scalar values).
    parts: list[str] = ['"']
    for ch in value:
        mapped = _TOML_ESCAPES.get(ch)
        if mapped is not None:
            parts.append(mapped)
            continue
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            parts.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            parts.append("\ufffd")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def _toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.fullmatch(key):
        return key
    return _toml_str(key)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _toml_str(value)
    if isinstance(value, (list, tuple)):
        if not value:
            return "[]"
        if all(not isinstance(item, Mapping) for item in value):
            items = ", ".join(_toml_value(item) for item in value)
            return f"[{items}]"
    raise TypeError(f"Unsupported inline TOML value: {type(value).__name__}")


def _emit_toml_table(
    lines: list[str],
    header: str,
    mapping: Mapping[str, Any],
    *,
    emit_header: bool = True,
) -> None:
    scalars: list[tuple[str, Any]] = []
    sub_tables: list[tuple[str, Mapping[str, Any]]] = []
    array_tables: list[tuple[str, list[Mapping[str, Any]]]] = []

    for key, val in mapping.items():
        if isinstance(val, Mapping):
            sub_tables.append((key, val))
        elif (
            isinstance(val, (list, tuple))
            and val
            and all(isinstance(el, Mapping) for el in val)
        ):
            array_tables.append((key, list(val)))
        else:
            scalars.append((key, val))

    if header and emit_header:
        if lines and lines[-1] != "":
            lines.append("")
        lines.append(f"[{header}]")

    for key, val in scalars:
        if (
            isinstance(val, (list, tuple))
            and len(val) > 5
            and all(isinstance(x, str) for x in val)
        ):
            lines.append(f"{_toml_key(key)} = [")
            lines.extend(f"  {_toml_str(item)}," for item in val)
            lines.append("]")
        else:
            lines.append(f"{_toml_key(key)} = {_toml_value(val)}")

    for sub_key, sub_map in sub_tables:
        child_header = (
            f"{header}.{_toml_key(sub_key)}" if header else _toml_key(sub_key)
        )
        _emit_toml_table(lines, child_header, sub_map)

    for arr_key, arr_items in array_tables:
        arr_header = f"{header}.{_toml_key(arr_key)}" if header else _toml_key(arr_key)
        for item in arr_items:
            if lines and lines[-1] != "":
                lines.append("")
            lines.append(f"[[{arr_header}]]")
            _emit_toml_table(lines, arr_header, item, emit_header=False)


def render_manifest_toml(
    manifest: SystemManifest,
    options: ManifestExportOptions | None = None,
) -> str:
    """Serialize ``manifest`` as standard TOML 1.0 (validated against ``tomllib``)."""
    data = manifest_to_dict(manifest, options)
    lines: list[str] = [
        "# Dendro Reproducible System Manifest (TOML)",
        _toml_comment(f"Generated at {manifest.generated_at} on {manifest.host_os}"),
    ]
    _emit_toml_table(lines, "", data)
    return "\n".join(lines).rstrip() + "\n"


def _ks_comment(text: str) -> str:
    return f"# {clean_manifest_text(text, max_length=500)}"


def _ks_repo_line(repo: ManifestRepoEntry) -> tuple[str, str] | None:
    if not isinstance(repo.id, str):
        return None
    repo_id = repo.id.strip()
    if not _KS_REPO_ID_RE.fullmatch(repo_id):
        return None
    source_flag = ""
    if baseurl := clean_manifest_url(repo.baseurl):
        source_flag = f"--baseurl={shlex.quote(baseurl)}"
    elif metalink := clean_manifest_url(repo.metalink):
        source_flag = f"--metalink={shlex.quote(metalink)}"
    elif mirrorlist := clean_manifest_url(repo.mirrorlist):
        source_flag = f"--mirrorlist={shlex.quote(mirrorlist)}"
    else:
        for candidate in repo.urls:
            if clean_url := clean_manifest_url(candidate):
                source_flag = f"--baseurl={shlex.quote(clean_url)}"
                break
    if not source_flag:
        return None
    return repo_id.casefold(), f"repo --name={shlex.quote(repo_id)} {source_flag}"


def render_manifest_kickstart(
    manifest: SystemManifest,
    options: ManifestExportOptions | None = None,
) -> str:
    """Serialize ``manifest`` as a Fedora Kickstart-compatible ``.ks`` file."""
    opts = options or ManifestExportOptions()
    lines: list[str] = [
        "#version=DEVEL",
        _ks_comment("Dendro Reproducible System Manifest (Fedora Kickstart)"),
        _ks_comment(
            f"Host OS: {manifest.host_os} | Arch: {manifest.architecture or 'unknown'} | "
            f"Mode: {manifest.environment_kind}"
        ),
        _ks_comment(f"Generated: {manifest.generated_at}"),
        "",
    ]

    if opts.include_third_party_repos:
        lines.append(_ks_comment("Active third-party and COPR repositories"))
        copr_slugs = sorted(
            {
                repo.copr_slug.strip()
                for repo in manifest.third_party_repos
                if isinstance(repo.copr_slug, str)
                and _is_valid_copr_slug(repo.copr_slug.strip())
            }
        )
        lines.extend(
            f"# COPR enable command: dnf5 copr enable -y {shlex.quote(slug)}"
            for slug in copr_slugs
        )
        seen_repo_ids: set[str] = set()
        for repo in manifest.third_party_repos:
            rendered_repo = _ks_repo_line(repo)
            if rendered_repo is None:
                continue
            repo_key, line = rendered_repo
            if repo_key in seen_repo_ids:
                continue
            seen_repo_ids.add(repo_key)
            lines.append(line)
        if not seen_repo_ids:
            lines.append(
                _ks_comment("No active third-party or COPR repositories configured.")
            )
        lines.append("")

    if opts.include_rpm_ostree and manifest.rpm_ostree is not None:
        lines.append(_ks_comment("Fedora Atomic / rpm-ostreed deployment layer state"))
        if manifest.rpm_ostree.booted_version:
            lines.append(
                _ks_comment(f"Booted version: {manifest.rpm_ostree.booted_version}")
            )
        if manifest.rpm_ostree.origin:
            lines.append(
                _ks_comment(f"Container/OSTree origin: {manifest.rpm_ostree.origin}")
            )
        safe_layered = [
            spec
            for raw in manifest.rpm_ostree.layered_packages
            if isinstance(raw, str)
            and _KS_OSTREE_SPEC_RE.fullmatch(spec := raw.strip())
        ]
        if safe_layered:
            layered_quoted = " ".join(shlex.quote(pkg) for pkg in safe_layered)
            lines.append(f"# rpm-ostree install {layered_quoted}")
        elif not manifest.rpm_ostree.layered_packages:
            lines.append(
                _ks_comment("No layered RPM packages on booted Atomic deployment.")
            )
        if manifest.rpm_ostree.requested_local_packages:
            lines.append(
                _ks_comment(
                    "Local layered RPM packages: "
                    + ", ".join(manifest.rpm_ostree.requested_local_packages)
                )
            )
        if manifest.rpm_ostree.overridden_packages:
            lines.append(
                _ks_comment(
                    "Overridden base packages: "
                    + ", ".join(manifest.rpm_ostree.overridden_packages)
                )
            )
        lines.append("")

    if opts.include_user_rpms:
        lines.append(_ks_comment("Explicitly user-installed RPM packages"))
        lines.append("%packages")
        unique_names = sorted(
            {
                pkg.name
                for pkg in manifest.user_installed_packages
                if isinstance(pkg.name, str)
                and _KS_PACKAGE_RE.fullmatch(pkg.name)
                and pkg.name.casefold() not in RPM_DATABASE_PSEUDO_PACKAGE_NAMES
            },
            key=str.casefold,
        )
        lines.extend(unique_names)
        lines.append("%end")
        lines.append("")

    if opts.include_flatpaks:
        lines.append(_ks_comment("Flatpak remotes & applications (run post-install)"))
        flatpak_lines: list[str] = []
        for remote in manifest.flatpak_remotes:
            if remote.disabled:
                continue
            remote_name = remote.name.strip() if isinstance(remote.name, str) else ""
            remote_url = clean_manifest_url(remote.url)
            if not REMOTE_NAME_PATTERN.fullmatch(remote_name) or not remote_url:
                continue
            scope_flag = (
                "--user"
                if _normalize_flatpak_scope(remote.scope) == "user"
                else "--system"
            )
            flatpak_lines.append(
                f"# flatpak remote-add {scope_flag} --if-not-exists "
                f"{shlex.quote(remote_name)} {shlex.quote(remote_url)}"
            )
        for app in manifest.flatpak_apps:
            app_id = (
                app.application_id.strip()
                if isinstance(app.application_id, str)
                else ""
            )
            if not APP_ID_PATTERN.fullmatch(app_id):
                continue
            raw_origin = app.origin.strip() if isinstance(app.origin, str) else ""
            origin = raw_origin or "flathub"
            if not REMOTE_NAME_PATTERN.fullmatch(origin):
                continue
            branch = app.branch.strip() if isinstance(app.branch, str) else ""
            if branch and not BRANCH_PATTERN.fullmatch(branch):
                continue
            scope_flag = (
                "--user"
                if _normalize_flatpak_scope(app.installation) == "user"
                else "--system"
            )
            ref = f"{app_id}//{branch}" if branch else app_id
            flatpak_lines.append(
                f"# flatpak install {scope_flag} -y --noninteractive "
                f"{shlex.quote(origin)} {shlex.quote(ref)}"
            )
        if flatpak_lines:
            lines.append("# %post --erroronfail")
            lines.extend(flatpak_lines)
            lines.append("# %end")
        else:
            lines.append(_ks_comment("No Flatpak applications or remotes recorded."))
        lines.append("")

    if manifest.notes:
        lines.append(_ks_comment("Collection notes"))
        lines.extend(_ks_comment(note) for note in manifest.notes)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_manifest(
    manifest: SystemManifest,
    export_format: str,
    options: ManifestExportOptions | None = None,
) -> str:
    """Render ``manifest`` in ``'json'``, ``'toml'``, or ``'kickstart'`` format."""
    fmt = export_format.strip().casefold()
    if fmt == "json":
        return render_manifest_json(manifest, options)
    if fmt == "toml":
        return render_manifest_toml(manifest, options)
    if fmt in {"kickstart", "ks"}:
        return render_manifest_kickstart(manifest, options)
    raise ValueError(f"Unsupported manifest export format: {export_format}")


def _safe_emit(signal: Any, *args: Any) -> bool:
    """Emit ``signal`` and return ``False`` if its receiver ``QObject`` was deleted."""
    try:
        signal.emit(*args)
    except RuntimeError as error:
        if is_deleted_qobject_error(error):
            return False
        raise
    return True


class SystemManifestSignals(QObject):
    """Signals emitted by ``SystemManifestWorker``."""

    loaded = pyqtSignal(object)
    failed = pyqtSignal(str)


class SystemManifestWorker(ShutdownSafeRunnable):
    """Collect DNF5 repositories & Flatpak state cleanly off the GUI thread."""

    def __init__(
        self,
        *,
        packages: Sequence[PackageInfo] = (),
        rpmostree_status: RpmOstreeHostStatus | None = None,
        environment: HostEnvironment | None = None,
        dnf_client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
        flatpak_remotes_loader: Callable[
            [Sequence[str]], tuple[FlatpakRemote, ...]
        ] = load_flatpak_remotes,
        flatpak_inventory_loader: Callable[[], Any] = load_flatpak_inventory,
    ) -> None:
        super().__init__()
        self._packages = tuple(packages)
        self._rpmostree_status = rpmostree_status
        self._environment = environment or detect_host_environment()
        self._dnf_client_factory = dnf_client_factory
        self._flatpak_remotes_loader = flatpak_remotes_loader
        self._flatpak_inventory_loader = flatpak_inventory_loader
        self.signals = SystemManifestSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        """Request cooperative cancellation before or between collection stages."""
        self._is_cancelled.set()

    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            manifest = collect_system_manifest(
                packages=self._packages,
                rpmostree_status=self._rpmostree_status,
                environment=self._environment,
                dnf_client_factory=self._dnf_client_factory,
                flatpak_remotes_loader=self._flatpak_remotes_loader,
                flatpak_inventory_loader=self._flatpak_inventory_loader,
                cancel_event=self._is_cancelled,
            )
        except Exception as exc:
            if not self._is_cancelled.is_set():
                detail = clean_manifest_text(str(exc), max_length=200)
                message = (
                    f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
                )
                _safe_emit(self.signals.failed, message)
        else:
            if not self._is_cancelled.is_set():
                _safe_emit(self.signals.loaded, manifest)


def default_manifest_filename(export_format: str) -> str:
    """Return a clean timestamped default filename for Save As dialogs."""
    fmt = export_format.strip().casefold()
    extension = (
        "ks" if fmt in {"kickstart", "ks"} else ("toml" if fmt == "toml" else "json")
    )
    stamp = datetime.now(UTC).strftime("%Y-%m-%d")
    host = os.uname().nodename.strip() or "fedora"
    safe_host = (
        _SAFE_MANIFEST_HOST_RE.sub("-", host).strip(".-")[:MAX_FILENAME_HOST_LENGTH]
        or "fedora"
    )
    return f"dendro-manifest-{safe_host}-{stamp}.{extension}"
