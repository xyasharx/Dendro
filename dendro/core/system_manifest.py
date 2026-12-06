# dendro/core/system_manifest.py
"""Reproducible System Manifest collector and JSON / TOML / Kickstart serializers.

Gathers Dendro's explicit ``user_installed`` RPM inventory, active third-party
and COPR repository URLs from DNF5 daemon, Fedora Atomic ``rpm-ostreed``
layered deployment metadata, and installed Flatpak apps + remotes into a
portable, sanitized snapshot for backup, clean reinstalls, or bug reports.

Security invariants:
- Strictly read-only across DNF5 daemon, ``rpm-ostreed``, and Flatpak CLI;
  never parses host files directly with elevated privileges or triggers Polkit.
- Control characters and newlines are stripped from all untrusted repository
  metadata, URLs, and package fields before TOML or Kickstart rendering so
  crafted metadata cannot inject extra Kickstart directives or TOML keys.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shlex
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import urlsplit

from PyQt6.QtCore import QCoreApplication, QObject, pyqtSignal, pyqtSlot

from dendro.core.dnf5daemon import Dnf5DaemonClient, Dnf5DaemonError, DnfRepository
from dendro.core.flatpak_inventory import (
    FlatpakEntry,
    FlatpakInventoryError,
    load_flatpak_inventory,
)
from dendro.core.flatpak_remotes import (
    FlatpakRemote,
    load_flatpak_remotes,
)
from dendro.core.host_environment import (
    HostEnvironment,
    detect_host_environment,
    sanitize_display_text,
)
from dendro.core.i18n import tr
from dendro.core.package_types import PackageInfo
from dendro.core.repository_addition import detect_fedora_releasever
from dendro.core.rpmostree_status import RpmOstreeHostStatus
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

MANIFEST_SCHEMA_VERSION: Final[int] = 1
COPR_HOST: Final[str] = "copr.fedorainfracloud.org"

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

_TOML_BARE_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]+$")
_KS_REPO_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._:@-]+$")
_KS_PACKAGE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._+@-]+$")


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


def _clean_text(value: str, *, max_length: int = 512) -> str:
    return sanitize_display_text(value, max_length=max_length).strip()


def _clean_single_url(url: str) -> str:
    cleaned = _clean_text(url, max_length=2048)
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return ""
    parsed = urlsplit(cleaned)
    if parsed.scheme.casefold() not in {"http", "https", "ftp", "file"}:
        return ""
    return cleaned


def is_stock_fedora_repo_id(repo_id: str) -> bool:
    """Return True for built-in Fedora distribution repositories."""
    return repo_id.strip().casefold() in _STOCK_FEDORA_REPO_IDS


def extract_copr_slug(repo: DnfRepository) -> str:
    """Extract ``owner/project`` or ``@group/project`` from a COPR repo."""
    repo_id = repo.identifier.strip()
    if repo_id.startswith("copr:"):
        parts = repo_id.split(":")
        # Typical format: copr:copr.fedorainfracloud.org:<owner>:<project>
        if len(parts) >= 4:
            owner = parts[2]
            project = ":".join(parts[3:])
            if owner.startswith("group_"):
                owner = f"@{owner[len('group_') :]}"
            if owner and project:
                return _clean_text(f"{owner}/{project}", max_length=160)

    for candidate in (repo.baseurl, *repo.baseurls, *repo.urls):
        parsed = urlsplit(candidate)
        if parsed.netloc.casefold() != COPR_HOST:
            continue
        segments = [seg for seg in parsed.path.split("/") if seg]
        if len(segments) >= 3 and segments[0] == "results":
            owner, project = segments[1], segments[2]
            if owner.startswith("@") or not owner.startswith("group_"):
                return _clean_text(f"{owner}/{project}", max_length=160)
            return _clean_text(f"@{owner[len('group_') :]}/{project}", max_length=160)
    return ""


def classify_manifest_repository(repo: DnfRepository) -> ManifestRepoEntry:
    """Convert a ``DnfRepository`` into a sanitized ``ManifestRepoEntry``."""
    repo_id = _clean_text(repo.identifier, max_length=160)
    repo_name = _clean_text(repo.name, max_length=240) or repo_id
    copr_slug = extract_copr_slug(repo)
    is_copr = (
        repo_id.startswith("copr:")
        or bool(copr_slug)
        or any(
            urlsplit(url).netloc.casefold() == COPR_HOST
            for url in (repo.baseurl, *repo.baseurls, *repo.urls)
        )
    )
    if is_copr:
        kind = "copr"
    elif is_stock_fedora_repo_id(repo_id):
        kind = "stock"
    else:
        kind = "third_party"

    clean_baseurls = tuple(
        url for url in (_clean_single_url(item) for item in repo.baseurls) if url
    )
    clean_metalink = _clean_single_url(repo.metalink)
    clean_mirrorlist = _clean_single_url(repo.mirrorlist)
    clean_urls = tuple(
        dict.fromkeys(
            url
            for url in (
                _clean_single_url(item)
                for item in (
                    *clean_baseurls,
                    repo.baseurl,
                    clean_metalink,
                    clean_mirrorlist,
                    *repo.urls,
                )
            )
            if url
        )
    )
    primary_baseurl = (
        clean_baseurls[0]
        if clean_baseurls
        else (
            _clean_single_url(repo.baseurl)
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
        repo_file=_clean_text(repo.repo_file, max_length=260),
    )


def build_user_installed_entries(
    packages: Sequence[PackageInfo],
) -> tuple[ManifestPackageEntry, ...]:
    """Collect deduplicated explicit user-installed RPM entries."""
    deduped: dict[tuple[str, str], ManifestPackageEntry] = {}
    for pkg in packages:
        is_explicit = bool(
            getattr(pkg, "is_user_installed", False)
            or getattr(pkg, "user_installed", False)
        )
        if not is_explicit:
            continue
        name = _clean_text(pkg.name, max_length=160)
        if not name or name.casefold() == "gpg-pubkey":
            continue
        arch = _clean_text(pkg.arch, max_length=32)
        raw_evr = getattr(pkg, "evr", "") or pkg.full_version
        epoch = _clean_text(getattr(pkg, "epoch", ""), max_length=16)
        if epoch and epoch not in {"0", "(none)"} and ":" not in raw_evr and raw_evr:
            raw_evr = f"{epoch}:{raw_evr}"
        evr = _clean_text(raw_evr, max_length=96)
        from_repo = _clean_text(
            getattr(pkg, "repository", "") or getattr(pkg, "from_repo", ""),
            max_length=128,
        )
        key = (name.casefold(), arch.casefold())
        if key not in deduped:
            deduped[key] = ManifestPackageEntry(
                name=name,
                arch=arch,
                evr=evr,
                from_repo=from_repo,
            )
    return tuple(
        deduped[key] for key in sorted(deduped, key=lambda item: (item[0], item[1]))
    )


def build_rpm_ostree_manifest_state(
    status: RpmOstreeHostStatus | None,
) -> ManifestRpmOstreeState | None:
    """Convert ``RpmOstreeHostStatus`` into manifest fields when available."""
    if status is None:
        return None
    booted = status.booted
    layered = tuple(
        sorted(
            {
                _clean_text(pkg, max_length=200)
                for pkg in (
                    set(booted.requested_packages) | set(booted.layered_packages)
                )
                if _clean_text(pkg, max_length=200)
            },
            key=str.casefold,
        )
    )
    local_pkgs = tuple(
        sorted(
            {
                _clean_text(pkg, max_length=200)
                for pkg in booted.requested_local_packages
                if _clean_text(pkg, max_length=200)
            },
            key=str.casefold,
        )
    )
    overridden = tuple(
        sorted(
            {
                _clean_text(pkg, max_length=200)
                for pkg in booted.overridden_packages
                if _clean_text(pkg, max_length=200)
            },
            key=str.casefold,
        )
    )
    return ManifestRpmOstreeState(
        booted_version=_clean_text(booted.display_version, max_length=120),
        origin=_clean_text(booted.origin, max_length=240),
        layered_packages=layered,
        requested_local_packages=local_pkgs,
        overridden_packages=overridden,
    )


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
) -> SystemManifest:
    """Assemble a complete ``SystemManifest`` using read-only host interfaces."""
    env = environment or detect_host_environment()
    notes: list[str] = []

    resolved_repos: tuple[DnfRepository, ...] = ()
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
                    detail=_clean_text(exc.detail or exc.title, max_length=220)
                )
            )
        finally:
            if client is not None and hasattr(client, "close"):
                client.close()
    else:
        notes.append(
            tr("Active DNF5 repository list is unavailable in this host environment.")
        )

    third_party_repos: list[ManifestRepoEntry] = []
    stock_repo_ids: list[str] = []
    for raw_repo in resolved_repos:
        entry = classify_manifest_repository(raw_repo)
        if not entry.enabled:
            continue
        if entry.kind == "stock":
            stock_repo_ids.append(entry.id)
        else:
            third_party_repos.append(entry)

    third_party_repos.sort(key=lambda item: (item.kind != "copr", item.id.casefold()))
    stock_repo_ids.sort(key=str.casefold)

    remotes_map: dict[tuple[str, str], ManifestFlatpakRemote] = {}
    apps_map: dict[tuple[str, str, str], ManifestFlatpakApp] = {}
    if env.supports_flatpak_management:
        try:
            loaded_remotes = flatpak_remotes_loader(("system", "user"))
        except FlatpakInventoryError as exc:
            notes.append(
                tr("Flatpak remotes note: {detail}").format(
                    detail=_clean_text(exc.detail, max_length=200),
                )
            )
            loaded_remotes = ()
        for remote in loaded_remotes:
            r_name = _clean_text(remote.name, max_length=120)
            if not r_name:
                continue
            scope = _clean_text(
                getattr(remote, "installation", "") or "system", max_length=16
            )
            remotes_map[(scope, r_name.casefold())] = ManifestFlatpakRemote(
                name=r_name,
                title=_clean_text(remote.title, max_length=200),
                url=_clean_single_url(remote.url),
                scope=scope,
                disabled=not bool(getattr(remote, "enabled", True)),
            )
        try:
            inventory = flatpak_inventory_loader()
            entries: Sequence[FlatpakEntry] = getattr(inventory, "entries", ())
            for app in entries:
                if getattr(app, "kind", "app") != "app":
                    continue
                app_id = _clean_text(app.application_id, max_length=200)
                if not app_id:
                    continue
                inst = _clean_text(app.installation or "system", max_length=16)
                branch = _clean_text(app.branch, max_length=64)
                apps_map[(inst, app_id.casefold(), branch)] = ManifestFlatpakApp(
                    application_id=app_id,
                    name=_clean_text(app.name, max_length=200),
                    branch=branch,
                    origin=_clean_text(app.origin, max_length=120),
                    installation=inst,
                )
        except FlatpakInventoryError as exc:
            notes.append(
                tr("Flatpak applications unavailable: {detail}").format(
                    detail=_clean_text(exc.detail, max_length=200)
                )
            )
    else:
        notes.append(
            tr(
                "Flatpak apps and remotes cannot be queried from inside a Flatpak sandbox."
            )
        )

    app_version = ""
    if QCoreApplication.instance() is not None:
        app_version = _clean_text(QCoreApplication.applicationVersion(), max_length=40)

    releasever = (
        _clean_text(releasever_override, max_length=32)
        if releasever_override is not None
        else detect_fedora_releasever()
    )
    host_os = _clean_text(env.os_pretty_name, max_length=160) or "Fedora Linux"
    timestamp = generated_at or datetime.now(UTC).replace(microsecond=0).isoformat()

    return SystemManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        generated_at=timestamp,
        dendro_version=app_version,
        host_os=host_os,
        releasever=releasever,
        architecture=_clean_text(platform.machine(), max_length=32),
        environment_kind=env.kind.value,
        user_installed_packages=build_user_installed_entries(packages),
        third_party_repos=tuple(third_party_repos),
        stock_repo_ids=tuple(stock_repo_ids),
        rpm_ostree=build_rpm_ostree_manifest_state(rpmostree_status),
        flatpak_remotes=tuple(remotes_map[key] for key in sorted(remotes_map)),
        flatpak_apps=tuple(apps_map[key] for key in sorted(apps_map)),
        notes=tuple(dict.fromkeys(note for note in notes if note)),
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
                [pkg.name for pkg in manifest.user_installed_packages]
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
    """Serialize ``manifest`` as formatted UTF-8 JSON."""
    data = manifest_to_dict(manifest, options)
    return f"{json.dumps(data, indent=2, ensure_ascii=False)}\n"


def _toml_str(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\b", "\\b")
        .replace("\f", "\\f")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    sanitized = "".join(
        ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in escaped
    )
    return f'"{sanitized}"'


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
        if all(not isinstance(item, dict) for item in value):
            items = ", ".join(_toml_value(item) for item in value)
            return f"[{items}]"
    raise TypeError(f"Unsupported inline TOML value: {type(value).__name__}")


def _emit_toml_table(
    lines: list[str],
    header: str,
    mapping: dict[str, Any],
) -> None:
    scalars: list[tuple[str, Any]] = []
    sub_tables: list[tuple[str, dict[str, Any]]] = []
    array_tables: list[tuple[str, list[dict[str, Any]]]] = []

    for key, val in mapping.items():
        if isinstance(val, dict):
            sub_tables.append((key, val))
        elif isinstance(val, list) and val and all(isinstance(el, dict) for el in val):
            array_tables.append((key, val))
        elif isinstance(val, list) and not val:
            scalars.append((key, val))
        else:
            scalars.append((key, val))

    if header:
        if lines and lines[-1] != "":
            lines.append("")
        lines.append(f"[{header}]")

    for key, val in scalars:
        if (
            isinstance(val, list)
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
            _emit_toml_table(lines, "", item)


def render_manifest_toml(
    manifest: SystemManifest,
    options: ManifestExportOptions | None = None,
) -> str:
    """Serialize ``manifest`` as standard TOML 1.0 (validated against ``tomllib``)."""
    data = manifest_to_dict(manifest, options)
    lines: list[str] = [
        "# Dendro Reproducible System Manifest (TOML)",
        f"# Generated at {manifest.generated_at} on {manifest.host_os}",
    ]
    _emit_toml_table(lines, "", data)
    return "\n".join(lines).rstrip() + "\n"


def _ks_comment(text: str) -> str:
    cleaned = _clean_text(text, max_length=500).replace("\n", " ").replace("\r", " ")
    return f"# {cleaned}"


def _ks_repo_line(repo: ManifestRepoEntry) -> str | None:
    if not _KS_REPO_ID_RE.fullmatch(repo.id):
        return None
    if repo.baseurl:
        source_flag = f"--baseurl={shlex.quote(repo.baseurl)}"
    elif repo.metalink:
        source_flag = f"--metalink={shlex.quote(repo.metalink)}"
    elif repo.mirrorlist:
        source_flag = f"--mirrorlist={shlex.quote(repo.mirrorlist)}"
    elif repo.urls:
        source_flag = f"--baseurl={shlex.quote(repo.urls[0])}"
    else:
        return None
    return f"repo --name={shlex.quote(repo.id)} {source_flag}"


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
            {repo.copr_slug for repo in manifest.third_party_repos if repo.copr_slug}
        )
        lines.extend(
            f"# COPR enable command: dnf5 copr enable -y {shlex.quote(slug)}"
            for slug in copr_slugs
        )
        emitted_repo = False
        for repo in manifest.third_party_repos:
            line = _ks_repo_line(repo)
            if line:
                lines.append(line)
                emitted_repo = True
        if not emitted_repo:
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
        if manifest.rpm_ostree.layered_packages:
            layered_quoted = " ".join(
                shlex.quote(pkg) for pkg in manifest.rpm_ostree.layered_packages
            )
            lines.append(f"# rpm-ostree install {layered_quoted}")
        else:
            lines.append(
                _ks_comment("No layered RPM packages on booted Atomic deployment.")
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
                if _KS_PACKAGE_RE.fullmatch(pkg.name)
                and not pkg.name.startswith("-")
                and pkg.name != "%end"
            },
            key=str.casefold,
        )
        lines.extend(unique_names)
        lines.append("%end")
        lines.append("")

    if opts.include_flatpaks:
        lines.append(_ks_comment("Flatpak remotes & applications (run post-install)"))
        if manifest.flatpak_remotes or manifest.flatpak_apps:
            lines.append("# %post --erroronfail")
            for remote in manifest.flatpak_remotes:
                if remote.disabled or not remote.url:
                    continue
                scope_flag = "--user" if remote.scope == "user" else "--system"
                lines.append(
                    f"# flatpak remote-add {scope_flag} --if-not-exists "
                    f"{shlex.quote(remote.name)} {shlex.quote(remote.url)}"
                )
            for app in manifest.flatpak_apps:
                scope_flag = "--user" if app.installation == "user" else "--system"
                ref = (
                    f"{app.application_id}//{app.branch}"
                    if app.branch
                    else app.application_id
                )
                origin = app.origin or "flathub"
                lines.append(
                    f"# flatpak install {scope_flag} -y --noninteractive "
                    f"{shlex.quote(origin)} {shlex.quote(ref)}"
                )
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
        self._is_cancelled.set()

    @pyqtSlot()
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
            )
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    sanitize_display_text(
                        f"{type(exc).__name__}: {exc}", max_length=240
                    )
                )
        else:
            if not self._is_cancelled.is_set():
                self.signals.loaded.emit(manifest)


_SAFE_MANIFEST_HOST_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]+")


def default_manifest_filename(export_format: str) -> str:
    """Return a clean timestamped default filename for Save As dialogs."""
    fmt = export_format.strip().casefold()
    extension = (
        "ks" if fmt in {"kickstart", "ks"} else ("toml" if fmt == "toml" else "json")
    )
    stamp = datetime.now(UTC).strftime("%Y-%m-%d")
    host = os.uname().nodename.strip() or "fedora"
    safe_host = _SAFE_MANIFEST_HOST_RE.sub("-", host).strip("-") or "fedora"
    return f"dendro-manifest-{safe_host}-{stamp}.{extension}"
