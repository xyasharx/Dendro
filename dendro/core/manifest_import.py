# dendro/core/manifest_import.py
"""Import, validate, and compare Dendro system manifests (preview-only).

This module is strictly read-only: it parses exported manifest documents and
compares them with the current host state. It never mutates the system, never
adds repositories, and never executes DNF transactions. Callers can use the
comparison result to build a normal, reviewable DNF5 transaction plan.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from dendro.core.dnf5daemon_types import Dnf5DaemonError
from dendro.core.host_environment import sanitize_display_text
from dendro.core.i18n import tr
from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.system_manifest import (
    MANIFEST_SCHEMA_VERSION,
    ManifestFlatpakApp,
    ManifestFlatpakRemote,
    ManifestPackageEntry,
    ManifestRepoEntry,
    ManifestRpmOstreeState,
    SystemManifest,
    _clean_single_url,
    _clean_text,
)

if TYPE_CHECKING:
    from dendro.core.dnf5daemon import Dnf5DaemonClient


_SUPPORTED_SCHEMA_VERSIONS = frozenset({1})
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024

LOGGER = logging.getLogger(__name__)


class ManifestImportError(ValueError):
    """Raised when a manifest document cannot be parsed or validated."""


def _as_mapping(value: Any, *, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ManifestImportError(
            tr("Manifest field '{field}' must be an object.").format(field=field)
        )
    return value


def _as_list(value: Any, *, field: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ManifestImportError(
            tr("Manifest field '{field}' must be a list.").format(field=field)
        )
    return value


def _clean_optional_text(value: Any, *, max_length: int = 512) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return _clean_text(value, max_length=max_length)


def _clean_bool(value: Any, *, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    return default


def _parse_package_entry(value: Any) -> ManifestPackageEntry | None:
    if isinstance(value, str):
        name = _clean_optional_text(value, max_length=160)
        if not name:
            return None
        return ManifestPackageEntry(name=name)
    if not isinstance(value, Mapping):
        return None
    name = _clean_optional_text(value.get("name"), max_length=160)
    if not name:
        return None
    return ManifestPackageEntry(
        name=name,
        arch=_clean_optional_text(value.get("arch"), max_length=32),
        evr=_clean_optional_text(value.get("evr"), max_length=96),
        from_repo=_clean_optional_text(value.get("from_repo"), max_length=128),
    )


def _parse_repo_entry(value: Any) -> ManifestRepoEntry | None:
    if not isinstance(value, Mapping):
        return None
    repo_id = _clean_optional_text(value.get("id"), max_length=160)
    if not repo_id:
        return None
    raw_urls = _as_list(value.get("urls"), field="rpm.third_party_repos[].urls")
    clean_urls = tuple(
        url
        for url in (
            _clean_single_url(str(item)) for item in raw_urls if item is not None
        )
        if url
    )
    baseurl = _clean_single_url(
        _clean_optional_text(value.get("baseurl"), max_length=2048)
    )
    metalink = _clean_single_url(
        _clean_optional_text(value.get("metalink"), max_length=2048)
    )
    mirrorlist = _clean_single_url(
        _clean_optional_text(value.get("mirrorlist"), max_length=2048)
    )
    if not baseurl and not metalink and not mirrorlist and clean_urls:
        baseurl = clean_urls[0]
    return ManifestRepoEntry(
        id=repo_id,
        name=_clean_optional_text(value.get("name"), max_length=240) or repo_id,
        enabled=_clean_bool(value.get("enabled"), default=True),
        kind=_clean_optional_text(value.get("kind"), max_length=32) or "third_party",
        copr_slug=_clean_optional_text(value.get("copr_slug"), max_length=160),
        baseurl=baseurl,
        metalink=metalink,
        mirrorlist=mirrorlist,
        urls=clean_urls,
        repo_file=_clean_optional_text(value.get("repo_file"), max_length=260),
    )


def _parse_flatpak_remote(value: Any) -> ManifestFlatpakRemote | None:
    if not isinstance(value, Mapping):
        return None
    name = _clean_optional_text(value.get("name"), max_length=120)
    if not name:
        return None
    return ManifestFlatpakRemote(
        name=name,
        title=_clean_optional_text(value.get("title"), max_length=200),
        url=_clean_single_url(_clean_optional_text(value.get("url"), max_length=2048)),
        scope=_clean_optional_text(value.get("scope"), max_length=16) or "system",
        disabled=_clean_bool(value.get("disabled"), default=False),
    )


def _parse_flatpak_app(value: Any) -> ManifestFlatpakApp | None:
    if not isinstance(value, Mapping):
        return None
    app_id = _clean_optional_text(value.get("application_id"), max_length=200)
    if not app_id:
        return None
    return ManifestFlatpakApp(
        application_id=app_id,
        name=_clean_optional_text(value.get("name"), max_length=200),
        branch=_clean_optional_text(value.get("branch"), max_length=64),
        origin=_clean_optional_text(value.get("origin"), max_length=120),
        installation=_clean_optional_text(value.get("installation"), max_length=16)
        or "system",
    )


def _parse_rpm_ostree(value: Any) -> ManifestRpmOstreeState | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        return None

    def _str_list(key: str) -> tuple[str, ...]:
        items = _as_list(value.get(key), field=f"rpm_ostree.{key}")
        cleaned = [
            text
            for text in (_clean_optional_text(item, max_length=200) for item in items)
            if text
        ]
        return tuple(dict.fromkeys(cleaned))

    return ManifestRpmOstreeState(
        booted_version=_clean_optional_text(
            value.get("booted_version"), max_length=120
        ),
        origin=_clean_optional_text(value.get("origin"), max_length=240),
        layered_packages=_str_list("layered_packages"),
        requested_local_packages=_str_list("requested_local_packages"),
        overridden_packages=_str_list("overridden_packages"),
    )


def parse_manifest_document(
    text: str,
    *,
    source_name: str = "",
    format_hint: str = "",
) -> SystemManifest:
    """Parse a Dendro manifest JSON/TOML document into a ``SystemManifest``.

    Unknown fields are ignored for forward compatibility. Invalid structures
    raise ``ManifestImportError`` with a user-safe message.
    """
    if len(text.encode("utf-8", errors="replace")) > _MAX_MANIFEST_BYTES:
        raise ManifestImportError(tr("Manifest file is too large to import safely."))

    fmt = format_hint.strip().casefold()
    if not fmt:
        lowered = source_name.strip().casefold()
        if lowered.endswith(".toml"):
            fmt = "toml"
        elif lowered.endswith(".json"):
            fmt = "json"
        else:
            fmt = ""

    data: Any = None
    parse_errors: list[str] = []
    if fmt in {"", "json"}:
        try:
            data = json.loads(text)
        except Exception as exc:
            parse_errors.append(f"JSON: {type(exc).__name__}")
            data = None
    if data is None and fmt in {"", "toml"}:
        try:
            data = tomllib.loads(text)
        except Exception as exc:
            parse_errors.append(f"TOML: {type(exc).__name__}")
            data = None

    if not isinstance(data, Mapping):
        lowered = text.lstrip().casefold()
        if lowered.startswith("#version=") or "%packages" in lowered:
            raise ManifestImportError(
                tr(
                    "Kickstart manifests are export-only in Dendro. "
                    "Import a Dendro JSON or TOML manifest to compare and build a plan."
                )
            )
        detail = "; ".join(parse_errors) if parse_errors else tr("unknown format")
        raise ManifestImportError(
            tr("Could not parse manifest document ({detail}).").format(detail=detail)
        )

    raw_version = data.get("schema_version", 1)
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        raise ManifestImportError(tr("Manifest schema_version must be an integer."))
    if raw_version not in _SUPPORTED_SCHEMA_VERSIONS:
        raise ManifestImportError(
            tr(
                "Unsupported manifest schema version {version}. This Dendro build supports version {supported}."
            ).format(version=raw_version, supported=MANIFEST_SCHEMA_VERSION)
        )

    host = _as_mapping(data.get("host") or {}, field="host")
    rpm = _as_mapping(data.get("rpm") or {}, field="rpm")

    third_party_repos: list[ManifestRepoEntry] = []
    for item in _as_list(rpm.get("third_party_repos"), field="rpm.third_party_repos"):
        repo_entry = _parse_repo_entry(item)
        if repo_entry is not None:
            third_party_repos.append(repo_entry)

    packages: list[ManifestPackageEntry] = []
    seen_package_keys: set[tuple[str, str]] = set()
    seen_package_names: set[str] = set()
    # Prefer detailed entries (name+arch+evr) over plain name-only lists.
    for field_name in ("user_installed_details", "user_installed"):
        for item in _as_list(rpm.get(field_name), field=f"rpm.{field_name}"):
            pkg_entry = _parse_package_entry(item)
            if pkg_entry is None:
                continue
            key = (pkg_entry.name.casefold(), pkg_entry.arch.casefold())
            name_key = pkg_entry.name.casefold()
            if key in seen_package_keys:
                continue
            # A name-only entry is redundant when detailed entries already exist
            # for the same package name.
            if field_name == "user_installed" and name_key in seen_package_names:
                continue
            seen_package_keys.add(key)
            seen_package_names.add(name_key)
            packages.append(pkg_entry)

    stock_repo_ids = tuple(
        repo_id
        for repo_id in (
            _clean_optional_text(item, max_length=160)
            for item in _as_list(
                rpm.get("stock_enabled_repos"), field="rpm.stock_enabled_repos"
            )
        )
        if repo_id
    )

    flatpak = data.get("flatpak")
    flatpak_map = (
        _as_mapping(flatpak, field="flatpak") if isinstance(flatpak, Mapping) else {}
    )
    remotes: list[ManifestFlatpakRemote] = []
    for item in _as_list(flatpak_map.get("remotes"), field="flatpak.remotes"):
        remote_entry = _parse_flatpak_remote(item)
        if remote_entry is not None:
            remotes.append(remote_entry)
    apps: list[ManifestFlatpakApp] = []
    for item in _as_list(flatpak_map.get("apps"), field="flatpak.apps"):
        app_entry = _parse_flatpak_app(item)
        if app_entry is not None:
            apps.append(app_entry)

    notes_raw = data.get("notes")
    notes: list[str] = []
    if notes_raw is not None:
        for item in _as_list(notes_raw, field="notes"):
            text_note = _clean_optional_text(item, max_length=240)
            if text_note:
                notes.append(text_note)

    return SystemManifest(
        schema_version=raw_version,
        generated_at=_clean_optional_text(data.get("generated_at"), max_length=64),
        dendro_version=_clean_optional_text(host.get("dendro_version"), max_length=40),
        host_os=_clean_optional_text(host.get("os"), max_length=160),
        releasever=_clean_optional_text(host.get("releasever"), max_length=32),
        architecture=_clean_optional_text(host.get("architecture"), max_length=32),
        environment_kind=_clean_optional_text(host.get("environment"), max_length=32),
        user_installed_packages=tuple(packages),
        third_party_repos=tuple(third_party_repos),
        stock_repo_ids=stock_repo_ids,
        rpm_ostree=_parse_rpm_ostree(data.get("rpm_ostree")),
        flatpak_remotes=tuple(remotes),
        flatpak_apps=tuple(apps),
        notes=tuple(dict.fromkeys(notes)),
    )


def load_manifest_file(path: str) -> SystemManifest:
    """Load and parse a manifest from a local file path."""
    cleaned_path = os.path.expanduser(str(path or "").strip())
    if not cleaned_path:
        raise ManifestImportError(tr("No manifest file was selected."))
    try:
        size = os.path.getsize(cleaned_path)
    except OSError as exc:
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(
                detail=sanitize_display_text(str(exc), max_length=220)
            )
        ) from exc
    if size > _MAX_MANIFEST_BYTES:
        raise ManifestImportError(tr("Manifest file is too large to import safely."))
    try:
        with open(cleaned_path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(
                detail=sanitize_display_text(str(exc), max_length=220)
            )
        ) from exc
    return parse_manifest_document(text, source_name=os.path.basename(cleaned_path))


@dataclass(frozen=True, slots=True)
class ManifestComparison:
    """Read-only comparison between an imported manifest and the current host."""

    manifest: SystemManifest
    installed_package_names: tuple[str, ...] = ()
    missing_package_names: tuple[str, ...] = ()
    missing_package_install_specs: tuple[str, ...] = ()
    available_missing_package_names: tuple[str, ...] = ()
    unavailable_package_names: tuple[str, ...] = ()
    availability_checked: bool = False
    availability_error: str = ""
    present_repo_ids: tuple[str, ...] = ()
    missing_repos: tuple[ManifestRepoEntry, ...] = ()
    present_flatpak_apps: tuple[str, ...] = ()
    missing_flatpak_apps: tuple[ManifestFlatpakApp, ...] = ()
    present_flatpak_remotes: tuple[str, ...] = ()
    missing_flatpak_remotes: tuple[ManifestFlatpakRemote, ...] = ()
    notes: tuple[str, ...] = ()


def _manifest_package_key(pkg: ManifestPackageEntry) -> tuple[str, str]:
    return (pkg.name.casefold(), pkg.arch.casefold())


_INSTALLED_COMPARE_STATES = frozenset(
    {
        PackageState.INSTALLED,
        PackageState.QUEUED_REMOVE,
        PackageState.QUEUED_UPGRADE,
        PackageState.QUEUED_REINSTALL,
        PackageState.QUEUED_DOWNGRADE,
        PackageState.QUEUED_DISTRO_SYNC,
    }
)


def _installed_name_keys(
    packages: Sequence[PackageInfo],
) -> tuple[set[str], set[tuple[str, str]]]:
    names: set[str] = set()
    name_arches: set[tuple[str, str]] = set()
    for pkg in packages:
        state = getattr(pkg, "state", None)
        if state not in _INSTALLED_COMPARE_STATES:
            continue
        name = _clean_text(
            str(getattr(pkg, "name", "") or ""), max_length=160
        ).casefold()
        if not name:
            continue
        arch = _clean_text(
            str(getattr(pkg, "arch", "") or ""), max_length=32
        ).casefold()
        names.add(name)
        if arch:
            name_arches.add((name, arch))
    return names, name_arches


def _manifest_install_spec(pkg: ManifestPackageEntry) -> str:
    """Return a conservative DNF install spec for a manifest package entry."""
    name = pkg.name.strip()
    arch = pkg.arch.strip()
    if name and arch:
        return f"{name}.{arch}"
    return name


def compare_manifest_to_system(
    manifest: SystemManifest,
    *,
    installed_packages: Sequence[PackageInfo] = (),
    current_repositories: Sequence[object] = (),
    current_flatpak_app_ids: Sequence[str] = (),
    current_flatpak_remote_names: Sequence[str] = (),
) -> ManifestComparison:
    """Compare a manifest against local system state (no network/DNF mutation)."""
    installed_names, installed_name_arches = _installed_name_keys(installed_packages)

    installed_pkg_names: list[str] = []
    missing_pkg_specs: list[str] = []
    seen_missing: set[tuple[str, str]] = set()
    for pkg in manifest.user_installed_packages:
        key = _manifest_package_key(pkg)
        if pkg.arch:
            is_installed = key in installed_name_arches
        else:
            is_installed = pkg.name.casefold() in installed_names
        if is_installed:
            installed_pkg_names.append(_manifest_install_spec(pkg))
        else:
            if key not in seen_missing:
                seen_missing.add(key)
                missing_pkg_specs.append(_manifest_install_spec(pkg))

    current_repo_ids: set[str] = set()
    for repo in current_repositories:
        if isinstance(repo, ManifestRepoEntry):
            repo_id = repo.id
        else:
            repo_id = getattr(repo, "identifier", "") or ""
        cleaned = _clean_text(str(repo_id), max_length=160).casefold()
        if cleaned:
            current_repo_ids.add(cleaned)

    present_repos: list[str] = []
    missing_repos: list[ManifestRepoEntry] = []
    for repo in manifest.third_party_repos:
        if repo.id.casefold() in current_repo_ids:
            present_repos.append(repo.id)
        else:
            missing_repos.append(repo)

    current_flatpak_ids = {
        _clean_text(str(value), max_length=200).casefold()
        for value in current_flatpak_app_ids
        if _clean_text(str(value), max_length=200)
    }
    present_flatpak_apps: list[str] = []
    missing_flatpak_apps: list[ManifestFlatpakApp] = []
    for app in manifest.flatpak_apps:
        if app.application_id.casefold() in current_flatpak_ids:
            present_flatpak_apps.append(app.application_id)
        else:
            missing_flatpak_apps.append(app)

    current_flatpak_remotes = {
        _clean_text(str(value), max_length=120).casefold()
        for value in current_flatpak_remote_names
        if _clean_text(str(value), max_length=120)
    }
    present_flatpak_remotes: list[str] = []
    missing_flatpak_remotes: list[ManifestFlatpakRemote] = []
    for remote in manifest.flatpak_remotes:
        if remote.name.casefold() in current_flatpak_remotes:
            present_flatpak_remotes.append(remote.name)
        else:
            missing_flatpak_remotes.append(remote)

    notes: list[str] = []
    if not manifest.user_installed_packages:
        notes.append(
            tr("The manifest does not contain user-installed RPM package entries.")
        )
    if manifest.rpm_ostree and (
        manifest.rpm_ostree.layered_packages
        or manifest.rpm_ostree.requested_local_packages
    ):
        notes.append(
            tr(
                "Atomic layered RPM packages are listed in the comparison report; "
                "installing them through a DNF5 transaction plan is only offered on "
                "non-Atomic hosts."
            )
        )

    return ManifestComparison(
        manifest=manifest,
        installed_package_names=tuple(installed_pkg_names),
        missing_package_names=tuple(missing_pkg_specs),
        missing_package_install_specs=tuple(missing_pkg_specs),
        present_repo_ids=tuple(present_repos),
        missing_repos=tuple(missing_repos),
        present_flatpak_apps=tuple(present_flatpak_apps),
        missing_flatpak_apps=tuple(missing_flatpak_apps),
        present_flatpak_remotes=tuple(present_flatpak_remotes),
        missing_flatpak_remotes=tuple(missing_flatpak_remotes),
        notes=tuple(notes),
    )


_KNOWN_RPM_ARCHES = frozenset(
    {
        "noarch",
        "src",
        "x86_64",
        "i686",
        "i586",
        "i386",
        "athlon",
        "ia64",
        "pentium3",
        "pentium4",
        "aarch64",
        "armv7hl",
        "armv7hnl",
        "armv6hl",
        "armv5tel",
        "ppc64le",
        "ppc64",
        "ppc",
        "s390x",
        "s390",
        "riscv64",
    }
)


def _split_manifest_spec(spec: str) -> tuple[str, str]:
    """Split a manifest install spec into (name, arch).

    The manifest stores arch separately, but the comparison/plan uses DNF
    install specs like ``name`` or ``name.arch``. Only split when the suffix is
    a known RPM architecture to avoid mis-parsing names that contain dots
    (for example ``python3.11``).
    """
    value = str(spec or "").strip()
    if not value:
        return "", ""
    if "." in value:
        name, maybe_arch = value.rsplit(".", 1)
        if name and maybe_arch.casefold() in _KNOWN_RPM_ARCHES:
            return name, maybe_arch
    return value, ""


def _manifest_name_from_spec(spec: str) -> str:
    name, _arch = _split_manifest_spec(spec)
    return name


def check_manifest_package_availability(
    package_specs: Sequence[str],
    *,
    client_factory: Callable[[], Dnf5DaemonClient] | None = None,
    cancel_event: threading.Event | None = None,
    chunk_size: int = 200,
) -> tuple[tuple[str, ...], tuple[str, ...], str]:
    """Return (available_specs, unavailable_specs, error_message).

    The check is read-only: it only lists available packages via the DNF5
    daemon and never installs or modifies anything.
    """
    cleaned: list[str] = []
    seen: set[str] = set()
    for spec in package_specs:
        text = _clean_text(str(spec or ""), max_length=160)
        key = text.casefold()
        if not text or key in seen:
            continue
        seen.add(key)
        cleaned.append(text)
    if not cleaned:
        return (), (), ""

    if client_factory is None:
        from dendro.core.dnf5daemon import Dnf5DaemonClient

        client_factory = Dnf5DaemonClient

    client: Any = None
    available_names: set[str] = set()
    available_name_arches: set[str] = set()
    try:
        client = client_factory()
        for start in range(0, len(cleaned), max(1, chunk_size)):
            if cancel_event is not None and cancel_event.is_set():
                return (), (), tr("Availability check was cancelled.")
            chunk = tuple(cleaned[start : start + max(1, chunk_size)])
            records = client.list_packages_fd(
                scope="available",
                patterns=chunk,
                package_attrs=("name", "arch"),
                with_src=False,
                with_nevra=True,
                with_provides=False,
                with_filenames=False,
                with_binaries=False,
                icase=False,
                load_system_repo=False,
                load_available_repos=True,
                cancel_event=cancel_event,
            )
            for record in records:
                name = _clean_text(
                    str(record.get("name") or ""), max_length=160
                ).casefold()
                arch = _clean_text(
                    str(record.get("arch") or ""), max_length=32
                ).casefold()
                if not name:
                    continue
                available_names.add(name)
                if arch:
                    available_name_arches.add(f"{name}.{arch}")
    except Dnf5DaemonError as exc:
        detail = exc.detail or exc.title
        return (), (), sanitize_display_text(str(detail), max_length=240)
    except Exception as exc:
        return (
            (),
            (),
            sanitize_display_text(f"{type(exc).__name__}: {exc}", max_length=240),
        )
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                LOGGER.debug(
                    "Failed to close manifest availability DNF client", exc_info=True
                )

    available_specs: list[str] = []
    unavailable_specs: list[str] = []
    for spec in cleaned:
        name, arch = _split_manifest_spec(spec)
        name_key = name.casefold()
        arch_key = arch.casefold()
        if arch_key:
            is_available = f"{name_key}.{arch_key}" in available_name_arches
        else:
            is_available = name_key in available_names
        if is_available:
            available_specs.append(spec)
        else:
            unavailable_specs.append(spec)
    return tuple(available_specs), tuple(unavailable_specs), ""


def enrich_manifest_comparison_with_availability(
    comparison: ManifestComparison,
    *,
    client_factory: Callable[[], Dnf5DaemonClient] | None = None,
    cancel_event: threading.Event | None = None,
) -> ManifestComparison:
    """Return a comparison enriched with DNF availability for missing packages."""
    if not comparison.missing_package_names:
        return ManifestComparison(
            manifest=comparison.manifest,
            installed_package_names=comparison.installed_package_names,
            missing_package_names=comparison.missing_package_names,
            missing_package_install_specs=comparison.missing_package_install_specs,
            present_repo_ids=comparison.present_repo_ids,
            missing_repos=comparison.missing_repos,
            present_flatpak_apps=comparison.present_flatpak_apps,
            missing_flatpak_apps=comparison.missing_flatpak_apps,
            present_flatpak_remotes=comparison.present_flatpak_remotes,
            missing_flatpak_remotes=comparison.missing_flatpak_remotes,
            available_missing_package_names=(),
            unavailable_package_names=(),
            availability_checked=True,
            availability_error="",
            notes=comparison.notes,
        )

    available, unavailable, error = check_manifest_package_availability(
        comparison.missing_package_names,
        client_factory=client_factory,
        cancel_event=cancel_event,
    )
    checked = not bool(error)
    if cancel_event is not None and cancel_event.is_set() and not error:
        error = tr("Availability check was cancelled.")
        checked = False
    return ManifestComparison(
        manifest=comparison.manifest,
        installed_package_names=comparison.installed_package_names,
        missing_package_names=comparison.missing_package_names,
        missing_package_install_specs=comparison.missing_package_install_specs,
        present_repo_ids=comparison.present_repo_ids,
        missing_repos=comparison.missing_repos,
        present_flatpak_apps=comparison.present_flatpak_apps,
        missing_flatpak_apps=comparison.missing_flatpak_apps,
        present_flatpak_remotes=comparison.present_flatpak_remotes,
        missing_flatpak_remotes=comparison.missing_flatpak_remotes,
        available_missing_package_names=available,
        unavailable_package_names=unavailable,
        availability_checked=checked,
        availability_error=error,
        notes=comparison.notes,
    )
