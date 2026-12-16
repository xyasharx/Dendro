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
import re
import stat
import threading
import tomllib
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import date, datetime
from typing import Any, Final

from dendro.core.backend_parsers import (
    RPM_DATABASE_PSEUDO_PACKAGE_NAMES,
    RPM_PACKAGE_NAME_PATTERN,
)
from dendro.core.dnf5daemon import Dnf5DaemonClient
from dendro.core.dnf5daemon_types import Dnf5DaemonError
from dendro.core.i18n import tr
from dendro.core.package_types import PackageInfo
from dendro.core.system_manifest import (
    INSTALLED_MANIFEST_PACKAGE_STATES,
    MANIFEST_SCHEMA_VERSION,
    MAX_APP_ID_LENGTH,
    MAX_ARCH_LENGTH,
    MAX_COPR_SLUG_LENGTH,
    MAX_EVR_LENGTH,
    MAX_FLATPAK_BRANCH_LENGTH,
    MAX_FLATPAK_REMOTE_LENGTH,
    MAX_OSTREE_ITEM_LENGTH,
    MAX_PACKAGE_NAME_LENGTH,
    MAX_PACKAGE_SPEC_LENGTH,
    MAX_REPO_ID_LENGTH,
    MAX_URL_LENGTH,
    ManifestFlatpakApp,
    ManifestFlatpakRemote,
    ManifestPackageEntry,
    ManifestRepoEntry,
    ManifestRpmOstreeState,
    SystemManifest,
    clean_manifest_text,
    clean_manifest_url,
)

LOGGER = logging.getLogger(__name__)

SUPPORTED_SCHEMA_VERSIONS: Final[frozenset[int]] = frozenset({1})
MAX_MANIFEST_BYTES: Final[int] = 8 * 1024 * 1024
MAX_MANIFEST_ITEMS_PER_SECTION: Final[int] = 100_000

_VALID_REPO_KINDS: Final[frozenset[str]] = frozenset({"copr", "third_party", "stock"})
_RPM_ARCH_FIELD_RE: Final[re.Pattern[str]] = re.compile(
    rf"^[A-Za-z0-9_]{{1,{MAX_ARCH_LENGTH}}}\Z", re.ASCII
)
_UNSET: Final[object] = object()

# Canonical RPM architecture suffixes from upstream rpmrc.in so dotted package
# names (for example ``python3.11`` or ``compat-openssl1.1``) are never split.
_KNOWN_RPM_ARCHES: Final[frozenset[str]] = frozenset(
    {
        "noarch",
        "src",
        "nosrc",
        "x86_64",
        "x86_64_v2",
        "x86_64_v3",
        "x86_64_v4",
        "amd64",
        "em64t",
        "i686",
        "i586",
        "i486",
        "i386",
        "athlon",
        "geode",
        "pentium3",
        "pentium4",
        "ia64",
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
        "riscv32",
        "loongarch64",
        "mips",
        "mipsel",
        "mips64",
        "mips64el",
        "sparc",
        "sparc64",
    }
)

__all__ = (
    "MAX_MANIFEST_BYTES",
    "MAX_MANIFEST_ITEMS_PER_SECTION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "ManifestComparison",
    "ManifestImportError",
    "check_manifest_package_availability",
    "compare_manifest_to_system",
    "enrich_manifest_comparison_with_availability",
    "load_manifest_file",
    "parse_manifest_document",
)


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
    if len(value) > MAX_MANIFEST_ITEMS_PER_SECTION:
        raise ManifestImportError(tr("Manifest file is too large to import safely."))
    return value


def _clean_optional_text(value: Any, *, max_length: int = 512) -> str:
    if not isinstance(value, str):
        return ""
    return clean_manifest_text(value, max_length=max_length)


def _clean_strict_identifier(value: Any, *, max_length: int) -> str:
    """Return stripped ASCII-safe ``str`` without truncating with ellipsis, or ``""``."""
    if not isinstance(value, str):
        return ""
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value):
        return ""
    stripped = value.strip(" \t")
    if not stripped or len(stripped) > max_length:
        return ""
    return stripped


def _clean_timestamp(value: Any) -> str:
    if isinstance(value, (datetime, date)):
        return clean_manifest_text(value.isoformat(), max_length=64)
    return _clean_optional_text(value, max_length=64)


def _clean_bool(value: Any, *, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    return default


def _normalize_scope(value: Any) -> str:
    cleaned = _clean_optional_text(value, max_length=16).casefold()
    return "user" if cleaned == "user" else "system"


def _clean_url_field(value: Any) -> str:
    if not isinstance(value, str) or len(value.strip(" \t")) > MAX_URL_LENGTH:
        return ""
    return clean_manifest_url(value)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Unsupported JSON constant: {token}")


def _parse_package_entry(value: Any) -> ManifestPackageEntry | None:
    if isinstance(value, str):
        name = _clean_strict_identifier(value, max_length=MAX_PACKAGE_NAME_LENGTH)
        if (
            not name
            or RPM_PACKAGE_NAME_PATTERN.fullmatch(name) is None
            or name.casefold() in RPM_DATABASE_PSEUDO_PACKAGE_NAMES
        ):
            return None
        return ManifestPackageEntry(name=name)
    if not isinstance(value, Mapping):
        return None
    name = _clean_strict_identifier(
        value.get("name"), max_length=MAX_PACKAGE_NAME_LENGTH
    )
    if (
        not name
        or RPM_PACKAGE_NAME_PATTERN.fullmatch(name) is None
        or name.casefold() in RPM_DATABASE_PSEUDO_PACKAGE_NAMES
    ):
        return None
    raw_arch = value.get("arch")
    if raw_arch is None or raw_arch == "":
        arch = ""
    else:
        arch = _clean_strict_identifier(raw_arch, max_length=MAX_ARCH_LENGTH)
        if not arch or _RPM_ARCH_FIELD_RE.fullmatch(arch) is None:
            return None
    return ManifestPackageEntry(
        name=name,
        arch=arch,
        evr=_clean_optional_text(value.get("evr"), max_length=MAX_EVR_LENGTH),
        from_repo=_clean_optional_text(value.get("from_repo"), max_length=128),
    )


def _parse_repo_entry(value: Any) -> ManifestRepoEntry | None:
    if not isinstance(value, Mapping):
        return None
    repo_id = _clean_optional_text(value.get("id"), max_length=MAX_REPO_ID_LENGTH)
    if not repo_id:
        return None
    raw_urls = _as_list(value.get("urls"), field="rpm.third_party_repos[].urls")
    clean_urls = tuple(
        dict.fromkeys(url for item in raw_urls if (url := _clean_url_field(item)))
    )
    baseurl = _clean_url_field(value.get("baseurl"))
    metalink = _clean_url_field(value.get("metalink"))
    mirrorlist = _clean_url_field(value.get("mirrorlist"))
    if not baseurl and not metalink and not mirrorlist and clean_urls:
        baseurl = clean_urls[0]
    copr_slug = _clean_optional_text(
        value.get("copr_slug"), max_length=MAX_COPR_SLUG_LENGTH
    )
    raw_kind = _clean_optional_text(value.get("kind"), max_length=32).casefold()
    if raw_kind in _VALID_REPO_KINDS:
        kind = raw_kind
    else:
        kind = "copr" if copr_slug else "third_party"
    return ManifestRepoEntry(
        id=repo_id,
        name=_clean_optional_text(value.get("name"), max_length=240) or repo_id,
        enabled=_clean_bool(value.get("enabled"), default=True),
        kind=kind,
        copr_slug=copr_slug,
        baseurl=baseurl,
        metalink=metalink,
        mirrorlist=mirrorlist,
        urls=clean_urls,
        repo_file=_clean_optional_text(value.get("repo_file"), max_length=260),
    )


def _parse_flatpak_remote(value: Any) -> ManifestFlatpakRemote | None:
    if not isinstance(value, Mapping):
        return None
    name = _clean_optional_text(value.get("name"), max_length=MAX_FLATPAK_REMOTE_LENGTH)
    if not name:
        return None
    return ManifestFlatpakRemote(
        name=name,
        title=_clean_optional_text(value.get("title"), max_length=200),
        url=_clean_url_field(value.get("url")),
        scope=_normalize_scope(value.get("scope")),
        disabled=_clean_bool(value.get("disabled"), default=False),
    )


def _parse_flatpak_app(value: Any) -> ManifestFlatpakApp | None:
    if not isinstance(value, Mapping):
        return None
    app_id = _clean_optional_text(
        value.get("application_id"), max_length=MAX_APP_ID_LENGTH
    )
    if not app_id:
        return None
    return ManifestFlatpakApp(
        application_id=app_id,
        name=_clean_optional_text(value.get("name"), max_length=200),
        branch=_clean_optional_text(
            value.get("branch"), max_length=MAX_FLATPAK_BRANCH_LENGTH
        ),
        origin=_clean_optional_text(
            value.get("origin"), max_length=MAX_FLATPAK_REMOTE_LENGTH
        ),
        installation=_normalize_scope(value.get("installation")),
    )


def _parse_rpm_ostree(value: Mapping[str, Any]) -> ManifestRpmOstreeState:
    def _str_list(key: str) -> tuple[str, ...]:
        items = _as_list(value.get(key), field=f"rpm_ostree.{key}")
        return tuple(
            dict.fromkeys(
                cleaned
                for item in items
                if (
                    cleaned := _clean_optional_text(
                        item, max_length=MAX_OSTREE_ITEM_LENGTH
                    )
                )
            )
        )

    return ManifestRpmOstreeState(
        booted_version=_clean_optional_text(
            value.get("booted_version"), max_length=120
        ),
        origin=_clean_optional_text(value.get("origin"), max_length=240),
        layered_packages=_str_list("layered_packages"),
        requested_local_packages=_str_list("requested_local_packages"),
        overridden_packages=_str_list("overridden_packages"),
    )


def _check_manifest_text_size(text: str) -> None:
    if len(text) > MAX_MANIFEST_BYTES:
        raise ManifestImportError(tr("Manifest file is too large to import safely."))
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ManifestImportError(
            tr("Could not parse manifest document ({detail}).").format(
                detail="invalid UTF-8 character"
            )
        ) from exc
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise ManifestImportError(tr("Manifest file is too large to import safely."))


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
    if not isinstance(text, str):
        raise ManifestImportError(
            tr("Could not parse manifest document ({detail}).").format(
                detail="expected text"
            )
        )
    _check_manifest_text_size(text)

    fmt = format_hint.strip().casefold() if isinstance(format_hint, str) else ""
    if fmt and fmt not in {"json", "toml"}:
        raise ManifestImportError(
            tr("Could not parse manifest document ({detail}).").format(
                detail=f"unsupported format: {clean_manifest_text(fmt, max_length=32)}"
            )
        )
    if not fmt:
        lowered_name = source_name.strip().casefold()
        if lowered_name.endswith(".toml"):
            fmt = "toml"
        elif lowered_name.endswith(".json"):
            fmt = "json"

    data: Any = _UNSET
    parse_errors: list[str] = []
    if fmt in {"", "json"}:
        try:
            data = json.loads(text, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            parse_errors.append(f"JSON: {type(exc).__name__}")
    if data is _UNSET and fmt in {"", "toml"}:
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
            parse_errors.append(f"TOML: {type(exc).__name__}")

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
    if raw_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ManifestImportError(
            tr(
                "Unsupported manifest schema version {version}. This Dendro build supports version {supported}."
            ).format(version=raw_version, supported=MANIFEST_SCHEMA_VERSION)
        )

    raw_host = data.get("host")
    host = {} if raw_host is None else _as_mapping(raw_host, field="host")
    raw_rpm = data.get("rpm")
    rpm = {} if raw_rpm is None else _as_mapping(raw_rpm, field="rpm")

    third_party_repos: list[ManifestRepoEntry] = []
    seen_repo_ids: set[str] = set()
    for item in _as_list(rpm.get("third_party_repos"), field="rpm.third_party_repos"):
        repo_entry = _parse_repo_entry(item)
        if repo_entry is None:
            continue
        repo_key = repo_entry.id.casefold()
        if repo_key in seen_repo_ids:
            continue
        seen_repo_ids.add(repo_key)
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
            name_key = pkg_entry.name.casefold()
            key = (name_key, pkg_entry.arch.casefold())
            if key in seen_package_keys:
                continue
            # A name-only entry is redundant when detailed entries already exist
            # for the same package name.
            if field_name == "user_installed" and name_key in seen_package_names:
                continue
            seen_package_keys.add(key)
            seen_package_names.add(name_key)
            packages.append(pkg_entry)

    stock_by_key: dict[str, str] = {}
    for item in _as_list(
        rpm.get("stock_enabled_repos"), field="rpm.stock_enabled_repos"
    ):
        repo_id = _clean_optional_text(item, max_length=MAX_REPO_ID_LENGTH)
        if repo_id:
            stock_by_key.setdefault(repo_id.casefold(), repo_id)

    raw_flatpak = data.get("flatpak")
    flatpak_map = (
        {} if raw_flatpak is None else _as_mapping(raw_flatpak, field="flatpak")
    )

    remotes: list[ManifestFlatpakRemote] = []
    seen_remotes: set[tuple[str, str]] = set()
    for item in _as_list(flatpak_map.get("remotes"), field="flatpak.remotes"):
        remote_entry = _parse_flatpak_remote(item)
        if remote_entry is None:
            continue
        remote_key = (remote_entry.scope.casefold(), remote_entry.name.casefold())
        if remote_key in seen_remotes:
            continue
        seen_remotes.add(remote_key)
        remotes.append(remote_entry)

    apps: list[ManifestFlatpakApp] = []
    seen_apps: set[tuple[str, str, str]] = set()
    for item in _as_list(flatpak_map.get("apps"), field="flatpak.apps"):
        app_entry = _parse_flatpak_app(item)
        if app_entry is None:
            continue
        app_key = (
            app_entry.installation.casefold(),
            app_entry.application_id.casefold(),
            app_entry.branch,
        )
        if app_key in seen_apps:
            continue
        seen_apps.add(app_key)
        apps.append(app_entry)

    raw_ostree = data.get("rpm_ostree")
    rpm_ostree = (
        None
        if raw_ostree is None
        else _parse_rpm_ostree(_as_mapping(raw_ostree, field="rpm_ostree"))
    )

    notes_raw = data.get("notes")
    notes = tuple(
        dict.fromkeys(
            text_note
            for item in _as_list(notes_raw, field="notes")
            if (text_note := _clean_optional_text(item, max_length=240))
        )
    )

    return SystemManifest(
        schema_version=raw_version,
        generated_at=_clean_timestamp(data.get("generated_at")),
        dendro_version=_clean_optional_text(host.get("dendro_version"), max_length=40),
        host_os=_clean_optional_text(host.get("os"), max_length=160),
        releasever=_clean_optional_text(host.get("releasever"), max_length=32),
        architecture=_clean_optional_text(
            host.get("architecture"), max_length=MAX_ARCH_LENGTH
        ),
        environment_kind=_clean_optional_text(host.get("environment"), max_length=32),
        user_installed_packages=tuple(packages),
        third_party_repos=tuple(third_party_repos),
        stock_repo_ids=tuple(stock_by_key.values()),
        rpm_ostree=rpm_ostree,
        flatpak_remotes=tuple(remotes),
        flatpak_apps=tuple(apps),
        notes=notes,
    )


def _read_manifest_bytes(file_path: str, max_bytes: int) -> bytes:
    """Open ``file_path`` non-blockingly, verify regular file via fstat, and read bounded bytes."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(
                detail=clean_manifest_text(str(exc), max_length=220)
            )
        ) from exc

    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestImportError(
                tr("Could not read manifest file: {detail}").format(
                    detail="not a regular file"
                )
            )
        if st.st_size > max_bytes:
            raise ManifestImportError(
                tr("Manifest file is too large to import safely.")
            )
        handle = os.fdopen(fd, "rb")
        fd_owned = False
        with handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(
                detail=clean_manifest_text(str(exc), max_length=220)
            )
        ) from exc
    finally:
        if fd_owned:
            with suppress(OSError):
                os.close(fd)

    if len(raw) > max_bytes:
        raise ManifestImportError(tr("Manifest file is too large to import safely."))
    return raw


def load_manifest_file(path: str | os.PathLike[str]) -> SystemManifest:
    """Load and parse a manifest from a local regular file path."""
    if not isinstance(path, (str, os.PathLike)):
        raise ManifestImportError(tr("No manifest file was selected."))
    raw_path = os.fspath(path)
    if not isinstance(raw_path, str):
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(detail="invalid path")
        )
    stripped_path = raw_path.strip()
    if not stripped_path:
        raise ManifestImportError(tr("No manifest file was selected."))
    if "\x00" in stripped_path:
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(
                detail="path contains a NUL byte"
            )
        )
    cleaned_path = os.path.expanduser(stripped_path)
    raw_bytes = _read_manifest_bytes(cleaned_path, MAX_MANIFEST_BYTES)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestImportError(
            tr("Could not read manifest file: {detail}").format(
                detail="file is not valid UTF-8"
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


def _installed_name_keys(
    packages: Sequence[PackageInfo],
) -> tuple[set[str], set[tuple[str, str]]]:
    names: set[str] = set()
    name_arches: set[tuple[str, str]] = set()
    for pkg in packages:
        if pkg.state not in INSTALLED_MANIFEST_PACKAGE_STATES:
            continue
        name = clean_manifest_text(
            pkg.name, max_length=MAX_PACKAGE_NAME_LENGTH
        ).casefold()
        if not name:
            continue
        arch = clean_manifest_text(pkg.arch, max_length=MAX_ARCH_LENGTH).casefold()
        names.add(name)
        if arch:
            name_arches.add((name, arch))
    return names, name_arches


def _manifest_install_spec(name: str, arch: str) -> str:
    """Return a conservative DNF install spec for a manifest package entry."""
    return f"{name}.{arch}" if name and arch else name


def _clean_casefold_set(values: Sequence[str], *, max_length: int) -> set[str]:
    return {
        cleaned.casefold()
        for value in values
        if isinstance(value, str)
        and (cleaned := clean_manifest_text(value, max_length=max_length))
    }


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
    seen_installed: set[tuple[str, str]] = set()
    seen_missing: set[tuple[str, str]] = set()
    for pkg in manifest.user_installed_packages:
        name = pkg.name.strip()
        if not name:
            continue
        arch = pkg.arch.strip()
        key = (name.casefold(), arch.casefold())
        spec = _manifest_install_spec(name, arch)
        is_installed = (
            key in installed_name_arches if arch else key[0] in installed_names
        )
        if is_installed:
            if key not in seen_installed:
                seen_installed.add(key)
                installed_pkg_names.append(spec)
        elif key not in seen_missing:
            seen_missing.add(key)
            missing_pkg_specs.append(spec)

    current_repo_ids: set[str] = set()
    for repo in current_repositories:
        if getattr(repo, "enabled", True) is False:
            continue
        raw_repo_id = (
            repo.id
            if isinstance(repo, ManifestRepoEntry)
            else getattr(repo, "identifier", "")
        )
        if not isinstance(raw_repo_id, str):
            continue
        cleaned = clean_manifest_text(raw_repo_id, max_length=MAX_REPO_ID_LENGTH)
        if cleaned:
            current_repo_ids.add(cleaned.casefold())

    present_repos: list[str] = []
    missing_repos: list[ManifestRepoEntry] = []
    seen_repo_keys: set[str] = set()
    for repo in manifest.third_party_repos:
        repo_id = repo.id.strip()
        if not repo_id:
            continue
        repo_key = repo_id.casefold()
        if repo_key in seen_repo_keys:
            continue
        seen_repo_keys.add(repo_key)
        if repo_key in current_repo_ids:
            present_repos.append(repo_id)
        else:
            missing_repos.append(repo)

    current_flatpak_ids = _clean_casefold_set(
        current_flatpak_app_ids, max_length=MAX_APP_ID_LENGTH
    )
    present_flatpak_apps: list[str] = []
    missing_flatpak_apps: list[ManifestFlatpakApp] = []
    seen_app_keys: set[tuple[str, str, str]] = set()
    for app in manifest.flatpak_apps:
        app_id = app.application_id.strip()
        if not app_id:
            continue
        app_key = (
            app.installation.strip().casefold(),
            app_id.casefold(),
            app.branch.strip(),
        )
        if app_key in seen_app_keys:
            continue
        seen_app_keys.add(app_key)
        if app_id.casefold() in current_flatpak_ids:
            present_flatpak_apps.append(app_id)
        else:
            missing_flatpak_apps.append(app)

    current_flatpak_remotes = _clean_casefold_set(
        current_flatpak_remote_names, max_length=MAX_FLATPAK_REMOTE_LENGTH
    )
    present_flatpak_remotes: list[str] = []
    missing_flatpak_remotes: list[ManifestFlatpakRemote] = []
    seen_remote_keys: set[tuple[str, str]] = set()
    for remote in manifest.flatpak_remotes:
        remote_name = remote.name.strip()
        if not remote_name:
            continue
        remote_key = (remote.scope.strip().casefold(), remote_name.casefold())
        if remote_key in seen_remote_keys:
            continue
        seen_remote_keys.add(remote_key)
        if remote_name.casefold() in current_flatpak_remotes:
            present_flatpak_remotes.append(remote_name)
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


def _split_manifest_spec(spec: str) -> tuple[str, str]:
    """Split a manifest install spec into ``(name, arch)``.

    The manifest stores arch separately, but the comparison/plan uses DNF
    install specs like ``name`` or ``name.arch``. Only split when the suffix is
    a known RPM architecture to avoid mis-parsing names that contain dots
    (for example ``python3.11``).
    """
    value = spec.strip() if isinstance(spec, str) else ""
    if not value:
        return "", ""
    if "." in value:
        name, maybe_arch = value.rsplit(".", 1)
        if name and maybe_arch.casefold() in _KNOWN_RPM_ARCHES:
            return name, maybe_arch
    return value, ""


def _is_queryable_package_spec(name: str, arch: str) -> bool:
    """Return True when ``(name, arch)`` is a safe literal RPM query spec.

    ``org.rpm.dnf.v0.rpm.Rpm.list_fd`` expands shell globs (``*``, ``?``,
    ``[...]``) via ``libdnf5::ResolveSpecSettings::expand_globs`` with no
    D-Bus flag to disable globbing. Restricting patterns to valid RPM package
    names prevents a single untrusted manifest entry from streaming the entire
    available repository catalog.
    """
    if (
        not name
        or len(name) > MAX_PACKAGE_NAME_LENGTH
        or RPM_PACKAGE_NAME_PATTERN.fullmatch(name) is None
        or name.casefold() in RPM_DATABASE_PSEUDO_PACKAGE_NAMES
    ):
        return False
    return not (
        arch
        and (len(arch) > MAX_ARCH_LENGTH or arch.casefold() not in _KNOWN_RPM_ARCHES)
    )


def _close_quietly(client: object) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            LOGGER.debug(
                "Failed to close manifest availability DNF client", exc_info=True
            )


def check_manifest_package_availability(
    package_specs: Sequence[str],
    *,
    client_factory: Callable[[], Dnf5DaemonClient] | None = None,
    cancel_event: threading.Event | None = None,
    chunk_size: int = 200,
) -> tuple[tuple[str, ...], tuple[str, ...], str]:
    """Return ``(available_specs, unavailable_specs, error_message)``.

    The check is read-only: it only lists available packages via the DNF5
    daemon and never installs or modifies anything.
    """
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
        raise TypeError("chunk_size must be an integer.")
    step = max(1, chunk_size)

    def _is_cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    cleaned: list[tuple[str, str, str, bool]] = []
    seen: set[tuple[str, str]] = set()
    queryable: list[str] = []
    for raw_spec in package_specs:
        if not isinstance(raw_spec, str):
            continue
        text = clean_manifest_text(raw_spec, max_length=MAX_PACKAGE_SPEC_LENGTH)
        if not text:
            continue
        name, arch = _split_manifest_spec(text)
        # Keep RPM package name case distinct to match ``icase=False`` below.
        key = (name, arch.casefold())
        if key in seen:
            continue
        seen.add(key)
        is_safe = (
            _is_queryable_package_spec(name, arch)
            and raw_spec.strip(" \t") == text
            and not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in raw_spec)
        )
        cleaned.append((text, name, arch.casefold(), is_safe))
        if is_safe:
            queryable.append(text)

    if not cleaned:
        return (), (), ""
    if _is_cancelled():
        return (), (), tr("Availability check was cancelled.")
    if not queryable:
        return (), tuple(item[0] for item in cleaned), ""

    factory = Dnf5DaemonClient if client_factory is None else client_factory
    client: Any = None
    available_names: set[str] = set()
    available_name_arches: set[tuple[str, str]] = set()
    try:
        client = factory()
        for start in range(0, len(queryable), step):
            if _is_cancelled():
                return (), (), tr("Availability check was cancelled.")
            chunk = tuple(queryable[start : start + step])
            records = client.list_packages_fd(
                scope="available",
                patterns=chunk,
                package_attrs=("name", "arch"),
                latest_limit=1,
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
            if _is_cancelled():
                return (), (), tr("Availability check was cancelled.")
            for record in records:
                if not isinstance(record, Mapping):
                    continue
                raw_name = record.get("name")
                raw_arch = record.get("arch")
                if not isinstance(raw_name, str):
                    continue
                name = clean_manifest_text(raw_name, max_length=MAX_PACKAGE_NAME_LENGTH)
                if not name:
                    continue
                arch = (
                    clean_manifest_text(raw_arch, max_length=MAX_ARCH_LENGTH).casefold()
                    if isinstance(raw_arch, str)
                    else ""
                )
                available_names.add(name)
                if arch:
                    available_name_arches.add((name, arch))
    except Dnf5DaemonError as exc:
        detail = clean_manifest_text(exc.detail or exc.title, max_length=240)
        return (), (), detail or type(exc).__name__
    except OSError as exc:
        detail = clean_manifest_text(str(exc), max_length=200)
        message = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
        return (), (), message
    finally:
        if client is not None:
            _close_quietly(client)

    available_specs: list[str] = []
    unavailable_specs: list[str] = []
    for spec, name, arch_key, is_safe in cleaned:
        if not is_safe:
            unavailable_specs.append(spec)
        elif arch_key:
            if (name, arch_key) in available_name_arches:
                available_specs.append(spec)
            else:
                unavailable_specs.append(spec)
        elif name in available_names:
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
        return replace(
            comparison,
            available_missing_package_names=(),
            unavailable_package_names=(),
            availability_checked=True,
            availability_error="",
        )

    available, unavailable, error = check_manifest_package_availability(
        comparison.missing_package_names,
        client_factory=client_factory,
        cancel_event=cancel_event,
    )
    if cancel_event is not None and cancel_event.is_set() and not error:
        error = tr("Availability check was cancelled.")
    if error:
        return replace(
            comparison,
            available_missing_package_names=(),
            unavailable_package_names=(),
            availability_checked=False,
            availability_error=error,
        )
    return replace(
        comparison,
        available_missing_package_names=available,
        unavailable_package_names=unavailable,
        availability_checked=True,
        availability_error="",
    )
