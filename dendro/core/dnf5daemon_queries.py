"""Read-only package, advisory, comps group, history, and repo queries for DNF5."""

from __future__ import annotations

import logging
import os
import select
import threading
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.dnf5daemon_parsers import (
    _extract_repository_urls,
    _parse_advisories,
    _parse_comps_groups,
    _parse_fd_package_json_line,
    _parse_history_transactions,
    _parse_package_records,
    _parse_recent_changes,
)
from dendro.core.dnf5daemon_transport import DbusTransport
from dendro.core.dnf5daemon_types import (
    ADVISORY_INTERFACE,
    DEFAULT_COMPS_GROUP_ATTRIBUTES,
    GROUP_INTERFACE,
    HISTORY_INTERFACE,
    LEGACY_COMPS_GROUP_ATTRIBUTES,
    MINIMAL_COMPS_GROUP_ATTRIBUTES,
    REPOSITORY_INTERFACE,
    RPM_INTERFACE,
    WRITE_TO_FD_FINISHED_SIGNAL,
    DbusInt64,
    Dnf5DaemonCallError,
    Dnf5DaemonError,
    Dnf5DaemonUnsupportedError,
    Dnf5DaemonValidationError,
    DnfCompsGroup,
    DnfHistoryTransaction,
    DnfPackageRecord,
    DnfRepository,
    InstalledKernelsInventory,
    PackageRepoVersions,
    RecentChangesSummary,
    SecurityAdvisory,
    _as_text,
    _normalise_cache_clean_type,
    _normalise_repository_id,
    _normalise_specs,
    _require_sequence,
    build_installed_kernels_inventory,
    build_package_repo_versions,
)
from dendro.core.package_types import PackageCapabilities, _normalise_rpm_epoch
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

if TYPE_CHECKING:
    from dendro.core.dnf5daemon import Dnf5DaemonClient

LOGGER = logging.getLogger(__name__)

_UPDATE_PACKAGE_ATTRS: Final[tuple[str, ...]] = (
    "name",
    "epoch",
    "version",
    "release",
    "arch",
    "repo_id",
    "summary",
    "install_size",
    "download_size",
)

_VERSION_QUERY_PACKAGE_ATTRS: Final[tuple[str, ...]] = (
    "name",
    "epoch",
    "version",
    "release",
    "arch",
    "repo_id",
    "from_repo_id",
    "is_installed",
    "install_size",
    "download_size",
    "buildtime",
    "summary",
)

_KERNEL_QUERY_PACKAGE_ATTRS: Final[tuple[str, ...]] = (
    "name",
    "epoch",
    "version",
    "release",
    "arch",
    "install_size",
    "install_time",
    "from_repo_id",
    "reason",
    "provides",
)

_CAPABILITY_PACKAGE_ATTRS: Final[tuple[str, ...]] = (
    "name",
    "epoch",
    "version",
    "release",
    "arch",
    "repo_id",
    "provides",
    "requires",
    "requires_pre",
    "recommends",
    "suggests",
    "enhances",
    "supplements",
    "conflicts",
    "obsoletes",
)

_ADVISORY_ATTRS: Final[tuple[str, ...]] = (
    "advisoryid",
    "title",
    "type",
    "severity",
    "description",
    "references",
    "collections",
)

# Documented filter enums in dnf5daemon-dbus-api(8).
_VALID_RPM_SCOPES: Final[frozenset[str]] = frozenset(
    {"all", "installed", "available", "upgrades", "upgradable"}
)
_VALID_GROUP_SCOPES: Final[frozenset[str]] = frozenset(
    {"all", "installed", "available"}
)
_VALID_ADVISORY_AVAILABILITIES: Final[frozenset[str]] = frozenset(
    {"available", "all", "installed", "updates"}
)

# Defensive ceilings for Rpm.list_fd NDJSON pipe streaming.
_MAX_FD_LINE_BYTES: Final[int] = 16 * 1024 * 1024
_MAX_FD_STREAM_BYTES: Final[int] = 256 * 1024 * 1024
_MAX_FD_RECORDS: Final[int] = 250_000
_FD_STREAM_JOIN_TIMEOUT_S: Final[float] = 30.0
_MAX_FINISHED_TRANSFERS: Final[int] = 128

_MIN_INT32: Final[int] = -(2**31)
_MAX_INT32: Final[int] = 2**31 - 1

_CACHE_CLEAN_ACTION_DESCRIPTIONS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "expire-cache": "expire cached DNF5 repository metadata",
        "packages": "clean cached DNF5 RPM package archives",
        "metadata": "clean cached DNF5 repository metadata",
        "dbcache": "clean DNF5 repository database caches",
        "all": "clean DNF5 metadata and package caches",
    }
)
_CACHE_CLEAN_ERROR_TITLES: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "expire-cache": "DNF metadata refresh failed",
        "packages": "DNF package cache clean failed",
        "metadata": "DNF metadata cache clean failed",
        "dbcache": "DNF database cache clean failed",
        "all": "DNF cache clean failed",
    }
)
_PLACEHOLDER_CAPABILITY_REPOS: Final[frozenset[str]] = frozenset(
    {
        "Repositories",
        "Fedora Project",
        "Fedora / Red Hat",
        "RPM Fusion",
        "Fedora COPR",
        "Third-Party / Local",
        "@System",
    }
)


def _require_string_sequence(
    values: object,
    label: str,
    *,
    strip: bool = False,
) -> tuple[str, ...]:
    """Validate that a query filter is a sequence of strings, not a bare string."""
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise Dnf5DaemonValidationError(
            "Invalid query filter",
            f"{label} must be a sequence of strings, not {type(values).__name__}.",
        )
    result: list[str] = []
    for item in values:
        if not isinstance(item, str):
            raise Dnf5DaemonValidationError(
                "Invalid query filter",
                f"{label} entries must be strings, not {type(item).__name__}.",
            )
        if strip:
            cleaned = item.strip()
            if cleaned:
                result.append(cleaned)
        else:
            result.append(item)
    return tuple(result)


def _create_pipe() -> tuple[int, int]:
    """Create a non-inheritable OS pipe."""
    if hasattr(os, "pipe2"):
        return os.pipe2(os.O_CLOEXEC)
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
    except BaseException:
        with suppress(OSError):
            os.close(read_fd)
        with suppress(OSError):
            os.close(write_fd)
        raise
    return read_fd, write_fd


class _Dnf5QueryHost(Protocol):
    def _require_daemon_queries(self, action: str) -> None: ...

    def _require_daemon_mutations(self, action: str) -> None: ...

    def _get_transport(self) -> DbusTransport: ...

    def _call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: Sequence[str],
        arguments: Sequence[Any],
    ) -> tuple[Any, ...]: ...

    def _call_with_fallback(
        self,
        path: str,
        interface: str,
        *,
        modern_method: str,
        modern_signatures: tuple[str, ...],
        modern_arguments: tuple[Any, ...],
        legacy_method: str | None = None,
        legacy_signatures: tuple[str, ...] = (),
        legacy_arguments: tuple[Any, ...] = (),
        fallback_on_invalid_args: bool = False,
    ) -> tuple[Any, ...]: ...

    def _with_session(
        self,
        operation: Callable[[str], Any],
        *,
        load_system_repo: bool,
        load_available_repos: bool,
        optional_metadata_types: Sequence[str] = (),
        releasever: str = "",
    ) -> Any: ...

    def _clean_cache(
        self,
        cache_type: str,
        *,
        interactive: bool,
        error_title: str,
        invalid_reply_detail: str,
    ) -> None: ...

    def _expire_metadata_cache(self, error_title: str) -> None: ...

    def _stream_packages_fd_in_session(
        self,
        session_path: str,
        options: dict[str, Any],
        *,
        cancel_event: threading.Event | None,
    ) -> tuple[dict[str, Any], ...]: ...

    def _query_available_updates_in_session(
        self, session_path: str
    ) -> tuple[DnfPackageRecord, ...]: ...

    def list_packages_fd(
        self,
        *,
        scope: str = "all",
        patterns: Sequence[str] = (),
        package_attrs: Sequence[str] = (),
        latest_limit: int | None = None,
        with_src: bool = True,
        with_nevra: bool = True,
        with_provides: bool = True,
        with_filenames: bool = True,
        with_binaries: bool = True,
        icase: bool = True,
        interactive: bool = False,
        whatprovides: Sequence[str] = (),
        whatrequires: Sequence[str] = (),
        whatdepends: Sequence[str] = (),
        whatrecommends: Sequence[str] = (),
        whatsuggests: Sequence[str] = (),
        whatenhances: Sequence[str] = (),
        whatsupplements: Sequence[str] = (),
        whatobsoletes: Sequence[str] = (),
        whatconflicts: Sequence[str] = (),
        repo: Sequence[str] = (),
        arch: Sequence[str] = (),
        load_system_repo: bool = True,
        load_available_repos: bool = False,
        optional_metadata_types: Sequence[str] = (),
        cancel_event: threading.Event | None = None,
    ) -> tuple[dict[str, Any], ...]: ...


class _Dnf5DaemonQueriesMixin:
    """Repository, update, package-FD, capability, comps, and history queries."""

    def set_repository_enabled(
        self: _Dnf5QueryHost, repository_id: str, enabled: bool
    ) -> None:
        self._require_daemon_mutations(
            "enable repositories" if enabled else "disable repositories"
        )
        repo_id = _normalise_repository_id(repository_id)
        self._with_session(
            lambda session_path: self._call_with_fallback(
                session_path,
                REPOSITORY_INTERFACE,
                modern_method="enable_with_options"
                if enabled
                else "disable_with_options",
                modern_signatures=("as", "a{sv}"),
                modern_arguments=((repo_id,), {"interactive": True}),
                legacy_method="enable" if enabled else "disable",
                legacy_signatures=("as",),
                legacy_arguments=((repo_id,),),
            ),
            load_system_repo=False,
            load_available_repos=False,
        )

    def clean_cache(self: _Dnf5QueryHost, cache_type: str = "all") -> None:
        normalized = _normalise_cache_clean_type(cache_type)
        self._require_daemon_mutations(_CACHE_CLEAN_ACTION_DESCRIPTIONS[normalized])
        self._clean_cache(
            normalized,
            interactive=True,
            error_title=_CACHE_CLEAN_ERROR_TITLES[normalized],
            invalid_reply_detail="The daemon did not provide a valid cache-cleaning result.",
        )

    def _query_available_updates_in_session(
        self: _Dnf5QueryHost, session_path: str
    ) -> tuple[DnfPackageRecord, ...]:
        fd_options: dict[str, Any] = {
            "scope": "upgrades",
            "latest-limit": 1,
            "package_attrs": _UPDATE_PACKAGE_ATTRS,
            "interactive": False,
            "with_src": True,
            "with_nevra": True,
            "with_provides": False,
            "with_filenames": False,
            "with_binaries": False,
            "icase": True,
        }
        try:
            raw_records = self._stream_packages_fd_in_session(
                session_path, fd_options, cancel_event=None
            )
        except Dnf5DaemonUnsupportedError:
            response = self._call(
                session_path,
                RPM_INTERFACE,
                "list",
                ("a{sv}",),
                (
                    {
                        "scope": "upgrades",
                        "latest-limit": 1,
                        "package_attrs": _UPDATE_PACKAGE_ATTRS,
                        "interactive": False,
                    },
                ),
            )
            return _parse_package_records(response, "upgrade candidates")
        return _parse_package_records((raw_records,), "upgrade candidates")

    def list_available_updates(
        self: _Dnf5QueryHost, *, refresh: bool = False
    ) -> tuple[DnfPackageRecord, ...]:
        """Return upgrade candidates through the daemon's read-only RPM API."""
        self._require_daemon_queries("check for DNF5 package updates")
        if refresh:
            self._expire_metadata_cache("Could not refresh DNF metadata")

        return self._with_session(
            self._query_available_updates_in_session,
            load_system_repo=True,
            load_available_repos=True,
        )

    def list_available_updates_with_security_advisories(
        self: _Dnf5QueryHost, *, refresh: bool = False
    ) -> tuple[tuple[DnfPackageRecord, ...], tuple[SecurityAdvisory, ...]]:
        """Query upgrade candidates and matching security advisories in one session."""
        self._require_daemon_queries("check for DNF5 package updates")
        if refresh:
            self._expire_metadata_cache("Could not refresh DNF security metadata")

        def _query(
            session_path: str,
        ) -> tuple[tuple[DnfPackageRecord, ...], tuple[SecurityAdvisory, ...]]:
            updates = self._query_available_updates_in_session(session_path)
            if not updates:
                return (), ()
            advisories: tuple[SecurityAdvisory, ...] = ()
            try:
                advisory_response = self._call(
                    session_path,
                    ADVISORY_INTERFACE,
                    "list",
                    ("a{sv}",),
                    (
                        {
                            "advisory_attrs": _ADVISORY_ATTRS,
                            "availability": "updates",
                            "types": ("security",),
                            "with_cve": False,
                            "with_bz": False,
                            "interactive": False,
                        },
                    ),
                )
                advisories = _parse_advisories(advisory_response)
            except (Dnf5DaemonUnsupportedError, Dnf5DaemonCallError) as exc:
                LOGGER.warning(
                    "Could not query security advisories during update check: %s",
                    exc,
                )
            return updates, advisories

        return self._with_session(
            _query,
            load_system_repo=True,
            load_available_repos=True,
        )

    def list_package_versions(
        self: _Dnf5QueryHost,
        package_name: str,
        *,
        arch: str = "",
        installed_evr: tuple[str, str, str] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> PackageRepoVersions:
        """Query installed and repository versions for one package via ``Rpm.list_fd``."""
        self._require_daemon_queries("inspect available repository versions")
        normalized_name = _normalise_specs((package_name,), "query")[0]
        if cancel_event is not None and cancel_event.is_set():
            return PackageRepoVersions(package_name=normalized_name, arch=arch.strip())

        options: dict[str, Any] = {
            "scope": "all",
            "patterns": (normalized_name,),
            "package_attrs": _VERSION_QUERY_PACKAGE_ATTRS,
            "interactive": False,
            "with_src": False,
            "with_nevra": True,
            "with_provides": False,
            "with_filenames": False,
            "with_binaries": False,
            "icase": False,
        }

        def _query(session_path: str) -> tuple[DnfPackageRecord, ...]:
            try:
                raw_records = self._stream_packages_fd_in_session(
                    session_path, options, cancel_event=cancel_event
                )
            except Dnf5DaemonUnsupportedError:
                response = self._call(
                    session_path,
                    RPM_INTERFACE,
                    "list",
                    ("a{sv}",),
                    (options,),
                )
                return _parse_package_records(response, "package versions")
            if cancel_event is not None and cancel_event.is_set():
                return ()
            return _parse_package_records((raw_records,), "package versions")

        records = self._with_session(
            _query,
            load_system_repo=True,
            load_available_repos=True,
        )
        return build_package_repo_versions(
            records,
            package_name=normalized_name,
            arch=arch,
            installed_evr=installed_evr,
        )

    def list_installed_kernels(
        self: _Dnf5QueryHost,
        *,
        cancel_event: threading.Event | None = None,
        running_release: str | None = None,
    ) -> InstalledKernelsInventory:
        """Query installed installonly ``kernel*`` RPMs via ``Rpm.list_fd``."""
        self._require_daemon_queries("inspect installed Linux kernels")
        if cancel_event is not None and cancel_event.is_set():
            return build_installed_kernels_inventory(
                (), running_release=running_release
            )

        options: dict[str, Any] = {
            "scope": "installed",
            "patterns": ("kernel*",),
            "package_attrs": _KERNEL_QUERY_PACKAGE_ATTRS,
            "interactive": False,
            "with_src": False,
            "with_nevra": True,
            "with_provides": True,
            "with_filenames": False,
            "with_binaries": False,
            "icase": True,
        }

        def _query(session_path: str) -> tuple[Mapping[str, Any], ...]:
            try:
                return self._stream_packages_fd_in_session(
                    session_path, options, cancel_event=cancel_event
                )
            except Dnf5DaemonUnsupportedError:
                response = self._call(
                    session_path,
                    RPM_INTERFACE,
                    "list",
                    ("a{sv}",),
                    (options,),
                )
                if len(response) != 1:
                    raise Dnf5DaemonCallError(
                        "DNF5 daemon returned invalid kernel data",
                        "Rpm.list did not return exactly one array for installed kernels.",
                    ) from None
                items = _require_sequence(response[0], "installed kernels")
                return tuple(item for item in items if isinstance(item, Mapping))

        raw_records = self._with_session(
            _query,
            load_system_repo=True,
            load_available_repos=False,
        )
        return build_installed_kernels_inventory(
            raw_records, running_release=running_release
        )

    def _stream_packages_fd_in_session(
        self: _Dnf5QueryHost,
        session_path: str,
        options: dict[str, Any],
        *,
        cancel_event: threading.Event | None,
    ) -> tuple[dict[str, Any], ...]:
        transport = self._get_transport()
        condition = threading.Condition()
        finished: dict[str, tuple[bool, str]] = {}

        def _on_finished(arguments: tuple[Any, ...]) -> None:
            if len(arguments) < 2:
                return
            if not isinstance(arguments[0], bool) or not isinstance(arguments[1], str):
                return
            ok = arguments[0]
            sig_transfer_id = arguments[1]
            error_msg = _as_text(arguments[2] if len(arguments) > 2 else "").strip()
            if not sig_transfer_id:
                return
            with condition:
                if (
                    sig_transfer_id not in finished
                    and len(finished) >= _MAX_FINISHED_TRANSFERS
                ):
                    finished.pop(next(iter(finished)))
                finished[sig_transfer_id] = (ok, error_msg)
                condition.notify_all()

        subscription: object | None = None
        subscribe_fn = getattr(transport, "subscribe_background", transport.subscribe)
        try:
            subscription = subscribe_fn(
                session_path,
                RPM_INTERFACE,
                WRITE_TO_FD_FINISHED_SIGNAL,
                _on_finished,
            )
        except Exception:
            LOGGER.debug(
                "Could not subscribe to %s.%s on %s.",
                RPM_INTERFACE,
                WRITE_TO_FD_FINISHED_SIGNAL,
                session_path,
                exc_info=True,
            )

        records: list[dict[str, Any]] = []
        reader_errors: list[str] = []
        limit_exceeded = False
        result: tuple[bool, str] | None = None
        stop_event = threading.Event()
        max_line_bytes = _MAX_FD_LINE_BYTES
        max_stream_bytes = _MAX_FD_STREAM_BYTES
        max_records = _MAX_FD_RECORDS

        class _StreamLimitError(ValueError):
            """Raised internally when a package FD stream exceeds safety bounds."""

        def _should_stop() -> bool:
            return stop_event.is_set() or (
                cancel_event is not None and cancel_event.is_set()
            )

        try:
            read_fd, write_fd = _create_pipe()

            def _read_stream() -> None:
                nonlocal limit_exceeded
                buffer = bytearray()
                total_bytes = 0
                poller = select.poll()
                poller.register(read_fd, select.POLLIN | select.POLLHUP)
                try:
                    while True:
                        if _should_stop():
                            return
                        events = poller.poll(50)
                        if not events:
                            continue
                        if any(event & select.POLLNVAL for _fd, event in events):
                            raise OSError(
                                "Package stream pipe descriptor became invalid."
                            )
                        chunk = os.read(read_fd, 65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_stream_bytes:
                            raise _StreamLimitError(
                                f"Rpm.list_fd stream exceeded {max_stream_bytes} bytes."
                            )
                        buffer.extend(chunk)
                        while True:
                            newline = buffer.find(b"\n")
                            if newline < 0:
                                if len(buffer) > max_line_bytes:
                                    raise _StreamLimitError(
                                        f"Rpm.list_fd record exceeded {max_line_bytes} bytes."
                                    )
                                break
                            if newline > max_line_bytes:
                                raise _StreamLimitError(
                                    f"Rpm.list_fd record exceeded {max_line_bytes} bytes."
                                )
                            raw_line = bytes(buffer[:newline]).rstrip(b"\r")
                            del buffer[: newline + 1]
                            if not raw_line.strip():
                                continue
                            if len(records) >= max_records:
                                raise _StreamLimitError(
                                    f"Rpm.list_fd stream exceeded {max_records} records."
                                )
                            text = raw_line.decode("utf-8")
                            records.append(_parse_fd_package_json_line(text))
                    if buffer.strip() and not _should_stop():
                        if len(buffer) > max_line_bytes:
                            raise _StreamLimitError(
                                f"Rpm.list_fd record exceeded {max_line_bytes} bytes."
                            )
                        if len(records) >= max_records:
                            raise _StreamLimitError(
                                f"Rpm.list_fd stream exceeded {max_records} records."
                            )
                        text = bytes(buffer).decode("utf-8")
                        records.append(_parse_fd_package_json_line(text))
                except _StreamLimitError as exc:
                    limit_exceeded = True
                    reader_errors.append(str(exc))
                except (UnicodeDecodeError, ValueError, OSError) as exc:
                    reader_errors.append(str(exc))
                finally:
                    with suppress(OSError):
                        os.close(read_fd)

            reader_thread = threading.Thread(
                target=_read_stream,
                name="dendro-rpm-list-fd-reader",
                daemon=True,
            )
            try:
                reader_thread.start()
            except BaseException:
                with suppress(OSError):
                    os.close(read_fd)
                with suppress(OSError):
                    os.close(write_fd)
                raise

            transfer_id = ""
            try:
                try:
                    response = self._call(
                        session_path,
                        RPM_INTERFACE,
                        "list_fd",
                        ("a{sv}", "h"),
                        (options, write_fd),
                    )
                finally:
                    with suppress(OSError):
                        os.close(write_fd)

                if (
                    len(response) != 1
                    or not isinstance(response[0], str)
                    or not response[0]
                ):
                    raise Dnf5DaemonCallError(
                        "DNF5 daemon returned invalid package stream",
                        "Rpm.list_fd did not return a transfer identifier.",
                    )
                transfer_id = response[0]
            except BaseException:
                stop_event.set()
                reader_thread.join(timeout=1.0)
                raise

            reader_thread.join(timeout=_FD_STREAM_JOIN_TIMEOUT_S)
            if reader_thread.is_alive():
                stop_event.set()
                reader_thread.join(timeout=1.0)
                if cancel_event is not None and cancel_event.is_set():
                    return ()
                raise Dnf5DaemonCallError(
                    "DNF5 daemon package stream stalled",
                    "The DNF5 daemon did not finish streaming package data in time.",
                )

            if cancel_event is not None and cancel_event.is_set():
                return ()

            with condition:
                result = finished.get(transfer_id)
                if result is None and subscription is not None and not limit_exceeded:
                    condition.wait_for(lambda: transfer_id in finished, timeout=0.5)
                    result = finished.get(transfer_id)
        finally:
            if subscription is not None:
                try:
                    transport.unsubscribe(subscription)
                except Exception:
                    LOGGER.debug(
                        "Could not unsubscribe from %s.",
                        WRITE_TO_FD_FINISHED_SIGNAL,
                        exc_info=True,
                    )

        if limit_exceeded and reader_errors:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                reader_errors[0],
            )
        if (
            result is not None
            and not result[0]
            and not (reader_errors and "broken pipe" in result[1].casefold())
        ):
            raise Dnf5DaemonCallError(
                "DNF5 daemon package query failed",
                result[1] or "Rpm.list_fd failed while streaming packages.",
            )
        if reader_errors:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid package data",
                reader_errors[0],
            )
        return tuple(records)

    def list_packages_fd(
        self: _Dnf5QueryHost,
        *,
        scope: str = "all",
        patterns: Sequence[str] = (),
        package_attrs: Sequence[str] = (),
        latest_limit: int | None = None,
        with_src: bool = True,
        with_nevra: bool = True,
        with_provides: bool = True,
        with_filenames: bool = True,
        with_binaries: bool = True,
        icase: bool = True,
        interactive: bool = False,
        whatprovides: Sequence[str] = (),
        whatrequires: Sequence[str] = (),
        whatdepends: Sequence[str] = (),
        whatrecommends: Sequence[str] = (),
        whatsuggests: Sequence[str] = (),
        whatenhances: Sequence[str] = (),
        whatsupplements: Sequence[str] = (),
        whatobsoletes: Sequence[str] = (),
        whatconflicts: Sequence[str] = (),
        repo: Sequence[str] = (),
        arch: Sequence[str] = (),
        load_system_repo: bool = True,
        load_available_repos: bool = False,
        optional_metadata_types: Sequence[str] = (),
        cancel_event: threading.Event | None = None,
    ) -> tuple[dict[str, Any], ...]:
        """Stream JSON package records from ``org.rpm.dnf.v0.rpm.Rpm.list_fd``."""
        self._require_daemon_queries("query DNF5 packages")
        if cancel_event is not None and cancel_event.is_set():
            return ()
        normalized_scope = scope.strip().lower() if isinstance(scope, str) else ""
        if normalized_scope not in _VALID_RPM_SCOPES:
            raise Dnf5DaemonValidationError(
                "Invalid package query scope",
                f"Unsupported RPM package scope {scope!r}.",
            )
        normalized_patterns = _require_string_sequence(patterns, "patterns")
        normalized_attrs = _require_string_sequence(package_attrs, "package_attrs")
        normalized_metadata_types = _require_string_sequence(
            optional_metadata_types, "optional_metadata_types", strip=True
        )
        if latest_limit is not None:
            if isinstance(latest_limit, bool) or not isinstance(latest_limit, int):
                raise TypeError(
                    "list_packages_fd latest_limit must be an integer, got "
                    f"{type(latest_limit).__name__}."
                )
            if latest_limit < _MIN_INT32 or latest_limit > _MAX_INT32:
                raise ValueError(
                    f"list_packages_fd latest_limit out of 32-bit range: {latest_limit}."
                )
        options: dict[str, Any] = {
            "scope": normalized_scope,
            "interactive": bool(interactive),
            "with_src": bool(with_src),
            "with_nevra": bool(with_nevra),
            "with_provides": bool(with_provides),
            "with_filenames": bool(with_filenames),
            "with_binaries": bool(with_binaries),
            "icase": bool(icase),
        }
        if normalized_patterns:
            options["patterns"] = normalized_patterns
        for option_name, values in (
            ("whatprovides", whatprovides),
            ("whatrequires", whatrequires),
            ("whatdepends", whatdepends),
            ("whatrecommends", whatrecommends),
            ("whatsuggests", whatsuggests),
            ("whatenhances", whatenhances),
            ("whatsupplements", whatsupplements),
            ("whatobsoletes", whatobsoletes),
            ("whatconflicts", whatconflicts),
            ("repo", repo),
            ("arch", arch),
        ):
            cleaned = _require_string_sequence(values, option_name, strip=True)
            if cleaned:
                options[option_name] = cleaned
        if normalized_attrs:
            options["package_attrs"] = normalized_attrs
        if latest_limit is not None:
            options["latest-limit"] = latest_limit

        return self._with_session(
            lambda session_path: self._stream_packages_fd_in_session(
                session_path, options, cancel_event=cancel_event
            ),
            load_system_repo=load_system_repo,
            load_available_repos=load_available_repos,
            optional_metadata_types=normalized_metadata_types,
        )

    def query_package_capabilities(
        self: _Dnf5QueryHost,
        package_name: str,
        *,
        arch: str = "",
        epoch: str = "",
        version: str = "",
        release: str = "",
        repo_id: str = "",
        scope: str = "available",
        cancel_event: threading.Event | None = None,
    ) -> PackageCapabilities:
        """Query structured RPM capabilities for one package via ``Rpm.list_fd``."""
        name_clean = str(package_name or "").strip()
        if not name_clean:
            raise Dnf5DaemonValidationError(
                "Invalid package name",
                "Package name is required to query capabilities.",
            )
        arch_clean = str(arch or "").strip()
        pattern = f"{name_clean}.{arch_clean}" if arch_clean else name_clean
        normalized_scope = (
            scope.strip().lower() if isinstance(scope, str) else "available"
        )
        if normalized_scope not in _VALID_GROUP_SCOPES:
            normalized_scope = "available"
        load_system = normalized_scope in {"all", "installed"}
        load_available = normalized_scope in {"all", "available"}

        repo_clean = str(repo_id or "").strip()
        repo_filter: tuple[str, ...] = (
            (repo_clean,)
            if (
                repo_clean
                and normalized_scope != "installed"
                and repo_clean not in _PLACEHOLDER_CAPABILITY_REPOS
            )
            else ()
        )
        limit = 1 if not (version and release) else None

        records = self.list_packages_fd(
            scope=normalized_scope,
            patterns=(pattern,),
            package_attrs=_CAPABILITY_PACKAGE_ATTRS,
            latest_limit=limit,
            with_src=False,
            with_nevra=True,
            with_provides=False,
            with_filenames=False,
            with_binaries=False,
            icase=False,
            repo=repo_filter,
            load_system_repo=load_system,
            load_available_repos=load_available,
            cancel_event=cancel_event,
        )
        if (
            not records
            and repo_filter
            and not (cancel_event is not None and cancel_event.is_set())
        ):
            records = self.list_packages_fd(
                scope=normalized_scope,
                patterns=(pattern,),
                package_attrs=_CAPABILITY_PACKAGE_ATTRS,
                latest_limit=limit,
                with_src=False,
                with_nevra=True,
                with_provides=False,
                with_filenames=False,
                with_binaries=False,
                icase=False,
                load_system_repo=load_system,
                load_available_repos=load_available,
                cancel_event=cancel_event,
            )
        if not records:
            raise Dnf5DaemonCallError(
                "Package capabilities unavailable",
                f"No metadata record matched '{pattern}' in enabled DNF5 repositories.",
            )

        selected: Mapping[str, Any] = records[0]
        target_epoch = _normalise_rpm_epoch(epoch)
        target_version = str(version or "").strip()
        target_release = str(release or "").strip()
        for candidate in records:
            if str(candidate.get("name") or "").strip() != name_clean:
                continue
            if arch_clean and str(candidate.get("arch") or "").strip() != arch_clean:
                continue
            cand_epoch = _normalise_rpm_epoch(candidate.get("epoch"))
            cand_ver = str(candidate.get("version") or "").strip()
            cand_rel = str(candidate.get("release") or "").strip()
            if target_version and target_release:
                if (
                    cand_ver == target_version
                    and cand_rel == target_release
                    and cand_epoch == target_epoch
                ):
                    selected = candidate
                    break
            else:
                selected = candidate
                break

        def _cap_list(field: str) -> tuple[str, ...]:
            raw_val = selected.get(field, ())
            if isinstance(raw_val, str):
                return tuple(
                    line.strip() for line in raw_val.splitlines() if line.strip()
                )
            if isinstance(raw_val, Sequence) and not isinstance(
                raw_val, (bytes, bytearray)
            ):
                return tuple(
                    str(item).strip()
                    for item in raw_val
                    if item is not None and str(item).strip()
                )
            return ()

        return PackageCapabilities.from_sequences(
            provides=_cap_list("provides"),
            requires=_cap_list("requires"),
            requires_pre=_cap_list("requires_pre"),
            recommends=_cap_list("recommends"),
            suggests=_cap_list("suggests"),
            enhances=_cap_list("enhances"),
            supplements=_cap_list("supplements"),
            conflicts=_cap_list("conflicts"),
            obsoletes=_cap_list("obsoletes"),
        )

    def list_groups(
        self: _Dnf5QueryHost,
        *,
        scope: str = "all",
        with_hidden: bool = True,
        attributes: Sequence[str] | None = None,
        patterns: Sequence[str] = (),
        contains_pkgs: Sequence[str] = (),
        match_group_id: bool = True,
        match_group_name: bool = False,
        lang: str = "",
        interactive: bool = False,
        load_system_repo: bool = True,
        load_available_repos: bool = True,
    ) -> tuple[DnfCompsGroup, ...]:
        """Return Fedora Comps groups via ``org.rpm.dnf.v0.comps.Group.list``."""
        self._require_daemon_queries("list DNF5 Comps groups")
        normalized_scope = scope.strip().lower() if isinstance(scope, str) else ""
        if normalized_scope not in _VALID_GROUP_SCOPES:
            raise Dnf5DaemonValidationError(
                "Invalid group query scope",
                f"Unsupported Comps group scope {scope!r}.",
            )
        normalized_patterns = _require_string_sequence(patterns, "patterns")
        normalized_contains = _require_string_sequence(contains_pkgs, "contains_pkgs")
        normalized_attributes = (
            _require_string_sequence(attributes, "attributes")
            if attributes is not None
            else None
        )

        base_options: dict[str, Any] = {
            "scope": normalized_scope,
            "with_hidden": bool(with_hidden),
            "interactive": bool(interactive),
        }
        if normalized_patterns:
            base_options["patterns"] = normalized_patterns
        if normalized_contains:
            base_options["contains_pkgs"] = normalized_contains
        if not match_group_id:
            base_options["match_group_id"] = False
        if match_group_name:
            base_options["match_group_name"] = True
        cleaned_lang = str(lang or "").strip()
        if cleaned_lang:
            base_options["lang"] = cleaned_lang

        if normalized_attributes is not None:
            attr_tiers: tuple[tuple[str, ...], ...] = (normalized_attributes,)
        else:
            attr_tiers = (
                DEFAULT_COMPS_GROUP_ATTRIBUTES,
                LEGACY_COMPS_GROUP_ATTRIBUTES,
                MINIMAL_COMPS_GROUP_ATTRIBUTES,
            )

        def _is_unsupported_group_option_error(exc: Dnf5DaemonCallError) -> bool:
            detail_lower = exc.detail.casefold()
            return any(
                marker in detail_lower
                for marker in (
                    "not supported",
                    "unsupported",
                    "unknown attribute",
                    "invalid option",
                    "unknown option",
                    "lang",
                )
            )

        def _query_groups_in_session(session_path: str) -> tuple[Any, ...]:
            current_lang = cleaned_lang
            last_error: Dnf5DaemonCallError | None = None
            for idx, attr_tier in enumerate(attr_tiers):
                while True:
                    options = dict(base_options)
                    if current_lang:
                        options["lang"] = current_lang
                    else:
                        options.pop("lang", None)
                    if attr_tier:
                        options["attributes"] = attr_tier
                    try:
                        return self._call(
                            session_path,
                            GROUP_INTERFACE,
                            "list",
                            ("a{sv}",),
                            (options,),
                        )
                    except Dnf5DaemonUnsupportedError:
                        raise
                    except Dnf5DaemonCallError as exc:
                        last_error = exc
                        if current_lang and "lang" in exc.detail.casefold():
                            current_lang = ""
                            continue
                        if idx + 1 < len(
                            attr_tiers
                        ) and _is_unsupported_group_option_error(exc):
                            if "translated_name" not in attr_tiers[idx + 1]:
                                current_lang = ""
                            break
                        raise
            if last_error is not None:
                raise last_error
            return ((),)

        response = self._with_session(
            _query_groups_in_session,
            load_system_repo=load_system_repo,
            load_available_repos=load_available_repos,
        )
        return _parse_comps_groups(response)

    def list_history(
        self: _Dnf5QueryHost,
        *,
        limit: int = 200,
        since: int | None = None,
        reverse: bool = False,
        include_packages: bool = True,
        contains_pkgs: Sequence[str] = (),
        package_attrs: Sequence[str] = (
            "name",
            "arch",
            "evr",
            "repo_id",
            "action",
            "reason",
        ),
        transaction_attrs: Sequence[str] = (
            "id",
            "start",
            "end",
            "user_id",
            "description",
            "status",
            "releasever",
            "comment",
        ),
    ) -> tuple[DnfHistoryTransaction, ...]:
        """Return transaction history entries via ``org.rpm.dnf.v0.History.list``."""
        self._require_daemon_queries("read DNF5 transaction history")
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError(
                f"list_history limit must be an integer, got {type(limit).__name__}."
            )
        if since is not None and (
            isinstance(since, bool) or not isinstance(since, int)
        ):
            raise TypeError(
                f"list_history since must be an integer, got {type(since).__name__}."
            )
        normalized_tx_attrs = _require_string_sequence(
            transaction_attrs, "transaction_attrs"
        )
        normalized_pkg_attrs = _require_string_sequence(package_attrs, "package_attrs")
        options: dict[str, Any] = {
            "reverse": bool(reverse),
            "include_packages": bool(include_packages),
            "transaction_attrs": normalized_tx_attrs,
        }
        if include_packages and normalized_pkg_attrs:
            options["package_attrs"] = normalized_pkg_attrs
        if limit > 0:
            options["limit"] = DbusInt64(limit)
        if since is not None:
            options["since"] = DbusInt64(since)
        if contains_pkgs:
            normalized_pkgs = _normalise_specs(contains_pkgs, "history package filter")
            if normalized_pkgs:
                options["contains_pkgs"] = normalized_pkgs

        try:
            response = self._with_session(
                lambda session_path: self._call(
                    session_path,
                    HISTORY_INTERFACE,
                    "list",
                    ("a{sv}",),
                    (options,),
                ),
                load_system_repo=False,
                load_available_repos=False,
            )
        except Dnf5DaemonUnsupportedError as exc:
            # History.list only exists since DNF5 5.4.3. The RPM has a 5.4.10.0
            # floor, but the AppImage and the Flatpak talk to the host's daemon,
            # so an older server is reachable and deserves a precise message
            # instead of the generic "interface or method unsupported".
            raise Dnf5DaemonUnsupportedError(
                "Transaction history requires DNF5 5.4.3+",
                "The running DNF5 daemon does not expose 'History.list' (added in "
                "DNF5 5.4.3). Update the dnf5daemon-server package to 5.4.10.0 or "
                "newer to browse transaction history from Dendro.",
                dbus_name=exc.dbus_name,
            ) from exc
        return _parse_history_transactions(response)

    def list_recent_changes(
        self: _Dnf5QueryHost,
        *,
        since: int | None = None,
        include_advisory: bool = True,
        all_advisories: bool = False,
        upgraded_packages: bool = True,
        downgraded_packages: bool = True,
        installed_packages: bool = True,
        removed_packages: bool = True,
        package_attrs: Sequence[str] = (
            "name",
            "summary",
            "evr",
            "arch",
            "from_repo_id",
            "reason",
        ),
    ) -> RecentChangesSummary:
        """Return recently changed packages and applied advisories via ``History.recent_changes``."""
        self._require_daemon_queries("read recently changed DNF5 packages")
        if since is not None and (
            isinstance(since, bool) or not isinstance(since, int)
        ):
            raise TypeError(
                f"list_recent_changes since must be an integer, got {type(since).__name__}."
            )
        normalized_pkg_attrs = _require_string_sequence(package_attrs, "package_attrs")
        options: dict[str, Any] = {
            "upgraded_packages": bool(upgraded_packages),
            "downgraded_packages": bool(downgraded_packages),
            "installed_packages": bool(installed_packages),
            "removed_packages": bool(removed_packages),
            "include_advisory": bool(include_advisory),
            "all_advisories": bool(all_advisories),
            "interactive": False,
        }
        if normalized_pkg_attrs:
            options["package_attrs"] = normalized_pkg_attrs
        if since is not None:
            options["since"] = DbusInt64(since)

        response = self._with_session(
            lambda session_path: self._call(
                session_path,
                HISTORY_INTERFACE,
                "recent_changes",
                ("a{sv}",),
                (options,),
            ),
            load_system_repo=True,
            load_available_repos=bool(include_advisory),
        )
        return _parse_recent_changes(response)

    def list_security_advisories(
        self: _Dnf5QueryHost,
        *,
        refresh: bool = False,
        availability: str = "available",
        types: tuple[str, ...] = (),
        severities: Sequence[str] = (),
        contains_pkgs: Sequence[str] = (),
        reference_cves: Sequence[str] = (),
        reference_bzs: Sequence[str] = (),
        names: Sequence[str] = (),
    ) -> tuple[SecurityAdvisory, ...]:
        """Return the security advisories that affect this system."""
        self._require_daemon_queries("read DNF5 security advisories")
        normalized_availability = (
            availability.strip().lower() if isinstance(availability, str) else ""
        )
        if normalized_availability not in _VALID_ADVISORY_AVAILABILITIES:
            raise Dnf5DaemonValidationError(
                "Invalid advisory availability",
                f"Unsupported advisory availability {availability!r}.",
            )
        normalized_types = _require_string_sequence(types, "types")
        options: dict[str, Any] = {
            "advisory_attrs": _ADVISORY_ATTRS,
            "availability": normalized_availability,
            "with_cve": False,
            "with_bz": False,
            "interactive": False,
        }
        if normalized_types:
            options["types"] = normalized_types
        for option_name, values in (
            ("severities", severities),
            ("contains_pkgs", contains_pkgs),
            ("reference_cves", reference_cves),
            ("reference_bzs", reference_bzs),
            ("names", names),
        ):
            cleaned = _require_string_sequence(values, option_name, strip=True)
            if cleaned:
                options[option_name] = cleaned
        if refresh:
            self._expire_metadata_cache("Could not refresh DNF security metadata")
        response = self._with_session(
            lambda session_path: self._call(
                session_path,
                ADVISORY_INTERFACE,
                "list",
                ("a{sv}",),
                (options,),
            ),
            load_system_repo=True,
            load_available_repos=True,
        )
        return _parse_advisories(response)

    def list_repositories(
        self: _Dnf5QueryHost,
    ) -> tuple[DnfRepository, ...]:
        self._require_daemon_queries("list DNF5 repositories")
        response = self._with_session(
            lambda session_path: self._call(
                session_path,
                REPOSITORY_INTERFACE,
                "list",
                ("a{sv}",),
                (
                    {
                        "enable_disable": "all",
                        "repo_attrs": (
                            "name",
                            "enabled",
                            "baseurl",
                            "metalink",
                            "mirrorlist",
                            "repofile",
                        ),
                        "interactive": False,
                    },
                ),
            ),
            load_system_repo=False,
            load_available_repos=False,
        )
        if len(response) != 1:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid repositories",
                "Repository.list did not return exactly one repository array.",
            )
        repositories: list[DnfRepository] = []
        for raw in _require_sequence(response[0], "repositories"):
            if not isinstance(raw, Mapping):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned invalid repositories",
                    "Repository.list returned an item that is not a map.",
                )
            raw_repo_id = raw.get("id", "")
            if not isinstance(raw_repo_id, str):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned invalid repositories",
                    "Repository.list returned a repository identifier that is not text.",
                )
            try:
                repo_id = _normalise_repository_id(raw_repo_id)
            except Dnf5DaemonValidationError as exc:
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned invalid repositories", exc.detail
                ) from exc
            raw_enabled = raw.get("enabled")
            if not isinstance(raw_enabled, bool):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned invalid repositories",
                    "Repository.list returned an enabled state that is not boolean.",
                )
            baseurl, repo_urls = _extract_repository_urls(raw)
            raw_baseurl = raw.get("baseurl")
            if isinstance(raw_baseurl, str):
                stripped = raw_baseurl.strip()
                explicit_baseurls: tuple[str, ...] = (stripped,) if stripped else ()
            elif isinstance(raw_baseurl, Sequence) and not isinstance(
                raw_baseurl, (bytes, bytearray)
            ):
                explicit_baseurls = tuple(
                    entry.strip()
                    for entry in raw_baseurl
                    if isinstance(entry, str) and entry.strip()
                )
            else:
                explicit_baseurls = ()
            repositories.append(
                DnfRepository(
                    identifier=repo_id,
                    name=_as_text(raw.get("name", repo_id)).strip() or repo_id,
                    enabled=raw_enabled,
                    baseurl=baseurl,
                    repo_file=_as_text(raw.get("repofile", "")),
                    urls=repo_urls,
                    baseurls=explicit_baseurls,
                    metalink=_as_text(raw.get("metalink", "")).strip(),
                    mirrorlist=_as_text(raw.get("mirrorlist", "")).strip(),
                )
            )
        return tuple(
            sorted(
                repositories, key=lambda repository: repository.identifier.casefold()
            )
        )


class RepositoryListSignals(QObject):
    """Terminal signals for one unprivileged daemon repository-list request."""

    loaded = pyqtSignal(object)
    failed = pyqtSignal(str, str)


class RepositoryListWorker(ShutdownSafeRunnable):
    """Fetch repository metadata without blocking the repository dialog's event loop."""

    def __init__(self, client: Dnf5DaemonClient) -> None:
        super().__init__()
        self.client = client
        self.signals = RepositoryListSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            repositories = self.client.list_repositories()
        except Dnf5DaemonError as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(exc.title, exc.detail)
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    "Unable to load repositories", f"{type(exc).__name__}: {exc}"
                )
        else:
            if not self._is_cancelled.is_set():
                self.signals.loaded.emit(repositories)


__all__ = (
    "_ADVISORY_ATTRS",
    "_KERNEL_QUERY_PACKAGE_ATTRS",
    "_UPDATE_PACKAGE_ATTRS",
    "_VERSION_QUERY_PACKAGE_ATTRS",
    "RepositoryListSignals",
    "RepositoryListWorker",
    "_Dnf5DaemonQueriesMixin",
    "_create_pipe",
)
