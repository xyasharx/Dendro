"""Typed client for Fedora's ``dnf5daemon-server`` system D-Bus API.

Dendro delegates package authority to Fedora's daemon instead of constructing
shell commands or a second general-purpose root service.  The server owns
resolution, RPM locking, transaction execution, and Polkit authorization.  This
module owns session-backed plan resolution and execution, re-exporting symbols
from :mod:`dendro.core.dnf5daemon_types`, :mod:`dendro.core.dnf5daemon_transport`,
:mod:`dendro.core.dnf5daemon_parsers`, :mod:`dendro.core.dnf5daemon_progress`,
:mod:`dendro.core.dnf5daemon_queries`, and :mod:`dendro.core.dnf5daemon_offline`.
"""

from __future__ import annotations

import logging
import math
import os
import secrets
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any, Final

from PyQt6.QtCore import QSettings

from dendro.core.daemon_locale import daemon_locale
from dendro.core.dnf5daemon_offline import _Dnf5DaemonOfflineMixin
from dendro.core.dnf5daemon_parsers import (
    _advisory_affected_packages,
    _advisory_references,
    _extract_repository_urls,
    _format_offline_transaction_error,
    _format_problem_summaries,
    _key_import_arguments,
    _key_import_prompt,
    _parse_advisories,
    _parse_comps_groups,
    _parse_fd_package_json_line,
    _parse_history_transactions,
    _parse_offline_action_result,
    _parse_offline_status,
    _parse_package_records,
    _parse_recent_changes,
    _parse_transaction_item,
    _parse_transaction_problems,
)
from dendro.core.dnf5daemon_progress import (
    _Dnf5DaemonProgressMixin,
    _PlanProgress,
    _RepositoryKeyResponder,
)
from dendro.core.dnf5daemon_queries import (
    _ADVISORY_ATTRS,
    _KERNEL_QUERY_PACKAGE_ATTRS,
    _UPDATE_PACKAGE_ATTRS,
    _VERSION_QUERY_PACKAGE_ATTRS,
    RepositoryListSignals,
    RepositoryListWorker,
    _create_pipe,
    _Dnf5DaemonQueriesMixin,
)
from dendro.core.dnf5daemon_transport import (
    DbusTransport,
    JeepneyDbusTransport,
    _marshal_argument,
    _marshal_variant_value,
    _unwrap_dbus_value,
)
from dendro.core.dnf5daemon_types import (
    _NON_INSTALLONLY_KERNEL_NAMES,
    ADVISORY_INTERFACE,
    AUTOMATIC_KEY_IMPORT_PREFERENCE,
    BASE_INTERFACE,
    COMPS_PACKAGE_TYPE_CONDITIONAL,
    COMPS_PACKAGE_TYPE_DEFAULT,
    COMPS_PACKAGE_TYPE_MANDATORY,
    COMPS_PACKAGE_TYPE_OPTIONAL,
    DEFAULT_COMPS_GROUP_ATTRIBUTES,
    GOAL_INTERFACE,
    GROUP_INTERFACE,
    HISTORY_INTERFACE,
    KEY_IMPORT_REQUEST_SIGNAL,
    KEY_IMPORTED_SIGNAL,
    LEGACY_COMPS_GROUP_ATTRIBUTES,
    MINIMAL_COMPS_GROUP_ATTRIBUTES,
    NO_CLIENT_SIDE_TIMEOUT_MS,
    OFFLINE_INTERFACE,
    REPOSITORY_INTERFACE,
    ROOT_PATH,
    RPM_INTERFACE,
    SERVICE_NAME,
    SESSION_MANAGER_INTERFACE,
    SYSTEM_UPGRADE_MODES,
    TRANSACTION_ERROR,
    VALID_CACHE_CLEAN_TYPES,
    VALID_OFFLINE_FINISH_ACTIONS,
    WRITE_TO_FD_FINISHED_SIGNAL,
    DbusInt64,
    Dnf5DaemonCallError,
    Dnf5DaemonError,
    Dnf5DaemonPlanError,
    Dnf5DaemonResolutionError,
    Dnf5DaemonUnavailable,
    Dnf5DaemonUnsupportedError,
    Dnf5DaemonValidationError,
    DnfCompsGroup,
    DnfCompsPackage,
    DNFGoalAction,
    DNFGoalProblem,
    DnfHistoryTransaction,
    DnfPackageRecord,
    DNFProblemRule,
    DnfRepository,
    DnfSolverProblemRule,
    DnfTransactionProblem,
    HistoryPackageChange,
    InstalledKernelPackage,
    InstalledKernelsInventory,
    KernelReleaseGroup,
    OfflineTransactionPhase,
    OfflineTransactionStatus,
    PackageRepoVersions,
    RecentChangesSummary,
    RecentPackageChange,
    RepositoryKeyPrompt,
    ReverseTransactionPreview,
    SecurityAdvisory,
    TransactionExecutionResult,
    TransactionItem,
    TransactionPlan,
    TransactionPlanBreakdown,
    TransactionRequest,
    _as_text,
    _inbound_package_names,
    _is_effective_removal,
    _looks_like_local_rpm,
    _normalise_cache_clean_type,
    _normalise_offline_finish_action,
    _normalise_repository_id,
    _normalise_specs,
    _normalise_transaction_comment,
    _require_sequence,
    _signed_size,
    _single_line,
    _size_attribute,
    advisory_affected_targets,
    build_available_updates_map,
    build_installed_kernels_inventory,
    build_package_repo_versions,
    build_reverse_transaction_preview,
    can_build_reverse_transaction,
    format_byte_size,
)
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.settings import get_app_settings

LOGGER = logging.getLogger(__name__)


def repository_key_import_is_automatic() -> bool:
    """Report whether the user opted into trusting new repository keys silently.

    The default is ``False``: importing a repository signing key is the moment a
    third-party repository becomes trusted for every package it ships, so it
    stays an explicit decision unless the user asks for it.
    """
    settings = get_app_settings(QSettings)
    return bool(settings.value(AUTOMATIC_KEY_IMPORT_PREFERENCE, False, type=bool))


def _is_protected_transaction_item(item: TransactionItem, protected: set[str]) -> bool:
    """Match protected package names as well as running-kernel NEVRA specs."""
    name_cf = item.name.casefold()
    version = str(item.package.get("version") or "").strip()
    release = str(item.package.get("release") or "").strip()
    arch = str(item.package.get("arch") or "").strip()
    if version and release:
        vr = f"{version}-{release}".casefold()
        if f"{name_cf}-{vr}" in protected:
            return True
        if arch:
            vr_arch = f"{name_cf}-{vr}.{arch.casefold()}"
            if vr_arch in protected or any(
                entry.startswith(f"{vr_arch}+") for entry in protected
            ):
                return True
        elif any(
            entry.startswith((f"{name_cf}-{vr}.", f"{name_cf}-{vr}+"))
            for entry in protected
        ):
            return True
        # When protected includes explicit running-kernel specs (e.g.
        # "kernel-core-6.12.1-300.fc44.x86_64"), removing a DIFFERENT older
        # installonly kernel version keeps the running kernel intact and must
        # not raise a false protected-system-removal alert. Never bypass
        # unversioned protection for non-installonly kernel companion packages.
        if (
            name_cf.startswith("kernel")
            and name_cf not in _NON_INSTALLONLY_KERNEL_NAMES
            and any(
                entry.startswith(f"{name_cf}-")
                and (
                    first_ver_char := entry[len(name_cf) + 1 : len(name_cf) + 2]
                ).isascii()
                and first_ver_char.isdigit()
                for entry in protected
            )
        ):
            return False
    return name_cf in protected


# dnf5daemon-server 5.2.17-5.4.3 enforces MAX_SESSIONS = 3 globally across all
# D-Bus senders (raised to 10 in 5.4.4.0). Capping live-daemon concurrency at 3
# keeps concurrent startup/background queries from tripping open_session limits
# on any supported Fedora release while leaving headroom on newer daemons.
MAX_CONCURRENT_DAEMON_SESSIONS: Final[int] = 3
_DEFAULT_SESSION_SEMAPHORE: Final[threading.BoundedSemaphore] = (
    threading.BoundedSemaphore(MAX_CONCURRENT_DAEMON_SESSIONS)
)
_SESSION_LIMIT_RETRY_DELAYS: Final[tuple[float, ...]] = (0.25, 0.5, 1.0)
_SESSION_LIMIT_ERROR_MARKER: Final[str] = (
    "maximal number of simultaneously opened sessions"
)


def _normalise_retry_delays(
    delays: Sequence[float] | None,
) -> tuple[float, ...]:
    """Validate retry delays used when ``open_session`` hits ``MAX_SESSIONS``."""
    if delays is None:
        return _SESSION_LIMIT_RETRY_DELAYS
    if isinstance(delays, (str, bytes, bytearray)):
        raise TypeError("session_limit_retry_delays must be a sequence of numbers.")
    normalised: list[float] = []
    for delay in delays:
        if isinstance(delay, bool):
            raise TypeError("session_limit_retry_delays entries must not be boolean.")
        value = float(delay)
        if not math.isfinite(value) or value < 0.0:
            raise ValueError(
                "session_limit_retry_delays entries must be finite and non-negative."
            )
        normalised.append(value)
    return tuple(normalised)


def _is_valid_session_path(value: object) -> bool:
    """Return True when ``value`` is a child D-Bus object path under ``ROOT_PATH``."""
    prefix = ROOT_PATH + "/"
    return (
        isinstance(value, str)
        and value.startswith(prefix)
        and len(value) > len(prefix)
        and not value.endswith("/")
        and "//" not in value
        and "\x00" not in value
    )


class _SessionPermit:
    """Single-use, idempotent permit guarding one ``BoundedSemaphore`` slot."""

    __slots__ = ("_lock", "_released", "_semaphore")

    def __init__(self, semaphore: threading.BoundedSemaphore) -> None:
        self._semaphore = semaphore
        self._released = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._semaphore.release()


def _release_remaining_permits(
    permits_by_session: dict[str, deque[_SessionPermit]],
    lock: threading.RLock,
) -> None:
    """Release all still-held session permits when a client closes or is collected."""
    with lock:
        pending = [permit for queue in permits_by_session.values() for permit in queue]
        permits_by_session.clear()
    for permit in pending:
        permit.release()


class Dnf5DaemonClient(
    _Dnf5DaemonProgressMixin,
    _Dnf5DaemonOfflineMixin,
    _Dnf5DaemonQueriesMixin,
):
    """Typed DNF5 daemon client with session-backed plan ownership."""

    def __init__(
        self,
        transport: DbusTransport | None = None,
        *,
        flatpak_detector: Callable[[], bool] | None = None,
        environment_detector: Callable[[], HostEnvironment] | None = None,
        key_import_policy: Callable[[], bool] | None = None,
        key_import_prompt: Callable[[RepositoryKeyPrompt], bool | None] | None = None,
        session_semaphore: threading.BoundedSemaphore | None = None,
        session_limit_retry_delays: Sequence[float] | None = None,
    ) -> None:
        self._transport: DbusTransport | None = transport
        self._key_import_policy = key_import_policy
        self._key_import_prompt = key_import_prompt
        self._explicit_flatpak_detector = flatpak_detector
        self._flatpak_detector = flatpak_detector or (
            lambda: Path("/.flatpak-info").exists()
        )
        if environment_detector is not None:
            self._environment_detector: Callable[[], HostEnvironment] | None = (
                environment_detector
            )
        elif transport is None:
            self._environment_detector = detect_host_environment
        else:
            self._environment_detector = None
        self._plans: dict[str, TransactionPlan] = {}
        self._subscriptions: dict[str, list[object]] = {}
        self._progress: dict[str, _PlanProgress] = {}
        self._key_responders: dict[str, _RepositoryKeyResponder] = {}
        self._declined_keys: dict[str, list[str]] = {}
        self._lock = threading.RLock()
        if session_semaphore is not None:
            self._session_semaphore = session_semaphore
        elif transport is None:
            self._session_semaphore = _DEFAULT_SESSION_SEMAPHORE
        else:
            # Test doubles often keep resolved TransactionPlan objects open
            # across assertions without calling discard(); isolate their pool.
            self._session_semaphore = threading.BoundedSemaphore(
                MAX_CONCURRENT_DAEMON_SESSIONS
            )
        self._session_limit_retry_delays = _normalise_retry_delays(
            session_limit_retry_delays
        )
        self._session_permits: dict[str, deque[_SessionPermit]] = {}
        self._permit_finalizer = weakref.finalize(
            self,
            _release_remaining_permits,
            self._session_permits,
            self._lock,
        )

    def _current_environment(self) -> HostEnvironment:
        if self._environment_detector is not None:
            environment = self._environment_detector()
            if (
                self._explicit_flatpak_detector is not None
                and self._explicit_flatpak_detector()
                and not environment.is_flatpak
            ):
                return HostEnvironment.flatpak()
            return environment
        if self._flatpak_detector():
            return HostEnvironment.flatpak()
        return HostEnvironment.traditional()

    def _is_flatpak(self) -> bool:
        if self._explicit_flatpak_detector is not None:
            return self._explicit_flatpak_detector()
        return self._current_environment().is_flatpak

    def _require_daemon_queries(self, action: str) -> None:
        environment = self._current_environment()
        if not environment.supports_dnf5_daemon_queries:
            title, detail = environment.dnf5_daemon_unavailable(action)
            raise Dnf5DaemonUnavailable(title, detail)

    def _require_daemon_mutations(self, action: str) -> None:
        environment = self._current_environment()
        if not environment.supports_dnf5_daemon_mutations:
            title, detail = environment.dnf5_daemon_unavailable(action)
            raise Dnf5DaemonUnavailable(title, detail)

    def ensure_available(self) -> None:
        """Initialize the D-Bus transport in the caller's Qt thread."""
        self._require_daemon_queries("connect to the DNF5 system daemon")
        self._get_transport()

    def close(self) -> None:
        """Release any owned D-Bus transport and background signal resources."""
        with self._lock:
            transport = self._transport
            self._transport = None
            key_responders = list(self._key_responders.values())
            self._key_responders.clear()
            for plan in self._plans.values():
                plan._closed = True
            self._plans.clear()
            self._subscriptions.clear()
            self._progress.clear()
            self._declined_keys.clear()
        try:
            for responder in key_responders:
                try:
                    responder.stop()
                except Exception:
                    LOGGER.debug(
                        "Ignoring key-responder shutdown error while closing client.",
                        exc_info=True,
                    )
            if transport is not None:
                close_fn = getattr(transport, "close", None)
                if callable(close_fn):
                    close_fn()
        finally:
            _release_remaining_permits(self._session_permits, self._lock)

    def _clean_cache(
        self,
        cache_type: str,
        *,
        interactive: bool,
        error_title: str,
        invalid_reply_detail: str,
    ) -> None:
        """Clean or expire DNF5 caches via ``clean_with_options`` with legacy fallback."""
        result = self._with_session(
            lambda session_path: self._call_with_fallback(
                session_path,
                BASE_INTERFACE,
                modern_method="clean_with_options",
                modern_signatures=("s", "a{sv}"),
                modern_arguments=(cache_type, {"interactive": interactive}),
                legacy_method="clean",
                legacy_signatures=("s",),
                legacy_arguments=(cache_type,),
            ),
            load_system_repo=False,
            load_available_repos=False,
        )
        if len(result) != 2 or not isinstance(result[0], bool) or not result[0]:
            detail = (
                _as_text(result[1])
                if len(result) == 2 and isinstance(result[0], bool)
                else invalid_reply_detail
            )
            raise Dnf5DaemonCallError(error_title, detail)

    def _expire_metadata_cache(self, error_title: str) -> None:
        """Expire cached DNF5 repository metadata and validate the daemon reply."""
        self._clean_cache(
            "expire-cache",
            interactive=False,
            error_title=error_title,
            invalid_reply_detail="The daemon did not provide a valid expiry result.",
        )

    def _call_rpm_action_grouped_by_repo(
        self,
        session_path: str,
        method: str,
        raw_specs: tuple[str, ...],
        prepared_specs: tuple[str, ...],
        repo_ids_map: Mapping[str, tuple[str, ...]],
    ) -> None:
        """Invoke ``Rpm.<method>`` grouping specs by optional ``repo_ids`` constraints."""
        if not prepared_specs:
            return
        groups: dict[tuple[str, ...], list[str]] = {}
        for raw_spec, prepared_spec in zip(raw_specs, prepared_specs, strict=True):
            repo_ids = repo_ids_map.get(raw_spec, ())
            groups.setdefault(repo_ids, []).append(prepared_spec)
        for repo_ids, group_specs in groups.items():
            options: dict[str, Any] = {"repo_ids": repo_ids} if repo_ids else {}
            self._call(
                session_path,
                RPM_INTERFACE,
                method,
                ("as", "a{sv}"),
                (tuple(group_specs), options),
            )

    def resolve(
        self,
        request: TransactionRequest,
        protected_packages: set[str] | frozenset[str],
        *,
        allow_erasing: bool = False,
    ) -> TransactionPlan:
        """Open a daemon session, submit all intent, and retain its resolved goal."""
        self._require_daemon_mutations(
            "resolve a Fedora system release upgrade"
            if request.is_system_upgrade
            else "resolve package transactions"
        )
        request.validate()
        install_specs = self._prepare_install_specs(request.installs)
        session_path, key_responder = self._open_session_answering_key_prompts(
            load_system_repo=True,
            load_available_repos=True,
            releasever=request.system_upgrade_releasever,
        )
        try:
            if request.is_system_upgrade:
                try:
                    self._call(
                        session_path,
                        RPM_INTERFACE,
                        "system_upgrade",
                        ("a{sv}",),
                        (
                            {
                                "mode": request.system_upgrade_mode,
                                "interactive": True,
                            },
                        ),
                    )
                except Dnf5DaemonUnsupportedError as exc:
                    raise Dnf5DaemonUnsupportedError(
                        "System release upgrades require a newer DNF5 daemon",
                        "The running org.rpm.dnf.v0 daemon does not expose Rpm.system_upgrade "
                        "(available in DNF 5.2.8 or newer).",
                        dbus_name=exc.dbus_name,
                    ) from exc
            elif request.upgrade_all:
                self._call(
                    session_path, RPM_INTERFACE, "upgrade", ("as", "a{sv}"), ((), {})
                )
            elif request.upgrades:
                self._call_rpm_action_grouped_by_repo(
                    session_path,
                    "upgrade",
                    request.upgrades,
                    request.upgrades,
                    request.upgrade_repo_ids,
                )
            if install_specs:
                self._call_rpm_action_grouped_by_repo(
                    session_path,
                    "install",
                    request.installs,
                    tuple(install_specs),
                    request.install_repo_ids,
                )
            if request.removals:
                self._call(
                    session_path,
                    RPM_INTERFACE,
                    "remove",
                    ("as", "a{sv}"),
                    (request.removals, {}),
                )
            if request.reinstalls:
                self._call(
                    session_path,
                    RPM_INTERFACE,
                    "reinstall",
                    ("as", "a{sv}"),
                    (request.reinstalls, {}),
                )
            if request.downgrades:
                self._call(
                    session_path,
                    RPM_INTERFACE,
                    "downgrade",
                    ("as", "a{sv}"),
                    (request.downgrades, {}),
                )
            if request.distro_syncs:
                # Guard strictly against empty specs: upstream Rpm.distro_sync([])
                # triggers a whole-system distro-sync rather than per-package sync.
                # DNF5 5.4.9.0+ honours repo_ids here; older daemons ignore unknown options.
                self._call_rpm_action_grouped_by_repo(
                    session_path,
                    "distro_sync",
                    request.distro_syncs,
                    request.distro_syncs,
                    request.distro_sync_repo_ids,
                )

            effective_allow_erasing = bool(allow_erasing or request.allow_erasing)
            response = self._call(
                session_path,
                GOAL_INTERFACE,
                "resolve",
                ("a{sv}",),
                ({"allow_erasing": effective_allow_erasing, "interactive": True},),
            )
            if len(response) != 2:
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned an invalid plan",
                    "Goal.resolve did not return transaction items and a result code.",
                )
            raw_items, result = response
            if isinstance(result, bool):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned an invalid plan",
                    "Goal.resolve returned a boolean instead of a numeric result code.",
                )
            if isinstance(result, float):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned an invalid plan",
                    "Goal.resolve returned a floating-point instead of an integer result code.",
                )
            try:
                result_code = int(result)
            except (TypeError, ValueError, OverflowError) as exc:
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned an invalid plan",
                    "Goal.resolve returned a non-numeric result code.",
                ) from exc
            if result_code == 2:
                problems, structured = self._transaction_problems(session_path)
                raise Dnf5DaemonResolutionError(
                    "DNF could not find a safe dependency solution. "
                    + " ".join(problems),
                    problems,
                    allow_erasing_attempted=effective_allow_erasing,
                    structured_problems=structured,
                )
            if result_code not in {0, 1}:
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned an invalid plan",
                    f"Goal.resolve returned unsupported result code {result_code}.",
                )

            items = tuple(
                _parse_transaction_item(value)
                for value in _require_sequence(raw_items, "transaction items")
            )
            warnings = (
                self._transaction_problems(session_path)[0] if result_code == 1 else ()
            )
            protected = {name.casefold() for name in protected_packages}
            inbound_names = _inbound_package_names(items)
            critical_removals = tuple(
                sorted(
                    {
                        item.name
                        for item in items
                        if _is_effective_removal(item, inbound_names)
                        and _is_protected_transaction_item(item, protected)
                    }
                )
            )
            plan = TransactionPlan(
                token=secrets.token_urlsafe(32),
                session_path=session_path,
                request=request,
                items=items,
                resolver_result=result_code,
                warnings=warnings
                + self.take_declined_key_notices(session_path=session_path),
                critical_removals=critical_removals,
            )
            with self._lock:
                self._plans[plan.token] = plan
                if key_responder is not None:
                    self._key_responders[plan.token] = key_responder
            return plan
        except BaseException as operation_error:
            if key_responder is not None:
                with suppress(Exception):
                    key_responder.stop()
            try:
                self._close_session_path(session_path)
            except Exception as cleanup_error:
                if not isinstance(operation_error, Exception):
                    LOGGER.debug(
                        "Failed to close daemon session %s while unwinding %s.",
                        session_path,
                        type(operation_error).__name__,
                        exc_info=True,
                    )
                    raise operation_error from None
                cleanup_detail = (
                    cleanup_error.detail
                    if isinstance(cleanup_error, Dnf5DaemonError)
                    else f"{type(cleanup_error).__name__}: {cleanup_error}"
                )
                raise Dnf5DaemonCallError(
                    "DNF5 daemon cleanup failed",
                    f"{operation_error}\n\nThe failed resolve session could not be closed: {cleanup_detail}",
                ) from cleanup_error
            raise

    def execute(
        self, plan: TransactionPlan, *, comment: str = ""
    ) -> TransactionExecutionResult:
        """Execute exactly the retained plan; never rebuild intent from the UI."""
        self._require_daemon_mutations("execute package transactions")
        self._assert_active_plan(plan)
        if plan.request.is_system_upgrade:
            raise Dnf5DaemonPlanError(
                "System release upgrades must be staged offline",
                "Fedora major release upgrades cannot run inside the live desktop session. "
                "Stage the transaction offline and reboot to apply it safely.",
            )
        if not plan.has_changes:
            raise Dnf5DaemonPlanError(
                "Nothing to execute",
                "DNF resolved this request to no package changes, so no transaction was started.",
            )
        effective_comment = _normalise_transaction_comment(comment)
        self._call(
            plan.session_path,
            GOAL_INTERFACE,
            "do_transaction",
            ("a{sv}",),
            ({"interactive": True, "comment": effective_comment},),
        )
        with self._lock:
            progress = self._progress.get(plan.token)
        completed_signal_received, completed_successfully = (
            progress.completion_status() if progress is not None else (False, True)
        )
        if completed_signal_received and not completed_successfully:
            raise Dnf5DaemonCallError(
                "RPM transaction failed",
                "The daemon completed the transaction with a failure status.",
            )
        return TransactionExecutionResult(
            completed_signal_received=completed_signal_received,
            completed_successfully=completed_successfully,
        )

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
    ) -> tuple[Any, ...]:
        """Call a ``*_with_options`` D-Bus method, falling back to its legacy form.

        These fallbacks are not dead code even though the RPM declares a
        5.4.10.0 floor: the AppImage and the Flatpak run against whatever
        dnf5daemon-server the host provides, and RPM metadata cannot constrain
        that. They also keep the client usable against an older daemon on a
        system that has not taken the security update yet.
        """
        try:
            return self._call(
                path,
                interface,
                modern_method,
                modern_signatures,
                modern_arguments,
            )
        except Dnf5DaemonUnsupportedError:
            if legacy_method is None:
                raise
        except Dnf5DaemonCallError as exc:
            # dnf5daemon-server 5.2.16.0 registered Repo.confirm_key_with_options
            # with signature "sb" instead of "sba{sv}" (fixed in 5.2.17.0).
            if (
                not fallback_on_invalid_args
                or legacy_method is None
                or exc.dbus_name != "org.freedesktop.DBus.Error.InvalidArgs"
            ):
                raise
        return self._call(
            path,
            interface,
            legacy_method,
            legacy_signatures,
            legacy_arguments,
        )

    def _prepare_install_specs(self, installs: Sequence[str]) -> tuple[str, ...]:
        prepared: list[str] = []
        for spec in installs:
            if _looks_like_local_rpm(spec):
                if self._is_flatpak():
                    raise Dnf5DaemonValidationError(
                        "Local RPM installation is unavailable in Flatpak",
                        "Dendro does not expose the host filesystem or run host commands from Flatpak. "
                        "Install this RPM from an RPM-host Dendro installation instead.",
                    )
                path = os.path.realpath(spec)
                if not os.path.isfile(path):
                    raise Dnf5DaemonValidationError("Local RPM file not found", path)
                if not os.access(path, os.R_OK):
                    raise Dnf5DaemonValidationError(
                        "Local RPM file is not readable", path
                    )
                prepared.append(path)
            else:
                prepared.append(spec)
        return tuple(prepared)

    def _open_session(
        self,
        *,
        load_system_repo: bool,
        load_available_repos: bool,
        optional_metadata_types: Sequence[str] = (),
        releasever: str = "",
    ) -> str:
        session_config: dict[str, Any] = {
            "load_system_repo": load_system_repo,
            "load_available_repos": load_available_repos,
            "locale": daemon_locale(),
        }
        if releasever:
            session_config["releasever"] = releasever
        if isinstance(
            optional_metadata_types, (str, bytes, bytearray)
        ) or not isinstance(optional_metadata_types, Sequence):
            raise Dnf5DaemonValidationError(
                "Invalid session configuration",
                "optional_metadata_types must be a sequence of strings, not "
                f"{type(optional_metadata_types).__name__}.",
            )
        normalized_metadata_types = tuple(
            item.strip() for item in optional_metadata_types if str(item).strip()
        )
        if normalized_metadata_types:
            session_config["optional_metadata_types"] = normalized_metadata_types

        self._session_semaphore.acquire()
        permit = _SessionPermit(self._session_semaphore)
        try:
            attempt = 0
            while True:
                try:
                    response = self._call(
                        ROOT_PATH,
                        SESSION_MANAGER_INTERFACE,
                        "open_session",
                        ("a{sv}",),
                        (session_config,),
                    )
                    break
                except Dnf5DaemonCallError as exc:
                    is_session_limit = (
                        _SESSION_LIMIT_ERROR_MARKER in exc.detail.casefold()
                        or _SESSION_LIMIT_ERROR_MARKER in str(exc).casefold()
                    )
                    if not is_session_limit or attempt >= len(
                        self._session_limit_retry_delays
                    ):
                        raise
                    delay = self._session_limit_retry_delays[attempt]
                    attempt += 1
                    if delay > 0:
                        time.sleep(delay)

            if len(response) != 1 or not _is_valid_session_path(response[0]):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon returned an invalid session",
                    "SessionManager.open_session did not return a valid session object path.",
                )
            session_path = response[0]
            with self._lock:
                self._session_permits.setdefault(session_path, deque()).append(permit)
                self._declined_keys.pop(session_path, None)
            return session_path
        except BaseException:
            permit.release()
            raise

    def _with_session(
        self,
        operation: Callable[[str], Any],
        *,
        load_system_repo: bool,
        load_available_repos: bool,
        optional_metadata_types: Sequence[str] = (),
        releasever: str = "",
    ) -> Any:
        session_path, key_responder = self._open_session_answering_key_prompts(
            load_system_repo=load_system_repo,
            load_available_repos=load_available_repos,
            optional_metadata_types=optional_metadata_types,
            releasever=releasever,
        )
        operation_error: BaseException | None = None
        try:
            return operation(session_path)
        except BaseException as exc:
            operation_error = exc
            raise
        finally:
            if key_responder is not None:
                with suppress(Exception):
                    key_responder.stop()
            try:
                self._close_session_path(session_path)
            except Exception as close_error:
                if operation_error is None:
                    raise
                if not isinstance(operation_error, Exception):
                    LOGGER.debug(
                        "Failed to close daemon session %s while unwinding %s.",
                        session_path,
                        type(operation_error).__name__,
                        exc_info=True,
                    )
                else:
                    raise Dnf5DaemonCallError(
                        "DNF5 daemon cleanup failed",
                        f"{operation_error}; additionally, closing the daemon session failed: {close_error}",
                    ) from close_error

    def _transaction_problems(
        self, session_path: str
    ) -> tuple[tuple[str, ...], tuple[DnfTransactionProblem, ...]]:
        try:
            response = self._call(
                session_path, GOAL_INTERFACE, "get_transaction_problems", (), ()
            )
        except Dnf5DaemonUnsupportedError:
            return self._problem_strings(session_path), ()

        if not response:
            return self._problem_strings(session_path), ()
        if len(response) != 1:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid transaction problems",
                "Goal.get_transaction_problems did not return one problem array.",
            )
        structured = _parse_transaction_problems(response[0])
        if not structured:
            fallback = self._problem_strings(session_path)
            if fallback:
                return fallback, ()
            return (), ()
        summaries = _format_problem_summaries(structured)
        if not summaries:
            return self._problem_strings(session_path), structured
        return summaries, structured

    def _problem_strings(self, session_path: str) -> tuple[str, ...]:
        response = self._call(
            session_path, GOAL_INTERFACE, "get_transaction_problems_string", (), ()
        )
        if len(response) != 1:
            raise Dnf5DaemonCallError(
                "DNF5 daemon returned invalid diagnostics",
                "Goal.get_transaction_problems_string did not return one string array.",
            )
        return tuple(
            str(problem)
            for problem in _require_sequence(response[0], "transaction problems")
            if str(problem)
        )

    def _assert_active_plan(self, plan: TransactionPlan) -> None:
        with self._lock:
            known = self._plans.get(plan.token)
            if known is not plan or plan._closed:
                raise Dnf5DaemonPlanError(
                    "Transaction preview expired",
                    "This resolved plan has already been discarded, executed, or replaced. Resolve it again before continuing.",
                )

    def _close_plan(self, plan: TransactionPlan) -> None:
        with self._lock:
            known = self._plans.get(plan.token)
            if known is not plan or plan._closed:
                return
            plan._closed = True
            self._plans.pop(plan.token, None)
            key_responder = self._key_responders.pop(plan.token, None)
        if key_responder is not None:
            with suppress(Exception):
                key_responder.stop()
        self._close_session_path(plan.session_path)

    def _release_session_permit(self, session_path: str) -> None:
        with self._lock:
            queue = self._session_permits.get(session_path)
            if not queue:
                return
            permit = queue.popleft()
            if not queue:
                self._session_permits.pop(session_path, None)
        permit.release()

    def _close_session_path(self, session_path: str) -> None:
        try:
            response = self._call(
                ROOT_PATH,
                SESSION_MANAGER_INTERFACE,
                "close_session",
                ("o",),
                (session_path,),
            )
            if (
                len(response) != 1
                or not isinstance(response[0], bool)
                or not response[0]
            ):
                raise Dnf5DaemonCallError(
                    "DNF5 daemon cleanup failed",
                    f"SessionManager.close_session refused to close {session_path}.",
                )
        finally:
            self._release_session_permit(session_path)

    def _get_transport(self) -> DbusTransport:
        """Create the system-bus transport only when a daemon feature is used."""
        with self._lock:
            if self._transport is None:
                try:
                    self._transport = JeepneyDbusTransport()
                except Dnf5DaemonError:
                    raise
                except Exception as exc:
                    raise Dnf5DaemonUnavailable(
                        "DNF5 daemon is unavailable",
                        f"Could not initialize the system D-Bus transport: {type(exc).__name__}: {exc}",
                    ) from exc
            return self._transport

    def _call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: Sequence[str],
        arguments: Sequence[Any],
    ) -> tuple[Any, ...]:
        try:
            return self._get_transport().call(
                path, interface, method, signatures, arguments
            )
        except Dnf5DaemonError:
            raise
        except Exception as exc:
            raise Dnf5DaemonCallError(
                "DNF5 daemon communication failed",
                f"{interface}.{method}: {type(exc).__name__}: {exc}",
            ) from exc


__all__ = (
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
    "MAX_CONCURRENT_DAEMON_SESSIONS",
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
    "_ADVISORY_ATTRS",
    "_KERNEL_QUERY_PACKAGE_ATTRS",
    "_UPDATE_PACKAGE_ATTRS",
    "_VERSION_QUERY_PACKAGE_ATTRS",
    "DNFGoalAction",
    "DNFGoalProblem",
    "DNFProblemRule",
    "DbusInt64",
    "DbusTransport",
    "Dnf5DaemonCallError",
    "Dnf5DaemonClient",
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
    "JeepneyDbusTransport",
    "KernelReleaseGroup",
    "OfflineTransactionPhase",
    "OfflineTransactionStatus",
    "PackageRepoVersions",
    "RecentChangesSummary",
    "RecentPackageChange",
    "RepositoryKeyPrompt",
    "RepositoryListSignals",
    "RepositoryListWorker",
    "ReverseTransactionPreview",
    "SecurityAdvisory",
    "TransactionExecutionResult",
    "TransactionItem",
    "TransactionPlan",
    "TransactionPlanBreakdown",
    "TransactionRequest",
    "_PlanProgress",
    "_RepositoryKeyResponder",
    "_advisory_affected_packages",
    "_advisory_references",
    "_as_text",
    "_create_pipe",
    "_extract_repository_urls",
    "_format_offline_transaction_error",
    "_format_problem_summaries",
    "_inbound_package_names",
    "_is_effective_removal",
    "_key_import_arguments",
    "_key_import_prompt",
    "_looks_like_local_rpm",
    "_marshal_argument",
    "_marshal_variant_value",
    "_normalise_cache_clean_type",
    "_normalise_offline_finish_action",
    "_normalise_repository_id",
    "_normalise_specs",
    "_normalise_transaction_comment",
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
    "_require_sequence",
    "_signed_size",
    "_single_line",
    "_size_attribute",
    "_unwrap_dbus_value",
    "advisory_affected_targets",
    "build_available_updates_map",
    "build_installed_kernels_inventory",
    "build_package_repo_versions",
    "build_reverse_transaction_preview",
    "can_build_reverse_transaction",
    "format_byte_size",
    "repository_key_import_is_automatic",
)
