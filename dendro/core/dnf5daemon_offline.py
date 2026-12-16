"""Offline transaction staging and boot scheduling helpers for DNF5 daemon."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Protocol

from dendro.core.dnf5daemon_parsers import (
    _format_offline_transaction_error,
    _parse_offline_action_result,
    _parse_offline_status,
)
from dendro.core.dnf5daemon_types import (
    GOAL_INTERFACE,
    OFFLINE_INTERFACE,
    Dnf5DaemonCallError,
    Dnf5DaemonPlanError,
    Dnf5DaemonUnsupportedError,
    OfflineTransactionStatus,
    TransactionExecutionResult,
    TransactionPlan,
    _normalise_offline_finish_action,
    _normalise_transaction_comment,
)


class _Dnf5OfflineHost(Protocol):
    def _require_daemon_queries(self, action: str) -> None: ...

    def _require_daemon_mutations(self, action: str) -> None: ...

    def _assert_active_plan(self, plan: TransactionPlan) -> None: ...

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

    def _call_offline_with_fallback(
        self,
        session_path: str,
        *,
        operation_label: str,
        modern_method: str,
        modern_signatures: tuple[str, ...],
        modern_arguments: tuple[Any, ...],
        legacy_method: str | None = None,
        legacy_signatures: tuple[str, ...] = (),
        legacy_arguments: tuple[Any, ...] = (),
    ) -> None: ...

    def get_offline_status(self) -> OfflineTransactionStatus: ...

    def _set_offline_finish_action_in_session(
        self, session_path: str, action: str
    ) -> None: ...


class _Dnf5DaemonOfflineMixin:
    """Offline transaction staging, scheduling, cancellation, and cleanup."""

    def execute_offline(
        self: _Dnf5OfflineHost,
        plan: TransactionPlan,
        *,
        download_only: bool = False,
        finish_action: str = "reboot",
        comment: str = "",
    ) -> TransactionExecutionResult:
        """Download the retained plan for offline application (or pre-staging)."""
        normalized_finish = _normalise_offline_finish_action(finish_action)
        effective_comment = _normalise_transaction_comment(comment)
        self._require_daemon_mutations(
            "pre-stage package transactions for offline updates"
            if download_only
            else "stage package transactions for the next boot"
        )
        self._assert_active_plan(plan)
        if not plan.has_changes:
            raise Dnf5DaemonPlanError(
                "Nothing to stage",
                "DNF resolved this request to no package changes, so nothing was staged.",
            )
        options: dict[str, Any] = {
            "interactive": True,
            "offline": True,
            "comment": effective_comment,
        }
        if download_only:
            options["downloadonly"] = True
        try:
            self._call(
                plan.session_path,
                GOAL_INTERFACE,
                "do_transaction",
                ("a{sv}",),
                (options,),
            )
        except Dnf5DaemonCallError as exc:
            raise _format_offline_transaction_error(exc, plan.request) from exc

        if normalized_finish == "poweroff":
            self._set_offline_finish_action_in_session(
                plan.session_path, normalized_finish
            )

        return TransactionExecutionResult(
            completed_signal_received=False, completed_successfully=True
        )

    def _call_offline_with_fallback(
        self: _Dnf5OfflineHost,
        session_path: str,
        *,
        operation_label: str,
        modern_method: str,
        modern_signatures: tuple[str, ...],
        modern_arguments: tuple[Any, ...],
        legacy_method: str | None = None,
        legacy_signatures: tuple[str, ...] = (),
        legacy_arguments: tuple[Any, ...] = (),
    ) -> None:
        response = self._call_with_fallback(
            session_path,
            OFFLINE_INTERFACE,
            modern_method=modern_method,
            modern_signatures=modern_signatures,
            modern_arguments=modern_arguments,
            legacy_method=legacy_method,
            legacy_signatures=legacy_signatures,
            legacy_arguments=legacy_arguments,
        )
        _parse_offline_action_result(operation_label, response)

    def _set_offline_finish_action_in_session(
        self: _Dnf5OfflineHost, session_path: str, action: str
    ) -> None:
        self._call_offline_with_fallback(
            session_path,
            operation_label=f"set offline finish action to '{action}'",
            modern_method="set_finish_action_with_options",
            modern_signatures=("s", "a{sv}"),
            modern_arguments=(action, {"interactive": True}),
            legacy_method="set_finish_action",
            legacy_signatures=("s",),
            legacy_arguments=(action,),
        )

    def get_offline_status(self: _Dnf5OfflineHost) -> OfflineTransactionStatus:
        """Read the daemon's current ``org.rpm.dnf.v0.Offline`` state."""
        self._require_daemon_queries("read the pending offline transaction")
        response = self._with_session(
            lambda session_path: self._call(
                session_path, OFFLINE_INTERFACE, "get_status", (), ()
            ),
            load_system_repo=False,
            load_available_repos=False,
        )
        return _parse_offline_status(response)

    def offline_transaction_pending(self: _Dnf5OfflineHost) -> bool:
        """Report whether an offline transaction is already queued for boot."""
        return self.get_offline_status().pending

    def schedule_offline_transaction(self: _Dnf5OfflineHost) -> None:
        """Schedule an already pre-staged (``download-complete``) update for boot."""
        self._require_daemon_mutations(
            "schedule the pre-staged offline transaction for the next boot"
        )
        try:
            self._with_session(
                lambda session_path: self._call_offline_with_fallback(
                    session_path,
                    operation_label="schedule offline update",
                    modern_method="schedule_for_next_boot",
                    modern_signatures=("a{sv}",),
                    modern_arguments=({"interactive": True},),
                ),
                load_system_repo=False,
                load_available_repos=False,
            )
        except Dnf5DaemonUnsupportedError as exc:
            raise Dnf5DaemonUnsupportedError(
                "Scheduling pre-staged updates requires DNF5 5.4.2+",
                "Your installed DNF5 daemon does not expose "
                "'Offline.schedule_for_next_boot' (added in DNF5 5.4.2). "
                "Re-resolve and stage the transaction without 'Download only', "
                "or clean the staged cache first.",
                dbus_name=exc.dbus_name,
            ) from exc

    def cancel_offline_transaction(self: _Dnf5OfflineHost) -> None:
        """Unschedule a pending boot transaction while keeping downloaded payloads."""
        self._require_daemon_mutations("cancel the pending offline transaction")
        self._with_session(
            lambda session_path: self._call_offline_with_fallback(
                session_path,
                operation_label="cancel pending boot update",
                modern_method="cancel_with_options",
                modern_signatures=("a{sv}",),
                modern_arguments=({"interactive": True},),
                legacy_method="cancel",
            ),
            load_system_repo=False,
            load_available_repos=False,
        )

    def clean_offline_transaction(self: _Dnf5OfflineHost) -> None:
        """Cancel any boot link and delete staged offline payloads and state."""
        self._require_daemon_mutations("clean the staged offline transaction cache")
        self._with_session(
            lambda session_path: self._call_offline_with_fallback(
                session_path,
                operation_label="clean staged update cache",
                modern_method="clean_with_options",
                modern_signatures=("a{sv}",),
                modern_arguments=({"interactive": True},),
                legacy_method="clean",
            ),
            load_system_repo=False,
            load_available_repos=False,
        )

    def set_offline_finish_action(self: _Dnf5OfflineHost, action: str) -> None:
        """Set whether offline boot update finishes with ``'reboot'`` or ``'poweroff'``."""
        normalized = _normalise_offline_finish_action(action)
        self._require_daemon_mutations("change the offline update finish action")
        self._with_session(
            lambda session_path: self._set_offline_finish_action_in_session(
                session_path, normalized
            ),
            load_system_repo=False,
            load_available_repos=False,
        )


__all__ = ("_Dnf5DaemonOfflineMixin",)
