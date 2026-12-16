"""Serialized Qt lifecycle controller for daemon-backed package operations.

Only this controller crosses from the UI into ``Dnf5DaemonClient``.  It makes
resolve/preview/execute a state machine instead of an implicit queue of shell
commands, retains workers until a terminal signal, and never starts a second
mutating operation while one plan is active.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto
from types import MappingProxyType
from typing import Any, Final, cast

from PyQt6.QtCore import QObject, QThreadPool, pyqtSignal, pyqtSlot

from dendro.core.dnf5daemon import (
    Dnf5DaemonClient,
    Dnf5DaemonError,
    Dnf5DaemonPlanError,
    Dnf5DaemonResolutionError,
    TransactionExecutionResult,
    TransactionPlan,
    TransactionRequest,
    _normalise_cache_clean_type,
    _normalise_offline_finish_action,
    _normalise_transaction_comment,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.worker_lifecycle import (
    ShutdownSafeRunnable,
    WorkerScope,
    connect_scoped_signal,
    start_scoped_worker,
)


class TransactionState(Enum):
    IDLE = auto()
    RESOLVING = auto()
    READY = auto()
    EXECUTING = auto()
    CANCELLING = auto()
    MAINTENANCE = auto()


_BUSY_STATES: Final[frozenset[TransactionState]] = frozenset(
    {
        TransactionState.RESOLVING,
        TransactionState.EXECUTING,
        TransactionState.CANCELLING,
        TransactionState.MAINTENANCE,
    }
)
_CACHE_CLEAN_METADATA: Final[MappingProxyType[str, tuple[str, str, str]]] = (
    MappingProxyType(
        {
            "expire-cache": (
                "refresh DNF repository metadata",
                "refresh metadata cache",
                "Requesting DNF5 daemon authorization to expire cached repository metadata…\n",
            ),
            "packages": (
                "clean downloaded RPM packages",
                "clean downloaded packages",
                "Requesting DNF5 daemon authorization to remove cached RPM packages…\n",
            ),
            "metadata": (
                "clean repository metadata cache",
                "clean metadata cache",
                "Requesting DNF5 daemon authorization to clean cached repository metadata…\n",
            ),
            "dbcache": (
                "clean repository database cache",
                "clean database cache",
                "Requesting DNF5 daemon authorization to clean repository database caches…\n",
            ),
            "all": (
                "clean the DNF cache",
                "clean DNF cache",
                "Requesting DNF5 daemon authorization to clean the package cache…\n",
            ),
        }
    )
)


class _TaskSignals(QObject):
    succeeded = pyqtSignal(int, object)
    failed = pyqtSignal(int, object)


class _DaemonTask(ShutdownSafeRunnable):
    """One non-UI daemon call with an explicit terminal success/failure signal."""

    def __init__(self, operation_id: int, operation: Callable[[], object]) -> None:
        super().__init__()
        self.operation_id = operation_id
        self.operation = operation
        self.signals = _TaskSignals()
        self._is_cancelled = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        try:
            result = self.operation()
        except Dnf5DaemonError as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.operation_id, exc)
        except (
            Exception
        ) as exc:  # Defensive boundary: no worker exception may disappear.
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.operation_id,
                    Dnf5DaemonError(
                        "Unexpected transaction error", f"{type(exc).__name__}: {exc}"
                    ),
                )
        else:
            if not self._is_cancelled.is_set():
                self.signals.succeeded.emit(self.operation_id, result)


@dataclass(frozen=True, slots=True)
class _Operation:
    kind: str
    label: str
    plan: TransactionPlan | None = None
    request: TransactionRequest | None = None
    allow_erasing: bool = False
    download_only: bool = False


@dataclass(frozen=True, slots=True)
class _ExecutionOutcome:
    result: TransactionExecutionResult
    cleanup_error: str = ""


class DnfTransactionController(QObject):
    """Owns the serialized lifecycle of all DNF5 daemon mutations."""

    state_changed = pyqtSignal(object)
    plan_ready = pyqtSignal(object)
    plan_discarded = pyqtSignal()
    log_received = pyqtSignal(str)
    progress_changed = pyqtSignal(int)
    transaction_finished = pyqtSignal(bool, str)
    maintenance_finished = pyqtSignal(str, bool, str)
    operation_failed = pyqtSignal(str, str)
    resolution_failed = pyqtSignal(object, object)

    def __init__(
        self,
        client: Dnf5DaemonClient,
        protected_packages_provider: Callable[[], set[str]],
        *,
        thread_pool: QThreadPool | None = None,
        host_operation_gate: HostOperationGate | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(cast(Any, parent))
        self._client = client
        self._protected_packages_provider = protected_packages_provider
        self._owns_thread_pool = thread_pool is None
        if thread_pool is None:
            owned_pool = QThreadPool()
            # Reserve at least two threads so a cancellation task can run while
            # a download/execution call is blocked on D-Bus on 1-vCPU hosts.
            if owned_pool.maxThreadCount() < 2:
                owned_pool.setMaxThreadCount(2)
            self._thread_pool = owned_pool
        else:
            self._thread_pool = thread_pool
        self._worker_scope = WorkerScope(
            self,
            thread_pool=self._thread_pool if self._owns_thread_pool else None,
        )
        self._host_operation_gate = host_operation_gate
        self._host_operation_owner = "dnf5-daemon"
        self._state = TransactionState.IDLE
        self._plan: TransactionPlan | None = None
        self._cancel_requested_while_resolving = False
        self._next_operation_id = 0
        self._operations: dict[int, _Operation] = {}
        self._tasks: dict[int, _DaemonTask] = {}

    @property
    def state(self) -> TransactionState:
        return self._state

    @property
    def is_busy(self) -> bool:
        return self._state in _BUSY_STATES

    @property
    def has_ready_plan(self) -> bool:
        return self._state == TransactionState.READY and self._plan is not None

    def resolve(
        self, request: TransactionRequest, *, allow_erasing: bool = False
    ) -> None:
        self._require_idle("resolve a package transaction")
        self._claim_host_operation("resolve a package transaction")
        try:
            self._client.ensure_available()
        except Exception:
            self._release_host_operation()
            raise
        effective_allow_erasing = bool(allow_erasing or request.allow_erasing)
        self._cancel_requested_while_resolving = False
        self._set_state(TransactionState.RESOLVING)
        try:
            if allow_erasing:
                self.log_received.emit(
                    "Retrying transaction resolution with package erasing enabled…\n"
                )
            elif effective_allow_erasing:
                self.log_received.emit(
                    "Resolving package changes with package erasing enabled…\n"
                )
            else:
                self.log_received.emit(
                    "Resolving package changes through Fedora's DNF5 daemon…\n"
                )
            self._start(
                _Operation(
                    "resolve",
                    "resolve package transaction",
                    request=request,
                    allow_erasing=effective_allow_erasing,
                ),
                (
                    lambda: self._client.resolve(
                        request,
                        self._protected_packages_provider(),
                        allow_erasing=True,
                    )
                )
                if effective_allow_erasing
                else (
                    lambda: self._client.resolve(
                        request, self._protected_packages_provider()
                    )
                ),
            )
        except Exception:
            self._set_state(TransactionState.IDLE)
            raise

    def _detach_progress_best_effort(self, plan: TransactionPlan) -> str:
        """Detach progress listeners during startup unwinding without masking errors."""
        try:
            self._client.detach_progress(plan)
        except Exception as cleanup_error:
            return (
                " Progress-subscription cleanup also failed: "
                f"{type(cleanup_error).__name__}: {cleanup_error}"
            )
        return ""

    def execute_ready_plan(self, *, comment: str = "") -> None:
        normalized_comment = _normalise_transaction_comment(comment)
        if self._state != TransactionState.READY or self._plan is None:
            raise Dnf5DaemonPlanError(
                "No approved transaction plan",
                "Resolve and approve a package transaction before executing it.",
            )
        plan = self._plan
        if plan.request.is_system_upgrade:
            raise Dnf5DaemonPlanError(
                "System release upgrades must be staged offline",
                "Fedora major release upgrades cannot run inside the live desktop session. "
                "Stage the transaction offline and reboot to apply it safely.",
            )
        self._set_state(TransactionState.EXECUTING)
        try:
            self.progress_changed.emit(0)
            self.log_received.emit(
                "Requesting Polkit authorization from the DNF5 daemon…\n"
            )
        except Exception:
            self._set_state(TransactionState.READY)
            raise
        try:
            self._client.attach_progress(
                plan, self.log_received.emit, self.progress_changed.emit
            )
        except Exception as exc:
            # Subscription setup happens before the worker starts.  It must
            # never strand the controller in EXECUTING when an unexpected Qt
            # D-Bus or transport exception escapes the client boundary.
            cleanup_detail = self._detach_progress_best_effort(plan)
            self._set_state(TransactionState.READY)
            if isinstance(exc, Dnf5DaemonError):
                if cleanup_detail:
                    raise Dnf5DaemonError(
                        exc.title,
                        exc.detail + cleanup_detail,
                        dbus_name=exc.dbus_name,
                    ) from exc
                raise
            raise Dnf5DaemonError(
                "Could not prepare DNF5 transaction progress",
                f"{type(exc).__name__}: {exc}.{cleanup_detail}",
            ) from exc
        try:
            self._start(
                _Operation("execute", "execute package transaction", plan),
                lambda: self._execute_and_close(plan, comment=normalized_comment),
            )
        except Exception as error:
            cleanup_detail = self._detach_progress_best_effort(plan)
            self._set_state(TransactionState.READY)
            if isinstance(error, Dnf5DaemonError) and cleanup_detail:
                raise Dnf5DaemonError(
                    error.title,
                    error.detail + cleanup_detail,
                    dbus_name=error.dbus_name,
                ) from error
            raise

    def discard_ready_plan(self) -> None:
        if self._state != TransactionState.READY or self._plan is None:
            return
        plan = self._plan
        self._set_state(TransactionState.CANCELLING)
        try:
            self.log_received.emit("Discarding the resolved transaction plan…\n")
            self._start(
                _Operation("discard", "discard transaction plan", plan),
                lambda: self._client.discard(plan),
            )
        except Dnf5DaemonError as error:
            self._set_state(TransactionState.READY)
            self.log_received.emit(
                "Could not queue plan cleanup; the resolved plan remains available for retry.\n"
            )
            self.operation_failed.emit(error.title, error.detail)
        except Exception:
            self._set_state(TransactionState.READY)
            raise

    def request_cancellation(self) -> None:
        """Honor the daemon's cancellation boundary; never kill an RPM transaction."""
        if self._state == TransactionState.RESOLVING:
            self._cancel_requested_while_resolving = True
            self._set_state(TransactionState.CANCELLING)
            self.log_received.emit(
                "Resolve cancellation requested; Dendro will close the plan as soon as DNF returns it.\n"
            )
            return
        if self._state == TransactionState.READY:
            self.discard_ready_plan()
            return
        if self._state == TransactionState.CANCELLING:
            return
        if self._state != TransactionState.EXECUTING or self._plan is None:
            return
        if any(
            operation.kind == "cancel" and operation.plan is self._plan
            for operation in self._operations.values()
        ):
            return
        plan = self._plan
        self._set_state(TransactionState.CANCELLING)
        try:
            self.log_received.emit("Requesting DNF5 download cancellation…\n")
            self._start(
                _Operation("cancel", "cancel package transaction", plan),
                lambda: self._client.request_cancellation(plan),
            )
        except Dnf5DaemonError as error:
            # The transaction worker is still running. Do not release its host
            # operation reservation or present the still-active transaction as done.
            self._set_state(TransactionState.EXECUTING)
            self.log_received.emit(
                f"Could not queue the DNF cancellation request: {error.detail}\n"
            )
        except Exception:
            self._set_state(TransactionState.EXECUTING)
            raise

    def _start_maintenance(
        self,
        *,
        guard_action: str,
        operation_label: str,
        log_message: str,
        callable_operation: Callable[[], object],
    ) -> None:
        self._require_idle(guard_action)
        self._claim_host_operation(guard_action)
        try:
            self._client.ensure_available()
        except Exception:
            self._release_host_operation()
            raise
        self._set_state(TransactionState.MAINTENANCE)
        try:
            self.log_received.emit(log_message)
            self._start(_Operation("maintenance", operation_label), callable_operation)
        except Exception:
            self._set_state(TransactionState.IDLE)
            raise

    def set_repository_enabled(self, repository_id: str, enabled: bool) -> None:
        action = "enable repository" if enabled else "disable repository"
        self._start_maintenance(
            guard_action=action,
            operation_label=action,
            log_message=(
                f"Requesting DNF5 daemon authorization to {action}: {repository_id}\n"
            ),
            callable_operation=lambda: self._client.set_repository_enabled(
                repository_id, enabled
            ),
        )

    def clean_cache(self, cache_type: str = "all") -> None:
        normalized = _normalise_cache_clean_type(cache_type)
        guard_action, operation_label, log_message = _CACHE_CLEAN_METADATA[normalized]

        def _run_clean() -> None:
            self._client.clean_cache(normalized)

        operation: Callable[[], object] = (
            self._client.clean_cache if normalized == "all" else _run_clean
        )
        self._start_maintenance(
            guard_action=guard_action,
            operation_label=operation_label,
            log_message=log_message,
            callable_operation=operation,
        )

    def schedule_offline_transaction(self) -> None:
        """Schedule a pre-staged (``download-complete``) update for next boot."""
        self._start_maintenance(
            guard_action="schedule the pre-staged offline update",
            operation_label="schedule offline update",
            log_message=(
                "Requesting Polkit authorization to schedule the pre-staged update "
                "for the next boot…\n"
            ),
            callable_operation=self._client.schedule_offline_transaction,
        )

    def cancel_offline_transaction(self) -> None:
        """Unlink ``/system-update`` while keeping downloaded offline packages."""
        self._start_maintenance(
            guard_action="cancel the pending boot update",
            operation_label="cancel pending boot update",
            log_message=(
                "Requesting Polkit authorization to cancel the pending boot update…\n"
            ),
            callable_operation=self._client.cancel_offline_transaction,
        )

    def clean_offline_transaction(self) -> None:
        """Cancel any boot link and purge staged offline payloads and state."""
        self._start_maintenance(
            guard_action="clean the staged offline update cache",
            operation_label="clean staged update cache",
            log_message=(
                "Requesting Polkit authorization to clean the staged offline update cache…\n"
            ),
            callable_operation=self._client.clean_offline_transaction,
        )

    def set_offline_finish_action(self, action: str) -> None:
        """Configure whether the staged offline boot update finishes with reboot or poweroff."""
        normalized = _normalise_offline_finish_action(action)
        self._start_maintenance(
            guard_action=f"set offline finish action to '{normalized}'",
            operation_label="set offline finish action",
            log_message=(
                f"Requesting Polkit authorization to set offline finish action to '{normalized}'…\n"
            ),
            callable_operation=lambda: self._client.set_offline_finish_action(
                normalized
            ),
        )

    def stage_ready_plan(
        self,
        *,
        download_only: bool = False,
        finish_action: str = "reboot",
        comment: str = "",
    ) -> None:
        """Download the approved plan for next-boot application or pre-staging.

        Shares the serialized host-operation gate and the daemon session with
        the normal path; only the final ``do_transaction`` options differ, so
        the staged package set is exactly the plan the user reviewed.
        """
        normalized_finish = _normalise_offline_finish_action(finish_action)
        normalized_comment = _normalise_transaction_comment(comment)
        if self._state != TransactionState.READY or self._plan is None:
            raise Dnf5DaemonPlanError(
                "No approved transaction plan",
                "Resolve and approve a package transaction before staging it.",
            )
        plan = self._plan
        self._set_state(TransactionState.EXECUTING)
        try:
            if download_only:
                self.log_received.emit(
                    "Requesting Polkit authorization to download packages for offline pre-staging…\n"
                )
            else:
                self.log_received.emit(
                    "Requesting Polkit authorization to stage this transaction for the next boot…\n"
                )
            self._start(
                _Operation(
                    "stage",
                    "pre-stage package transaction"
                    if download_only
                    else "stage package transaction",
                    plan,
                    download_only=bool(download_only),
                ),
                lambda: self._stage_and_close(
                    plan,
                    download_only=bool(download_only),
                    finish_action=normalized_finish,
                    comment=normalized_comment,
                ),
            )
        except Exception:
            self._set_state(TransactionState.READY)
            raise

    def _run_plan_and_close(
        self,
        plan: TransactionPlan,
        runner: Callable[[], TransactionExecutionResult | None],
        *,
        failed_and_cleanup_title: str,
        invalid_result_title: str,
        invalid_result_verb: str,
    ) -> _ExecutionOutcome:
        """Execute ``runner`` and always close ``plan`` even on unexpected failures."""
        execution_error: Dnf5DaemonError | None = None
        result: TransactionExecutionResult | None = None
        try:
            result = runner()
        except Dnf5DaemonError as exc:
            execution_error = exc
        except Exception as exc:
            execution_error = Dnf5DaemonError(
                "Unexpected transaction error", f"{type(exc).__name__}: {exc}"
            )
        except BaseException:
            with contextlib.suppress(Exception):
                self._client.close_after_execution(plan)
            raise

        if (
            execution_error is None
            and isinstance(result, TransactionExecutionResult)
            and result.completed_signal_received
            and not result.completed_successfully
        ):
            execution_error = Dnf5DaemonError(
                "RPM transaction failed",
                "The daemon completed the transaction with a failure status.",
            )

        def _invalid_result_detail() -> str:
            if result is None:
                return f"The daemon returned no transaction result after {invalid_result_verb}."
            return (
                f"The daemon returned an unexpected transaction result "
                f"({type(result).__name__}) after {invalid_result_verb}."
            )

        try:
            self._client.close_after_execution(plan)
        except Exception as raw_cleanup_error:
            cleanup_detail = (
                raw_cleanup_error.detail
                if isinstance(raw_cleanup_error, Dnf5DaemonError)
                else f"{type(raw_cleanup_error).__name__}: {raw_cleanup_error}"
            )
            if execution_error is not None:
                raise Dnf5DaemonError(
                    failed_and_cleanup_title,
                    f"{execution_error.detail}\n\nSession cleanup also failed: {cleanup_detail}",
                ) from raw_cleanup_error
            if not isinstance(result, TransactionExecutionResult):
                raise Dnf5DaemonError(
                    invalid_result_title,
                    f"{_invalid_result_detail()} "
                    f"Session cleanup also failed: {cleanup_detail}",
                ) from raw_cleanup_error
            return _ExecutionOutcome(result, cleanup_detail)

        if execution_error is not None:
            raise execution_error
        if not isinstance(result, TransactionExecutionResult):
            raise Dnf5DaemonError(invalid_result_title, _invalid_result_detail())
        return _ExecutionOutcome(result)

    def _stage_and_close(
        self,
        plan: TransactionPlan,
        *,
        download_only: bool = False,
        finish_action: str = "reboot",
        comment: str = "",
    ) -> _ExecutionOutcome:
        normalized_comment = _normalise_transaction_comment(comment)

        def _run_stage() -> TransactionExecutionResult | None:
            if (
                not download_only
                and finish_action == "reboot"
                and normalized_comment == "Dendro"
            ):
                return self._client.execute_offline(plan)
            kwargs: dict[str, Any] = {
                "download_only": download_only,
                "finish_action": finish_action,
            }
            if normalized_comment != "Dendro":
                kwargs["comment"] = normalized_comment
            return self._client.execute_offline(plan, **kwargs)

        return self._run_plan_and_close(
            plan,
            _run_stage,
            failed_and_cleanup_title="Staging failed and daemon cleanup failed",
            invalid_result_title="DNF5 daemon returned an invalid offline execution result",
            invalid_result_verb="staging",
        )

    def _execute_and_close(
        self, plan: TransactionPlan, *, comment: str = ""
    ) -> _ExecutionOutcome:
        normalized_comment = _normalise_transaction_comment(comment)

        def _run_execute() -> TransactionExecutionResult | None:
            if normalized_comment == "Dendro":
                return self._client.execute(plan)
            return self._client.execute(plan, comment=normalized_comment)

        return self._run_plan_and_close(
            plan,
            _run_execute,
            failed_and_cleanup_title="Transaction failed and daemon cleanup failed",
            invalid_result_title="DNF5 daemon returned an invalid execution result",
            invalid_result_verb="execution",
        )

    def _require_idle(self, action: str) -> None:
        if self._state != TransactionState.IDLE:
            raise Dnf5DaemonPlanError(
                "Another package operation is active",
                f"Cannot {action} while Dendro is {self._state.name.lower()}.",
            )

    def _claim_host_operation(self, action: str) -> None:
        """Reserve the shared host-operation boundary for this lifecycle."""
        if self._host_operation_gate is None:
            return
        conflict = self._host_operation_gate.claim(
            self._host_operation_owner,
            "DNF5 daemon package operation",
        )
        if conflict is not None:
            raise Dnf5DaemonPlanError(
                "Another host package operation is active",
                f"Cannot {action} while {conflict.label} is active.",
            )

    def _release_host_operation(self) -> None:
        if self._host_operation_gate is not None:
            self._host_operation_gate.release(self._host_operation_owner)

    def _cancel_stale_plan_cancellations(self, plan: TransactionPlan | None) -> None:
        """Drop pending cancel tasks targeting a plan that has already terminated."""
        if plan is None:
            return
        stale_ids = [
            op_id
            for op_id, op in self._operations.items()
            if op.kind == "cancel" and op.plan is plan
        ]
        for op_id in stale_ids:
            self._operations.pop(op_id, None)
            task = self._tasks.pop(op_id, None)
            if task is not None:
                task.cancel()

    def _is_cancelling_active_plan(self, plan: TransactionPlan | None) -> bool:
        """Return True when ``plan`` is currently cancelling an in-flight run."""
        return (
            self._state == TransactionState.CANCELLING
            and plan is not None
            and self._plan is plan
            and any(
                op.kind in {"execute", "stage"} and op.plan is plan
                for op in self._operations.values()
            )
        )

    def _start(
        self, operation: _Operation, callable_operation: Callable[[], object]
    ) -> None:
        scope = getattr(self, "_worker_scope", None)
        if isinstance(scope, WorkerScope) and scope.is_closed:
            raise Dnf5DaemonError(
                "Could not start DNF5 operation",
                f"{operation.label}: transaction controller has been shut down.",
            )
        if self._thread_pool is None:
            raise Dnf5DaemonError(
                "Could not start DNF5 operation",
                f"{operation.label}: worker scheduler is unavailable.",
            )
        self._next_operation_id += 1
        operation_id = self._next_operation_id
        task = _DaemonTask(operation_id, callable_operation)
        self._operations[operation_id] = operation
        self._tasks[operation_id] = task
        try:
            connect_scoped_signal(
                self._worker_scope,
                task.signals.succeeded,
                self._on_task_succeeded,
                worker=task,
            )
            connect_scoped_signal(
                self._worker_scope,
                task.signals.failed,
                self._on_task_failed,
                worker=task,
            )
            start_scoped_worker(
                self._worker_scope,
                self._thread_pool,
                task,
                raise_on_error=True,
            )
        except Exception as exc:
            self._operations.pop(operation_id, None)
            self._tasks.pop(operation_id, None)
            task.cancel()
            with contextlib.suppress(RuntimeError, TypeError):
                task.signals.succeeded.disconnect()
            with contextlib.suppress(RuntimeError, TypeError):
                task.signals.failed.disconnect()
            raise Dnf5DaemonError(
                "Could not start DNF5 operation",
                f"{operation.label}: {type(exc).__name__}: {exc}",
            ) from exc

    @pyqtSlot(int, object)
    def _on_task_succeeded(self, operation_id: int, result: object) -> None:
        operation = self._operations.pop(operation_id, None)
        self._tasks.pop(operation_id, None)
        if operation is None:
            return

        if operation.kind == "resolve":
            if not isinstance(result, TransactionPlan):
                self._fail_internal("Resolve returned an invalid result")
                return
            self._plan = result
            if self._cancel_requested_while_resolving:
                self._cancel_requested_while_resolving = False
                self.log_received.emit(
                    "DNF finished resolving; discarding the canceled plan.\n"
                )
                try:
                    self._start(
                        _Operation(
                            "discard", "discard canceled transaction plan", result
                        ),
                        lambda: self._client.discard(result),
                    )
                except Dnf5DaemonError as error:
                    # Keep the resolved plan visible and owned rather than
                    # losing a daemon session after a local scheduler failure.
                    self._set_state(TransactionState.READY)
                    self.log_received.emit(
                        "Could not queue cancellation cleanup; review or discard the resolved plan manually: "
                        f"{error.detail}\n"
                    )
                    self.plan_ready.emit(result)
                return
            self._set_state(TransactionState.READY)
            self.log_received.emit(
                "Transaction plan resolved. Review it before authenticating.\n"
            )
            self.plan_ready.emit(result)
            return

        if operation.kind == "execute":
            self._cancel_stale_plan_cancellations(operation.plan)
            if not isinstance(result, _ExecutionOutcome):
                self._fail_internal("Execution returned an invalid result")
                return
            self._plan = None
            self._set_state(TransactionState.IDLE)
            if result.cleanup_error:
                self.log_received.emit(
                    f"Warning: DNF session cleanup failed after completion: {result.cleanup_error}\n"
                )
            self.transaction_finished.emit(True, result.cleanup_error)
            return

        if operation.kind == "stage":
            self._cancel_stale_plan_cancellations(operation.plan)
            if not isinstance(result, _ExecutionOutcome):
                self._fail_internal("Staging returned an invalid result")
                return
            self._plan = None
            self._set_state(TransactionState.IDLE)
            if result.cleanup_error:
                self.log_received.emit(
                    "Warning: DNF session cleanup failed after staging: "
                    f"{result.cleanup_error}\n"
                )
            if operation.download_only:
                self.log_received.emit(
                    "Packages downloaded and verified for offline pre-staging "
                    "(not yet scheduled for next boot).\n"
                )
            else:
                self.log_received.emit(
                    "Transaction staged. It will be applied during the next boot.\n"
                )
            self.transaction_finished.emit(True, result.cleanup_error)
            return

        if operation.kind == "cancel":
            if operation.plan is not None and self._plan is not operation.plan:
                return
            accepted, detail = (
                result
                if isinstance(result, tuple) and len(result) == 2
                else (False, "Invalid cancellation response")
            )
            if accepted:
                self.log_received.emit(
                    "DNF accepted cancellation; waiting for the transaction's terminal result.\n"
                )
            else:
                self.log_received.emit(
                    "DNF cannot cancel at its current phase"
                    + (f": {detail}" if detail else ".")
                    + "\n"
                )
                if self._is_cancelling_active_plan(operation.plan):
                    self._set_state(TransactionState.EXECUTING)
            return

        if operation.kind == "discard":
            if self._plan is operation.plan:
                self._plan = None
            self._set_state(TransactionState.IDLE)
            self.plan_discarded.emit()
            self.log_received.emit("Resolved transaction plan discarded.\n")
            return

        if operation.kind == "maintenance":
            self._set_state(TransactionState.IDLE)
            self.maintenance_finished.emit(operation.label, True, "")
            self.log_received.emit(f"DNF5 daemon completed: {operation.label}.\n")
            return

        self._fail_internal(f"Unknown operation kind: {operation.kind}")

    @pyqtSlot(int, object)
    def _on_task_failed(self, operation_id: int, error: object) -> None:
        operation = self._operations.pop(operation_id, None)
        self._tasks.pop(operation_id, None)
        if operation is None:
            return
        if not isinstance(error, Dnf5DaemonError):
            error = Dnf5DaemonError("Unexpected transaction error", str(error))

        if operation.kind == "resolve" and self._cancel_requested_while_resolving:
            self._cancel_requested_while_resolving = False
            self._set_state(TransactionState.IDLE)
            self.plan_discarded.emit()
            return

        if operation.kind == "cancel":
            if operation.plan is not None and self._plan is not operation.plan:
                return
            self.log_received.emit(f"DNF cancellation request failed: {error.detail}\n")
            if self._is_cancelling_active_plan(operation.plan):
                self._set_state(TransactionState.EXECUTING)
            return

        if operation.kind == "discard":
            # Do not permit a failed cleanup to leave a plan executable in the UI.
            self._plan = None
            self._set_state(TransactionState.IDLE)
            self.plan_discarded.emit()
            self.operation_failed.emit(error.title, error.detail)
            return

        if operation.kind == "execute":
            self._cancel_stale_plan_cancellations(operation.plan)
            self._plan = None
            self._set_state(TransactionState.IDLE)
            self.transaction_finished.emit(False, error.detail)
            self.operation_failed.emit(error.title, error.detail)
            return

        if operation.kind == "stage":
            self._cancel_stale_plan_cancellations(operation.plan)
            self._plan = None
            self._set_state(TransactionState.IDLE)
            self.log_received.emit(f"{error.title}: {error.detail}\n")
            self.transaction_finished.emit(False, error.detail)
            self.operation_failed.emit(error.title, error.detail)
            return

        if operation.kind == "maintenance":
            self._set_state(TransactionState.IDLE)
            self.maintenance_finished.emit(operation.label, False, error.detail)
            self.operation_failed.emit(error.title, error.detail)
            return

        if (
            operation.kind == "resolve"
            and isinstance(error, Dnf5DaemonResolutionError)
            and self.receivers(self.resolution_failed) > 0
        ):
            self._set_state(TransactionState.IDLE)
            self.resolution_failed.emit(operation.request, error)
            return

        self._set_state(TransactionState.IDLE)
        self.operation_failed.emit(error.title, error.detail)

    def _fail_internal(self, detail: str) -> None:
        self._cancel_requested_while_resolving = False
        self._plan = None
        self._set_state(TransactionState.IDLE)
        self.operation_failed.emit("Internal transaction lifecycle error", detail)

    def shutdown(self, *, timeout_ms: int = 2000) -> bool:
        """Drain any controller-owned thread pool before closing the DNF client."""
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
            raise TypeError(
                f"shutdown timeout_ms must be an integer, got {type(timeout_ms).__name__}."
            )
        clamped_timeout_ms = max(0, timeout_ms)
        had_active_tasks = bool(self._tasks)
        for task in tuple(self._tasks.values()):
            task.cancel()
        self._operations.clear()
        self._tasks.clear()
        self._cancel_requested_while_resolving = False
        owns_pool = bool(getattr(self, "_owns_thread_pool", False))
        scope = getattr(self, "_worker_scope", None)
        if isinstance(scope, WorkerScope):
            drained = scope.shutdown(
                wait=owns_pool,
                timeout_ms=clamped_timeout_ms,
            )
        elif not owns_pool:
            drained = True
        else:
            clear_fn = getattr(self._thread_pool, "clear", None)
            if callable(clear_fn):
                clear_fn()
            wait_fn = getattr(self._thread_pool, "waitForDone", None)
            drained = bool(wait_fn(clamped_timeout_ms)) if callable(wait_fn) else True
        # Release the gate only when no background task can still be executing
        # against the shared daemon session (no tasks were active, or our owned
        # thread pool has completely drained).
        if not had_active_tasks or (owns_pool and drained):
            self._plan = None
            self._state = TransactionState.IDLE
            self._release_host_operation()
        return drained

    def _set_state(self, state: TransactionState) -> None:
        if state == self._state:
            return
        self._state = state
        if state == TransactionState.IDLE:
            self._release_host_operation()
        self.state_changed.emit(state)


__all__ = (
    "DnfTransactionController",
    "TransactionRequest",
    "TransactionState",
)
