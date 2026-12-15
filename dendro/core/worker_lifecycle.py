# dendro/core/worker_lifecycle.py
"""Cooperative worker lifetime management and shutdown-safe Qt runnable plumbing.

Background workers run on ``QThreadPool`` threads and emit Qt signals back to
windows or dialogs on the GUI thread.  Historically this created three fragile
failure modes:

1. Connecting worker or child-widget signals with ``lambda`` closures captured
   ``self`` strongly, forming reference cycles that kept closed widgets alive
   in ``QApplication.topLevelWidgets()`` until cyclic GC happened to run.
2. When a window closed, queued signals already posted to the event loop could
   still invoke callbacks against half-destroyed widgets, raising
   ``RuntimeError: wrapped C/C++ object ... has been deleted``.
3. Closing shared daemon/cache resources without cancelling and draining
   window-owned workers raced against still-running pool threads.

``WorkerScope``, ``WeakBoundSlot``, and ``ShutdownSafeRunnable`` solve all three
structurally without polling loops or per-test garbage-collection workarounds.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
import logging
import threading
import weakref
from collections.abc import Callable
from typing import Any, Final

from PyQt6.QtCore import QMetaObject, QObject, QRunnable, QThreadPool
from PyQt6.sip import isdeleted as _sip_isdeleted
from PyQt6.sip import simplewrapper as _sip_simplewrapper

_LOGGER: Final = logging.getLogger(__name__)
DELETED_QOBJECT_MARKERS: Final[tuple[str, str]] = (
    "wrapped C/C++ object",
    "has been deleted",
)


def is_deleted_qobject_error(exc: BaseException) -> bool:
    """Return True when PyQt rejects an access to a QObject destroyed at shutdown."""
    if not isinstance(exc, RuntimeError):
        return False
    message = str(exc)
    return all(marker in message for marker in DELETED_QOBJECT_MARKERS)


def is_qobject_alive(obj: object | None) -> bool:
    """Return True when ``obj`` is non-None and its underlying C++ QObject exists."""
    if obj is None:
        return False
    if isinstance(obj, _sip_simplewrapper):
        try:
            return not _sip_isdeleted(obj)
        except TypeError:
            return False
    return True


def cancel_worker(worker: object | None) -> None:
    """Cooperatively cancel ``worker`` if it exposes ``cancel()``."""
    if worker is None:
        return
    cancel_fn = getattr(worker, "cancel", None)
    if callable(cancel_fn):
        try:
            cancel_fn()
        except RuntimeError as exc:
            if not is_deleted_qobject_error(exc):
                raise


def _cancel_worker_best_effort(worker: object | None) -> None:
    """Cancel ``worker`` during error unwinding without masking the primary error."""
    try:
        cancel_worker(worker)
    except Exception:
        _LOGGER.exception("Failed to cancel worker %r after scheduling error", worker)


def _disconnect_entry(
    signal_ref: weakref.ref[object] | None,
    connection: Any,
    callback: Callable[..., Any],
) -> None:
    """Disconnect one tracked signal connection, tolerating deleted senders."""
    if isinstance(connection, QMetaObject.Connection):
        with contextlib.suppress(RuntimeError, TypeError):
            QObject.disconnect(connection)
        return
    signal = signal_ref() if signal_ref is not None else None
    if signal is not None:
        disconnect_fn = getattr(signal, "disconnect", None)
        if callable(disconnect_fn):
            with contextlib.suppress(RuntimeError, TypeError):
                disconnect_fn(callback)


def _is_global_thread_pool(pool: Any) -> bool:
    """Return True when ``pool`` is Qt's process-wide ``QThreadPool``."""
    if not isinstance(pool, QThreadPool) or not is_qobject_alive(pool):
        return False
    try:
        return pool is QThreadPool.globalInstance()
    except RuntimeError:
        return False


def _drain_thread_pool(pool: Any, *, timeout_ms: int) -> bool:
    """Clear queued runnables and wait for an owned, non-global thread pool."""
    if pool is None or not is_qobject_alive(pool) or _is_global_thread_pool(pool):
        return True
    try:
        clear_fn = getattr(pool, "clear", None)
        if callable(clear_fn):
            clear_fn()
        wait_fn = getattr(pool, "waitForDone", None)
        if callable(wait_fn):
            return bool(wait_fn(timeout_ms))
    except RuntimeError as exc:
        if not is_deleted_qobject_error(exc):
            raise
    return True


class _WeakQObjectArg:
    """Sentinel wrapping a ``QObject`` fixed argument in a weak reference."""

    __slots__ = ("ref",)

    def __init__(self, obj: QObject) -> None:
        self.ref = weakref.ref(obj)


class _ScopeState:
    """Shared mutable state owned by ``WorkerScope`` without cycles to the owner."""

    __slots__ = ("_lock", "closed", "connections", "workers")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.closed = False
        self.workers: list[weakref.ref[object]] = []
        self.connections: list[
            tuple[
                weakref.ref[object] | None,
                weakref.ref[object] | None,
                Any,
                Callable[..., Any],
            ]
        ] = []

    def _collect_expired_locked(
        self,
    ) -> list[tuple[weakref.ref[object] | None, Any, Callable[..., Any]]]:
        self.workers = [ref for ref in self.workers if ref() is not None]
        kept: list[
            tuple[
                weakref.ref[object] | None,
                weakref.ref[object] | None,
                Any,
                Callable[..., Any],
            ]
        ] = []
        expired: list[tuple[weakref.ref[object] | None, Any, Callable[..., Any]]] = []
        for entry in self.connections:
            worker_ref, signal_ref, connection, callback = entry
            if isinstance(callback, WeakBoundSlot) and callback.is_expired:
                expired.append((signal_ref, connection, callback))
                continue
            if (worker_ref is None or worker_ref() is not None) and (
                signal_ref is None or signal_ref() is not None
            ):
                kept.append(entry)
        self.connections = kept
        return expired

    def track(self, worker: object) -> bool:
        """Record ``worker`` if the scope is still open; return whether open."""
        try:
            worker_ref: weakref.ref[object] | None = weakref.ref(worker)
        except TypeError:
            worker_ref = None
        with self._lock:
            if self.closed:
                return False
            expired = self._collect_expired_locked()
            if worker_ref is not None and not any(
                ref() is worker for ref in self.workers
            ):
                self.workers.append(worker_ref)
        for signal_ref, connection, callback in expired:
            _disconnect_entry(signal_ref, connection, callback)
        return True

    def untrack(self, worker: object) -> None:
        """Remove ``worker`` from tracking (for example after ``start()`` fails)."""
        with self._lock:
            self.workers = [
                ref
                for ref in self.workers
                if (target := ref()) is not None and target is not worker
            ]

    def add_connection(
        self,
        worker: object | None,
        signal: Any,
        connection: Any,
        callback: Callable[..., Any],
    ) -> bool:
        """Record a connection if open; otherwise return False for caller cleanup."""
        try:
            worker_ref: weakref.ref[object] | None = (
                weakref.ref(worker) if worker is not None else None
            )
        except TypeError:
            worker_ref = None
        # PyQt6 bound signals are not weak-referenceable; signal_ref is used
        # only for plain-Python test doubles that omit QMetaObject.Connection.
        try:
            signal_ref: weakref.ref[object] | None = weakref.ref(signal)
        except TypeError:
            signal_ref = None
        with self._lock:
            if self.closed:
                return False
            expired = self._collect_expired_locked()
            self.connections.append((worker_ref, signal_ref, connection, callback))
        for exp_signal_ref, exp_connection, exp_callback in expired:
            _disconnect_entry(exp_signal_ref, exp_connection, exp_callback)
        return True

    def prune_dead_workers(self) -> None:
        with self._lock:
            expired = self._collect_expired_locked()
        for signal_ref, connection, callback in expired:
            _disconnect_entry(signal_ref, connection, callback)

    def cancel_and_disconnect(self) -> None:
        with self._lock:
            self.closed = True
            connections = list(self.connections)
            self.connections.clear()
            workers = list(self.workers)
            self.workers.clear()

        for _worker_ref, signal_ref, connection, callback in connections:
            _disconnect_entry(signal_ref, connection, callback)

        first_error: Exception | None = None
        for worker_ref in workers:
            worker = worker_ref()
            if worker is None:
                continue
            try:
                cancel_worker(worker)
            except Exception as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


def _finalize_scope(
    state: _ScopeState,
    thread_pool: Any,
    thread_pool_ref: weakref.ref[Any] | None = None,
) -> None:
    """Cancel/disconnect and drain any unparented pool before object dealloc."""
    pool = (
        thread_pool
        if thread_pool is not None
        else (thread_pool_ref() if thread_pool_ref is not None else None)
    )
    try:
        state.cancel_and_disconnect()
    finally:
        _drain_thread_pool(pool, timeout_ms=2000)


def _make_ref(obj: object) -> Callable[[], object | None]:
    """Return a weak reference when supported, otherwise a direct getter."""
    try:
        return weakref.ref(obj)
    except TypeError:

        def _direct_ref() -> object | None:
            return obj

        return _direct_ref


class WeakBoundSlot:
    """Callable signal slot that never retains a strong reference to its receiver.

    Any ``QObject`` fixed arguments (such as a parented ``QDialog``) are also
    held weakly so signal connections cannot keep closed dialogs or windows
    alive in reference cycles.

    Thread-affinity note: because ``WeakBoundSlot`` is a plain Python callable
    rather than a ``QObject`` slot, PyQt6's ``AutoConnection`` delivers it on
    the thread that owns the signal's emitting ``QObject``.  Create worker
    signal carrier ``QObject`` instances on the receiver's thread (typically
    the GUI thread), or connect with ``Qt.ConnectionType.QueuedConnection``.
    """

    __slots__ = (
        "_fixed_args",
        "_func",
        "_owner_ref",
        "_pass_owner",
        "_receiver_ref",
        "_state",
    )

    def __init__(
        self,
        owner: object,
        handler: Callable[..., Any],
        *fixed_args: Any,
        state: _ScopeState | None = None,
        pass_owner: bool = False,
    ) -> None:
        self._owner_ref: Callable[[], object | None] | None = (
            _make_ref(owner) if owner is not None else None
        )
        self._state = state
        self._pass_owner = pass_owner

        if inspect.ismethod(handler):
            self._receiver_ref: Callable[[], object | None] | None = _make_ref(
                handler.__self__
            )
            self._func: Callable[..., Any] = handler.__func__
        else:
            self._receiver_ref = None
            self._func = handler

        wrapped: list[Any] = []
        for arg in fixed_args:
            if isinstance(arg, QObject):
                wrapped.append(_WeakQObjectArg(arg))
            else:
                wrapped.append(arg)
        self._fixed_args = tuple(wrapped)

    @property
    def is_expired(self) -> bool:
        """Return True once this slot can no longer legally invoke its handler."""
        if self._state is not None and self._state.closed:
            return True
        if self._owner_ref is not None and not is_qobject_alive(self._owner_ref()):
            return True
        if self._receiver_ref is not None and not is_qobject_alive(
            self._receiver_ref()
        ):
            return True
        return any(
            isinstance(arg, _WeakQObjectArg) and not is_qobject_alive(arg.ref())
            for arg in self._fixed_args
        )

    def __call__(self, *signal_args: Any) -> Any:
        if self._state is not None and self._state.closed:
            return None

        owner: object | None = None
        if self._owner_ref is not None:
            owner = self._owner_ref()
            if not is_qobject_alive(owner) or getattr(owner, "_is_closing", False):
                return None

        resolved_fixed: list[Any] = []
        for arg in self._fixed_args:
            if isinstance(arg, _WeakQObjectArg):
                obj = arg.ref()
                if not is_qobject_alive(obj) or getattr(obj, "_is_closing", False):
                    return None
                resolved_fixed.append(obj)
            else:
                resolved_fixed.append(arg)

        if self._receiver_ref is not None:
            receiver = self._receiver_ref()
            if not is_qobject_alive(receiver) or getattr(
                receiver, "_is_closing", False
            ):
                return None
            return self._func(receiver, *resolved_fixed, *signal_args)

        if self._pass_owner:
            return self._func(owner, *resolved_fixed, *signal_args)

        return self._func(*resolved_fixed, *signal_args)


class WorkerScope:
    """Per-window/per-dialog lifecycle scope for ``QThreadPool`` workers.

    Tracks connected worker signals and weak worker references, disconnects and
    cooperatively cancels all active work when the owner closes or is
    destroyed, and optionally drains an owned (never shared) ``QThreadPool``.
    Pass ``thread_pool`` only when this scope owns that pool exclusively.
    """

    def __init__(
        self,
        owner: object | None = None,
        *,
        thread_pool: Any = None,
    ) -> None:
        self._owner_ref: Callable[[], object | None] | None = (
            _make_ref(owner) if owner is not None else None
        )
        self._has_owned_pool = thread_pool is not None
        try:
            self._thread_pool_ref: weakref.ref[Any] | None = (
                weakref.ref(thread_pool) if thread_pool is not None else None
            )
        except TypeError:
            self._thread_pool_ref = None
        self._state = _ScopeState()
        self._finalizer: weakref.finalize[Any, Any] | None = None
        if owner is not None:
            pool_parent = (
                thread_pool.parent()
                if isinstance(thread_pool, QObject) and is_qobject_alive(thread_pool)
                else None
            )
            with contextlib.suppress(TypeError):
                if thread_pool is None:
                    self._finalizer = weakref.finalize(
                        owner, _finalize_scope, self._state, None, None
                    )
                elif pool_parent is None:
                    self._finalizer = weakref.finalize(
                        owner, _finalize_scope, self._state, thread_pool, None
                    )
                else:
                    self._finalizer = weakref.finalize(
                        owner, _finalize_scope, self._state, None, self._thread_pool_ref
                    )

    @property
    def is_closed(self) -> bool:
        return self._state.closed

    def track(self, worker: object | None) -> None:
        if worker is not None:
            self._state.track(worker)

    def connect(
        self,
        signal: Any,
        handler: Callable[..., Any],
        *fixed_args: Any,
        worker: object | None = None,
        pass_owner: bool = False,
    ) -> WeakBoundSlot:
        """Connect ``signal`` to ``handler`` without retaining the owner strongly.

        If the scope is already closed (or its owner has been destroyed), an
        unattached :class:`WeakBoundSlot` is returned without registering a new
        signal connection.
        """
        owner = self._owner_ref() if self._owner_ref is not None else None
        slot = WeakBoundSlot(
            owner,
            handler,
            *fixed_args,
            state=self._state,
            pass_owner=pass_owner,
        )
        if self._state.closed or (
            self._owner_ref is not None and not is_qobject_alive(owner)
        ):
            return slot
        if worker is not None and not self._state.track(worker):
            return slot
        connection = signal.connect(slot)
        if not self._state.add_connection(worker, signal, connection, slot):
            with contextlib.suppress(RuntimeError, TypeError):
                if isinstance(connection, QMetaObject.Connection):
                    QObject.disconnect(connection)
                else:
                    disconnect_fn = getattr(signal, "disconnect", None)
                    if callable(disconnect_fn):
                        disconnect_fn(slot)
        return slot

    def start(self, thread_pool: Any, worker: object) -> None:
        """Register ``worker`` and enqueue it on ``thread_pool`` if still open."""
        if not self._state.track(worker):
            cancel_worker(worker)
            return
        try:
            thread_pool.start(worker)
        except Exception:
            self._state.untrack(worker)
            _cancel_worker_best_effort(worker)
            raise

    def shutdown(
        self,
        thread_pool: Any = None,
        *,
        wait: bool = True,
        timeout_ms: int = 2000,
    ) -> bool:
        """Cancel active workers, disconnect slots, and optionally drain an owned pool.

        When ``wait`` is ``False``, the pool is neither cleared nor waited on so
        a shared ``QThreadPool`` cannot lose queued runnables belonging to other
        owners.
        """
        uses_owned_pool = thread_pool is None
        target_pool = thread_pool
        if uses_owned_pool and self._thread_pool_ref is not None:
            target_pool = self._thread_pool_ref()

        drained = True
        try:
            self._state.cancel_and_disconnect()
        finally:
            if wait:
                drained = _drain_thread_pool(target_pool, timeout_ms=timeout_ms)

        if self._finalizer is not None and (
            not self._has_owned_pool
            or (
                uses_owned_pool
                and self._thread_pool_ref is not None
                and wait
                and drained
            )
        ):
            self._finalizer.detach()
        return drained


def connect_scoped_signal(
    owner: object,
    signal: Any,
    handler: Callable[..., Any],
    *fixed_args: Any,
    worker: object | None = None,
    pass_owner: bool = False,
) -> WeakBoundSlot:
    """Connect ``signal`` via a ``WorkerScope`` (or ``owner._worker_scope``).

    Falls back to a standalone ``WeakBoundSlot`` when ``owner`` is a lightweight
    test double (e.g. ``SimpleNamespace``) without a ``WorkerScope``.
    """
    scope = (
        owner
        if isinstance(owner, WorkerScope)
        else getattr(owner, "_worker_scope", None)
    )
    if isinstance(scope, WorkerScope):
        return scope.connect(
            signal,
            handler,
            *fixed_args,
            worker=worker,
            pass_owner=pass_owner,
        )
    slot = WeakBoundSlot(owner, handler, *fixed_args, pass_owner=pass_owner)
    signal.connect(slot)
    return slot


def start_scoped_worker(
    owner: object,
    thread_pool: Any,
    worker: object,
    *,
    raise_on_error: bool = True,
) -> None:
    """Start ``worker`` on ``thread_pool`` via a ``WorkerScope`` if present.

    If ``thread_pool`` is ``None``, ``worker`` is cooperatively cancelled and
    not scheduled. Scheduling errors cancel ``worker`` and propagate by default
    so callers do not silently stall waiting on an unstarted worker; pass
    ``raise_on_error=False`` only when the caller intentionally suppresses the
    exception (it is still logged).
    """
    if thread_pool is None:
        cancel_worker(worker)
        return
    scope = (
        owner
        if isinstance(owner, WorkerScope)
        else getattr(owner, "_worker_scope", None)
    )
    try:
        if isinstance(scope, WorkerScope):
            scope.start(thread_pool, worker)
        else:
            thread_pool.start(worker)
    except Exception:
        if not isinstance(scope, WorkerScope):
            _cancel_worker_best_effort(worker)
        if raise_on_error:
            raise
        _LOGGER.exception("Failed to start scoped worker %r", worker)


class ShutdownSafeRunnable(QRunnable):
    """``QRunnable`` whose ``run()`` tolerates deleted-QObject signal errors."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        raw_run = cls.__dict__.get("run")
        if raw_run is None:
            return

        # QRunnable is not a QObject, so it has no QMetaObject and does not use
        # @pyqtSlot; functools.wraps preserves __name__, __doc__, __wrapped__,
        # and any metadata a subclass attached explicitly.
        @functools.wraps(raw_run)
        def _guarded_run(self: Any) -> Any:
            try:
                return raw_run(self)
            except RuntimeError as exc:
                if is_deleted_qobject_error(exc):
                    return None
                raise

        cls.run = _guarded_run  # type: ignore[method-assign]


__all__ = (
    "DELETED_QOBJECT_MARKERS",
    "ShutdownSafeRunnable",
    "WeakBoundSlot",
    "WorkerScope",
    "cancel_worker",
    "connect_scoped_signal",
    "is_deleted_qobject_error",
    "is_qobject_alive",
    "start_scoped_worker",
)
