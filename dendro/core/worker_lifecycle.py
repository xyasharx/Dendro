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
import weakref
from collections.abc import Callable
from typing import Any

from PyQt6.QtCore import QMetaObject, QObject, QRunnable, QThreadPool, pyqtSlot
from PyQt6.sip import isdeleted as _sip_isdeleted
from PyQt6.sip import simplewrapper as _sip_simplewrapper

DELETED_QOBJECT_MARKERS = (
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


def weak_method_or_callable(
    owner: object,
    fn: Callable[..., Any],
    *,
    default: Any = None,
) -> Callable[..., Any]:
    """Return a zero-arg/n-arg callable holding only a weak reference to ``owner``.

    Used for dependency-injected callbacks (such as ``environment_detector`` or
    ``key_import_prompt``) passed into long-lived clients/runners owned by a
    window, breaking strong reference cycles back to the window.
    """
    owner_ref = _make_ref(owner)
    if inspect.ismethod(fn) and fn.__self__ is owner:
        func = fn.__func__

        def _invoke_bound(*args: Any, **kwargs: Any) -> Any:
            target = owner_ref()
            if not is_qobject_alive(target) or getattr(target, "_is_closing", False):
                return default
            return func(target, *args, **kwargs)

        return _invoke_bound

    def _invoke(*args: Any, **kwargs: Any) -> Any:
        target = owner_ref()
        if not is_qobject_alive(target) or getattr(target, "_is_closing", False):
            return default
        return fn(*args, **kwargs)

    return _invoke


class _WeakQObjectArg:
    """Sentinel wrapping a ``QObject`` fixed argument in a weak reference."""

    __slots__ = ("ref",)

    def __init__(self, obj: QObject) -> None:
        self.ref = weakref.ref(obj)


class _ScopeState:
    """Shared mutable state owned by ``WorkerScope`` without cycles to the owner."""

    __slots__ = ("closed", "connections", "workers")

    def __init__(self) -> None:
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

    def track(self, worker: object) -> None:
        self.prune_dead_workers()
        with contextlib.suppress(TypeError):
            self.workers.append(weakref.ref(worker))

    def prune_dead_workers(self) -> None:
        self.workers = [ref for ref in self.workers if ref() is not None]
        self.connections = [
            entry
            for entry in self.connections
            if (entry[0] is None or entry[0]() is not None)
            and (entry[1] is None or entry[1]() is not None)
        ]

    def cancel_and_disconnect(self) -> None:
        self.closed = True
        connections = list(self.connections)
        self.connections.clear()
        for _worker_ref, signal_ref, connection, callback in connections:
            if isinstance(connection, QMetaObject.Connection):
                with contextlib.suppress(RuntimeError, TypeError):
                    QObject.disconnect(connection)
                continue
            signal = signal_ref() if signal_ref is not None else None
            if signal is not None:
                disconnect_fn = getattr(signal, "disconnect", None)
                if callable(disconnect_fn):
                    with contextlib.suppress(RuntimeError, TypeError):
                        disconnect_fn(callback)

        workers = list(self.workers)
        self.workers.clear()
        for worker_ref in workers:
            worker = worker_ref()
            if worker is not None:
                cancel_worker(worker)


def _finalize_scope(
    state: _ScopeState,
    thread_pool: Any,
    thread_pool_ref: weakref.ref[Any] | None = None,
) -> None:
    """Cancel/disconnect and drain any unparented pool before object dealloc."""
    state.cancel_and_disconnect()
    pool = (
        thread_pool
        if thread_pool is not None
        else (thread_pool_ref() if thread_pool_ref is not None else None)
    )
    if pool is None or not is_qobject_alive(pool):
        return
    try:
        global_pool: QThreadPool | None = QThreadPool.globalInstance()
    except RuntimeError:
        global_pool = None
    if pool is global_pool:
        return
    try:
        clear_fn = getattr(pool, "clear", None)
        if callable(clear_fn):
            clear_fn()
        wait_fn = getattr(pool, "waitForDone", None)
        if callable(wait_fn):
            wait_fn(2000)
    except RuntimeError as exc:
        if not is_deleted_qobject_error(exc):
            raise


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
    destroyed, and optionally drains an owned ``QThreadPool``.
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
        try:
            self._thread_pool_ref: weakref.ref[Any] | None = (
                weakref.ref(thread_pool) if thread_pool is not None else None
            )
        except TypeError:
            self._thread_pool_ref = None
        self._state = _ScopeState()
        if owner is not None:
            pool_parent = (
                thread_pool.parent() if isinstance(thread_pool, QObject) else None
            )
            try:
                if thread_pool is None:
                    weakref.finalize(owner, _finalize_scope, self._state, None, None)
                elif pool_parent is None:
                    weakref.finalize(
                        owner, _finalize_scope, self._state, thread_pool, None
                    )
                else:
                    weakref.finalize(
                        owner, _finalize_scope, self._state, None, self._thread_pool_ref
                    )
            except TypeError:
                pass

    @property
    def is_closed(self) -> bool:
        return self._state.closed

    def reopen(self) -> None:
        """Reset closed state (never needed on normal teardown)."""
        self._state.closed = False

    def track(self, worker: object | None) -> None:
        if worker is not None and not self._state.closed:
            self._state.track(worker)

    def connect(
        self,
        signal: Any,
        handler: Callable[..., Any],
        *fixed_args: Any,
        worker: object | None = None,
        pass_owner: bool = False,
    ) -> WeakBoundSlot:
        """Connect ``signal`` to ``handler`` without retaining the owner strongly."""
        if worker is not None:
            self.track(worker)
        owner = self._owner_ref() if self._owner_ref is not None else None
        slot = WeakBoundSlot(
            owner,
            handler,
            *fixed_args,
            state=self._state,
            pass_owner=pass_owner,
        )
        connection = signal.connect(slot)
        try:
            worker_ref: weakref.ref[object] | None = (
                weakref.ref(worker) if worker is not None else None
            )
        except TypeError:
            worker_ref = None
        try:
            signal_ref: weakref.ref[object] | None = weakref.ref(signal)
        except TypeError:
            signal_ref = None
        self._state.connections.append((worker_ref, signal_ref, connection, slot))
        return slot

    def start(self, thread_pool: Any, worker: object) -> None:
        """Register ``worker`` and enqueue it on ``thread_pool`` if still open."""
        if self._state.closed:
            cancel_worker(worker)
            return
        self._state.track(worker)
        thread_pool.start(worker)

    def shutdown(
        self,
        thread_pool: Any = None,
        *,
        wait: bool = True,
        timeout_ms: int = 2000,
    ) -> bool:
        """Cancel active workers, disconnect queued slots, and drain owned pool."""
        self._state.cancel_and_disconnect()
        if thread_pool is None and self._thread_pool_ref is not None:
            thread_pool = self._thread_pool_ref()
        if thread_pool is None:
            return True

        try:
            global_pool: QThreadPool | None = QThreadPool.globalInstance()
        except RuntimeError:
            global_pool = None

        is_global = thread_pool is global_pool
        if not is_global:
            clear_fn = getattr(thread_pool, "clear", None)
            if callable(clear_fn):
                clear_fn()
            if wait:
                wait_fn = getattr(thread_pool, "waitForDone", None)
                if callable(wait_fn):
                    return bool(wait_fn(timeout_ms))
        return True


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
    raise_on_error: bool = False,
) -> None:
    """Start ``worker`` on ``thread_pool`` via a ``WorkerScope`` if present."""
    if thread_pool is None:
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
        if raise_on_error:
            raise


class ShutdownSafeRunnable(QRunnable):
    """``QRunnable`` whose ``run()`` tolerates deleted-QObject signal errors."""

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        raw_run = cls.__dict__.get("run")
        if raw_run is None:
            return

        @pyqtSlot()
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
    "weak_method_or_callable",
)
