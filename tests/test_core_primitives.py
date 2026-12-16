"""Core-only unit tests for Component 1 primitives (no QtGui/QtWidgets required)."""

from __future__ import annotations

import inspect
import logging
import os
import shutil
import subprocess
import threading
import weakref
from pathlib import Path
from types import SimpleNamespace

import pytest
from PyQt6 import sip
from PyQt6.QtCore import QCoreApplication, QObject, QThreadPool, QTimer, pyqtSignal

from dendro.core import operation_gate, process_utils, settings, worker_lifecycle
from dendro.core.operation_gate import ActiveHostOperation, HostOperationGate
from dendro.core.process_utils import (
    get_clean_env,
    get_host_desktop_env,
    has_bundled_desktop_env,
    host_desktop_env_delta,
    restored_host_desktop_env,
)
from dendro.core.worker_lifecycle import (
    ShutdownSafeRunnable,
    WeakBoundSlot,
    WorkerScope,
    connect_scoped_signal,
    start_scoped_worker,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def core_app() -> QCoreApplication:
    existing = QCoreApplication.instance()
    if existing is not None:
        return existing
    return QCoreApplication([])


# ---------------------------------------------------------------------------
# HostOperationGate
# ---------------------------------------------------------------------------


def test_host_operation_gate_lifecycle_and_validation() -> None:
    gate = HostOperationGate()
    assert gate.active is None

    for bad_owner, bad_label in (("", "ok"), ("   ", "ok"), ("ok", ""), ("ok", "\t\n")):
        with pytest.raises(ValueError, match="non-empty"):
            gate.claim(bad_owner, bad_label)

    for bad_owner in ("", "   "):
        with pytest.raises(ValueError, match="non-empty"):
            gate.release(bad_owner)

    # Releasing an idle gate is a safe no-op.
    gate.release("op-a")

    assert gate.claim("op-a", "Operation A") is None
    assert gate.active == ActiveHostOperation(owner="op-a", label="Operation A")

    # Same owner re-claim is idempotent and preserves the initial label.
    assert gate.claim("op-a", "Different label") is None
    assert gate.active == ActiveHostOperation(owner="op-a", label="Operation A")

    # Competing owner receives the active conflict.
    assert gate.claim("op-b", "Operation B") == ActiveHostOperation(
        owner="op-a", label="Operation A"
    )
    with pytest.raises(RuntimeError, match="owned by 'op-a', not 'op-b'"):
        gate.release("op-b")
    assert gate.active is not None

    gate.release("op-a")
    assert gate.active is None
    assert operation_gate.__all__ == ("ActiveHostOperation", "HostOperationGate")


def test_host_operation_gate_mutual_exclusion_under_contention() -> None:
    gate = HostOperationGate()
    worker_count = 16
    for _wave in range(25):
        barrier = threading.Barrier(worker_count)
        winners: list[str] = []
        winners_lock = threading.Lock()

        def _contend(
            index: int,
            b: threading.Barrier = barrier,
            w: list[str] = winners,
            wl: threading.Lock = winners_lock,
        ) -> None:
            owner = f"owner-{index}"
            b.wait(timeout=2.0)
            if gate.claim(owner, f"label-{index}") is None:
                with wl:
                    w.append(owner)

        threads = [
            threading.Thread(target=_contend, args=(i,)) for i in range(worker_count)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2.0)
            assert not thread.is_alive()

        assert len(winners) == 1
        gate.release(winners[0])
        assert gate.active is None


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------


def test_get_app_settings_uses_canonical_ids_and_real_qsettings() -> None:
    recorded: list[tuple[str, str]] = []

    def _factory(org: str, app: str) -> object:
        recorded.append((org, app))
        return SimpleNamespace(org=org, app=app)

    result = settings.get_app_settings(_factory)  # type: ignore[arg-type]
    assert recorded == [("FedoraCommunity", "Dendro")]
    assert result.org == "FedoraCommunity"

    real = settings.get_app_settings()
    assert real.organizationName() == settings.SETTINGS_ORGANIZATION
    assert real.applicationName() == settings.SETTINGS_APPLICATION


# ---------------------------------------------------------------------------
# process_utils
# ---------------------------------------------------------------------------


def test_get_clean_env_strips_ld_python_and_qml_injection_vars() -> None:
    source = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/home/tester",
        "TMPDIR": "/tmp/custom-tmp",
        "LD_PRELOAD": "/tmp/p.so",
        "LD_DEBUG": "all",
        "LD_ORIGIN_PATH": "/tmp/orig",
        "LD_DYNAMIC_WEAK": "1",
        "GCONV_PATH": "/tmp/gconv",
        "LOCPATH": "/tmp/locale",
        "NLSPATH": "/tmp/nls",
        "RES_OPTIONS": "debug",
        "TZDIR": "/tmp/tz",
        "PYTHONSTARTUP": "/tmp/start.py",
        "PYTHONUSERBASE": "/tmp/pybase",
        "PYTHONINSPECT": "1",
        "PYTHONBREAKPOINT": "os.system",
        "QML_IMPORT_PATH": "/tmp/qml",
        "QML2_IMPORT_PATH": "/tmp/qml2",
    }

    cleaned = get_clean_env(source)

    assert cleaned == {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/home/tester",
        "TMPDIR": "/tmp/custom-tmp",
    }


def test_bundled_qt_matching_uses_exact_segments_and_handles_qml_and_semicolons() -> (
    None
):
    lookalike = {
        "PATH": "/usr/bin:/bin",
        "LD_LIBRARY_PATH": "/opt/myPyQt6/Qt60/lib;/opt/other/lib",
    }
    assert has_bundled_desktop_env(lookalike) is False
    assert get_host_desktop_env(lookalike)["LD_LIBRARY_PATH"] == (
        "/opt/myPyQt6/Qt60/lib;/opt/other/lib"
    )

    bundled = {
        "PATH": "/usr/bin:/bin",
        "LD_LIBRARY_PATH": "/opt/venv/PyQt6/Qt6/lib;/opt/host/lib",
        "QML2_IMPORT_PATH": "/opt/venv/PyQt6/Qt6/qml:/opt/host/qml",
        "QML_IMPORT_PATH": "/opt/venv/PyQt6/Qt6/qml",
    }
    assert has_bundled_desktop_env(bundled) is True
    restored = get_host_desktop_env(bundled)
    assert restored["LD_LIBRARY_PATH"] == "/opt/host/lib"
    assert restored["QML2_IMPORT_PATH"] == "/opt/host/qml"
    assert "QML_IMPORT_PATH" not in restored


def test_host_desktop_env_scrubs_both_appdir_roots_and_tolerates_nul_bytes() -> None:
    source = {
        "DENDRO_APPDIR": "/tmp/.mount_A",
        "APPDIR": "/tmp/.mount_B",
        "PATH": "/tmp/.mount_A/usr/bin:/tmp/.mount_B/usr/bin:/usr/bin",
        "XDG_DATA_DIRS": "/tmp/.mount_A/usr/share:/tmp/.mount_B/usr/share:/usr/share",
        "GI_TYPELIB_PATH": "bad\x00path:/tmp/.mount_B/usr/lib/girepository-1.0",
    }
    restored = get_host_desktop_env(source)
    assert restored["PATH"] == "/usr/bin"
    assert restored["XDG_DATA_DIRS"] == "/usr/share"
    assert "DENDRO_APPDIR" not in restored
    assert "APPDIR" not in restored


def test_restored_host_desktop_env_is_minimal_reentrant_and_thread_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    appdir = "/tmp/.mount_DendroDelta"
    monkeypatch.setattr(
        os,
        "environ",
        {
            "PATH": f"{appdir}/usr/bin:/usr/bin:/bin",
            "LD_LIBRARY_PATH": f"{appdir}/usr/lib",
            "DENDRO_APPRUN_ENV_SAVED": "1",
            "DENDRO_APPDIR": appdir,
            "DENDRO_ORIG_PATH": "/usr/bin:/bin",
            "KEEP": "yes",
        },
    )
    unset_keys, set_items = host_desktop_env_delta()
    assert "LD_LIBRARY_PATH" in unset_keys
    assert ("PATH", "/usr/bin:/bin") in set_items

    monkeypatch.delenv("ADDED_INSIDE", raising=False)

    def _enter_and_fail() -> None:
        with restored_host_desktop_env():
            assert os.environ["PATH"] == "/usr/bin:/bin"
            assert "LD_LIBRARY_PATH" not in os.environ
            # Re-entrant call on the same thread must not deadlock.
            assert get_clean_env()["PATH"] == "/usr/bin:/bin"
            os.environ["ADDED_INSIDE"] = "1"
            raise RuntimeError("boom")

    try:
        with pytest.raises(RuntimeError, match="boom"):
            _enter_and_fail()

        assert os.environ["PATH"] == f"{appdir}/usr/bin:/usr/bin:/bin"
        assert os.environ["LD_LIBRARY_PATH"] == f"{appdir}/usr/lib"
        assert os.environ["ADDED_INSIDE"] == "1"
        assert os.environ["KEEP"] == "yes"
    finally:
        os.environ.pop("ADDED_INSIDE", None)

    # Concurrent reader sees consistent clean env while another thread holds the context.
    inside = threading.Event()
    release = threading.Event()
    reader_results: list[str] = []

    def _holder() -> None:
        with restored_host_desktop_env():
            inside.set()
            release.wait(timeout=2.0)

    def _reader() -> None:
        assert inside.wait(timeout=2.0)
        reader_results.append(get_clean_env()["PATH"])

    holder = threading.Thread(target=_holder)
    reader = threading.Thread(target=_reader)
    holder.start()
    reader.start()
    assert inside.wait(timeout=2.0)
    release.set()
    holder.join(timeout=2.0)
    reader.join(timeout=2.0)
    assert reader_results == ["/usr/bin:/bin"]


def test_apprun_and_process_utils_round_trip(tmp_path: Path) -> None:
    appdir = tmp_path / "AppDir"
    site_packages = appdir / "usr" / "lib" / "python3.15" / "site-packages"
    (site_packages / "PyQt6" / "Qt6" / "plugins" / "platforms").mkdir(parents=True)
    (site_packages / "PyQt6" / "Qt6" / "lib").mkdir(parents=True)
    (appdir / "usr" / "bin").mkdir(parents=True)
    (appdir / "usr" / "app" / "dendro").mkdir(parents=True)
    (appdir / "usr" / "app" / "dendro" / "main.py").write_text("", encoding="utf-8")

    apprun = appdir / "AppRun"
    shutil.copy2(PROJECT_ROOT / "data" / "AppRun", apprun)
    apprun.chmod(0o755)
    env_bin = shutil.which("env") or "/usr/bin/env"
    py_stub = appdir / "usr" / "bin" / "python3"
    py_stub.write_text(f"#!/bin/sh\nexec {env_bin} -0\n", encoding="utf-8")
    py_stub.chmod(0o755)

    completed = subprocess.run(
        [str(apprun)],
        env={
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LD_LIBRARY_PATH": "/opt/host/lib",
            "DISPLAY": ":42",
        },
        capture_output=True,
        check=True,
        timeout=30,
    )
    captured = {
        k.decode(): v.decode()
        for entry in completed.stdout.split(b"\x00")
        if entry
        for k, _, v in (entry.partition(b"="),)
    }
    assert process_utils.has_bundled_desktop_env(captured) is True
    desktop = {
        k: v
        for k, v in get_host_desktop_env(captured).items()
        if k not in {"PWD", "SHLVL"}
    }
    assert desktop == {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LD_LIBRARY_PATH": "/opt/host/lib",
        "DISPLAY": ":42",
    }
    clean = {
        k: v for k, v in get_clean_env(captured).items() if k not in {"PWD", "SHLVL"}
    }
    assert clean == {"PATH": "/usr/local/bin:/usr/bin:/bin", "DISPLAY": ":42"}


# ---------------------------------------------------------------------------
# worker_lifecycle
# ---------------------------------------------------------------------------


def test_dead_worker_lifecycle_helpers_are_removed() -> None:
    assert not hasattr(worker_lifecycle, "weak_method_or_callable")
    assert "weak_method_or_callable" not in worker_lifecycle.__all__
    assert not hasattr(WorkerScope, "reopen")


def test_worker_scope_shutdown_wait_false_does_not_clear_shared_pool(
    core_app: QCoreApplication,
) -> None:
    del core_app

    class _SpyPool:
        def __init__(self) -> None:
            self.cleared = 0
            self.waited: list[int] = []

        def clear(self) -> None:
            self.cleared += 1

        def waitForDone(self, timeout_ms: int) -> bool:
            self.waited.append(timeout_ms)
            return True

    shared = _SpyPool()
    owner = QObject()
    scope = WorkerScope(owner, thread_pool=shared)
    assert scope.shutdown(shared, wait=False) is True
    assert shared.cleared == 0
    assert shared.waited == []
    assert scope.is_closed is True

    owned = _SpyPool()
    owned_ref = weakref.ref(owned)
    owner2 = QObject()
    scope2 = WorkerScope(owner2, thread_pool=owned)
    assert scope2.shutdown(wait=True, timeout_ms=750) is True
    assert owned.cleared == 1
    assert owned.waited == [750]
    # Finalizer must have detached so the owned pool is no longer retained.
    del owned
    assert owned_ref() is None


def test_worker_scope_shutdown_handles_deleted_pool_global_pool_and_cancel_errors(
    core_app: QCoreApplication,
) -> None:
    del core_app

    deleted_pool = QThreadPool()
    owner = QObject()
    scope = WorkerScope(owner, thread_pool=deleted_pool)
    sip.delete(deleted_pool)
    assert scope.shutdown(wait=True) is True

    # Global thread pool is never cleared or drained.
    global_pool = QThreadPool.globalInstance()
    assert global_pool is not None
    owner_global = QObject()
    scope_global = WorkerScope(owner_global)
    assert scope_global.shutdown(global_pool, wait=True, timeout_ms=10) is True

    # Failing cancel() on worker 1 still cancels worker 2 and drains the pool,
    # and a worker registered via both connect() and start() is cancelled once.
    events: list[str] = []

    class _BadWorker:
        def cancel(self) -> None:
            events.append("bad")
            raise ValueError("cancel failed")

    class _GoodWorker:
        def cancel(self) -> None:
            events.append("good")

    class _DrainPool:
        def start(self, _worker: object) -> None:
            pass

        def clear(self) -> None:
            events.append("clear")

        def waitForDone(self, _ms: int) -> bool:
            events.append("wait")
            return True

    class _FakeSignal:
        def connect(self, _slot: object) -> None:
            return None

    bad = _BadWorker()
    good = _GoodWorker()
    pool = _DrainPool()
    owner3 = QObject()
    scope3 = WorkerScope(owner3, thread_pool=pool)
    scope3.connect(_FakeSignal(), lambda: None, worker=good)
    scope3.start(pool, bad)
    scope3.start(pool, good)

    with pytest.raises(ValueError, match="cancel failed"):
        scope3.shutdown(wait=True)
    assert events == ["good", "bad", "clear", "wait"]


def test_worker_scope_connect_skips_closed_or_deleted_and_prunes_expired(
    core_app: QCoreApplication,
) -> None:
    del core_app

    class _Sender(QObject):
        fired = pyqtSignal()

    sender = _Sender()
    connect_calls = 0

    class _CountingSignal:
        def connect(self, _slot: object) -> None:
            nonlocal connect_calls
            connect_calls += 1

    owner = QObject()
    scope = WorkerScope(owner)
    scope.shutdown()
    slot = scope.connect(_CountingSignal(), lambda: None)
    assert slot.is_expired is True
    assert connect_calls == 0
    assert scope._state.connections == []

    deleted_owner = QObject()
    scope_dead = WorkerScope(deleted_owner)
    sip.delete(deleted_owner)
    scope_dead.connect(_CountingSignal(), lambda: None)
    assert connect_calls == 0

    # Expired worker=None connection (dead fixed QObject arg) is pruned and disconnected.
    live_owner = QObject()
    scope_live = WorkerScope(live_owner)
    dialog = QObject()
    received: list[int] = []
    conn_slot = scope_live.connect(sender.fired, lambda _d: received.append(1), dialog)
    assert conn_slot.is_expired is False
    assert len(scope_live._state.connections) == 1
    sip.delete(dialog)
    assert conn_slot.is_expired is True
    # Subsequent connect() prunes and disconnects expired worker=None entries.
    other_sender = _Sender()
    scope_live.connect(other_sender.fired, lambda: None)
    assert len(scope_live._state.connections) == 1
    assert sender.receivers(sender.fired) == 0


def test_weak_bound_slot_is_expired_states(core_app: QCoreApplication) -> None:
    del core_app

    stub = SimpleNamespace(value=1)
    assert WeakBoundSlot(stub, lambda: None).is_expired is False

    owner = QObject()
    slot = WeakBoundSlot(owner, lambda: None)
    assert slot.is_expired is False
    del owner
    assert slot.is_expired is True


def test_start_scoped_worker_raises_by_default_cancels_and_logs_when_suppressed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class _Worker:
        def __init__(self) -> None:
            self.cancelled = 0

        def cancel(self) -> None:
            self.cancelled += 1

    class _FailingPool:
        def start(self, _worker: object) -> None:
            raise RuntimeError("pool full")

    # None thread pool cancels worker without raising.
    w_none = _Worker()
    start_scoped_worker(SimpleNamespace(), None, w_none)
    assert w_none.cancelled == 1

    # Default raise_on_error=True cancels, untracks, and re-raises.
    scope_owner = QObject()
    scope = WorkerScope(scope_owner)
    w_fail = _Worker()
    with pytest.raises(RuntimeError, match="pool full"):
        start_scoped_worker(scope, _FailingPool(), w_fail)
    assert w_fail.cancelled == 1
    assert scope._state.workers == []

    # Explicit raise_on_error=False cancels and logs instead of swallowing silently.
    w_suppressed = _Worker()
    with caplog.at_level(logging.ERROR, logger=worker_lifecycle.__name__):
        start_scoped_worker(scope, _FailingPool(), w_suppressed, raise_on_error=False)
    assert w_suppressed.cancelled == 1
    assert "Failed to start scoped worker" in caplog.text


def test_shutdown_safe_runnable_delivers_queued_signal_on_main_thread(
    core_app: QCoreApplication,
) -> None:
    main_tid = threading.get_ident()
    observed: list[tuple[bool, str]] = []

    class _Signals(QObject):
        done = pyqtSignal(str)

    class _Worker(ShutdownSafeRunnable):
        def __init__(self) -> None:
            super().__init__()
            self.signals = _Signals()
            self.setAutoDelete(False)

        def run(self) -> None:
            """Emit a payload from the pool thread."""
            self.signals.done.emit("ok")

    run_fn = _Worker.__dict__["run"]
    assert inspect.isfunction(run_fn)
    assert run_fn.__name__ == "run"
    assert run_fn.__doc__ == "Emit a payload from the pool thread."
    assert callable(getattr(run_fn, "__wrapped__", None))
    assert not hasattr(run_fn, "__pyqtSignature__")

    owner = QObject()
    pool = QThreadPool()
    scope = WorkerScope(owner, thread_pool=pool)
    worker = _Worker()

    def _on_done(payload: str) -> None:
        observed.append((threading.get_ident() == main_tid, payload))
        core_app.quit()

    connect_scoped_signal(scope, worker.signals.done, _on_done, worker=worker)
    start_scoped_worker(scope, pool, worker)
    QTimer.singleShot(2000, core_app.quit)
    core_app.exec()

    assert observed == [(True, "ok")]
    assert scope.shutdown(wait=True, timeout_ms=2000) is True
