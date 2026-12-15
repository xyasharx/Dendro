"""Regression coverage for shutdown-safe worker plumbing.

A ``QThreadPool`` runnable can still be executing when the window is closed and
Qt destroys the window's ``QObject`` children. Emitting a signal from such a
runnable raises ``RuntimeError: wrapped C/C++ object of type ... has been
deleted`` inside the pool thread, which printed an unhandled traceback during
application exit.
"""

from __future__ import annotations

import pytest
from PyQt6.QtCore import QRunnable

from dendro.core import backend, dnf5daemon, flatpak_inventory, worker_lifecycle
from dendro.core.worker_lifecycle import ShutdownSafeRunnable, is_deleted_qobject_error

DELETED_MESSAGE = "wrapped C/C++ object of type BackendSignals has been deleted"


class _Guarded(ShutdownSafeRunnable):
    def __init__(self, error: BaseException | None = None) -> None:
        super().__init__()
        self._error = error
        self.ran = False

    def run(self) -> None:
        self.ran = True
        if self._error is not None:
            raise self._error


def test_deleted_qobject_error_is_recognized() -> None:
    assert is_deleted_qobject_error(RuntimeError(DELETED_MESSAGE))


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("something else went wrong"),
        RuntimeError("wrapped C/C++ object of type X"),
        ValueError(DELETED_MESSAGE),
        OSError(DELETED_MESSAGE),
    ],
)
def test_other_errors_are_not_treated_as_teardown(error: BaseException) -> None:
    assert not is_deleted_qobject_error(error)


def test_teardown_emit_during_run_is_a_silent_terminal_no_op() -> None:
    runnable = _Guarded(RuntimeError(DELETED_MESSAGE))

    assert runnable.run() is None
    assert runnable.ran


def test_genuine_worker_errors_still_propagate() -> None:
    runnable = _Guarded(RuntimeError("a real bug"))

    with pytest.raises(RuntimeError, match="a real bug"):
        runnable.run()


def test_worker_run_methods_are_wrapped_and_preserve_metadata() -> None:
    """``ShutdownSafeRunnable`` wraps ``run()`` with ``functools.wraps``."""
    import inspect

    for worker in (
        backend.PackageQueryWorker,
        backend.PackageChangelogWorker,
        dnf5daemon.RepositoryListWorker,
        flatpak_inventory.FlatpakInventoryWorker,
    ):
        run_fn = worker.__dict__.get("run")
        assert inspect.isfunction(run_fn)
        assert run_fn.__name__ == "run"
        assert callable(getattr(run_fn, "__wrapped__", None))


@pytest.mark.parametrize(
    "worker",
    [
        backend.LocalRpmInspectionWorker,
        backend.FileOwnerLookupWorker,
        backend.PackageQueryWorker,
        backend.UserInstalledQueryWorker,
        backend.OrphanQueryWorker,
        backend.DependencyTreeWorker,
        backend.ReverseDependencyWorker,
        backend.PackageFilesWorker,
        backend.DnfHistoryWorker,
        backend.PackageChangelogWorker,
        backend.PackageScriptletsWorker,
        backend.PackageVerifyWorker,
        backend.SystemUpdatesCheckWorker,
        backend.RemotePackageSearchWorker,
        backend.OfflineStatusQueryWorker,
        backend.SystemRebootWorker,
        dnf5daemon.RepositoryListWorker,
        flatpak_inventory.FlatpakInventoryWorker,
    ],
)
def test_every_long_lived_worker_is_shutdown_safe(worker: type) -> None:
    assert issubclass(worker, ShutdownSafeRunnable)
    assert issubclass(worker, QRunnable)


def test_offline_status_worker_only_probes_logind_when_scheduled_on_traditional_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core.dnf5daemon_types import (
        OfflineTransactionPhase,
        OfflineTransactionStatus,
    )
    from dendro.core.host_environment import HostEnvironment
    from dendro.core.system_reboot import RebootCapability

    class _FakeOfflineClient:
        def __init__(self, status: OfflineTransactionStatus) -> None:
            self._status = status

        def get_offline_status(self) -> OfflineTransactionStatus:
            return self._status

    class _FakeRebootClient:
        def __init__(self) -> None:
            self.queries = 0

        def query_reboot_capability(self) -> RebootCapability:
            self.queries += 1
            return RebootCapability.YES

    scheduled = OfflineTransactionStatus(
        pending=True, status="ready", phase=OfflineTransactionPhase.READY
    )
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    reboot_client = _FakeRebootClient()
    loaded: list[tuple[OfflineTransactionStatus, RebootCapability]] = []
    worker = backend.OfflineStatusQueryWorker(
        client_factory=lambda: _FakeOfflineClient(scheduled),
        reboot_client_factory=lambda: reboot_client,
    )
    worker.signals.loaded.connect(lambda st, cap: loaded.append((st, cap)))
    worker.run()

    assert reboot_client.queries == 1
    assert loaded == [(scheduled, RebootCapability.YES)]

    pre_staged = OfflineTransactionStatus(
        pending=False,
        status="download-complete",
        phase=OfflineTransactionPhase.DOWNLOAD_COMPLETE,
    )
    reboot_client_pre = _FakeRebootClient()
    loaded_pre: list[tuple[OfflineTransactionStatus, RebootCapability]] = []
    worker_pre = backend.OfflineStatusQueryWorker(
        client_factory=lambda: _FakeOfflineClient(pre_staged),
        reboot_client_factory=lambda: reboot_client_pre,
    )
    worker_pre.signals.loaded.connect(lambda st, cap: loaded_pre.append((st, cap)))
    worker_pre.run()

    assert reboot_client_pre.queries == 0
    assert loaded_pre == [(pre_staged, RebootCapability.UNAVAILABLE)]

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: True)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.flatpak)
    reboot_client_fp = _FakeRebootClient()
    loaded_fp: list[tuple[OfflineTransactionStatus, RebootCapability]] = []
    worker_fp = backend.OfflineStatusQueryWorker(
        client_factory=lambda: _FakeOfflineClient(scheduled),
        reboot_client_factory=lambda: reboot_client_fp,
    )
    worker_fp.signals.loaded.connect(lambda st, cap: loaded_fp.append((st, cap)))
    worker_fp.run()

    assert reboot_client_fp.queries == 0
    assert loaded_fp == [(scheduled, RebootCapability.UNAVAILABLE)]


def test_system_reboot_worker_emits_succeeded_and_failed_signals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core.host_environment import HostEnvironment
    from dendro.core.system_reboot import SystemRebootError

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    class _OkClient:
        def __init__(self) -> None:
            self.calls: list[bool] = []

        def trigger_reboot(self, *, interactive: bool = True) -> None:
            self.calls.append(interactive)

    ok_client = _OkClient()
    ok_count = 0

    def _inc() -> None:
        nonlocal ok_count
        ok_count += 1

    worker_ok = backend.SystemRebootWorker(reboot_client_factory=lambda: ok_client)
    worker_ok.signals.succeeded.connect(_inc)
    worker_ok.run()
    assert ok_client.calls == [True]
    assert ok_count == 1

    class _FailingClient:
        def trigger_reboot(self, *, interactive: bool = True) -> None:
            raise SystemRebootError("System restart unavailable", "blocked")

    failures: list[tuple[str, str]] = []
    worker_fail = backend.SystemRebootWorker(
        reboot_client_factory=lambda: _FailingClient()
    )
    worker_fail.signals.failed.connect(lambda t, d: failures.append((t, d)))
    worker_fail.run()
    assert failures == [("System restart unavailable", "blocked")]


def test_shutdown_safe_base_is_itself_a_plain_runnable() -> None:
    assert issubclass(ShutdownSafeRunnable, QRunnable)
    assert worker_lifecycle.DELETED_QOBJECT_MARKERS


def test_subclass_without_run_is_left_alone() -> None:
    class _NoRun(ShutdownSafeRunnable):
        pass

    assert "run" not in _NoRun.__dict__


def test_weak_bound_slot_avoids_cycles_and_drops_dead_or_closing_receivers(
    qapp,
) -> None:
    import weakref
    from types import SimpleNamespace

    from PyQt6.QtCore import QObject, pyqtSignal

    from dendro.core.worker_lifecycle import WeakBoundSlot

    class _Sender(QObject):
        fired = pyqtSignal(str)

    class _Receiver(QObject):
        def __init__(self) -> None:
            super().__init__()
            self.calls: list[tuple[int, str]] = []
            self._is_closing = False

        def handle(self, fixed: object, payload: str) -> None:
            self.calls.append((id(fixed), payload))

    sender = _Sender()
    receiver = _Receiver()
    dialog = QObject()
    dialog_id = id(dialog)
    recv_ref = weakref.ref(receiver)
    dlg_ref = weakref.ref(dialog)

    slot = WeakBoundSlot(receiver, receiver.handle, dialog)
    sender.fired.connect(slot)

    sender.fired.emit("one")
    assert receiver.calls == [(dialog_id, "one")]

    # Closing flag suppresses late deliveries.
    receiver._is_closing = True
    sender.fired.emit("ignored-while-closing")
    assert len(receiver.calls) == 1
    receiver._is_closing = False

    # Fixed QObject arguments are held weakly and suppress invocation if deleted.
    del dialog
    assert dlg_ref() is None
    sender.fired.emit("after-dialog-gone")
    assert len(receiver.calls) == 1

    # Receiver is held weakly and collects without gc.collect().
    del receiver
    assert recv_ref() is None
    sender.fired.emit("after-receiver-gone")

    # Non-weakrefable test doubles work cleanly with pass_owner=True.
    stub_calls: list[str] = []
    stub = SimpleNamespace(flag="ok")
    stub_slot = WeakBoundSlot(
        stub,
        lambda owner, val: stub_calls.append(f"{owner.flag}:{val}"),
        pass_owner=True,
    )
    stub_slot("two")
    assert stub_calls == ["ok:two"]


def test_worker_scope_cancels_disconnects_and_drains_unparented_pool_on_drop(
    qapp,
) -> None:
    import threading
    import weakref

    from PyQt6.QtCore import QObject, QThreadPool, pyqtSignal

    from dendro.core.worker_lifecycle import (
        WorkerScope,
        connect_scoped_signal,
        start_scoped_worker,
    )

    class _Signals(QObject):
        done = pyqtSignal(str)

    class _CancellableWorker(ShutdownSafeRunnable):
        def __init__(self, started: threading.Event, gate: threading.Event) -> None:
            super().__init__()
            self.signals = _Signals()
            self._is_cancelled = threading.Event()
            self._started = started
            self._gate = gate
            self.cancelled_observed = False
            self.setAutoDelete(False)

        def cancel(self) -> None:
            self._is_cancelled.set()
            self._gate.set()

        def run(self) -> None:
            self._started.set()
            self._gate.wait(2.0)
            if self._is_cancelled.is_set():
                self.cancelled_observed = True
                return
            self.signals.done.emit("finished")

    class _Owner(QObject):
        def __init__(self) -> None:
            super().__init__()
            self.thread_pool = QThreadPool()
            self._worker_scope = WorkerScope(self, thread_pool=self.thread_pool)
            self.received: list[str] = []

        def on_done(self, value: str) -> None:
            self.received.append(value)

    started = threading.Event()
    gate = threading.Event()
    worker = _CancellableWorker(started, gate)
    owner = _Owner()
    owner_ref = weakref.ref(owner)
    connect_scoped_signal(owner, worker.signals.done, owner.on_done, worker=worker)
    start_scoped_worker(owner, owner.thread_pool, worker)
    assert started.wait(2.0)

    # Dropping the owner triggers WorkerScope's finalizer before Qt destruction,
    # cancelling active work and draining the unparented pool without deadlocking.
    received_ref = owner.received
    del owner
    qapp.processEvents()
    assert owner_ref() is None
    assert worker.cancelled_observed is True
    assert received_ref == []


def test_worker_scope_survives_cyclic_gc_and_standalone_controllers_drain(
    qapp,
) -> None:
    import gc
    import threading
    import weakref

    from PyQt6.QtCore import QObject, pyqtSignal

    from dendro.core.host_environment import HostEnvironment
    from dendro.core.repository_addition import RepositoryAdditionRunner
    from dendro.core.transaction_controller import (
        DnfTransactionController,
        TransactionRequest,
    )
    from dendro.core.worker_lifecycle import WorkerScope

    class _CyclicOwner(QObject):
        ping = pyqtSignal()

        def __init__(self) -> None:
            super().__init__()
            self._worker_scope = WorkerScope(self)

    cyclic = _CyclicOwner()
    cycle_holder = [cyclic]
    cycle_holder.append(cycle_holder)
    cyclic.ping.connect(lambda _c=cycle_holder: None)
    cyclic_ref = weakref.ref(cyclic)
    del cyclic, cycle_holder
    gc.collect()
    assert cyclic_ref() is None

    # Standalone DnfTransactionController & RepositoryAdditionRunner drain
    # cleanly without explicit shutdown or parented-pool deadlocks.
    started = threading.Event()
    release = threading.Event()

    class _SlowClient:
        def ensure_available(self) -> None:
            pass

        def resolve(self, _req, _prot):
            started.set()
            release.wait(1.0)
            raise RuntimeError("boom")

    ctrl = DnfTransactionController(_SlowClient(), lambda: set())
    ctrl_ref = weakref.ref(ctrl)
    ctrl.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert started.wait(2.0)
    assert ctrl.shutdown(timeout_ms=2000) is True
    release.set()
    del ctrl
    assert ctrl_ref() is None

    repo_runner = RepositoryAdditionRunner(
        environment_detector=HostEnvironment.traditional
    )
    repo_ref = weakref.ref(repo_runner)
    assert repo_runner.shutdown(timeout_ms=2000) is True
    del repo_runner
    assert repo_ref() is None


def test_ui_windows_and_dialogs_collect_without_gc_and_leave_zero_top_levels(
    qapp, monkeypatch, tmp_path
) -> None:
    """Core standalone widgets/dialogs and MainWindow must have no ref cycles."""
    import weakref

    from dendro.core.fedora_releases import CurrentFedoraRelease
    from dendro.core.host_environment import HostEnvironment
    from dendro.ui.delegates import DendroTreeView
    from dendro.ui.flatpak_dialog import FlatpakInventoryDialog
    from dendro.ui.flatpak_permissions_widget import FlatpakPermissionsWidget
    from dendro.ui.flatpak_remotes_widget import FlatpakRemotesWidget
    from dendro.ui.header import HeaderBar, SearchFilterHelpDialog
    from dendro.ui.history_dialog import DnfHistoryDialog
    from dendro.ui.host_dialogs import HostModeBanner
    from dendro.ui.inspector_panel import PackageInspectorPanel
    from dendro.ui.main_window import MainWindow
    from dendro.ui.manifest_export_dialog import SystemManifestDialog
    from dendro.ui.repo_dialog import RepoManagerDialog
    from dendro.ui.system_upgrade_dialog import SystemReleaseUpgradeDialog

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(MainWindow, "_load_packages", lambda self: None)

    previous_stylesheet = qapp.styleSheet()
    previous_palette = qapp.palette()
    baseline_top_levels = {id(w) for w in qapp.topLevelWidgets()}

    factories = (
        lambda: HostModeBanner(),
        lambda: HeaderBar(),
        lambda: DendroTreeView(),
        lambda: SearchFilterHelpDialog(),
        lambda: DnfHistoryDialog(),
        lambda: RepoManagerDialog(),
        lambda: SystemReleaseUpgradeDialog(CurrentFedoraRelease(version_id="44")),
        lambda: FlatpakRemotesWidget(),
        lambda: FlatpakPermissionsWidget(),
        lambda: FlatpakInventoryDialog(),
        lambda: PackageInspectorPanel(),
        lambda: SystemManifestDialog(host_environment=HostEnvironment.traditional()),
        lambda: MainWindow(host_environment=HostEnvironment.traditional()),
    )

    try:
        for make_widget in factories:
            widget = make_widget()
            ref = weakref.ref(widget)
            widget.show()
            qapp.processEvents()
            widget.close()
            qapp.processEvents()
            del widget
            qapp.processEvents()
            assert ref() is None, (
                f"{make_widget} left a reference cycle without gc.collect()"
            )
            assert {id(w) for w in qapp.topLevelWidgets()} <= baseline_top_levels
    finally:
        qapp.setStyleSheet(previous_stylesheet)
        qapp.setPalette(previous_palette)
        qapp.processEvents()


def test_worker_dialogs_shutdown_on_accept_reject_and_respect_shared_pool(
    qapp, monkeypatch, tmp_path
) -> None:
    """QDialog.accept()/reject() skip closeEvent(); WorkerScope must still drain."""
    from PyQt6.QtCore import QThreadPool

    from dendro.core.host_environment import HostEnvironment
    from dendro.core.operation_gate import HostOperationGate
    from dendro.ui.appimage_dialog import AppImageManagerDialog
    from dendro.ui.flatpak_dialog import FlatpakInventoryDialog
    from dendro.ui.flatpak_maintenance_dialogs import (
        FlatpakHistoryDialog,
        FlatpakMasksDialog,
        FlatpakRepairDialog,
    )
    from dendro.ui.manifest_export_dialog import SystemManifestDialog

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    class _TrackingPool(QThreadPool):
        def __init__(self) -> None:
            super().__init__()
            self.wait_calls = 0

        def waitForDone(self, msecs: int = -1) -> bool:  # type: ignore[override]
            self.wait_calls += 1
            return super().waitForDone(msecs)

    shared_pool = _TrackingPool()
    gate = HostOperationGate()

    for factory in (
        lambda: FlatpakMasksDialog(operation_gate=gate, thread_pool=shared_pool),
        lambda: FlatpakHistoryDialog(thread_pool=shared_pool),
        lambda: FlatpakRepairDialog(thread_pool=shared_pool),
        lambda: SystemManifestDialog(
            host_environment=HostEnvironment.traditional(),
            thread_pool=shared_pool,
        ),
    ):
        dlg = factory()
        assert dlg._owns_thread_pool is False
        dlg.accept()
        assert dlg._worker_scope._state.closed is True
        dlg.deleteLater()
        qapp.processEvents()

    assert shared_pool.wait_calls == 0

    for factory in (
        lambda: FlatpakInventoryDialog(),
        lambda: AppImageManagerDialog(),
    ):
        dlg = factory()
        dlg.reject()
        assert dlg._worker_scope._state.closed is True
        dlg.deleteLater()
        qapp.processEvents()
