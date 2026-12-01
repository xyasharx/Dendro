"""The key prompt must be asked on the GUI thread, or the dialog cannot exist.

``repo_key_import_request`` arrives over the ``jeepney`` socket receiver thread
and is relayed onto Qt's main application thread via ``_QtMainThreadRelay``
before opening any modal confirmation dialog.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QCoreApplication, QObject, pyqtSignal

from dendro.core import dnf5daemon
from dendro.core.dbus_transport import (
    SystemDbusTransport,
    _create_qt_main_thread_relay,
)
from dendro.core.dnf5daemon import (
    REPOSITORY_INTERFACE,
    JeepneyDbusTransport,
)
from tests._dbus_wire_harness import FakeDBusDaemon


class _Recorder(QObject):
    """Stand-in for the signal that the daemon emits."""

    fired = pyqtSignal(object)

    def __init__(self) -> None:
        super().__init__()
        self.threads: list[threading.Thread] = []
        self.fired.connect(self._on_fired)

    def _on_fired(self, payload: object) -> None:
        self.threads.append(threading.current_thread())


def test_sink_delivers_to_the_thread_that_owns_it(qtbot) -> None:
    """A slot on a GUI-thread object runs on the GUI thread, not the emitter."""
    recorder = _Recorder()
    worker_threads: list[str] = []

    def emit_from_worker() -> None:
        worker_threads.append(threading.current_thread().name)
        recorder.fired.emit("payload")

    worker = threading.Thread(target=emit_from_worker, name="dbus-worker")
    worker.start()
    qtbot.waitUntil(lambda: len(recorder.threads) == 1, timeout=5000)
    worker.join(timeout=5)

    assert worker_threads == ["dbus-worker"]
    assert recorder.threads[0] is threading.main_thread()


def test_main_thread_relay_runs_gui_callbacks_on_application_thread(qtbot) -> None:
    relay = _create_qt_main_thread_relay()
    assert relay is not None
    try:
        seen: list[tuple[threading.Thread, object]] = []
        done = threading.Event()

        def callback(args: tuple[object, ...]) -> None:
            seen.append((threading.current_thread(), args))
            done.set()

        def emit_from_worker() -> None:
            assert relay.dispatch(callback, ("payload", 123))

        worker = threading.Thread(target=emit_from_worker, name="dbus-dispatcher")
        worker.start()
        worker.join(timeout=5)
        qtbot.waitUntil(done.is_set, timeout=5000)

        assert seen == [(threading.main_thread(), ("payload", 123))]
    finally:
        relay.deleteLater()


def test_relay_created_on_worker_thread_moves_to_application_thread(qtbot) -> None:
    """Workers that build a transport off-thread still get GUI-thread signal delivery."""
    app = QCoreApplication.instance()
    assert app is not None
    holder: list[object] = []

    def build_relay() -> None:
        holder.append(_create_qt_main_thread_relay())

    worker = threading.Thread(target=build_relay, name="query-worker")
    worker.start()
    worker.join(timeout=5)
    assert len(holder) == 1
    relay = holder[0]
    assert relay is not None
    try:
        assert relay.thread() == app.thread()  # type: ignore[attr-defined]

        seen: list[threading.Thread] = []
        done = threading.Event()

        def emit_from_dbus_thread() -> None:
            assert relay.dispatch(  # type: ignore[attr-defined]
                lambda _args: (seen.append(threading.current_thread()), done.set()),
                ("/s/1", "KEY1"),
            )

        dbus_thread = threading.Thread(target=emit_from_dbus_thread, name="dbus-thread")
        dbus_thread.start()
        dbus_thread.join(timeout=5)
        qtbot.waitUntil(done.is_set, timeout=5000)

        assert seen == [threading.main_thread()]
    finally:
        relay.deleteLater()  # type: ignore[attr-defined]


def test_wire_repo_key_import_signal_dispatches_to_gui_thread_on_worker_transport(
    qtbot, tmp_path: Path
) -> None:
    """End-to-end wire signal emitted from socket reaches GUI thread even when transport is created off-thread."""
    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        seen_threads: list[threading.Thread] = []
        seen_args: list[tuple[object, ...]] = []
        done = threading.Event()

        def create_transport_in_worker() -> SystemDbusTransport:
            return SystemDbusTransport(address=daemon.address)

        transport_holder: list[SystemDbusTransport] = []
        worker = threading.Thread(
            target=lambda: transport_holder.append(create_transport_in_worker()),
            name="worker-creator",
        )
        worker.start()
        worker.join(timeout=5)
        bus = transport_holder[0]
        transport = JeepneyDbusTransport(bus=bus)
        try:
            token = transport.subscribe(
                f"{dnf5daemon.ROOT_PATH}/session/1",
                REPOSITORY_INTERFACE,
                "repo_key_import_request",
                lambda args: (
                    seen_threads.append(threading.current_thread()),
                    seen_args.append(args),
                    done.set(),
                ),
            )
            daemon.send_signal(
                sender=daemon.service_owners[dnf5daemon.SERVICE_NAME],
                path=f"{dnf5daemon.ROOT_PATH}/session/1",
                interface=REPOSITORY_INTERFACE,
                signal="repo_key_import_request",
                signature="ssasssx",
                body=(
                    f"{dnf5daemon.ROOT_PATH}/session/1",
                    "KEY42",
                    ["Fedora"],
                    "FINGERPRINT42",
                    "https://example.invalid/key.asc",
                    42,
                ),
            )
            qtbot.waitUntil(done.is_set, timeout=5000)
            assert seen_threads == [threading.main_thread()]
            assert seen_args[0][1] == "KEY42"
            transport.unsubscribe(token)
        finally:
            transport.close()
            bus.close()
