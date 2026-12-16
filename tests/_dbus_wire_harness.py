# tests/_dbus_wire_harness.py
"""In-process Unix-socket fake D-Bus daemon speaking real ``jeepney`` wire frames.

Exercises real SASL ``AUTH EXTERNAL``, ``NEGOTIATE_UNIX_FD``, ``Hello``,
``AddMatch``/``RemoveMatch``, ``GetNameOwner``, ``SCM_RIGHTS`` file descriptor
passing, and daemon-to-client signals without requiring a system ``dbus-daemon``.
"""

from __future__ import annotations

import contextlib
import os
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jeepney import (
    DBusAddress,
    HeaderFields,
    Message,
    MessageType,
    new_error,
    new_method_return,
    new_signal,
)
from jeepney.io.blocking import DBusConnectionBase as _BlockingWireBase
from jeepney.io.blocking import timeout_to_deadline


class _ServerWireConnection(_BlockingWireBase):
    """Server-side framing helper over ``DBusConnectionBase`` (without Hello)."""

    def __init__(self, sock: socket.socket, enable_fds: bool = True) -> None:
        super().__init__(sock, enable_fds=enable_fds)
        self._send_lock = threading.Lock()

    def send_message(self, message: Message) -> None:
        with self._send_lock:
            data, fds = self._serialise(message, None)
            if fds:
                self._send_with_fds(data, fds)
            else:
                self.sock.sendall(data)

    def receive(self, *, timeout: float | None = None) -> Message:
        return self._receive(timeout_to_deadline(timeout))


@dataclass
class RecordedBusCall:
    destination: str
    path: str
    interface: str
    member: str
    signature: str
    body: tuple[Any, ...]


HandlerFn = Callable[
    [Message, "FakeDBusDaemon"], tuple[str | None, tuple[Any, ...]] | None
]


class FakeDBusDaemon:
    """Minimal multi-connection Unix-socket D-Bus daemon for wire-protocol tests."""

    _MAX_SASL_LINE_BYTES = 4096
    _SASL_TIMEOUT_S = 2.0

    def __init__(
        self,
        socket_path: Path,
        *,
        service_owners: dict[str, str] | None = None,
    ) -> None:
        self.socket_path = socket_path
        self.address = f"unix:path={socket_path}"
        self.service_owners: dict[str, str] = dict(
            service_owners
            or {
                "org.rpm.dnf.v0": ":1.42",
                "org.projectatomic.rpmostree1": ":1.43",
                "org.freedesktop.login1": ":1.44",
            }
        )
        self.calls: list[RecordedBusCall] = []
        self.match_rules: list[str] = []
        self.removed_rules: list[str] = []
        self.handlers: dict[tuple[str, str, str], HandlerFn] = {}
        self.error_handlers: dict[tuple[str, str, str], tuple[str, str]] = {}
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._client_counter = 100
        self._connections: list[_ServerWireConnection] = []
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._server.bind(str(socket_path))
            self._server.listen(16)
            self._server.settimeout(0.05)
        except BaseException:
            self._server.close()
            raise
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="dendro-fake-dbus-accept",
            daemon=True,
        )
        self._worker_threads: list[threading.Thread] = []

    def __enter__(self) -> FakeDBusDaemon:
        self._accept_thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def register(
        self, interface: str, member: str, handler: HandlerFn, *, path: str = "*"
    ) -> None:
        with self._lock:
            self.handlers[(path, interface, member)] = handler

    def register_error(
        self,
        interface: str,
        member: str,
        error_name: str,
        detail: str,
        *,
        path: str = "*",
    ) -> None:
        with self._lock:
            self.error_handlers[(path, interface, member)] = (error_name, detail)

    def send_signal(
        self,
        *,
        sender: str,
        path: str,
        interface: str,
        signal: str,
        signature: str | None = None,
        body: tuple[Any, ...] = (),
    ) -> None:
        msg = new_signal(
            DBusAddress(path, interface=interface),
            signal,
            signature,
            body,
        )
        msg.header.fields[HeaderFields.sender] = sender
        with self._lock:
            targets = list(self._connections)
        for conn in targets:
            with contextlib.suppress(OSError):
                conn.send_message(msg)

    def _spawn_worker(
        self,
        target: Callable[..., Any],
        *,
        args: tuple[Any, ...] = (),
        name: str,
    ) -> threading.Thread | None:
        thread = threading.Thread(target=target, args=args, name=name, daemon=True)
        with self._lock:
            if self._stop.is_set():
                return None
            self._worker_threads = [t for t in self._worker_threads if t.is_alive()]
            self._worker_threads.append(thread)
            thread.start()
        return thread

    def close(self) -> None:
        with self._lock:
            self._stop.set()
            conns = list(self._connections)
        with contextlib.suppress(OSError):
            self._server.close()
        for conn in conns:
            with contextlib.suppress(OSError):
                conn.close()
        deadline = time.monotonic() + 2.0
        if self._accept_thread.is_alive():
            self._accept_thread.join(timeout=max(0.0, deadline - time.monotonic()))
        joined: set[int] = set()
        while True:
            with self._lock:
                pending = [
                    t
                    for t in self._worker_threads
                    if id(t) not in joined and t.is_alive()
                ]
            if not pending:
                break
            for thread in pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                thread.join(timeout=remaining)
                joined.add(id(thread))
            if time.monotonic() >= deadline:
                break
        with self._lock:
            self._worker_threads = [t for t in self._worker_threads if t.is_alive()]
        with contextlib.suppress(OSError):
            self.socket_path.unlink(missing_ok=True)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if (
                self._spawn_worker(
                    self._serve_client,
                    args=(client_sock,),
                    name="dendro-fake-dbus-client",
                )
                is None
            ):
                with contextlib.suppress(OSError):
                    client_sock.close()
                return

    def _perform_sasl(self, sock: socket.socket) -> bool:
        """Read SASL negotiation lines up to ``BEGIN\\r\\n`` without over-reading.

        ``jeepney`` immediately writes ``Hello()`` after ``BEGIN\\r\\n``; reading
        one byte at a time stops on the exact ``\\n`` boundary so the first
        D-Bus frame stays intact in the socket buffer for ``DBusConnection``.
        """
        deadline = time.monotonic() + self._SASL_TIMEOUT_S
        buf = bytearray()
        while not self._stop.is_set():
            while not buf.endswith(b"\r\n"):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    return False
                sock.settimeout(min(0.05, remaining))
                try:
                    byte = sock.recv(1)
                except TimeoutError:
                    continue
                if not byte:
                    return False
                if not buf and byte == b"\x00":
                    continue
                buf.extend(byte)
                if len(buf) > self._MAX_SASL_LINE_BYTES:
                    with contextlib.suppress(OSError):
                        sock.sendall(b"ERROR SASL line too long\r\n")
                    return False
            line = bytes(buf[:-2]).decode("ascii", errors="replace")
            buf.clear()
            if line.startswith("AUTH EXTERNAL "):
                guid = os.urandom(16).hex().encode("ascii")
                sock.sendall(b"OK " + guid + b"\r\n")
            elif line == "NEGOTIATE_UNIX_FD":
                sock.sendall(b"AGREE_UNIX_FD\r\n")
            elif line == "BEGIN":
                sock.settimeout(None)
                return True
            else:
                sock.sendall(b"ERROR Unsupported SASL command\r\n")
        return False

    def _serve_client(self, sock: socket.socket) -> None:
        try:
            if not self._perform_sasl(sock):
                sock.close()
                return
        except OSError:
            sock.close()
            return

        with self._lock:
            if self._stop.is_set():
                with contextlib.suppress(OSError):
                    sock.close()
                return
            self._client_counter += 1
            client_name = f":1.{self._client_counter}"
            conn = _ServerWireConnection(sock, enable_fds=True)
            self._connections.append(conn)

        try:
            while not self._stop.is_set():
                try:
                    msg = conn.receive(timeout=0.05)
                except TimeoutError:
                    continue
                except (OSError, ConnectionResetError):
                    return
                if msg.header.message_type != MessageType.method_call:
                    continue
                if (
                    str(msg.header.fields.get(HeaderFields.interface, "") or "")
                    == "org.freedesktop.DBus"
                ):
                    reply = self._dispatch_call(msg, client_name)
                    if reply is not None:
                        conn.send_message(reply)
                else:

                    def _run_and_reply(incoming: Message = msg) -> None:
                        try:
                            reply_msg = self._dispatch_call(incoming, client_name)
                            if reply_msg is not None:
                                conn.send_message(reply_msg)
                        except Exception as exc:
                            err_msg = new_error(
                                incoming,
                                "org.freedesktop.DBus.Error.Failed",
                                "s",
                                (
                                    f"FakeDBusDaemon handler error: {type(exc).__name__}: {exc}",
                                ),
                            )
                            with contextlib.suppress(OSError):
                                conn.send_message(err_msg)

                    self._spawn_worker(
                        _run_and_reply,
                        name="dendro-fake-dbus-dispatch",
                    )
        except OSError:
            pass
        finally:
            with self._lock:
                if conn in self._connections:
                    self._connections.remove(conn)
            with contextlib.suppress(OSError):
                conn.close()

    def _dispatch_call(self, msg: Message, client_name: str) -> Message | None:
        fields = msg.header.fields
        dest = str(fields.get(HeaderFields.destination, "") or "")
        path = str(fields.get(HeaderFields.path, "") or "")
        interface = str(fields.get(HeaderFields.interface, "") or "")
        member = str(fields.get(HeaderFields.member, "") or "")
        sig = str(fields.get(HeaderFields.signature, "") or "")
        body = tuple(msg.body or ())

        with self._lock:
            self.calls.append(RecordedBusCall(dest, path, interface, member, sig, body))
            error_spec = self.error_handlers.get(
                (path, interface, member)
            ) or self.error_handlers.get(("*", interface, member))
            handler = self.handlers.get((path, interface, member)) or self.handlers.get(
                ("*", interface, member)
            )
            owner = self.service_owners.get(dest, dest or "org.freedesktop.DBus")

        if interface == "org.freedesktop.DBus":
            if member == "Hello":
                reply = new_method_return(msg, "s", (client_name,))
                reply.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                return reply
            if member == "AddMatch":
                with self._lock:
                    if body:
                        self.match_rules.append(str(body[0]))
                reply = new_method_return(msg)
                reply.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                return reply
            if member == "RemoveMatch":
                with self._lock:
                    if body:
                        self.removed_rules.append(str(body[0]))
                reply = new_method_return(msg)
                reply.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                return reply
            if member == "GetNameOwner" and body:
                target = str(body[0])
                with self._lock:
                    target_owner = self.service_owners.get(target)
                if target_owner is None:
                    err = new_error(
                        msg,
                        "org.freedesktop.DBus.Error.NameHasOwner",
                        "s",
                        (f"Could not get owner of name '{target}': no such name",),
                    )
                    err.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                    return err
                reply = new_method_return(msg, "s", (target_owner,))
                reply.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                return reply

        if error_spec is not None:
            err = new_error(msg, error_spec[0], "s", (error_spec[1],))
            err.header.fields[HeaderFields.sender] = owner
            return err

        if handler is not None:
            result = handler(msg, self)
            if result is None:
                reply = new_method_return(msg)
            else:
                ret_sig, ret_body = result
                reply = new_method_return(msg, ret_sig, ret_body)
            reply.header.fields[HeaderFields.sender] = owner
            return reply

        err = new_error(
            msg,
            "org.freedesktop.DBus.Error.UnknownMethod",
            "s",
            (f"Unknown method {interface}.{member}",),
        )
        err.header.fields[HeaderFields.sender] = owner
        return err
