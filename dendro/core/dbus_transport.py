# dendro/core/dbus_transport.py
"""Unified pure-Python D-Bus transport built on ``jeepney``.

Replaces the dual ``PyQt6.QtDBus`` + ``PyGObject`` system-bus transports with
a single wire-protocol implementation that:

- Demarshals arbitrary nested containers (``aa{sv}``, ``a(vv)``, ``aa(uas)``,
  ``(sstsss)``, ``ay``, ``x``, ``h``) without PyQt6 ``QDBusArgument`` limits
  and without ``PyGObject`` / GLib introspection dependencies.
- Supports Unix file-descriptor passing (``SCM_RIGHTS``) for ``Rpm.list_fd``.
- Routes subscribed D-Bus signals thread-safely through a single catch-all
  ``SimpleQueue`` and optional Qt main-thread relay without mutating active
  router filters or spawning background ``QThread`` sinks.
"""

from __future__ import annotations

import atexit
import contextlib
import logging
import os
import queue
import threading
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from jeepney import (
    DBusAddress,
    DBusErrorResponse,
    HeaderFields,
    MatchRule,
    Message,
    MessageType,
    new_method_call,
)
from jeepney.auth import AuthenticationError, FDNegotiationError
from jeepney.bus import get_connectable_addresses
from jeepney.bus_messages import message_bus
from jeepney.fds import FileDescriptor
from jeepney.io.blocking import prep_socket
from jeepney.io.common import RouterClosed
from jeepney.io.threading import DBusConnection, DBusRouter, Proxy
from jeepney.low_level import (
    Array,
    Boolean,
    DictEntry,
    FixedType,
    SizeLimitError,
    StringType,
    Struct,
    Variant,
    parse_signature,
)
from jeepney.low_level import (
    FileDescriptor as WireFileDescriptor,
)

from dendro.core.dnf5daemon_types import DbusInt64

_SYSTEM_BUS_SOCKET_CANDIDATES: tuple[str, ...] = (
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
)
_DEFAULT_AUTH_TIMEOUT_S = 5.0
_MAX_CALL_TIMEOUT_S = 2_147_483.0
DEFAULT_MAX_UNWRAP_DEPTH = 24
LOGGER = logging.getLogger(__name__)

_INT_LIMITS: dict[str, tuple[int, int, str]] = {
    "y": (0, 0xFF, "unsigned 8-bit"),
    "n": (-(2**15), 2**15 - 1, "signed 16-bit"),
    "q": (0, 0xFFFF, "unsigned 16-bit"),
    "i": (-(2**31), 2**31 - 1, "signed 32-bit"),
    "u": (0, 0xFFFFFFFF, "unsigned 32-bit"),
    "x": (-(2**63), 2**63 - 1, "signed 64-bit"),
    "t": (0, 2**64 - 1, "unsigned 64-bit"),
}

_UNAVAILABLE_DBUS_ERRORS = frozenset(
    {
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.AccessDenied",
        "org.freedesktop.DBus.Error.Disconnected",
    }
)
_UNSUPPORTED_DBUS_ERRORS = frozenset(
    {
        "org.freedesktop.DBus.Error.UnknownInterface",
        "org.freedesktop.DBus.Error.UnknownMethod",
        "org.freedesktop.DBus.Error.UnknownObject",
    }
)

DbusErrorKind = Literal["unavailable", "unsupported", "validation", "call"]


class DbusTransportError(RuntimeError):
    """Typed failure raised by the unified D-Bus transport layer."""

    def __init__(
        self,
        kind: DbusErrorKind,
        title: str,
        detail: str,
        *,
        dbus_name: str = "",
    ) -> None:
        super().__init__(f"{title}: {detail}" if detail else title)
        self.kind = kind
        self.title = title
        self.detail = detail
        self.dbus_name = dbus_name


def resolve_system_bus_address(address: str | None = None) -> str:
    """Return the connectable Unix socket path/abstract address for the system bus."""
    raw_addr = (
        address.strip()
        if address is not None
        else os.environ.get("DBUS_SYSTEM_BUS_ADDRESS", "").strip()
    )
    if raw_addr:
        if "=" in raw_addr or ":" in raw_addr:
            try:
                return next(get_connectable_addresses(raw_addr))
            except Exception as exc:
                raise DbusTransportError(
                    "unavailable",
                    "System D-Bus is unavailable",
                    f"Unsupported DBUS_SYSTEM_BUS_ADDRESS: {exc}",
                ) from exc
        return raw_addr

    for candidate in _SYSTEM_BUS_SOCKET_CANDIDATES:
        if os.path.exists(candidate):
            return candidate
    return _SYSTEM_BUS_SOCKET_CANDIDATES[0]


def _validate_int_range(sig: str, value: Any) -> int:
    if isinstance(value, DbusInt64) and sig == "x":
        return value.value
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"Expected integer for D-Bus type '{sig}', got {type(value).__name__}."
        )
    low, high, label = _INT_LIMITS[sig]
    if value < low or value > high:
        raise ValueError(f"Value {value} is out of {label} D-Bus range.")
    return int(value)


def marshal_variant_value(value: Any) -> tuple[str, Any]:
    """Encode a Python value into a typed ``jeepney`` ``(signature, value)`` variant."""
    if isinstance(value, DbusInt64):
        return ("x", value.value)
    if isinstance(value, bool):
        return ("b", value)
    if isinstance(value, int):
        if value < -(2**31) or value >= 2**31:
            raise ValueError(
                "Integer option value is out of signed 32-bit range; use DbusInt64 for int64 options."
            )
        return ("i", value)
    if isinstance(value, float):
        return ("d", value)
    if isinstance(value, str):
        return ("s", value)
    if isinstance(value, (bytes, bytearray)):
        return ("ay", bytes(value))
    if isinstance(value, Mapping):
        encoded: dict[str, tuple[str, Any]] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("D-Bus variant map keys must be strings.")
            encoded[key] = marshal_variant_value(item)
        return ("a{sv}", encoded)
    if isinstance(value, Sequence):
        items = list(value)
        if all(isinstance(item, str) for item in items):
            return ("as", items)
        return ("av", [marshal_variant_value(item) for item in items])
    raise TypeError(
        f"Unsupported D-Bus variant option value type: {type(value).__name__}"
    )


def _marshal_typed_value(wire_type: Any, value: Any) -> Any:
    if isinstance(wire_type, Variant):
        return marshal_variant_value(value)
    if isinstance(wire_type, Boolean):
        if not isinstance(value, bool):
            raise TypeError("D-Bus boolean argument must be a bool.")
        return value
    if isinstance(wire_type, WireFileDescriptor):
        if hasattr(value, "fileno") and not isinstance(value, bool):
            fd = value.fileno()
        else:
            fd = value
        if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
            raise TypeError(
                "D-Bus file-descriptor argument must be a non-negative file descriptor."
            )
        return fd
    if isinstance(wire_type, FixedType):
        code = wire_type.struct_code
        if code == "d":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError("D-Bus double argument must be numeric.")
            return float(value)
        sig_by_struct = {
            "B": "y",
            "h": "n",
            "H": "q",
            "i": "i",
            "I": "u",
            "q": "x",
            "Q": "t",
        }
        return _validate_int_range(sig_by_struct[code], value)
    if isinstance(wire_type, StringType):
        if not isinstance(value, str):
            raise TypeError(
                f"D-Bus string/path/signature argument must be str, got {type(value).__name__}."
            )
        wire_type.check_data(value)
        return value
    if isinstance(wire_type, Array):
        elt = wire_type.elt_type
        if isinstance(elt, DictEntry):
            if not isinstance(value, Mapping):
                raise TypeError("D-Bus map argument must be a mapping.")
            key_type, val_type = elt.fields
            return {
                _marshal_typed_value(key_type, k): _marshal_typed_value(val_type, v)
                for k, v in value.items()
            }
        if isinstance(elt, FixedType) and elt.struct_code == "B":
            if isinstance(value, (bytes, bytearray)):
                return bytes(value)
            raise TypeError("D-Bus byte-array argument must be bytes or bytearray.")
        if isinstance(value, (str, bytes, bytearray)) or not isinstance(
            value, Sequence
        ):
            raise TypeError("D-Bus array argument must be a sequence.")
        return [_marshal_typed_value(elt, item) for item in value]
    if isinstance(wire_type, Struct):
        if isinstance(value, (str, bytes, bytearray)) or not isinstance(
            value, Sequence
        ):
            raise TypeError("D-Bus struct argument must be a sequence.")
        if len(value) != len(wire_type.fields):
            raise ValueError(
                f"D-Bus struct expected {len(wire_type.fields)} field(s), got {len(value)}."
            )
        return tuple(
            _marshal_typed_value(field_type, item)
            for field_type, item in zip(wire_type.fields, value, strict=True)
        )
    raise TypeError(f"Unsupported D-Bus wire type: {wire_type!r}")


def marshal_arguments(
    signatures: Sequence[str], arguments: Sequence[Any]
) -> tuple[str | None, tuple[Any, ...]]:
    """Validate and convert typed Python arguments into ``jeepney`` body values."""
    if len(signatures) != len(arguments):
        raise ValueError(
            f"Expected {len(signatures)} D-Bus argument(s), got {len(arguments)}."
        )
    if not signatures:
        return None, ()

    combined_sig = "".join(signatures)
    try:
        parsed = parse_signature(list(f"({combined_sig})"))
    except Exception as exc:
        raise ValueError(f"Invalid D-Bus signature {combined_sig!r}: {exc}") from exc

    if not isinstance(parsed, Struct) or len(parsed.fields) != len(arguments):
        raise ValueError(
            f"Signature {combined_sig!r} does not match {len(arguments)} argument(s)."
        )
    body = tuple(
        _marshal_typed_value(field_type, argument)
        for field_type, argument in zip(parsed.fields, arguments, strict=True)
    )
    return combined_sig, body


def _unwrap_typed_value(
    wire_type: Any,
    value: Any,
    *,
    depth: int,
    max_depth: int,
    cap_exceeded_to_none: bool,
) -> Any:
    if depth > max_depth:
        if cap_exceeded_to_none:
            return None
        raise ValueError("D-Bus reply exceeded maximum nesting depth.")

    if isinstance(wire_type, Variant):
        if (
            not isinstance(value, tuple)
            or len(value) != 2
            or not isinstance(value[0], str)
        ):
            raise TypeError(f"Invalid jeepney variant payload: {value!r}")
        inner_sig, inner_value = value
        inner_type = parse_signature(list(inner_sig))
        return _unwrap_typed_value(
            inner_type,
            inner_value,
            depth=depth + 1,
            max_depth=max_depth,
            cap_exceeded_to_none=cap_exceeded_to_none,
        )

    if isinstance(wire_type, Array):
        elt = wire_type.elt_type
        if isinstance(elt, DictEntry):
            if not isinstance(value, Mapping):
                raise TypeError("Expected mapping for D-Bus dict array.")
            key_type, val_type = elt.fields
            return {
                _unwrap_typed_value(
                    key_type,
                    k,
                    depth=depth + 1,
                    max_depth=max_depth,
                    cap_exceeded_to_none=cap_exceeded_to_none,
                ): _unwrap_typed_value(
                    val_type,
                    v,
                    depth=depth + 1,
                    max_depth=max_depth,
                    cap_exceeded_to_none=cap_exceeded_to_none,
                )
                for k, v in value.items()
            }
        if isinstance(elt, FixedType) and elt.struct_code == "B":
            return bytes(value)
        if not isinstance(value, Sequence) or isinstance(
            value, (str, bytes, bytearray)
        ):
            raise TypeError("Expected sequence for D-Bus array.")
        return [
            _unwrap_typed_value(
                elt,
                item,
                depth=depth + 1,
                max_depth=max_depth,
                cap_exceeded_to_none=cap_exceeded_to_none,
            )
            for item in value
        ]

    if isinstance(wire_type, Struct):
        if not isinstance(value, Sequence) or isinstance(
            value, (str, bytes, bytearray)
        ):
            raise TypeError("Expected sequence for D-Bus struct.")
        if len(value) != len(wire_type.fields):
            raise ValueError("D-Bus struct arity mismatch.")
        return tuple(
            _unwrap_typed_value(
                field_type,
                item,
                depth=depth + 1,
                max_depth=max_depth,
                cap_exceeded_to_none=cap_exceeded_to_none,
            )
            for field_type, item in zip(wire_type.fields, value, strict=True)
        )

    if isinstance(value, FileDescriptor):
        return value.to_raw_fd()

    return value


def unwrap_jeepney_value(
    signature: str,
    value: Any,
    *,
    max_depth: int = DEFAULT_MAX_UNWRAP_DEPTH,
    cap_exceeded_to_none: bool = False,
) -> Any:
    """Decode one typed ``jeepney`` value according to its exact D-Bus signature."""
    if not signature:
        return value
    wire_type = parse_signature(list(signature))
    return _unwrap_typed_value(
        wire_type,
        value,
        depth=0,
        max_depth=max_depth,
        cap_exceeded_to_none=cap_exceeded_to_none,
    )


def unwrap_message_body(
    message: Message,
    *,
    max_depth: int = DEFAULT_MAX_UNWRAP_DEPTH,
    cap_exceeded_to_none: bool = False,
) -> tuple[Any, ...]:
    """Decode every top-level argument of a ``jeepney.Message`` into Python values."""
    body = tuple(message.body or ())
    signature = message.header.fields.get(HeaderFields.signature, "")
    if not signature:
        return body
    parsed = parse_signature(list(f"({signature})"))
    if not isinstance(parsed, Struct) or len(parsed.fields) != len(body):
        raise ValueError(
            f"Reply signature {signature!r} does not match {len(body)} argument(s)."
        )
    return tuple(
        _unwrap_typed_value(
            field_type,
            item,
            depth=0,
            max_depth=max_depth,
            cap_exceeded_to_none=cap_exceeded_to_none,
        )
        for field_type, item in zip(parsed.fields, body, strict=True)
    )


def _format_dbus_error_response(
    exc: DBusErrorResponse, context: str
) -> DbusTransportError:
    dbus_name = str(exc.name or "")
    raw_detail = exc.data[0] if getattr(exc, "data", None) else ""
    detail = str(raw_detail) if raw_detail else f"{context} returned D-Bus error."
    if dbus_name in _UNAVAILABLE_DBUS_ERRORS:
        return DbusTransportError(
            "unavailable", "D-Bus service is unavailable", detail, dbus_name=dbus_name
        )
    if dbus_name in _UNSUPPORTED_DBUS_ERRORS:
        return DbusTransportError(
            "unsupported",
            "D-Bus interface or method unsupported",
            detail,
            dbus_name=dbus_name,
        )
    return DbusTransportError("call", "D-Bus call failed", detail, dbus_name=dbus_name)


def _timeout_ms_to_seconds(timeout_ms: int | None) -> float | None:
    if timeout_ms is None or timeout_ms < 0:
        return None
    return min(_MAX_CALL_TIMEOUT_S, max(0.1, float(timeout_ms) / 1000.0))


def call_system_bus_once(
    service: str,
    path: str,
    interface: str,
    method: str,
    signatures: Sequence[str] = (),
    arguments: Sequence[Any] = (),
    *,
    timeout_ms: int | None = 15_000,
    enable_fds: bool = False,
    max_unwrap_depth: int = DEFAULT_MAX_UNWRAP_DEPTH,
    cap_exceeded_to_none: bool = False,
    address: str | None = None,
    connection: DBusConnection | None = None,
) -> tuple[Any, ...]:
    """Perform a single bounded D-Bus method call and close the connection cleanly."""
    try:
        sig_str, body = marshal_arguments(signatures, arguments)
    except (TypeError, ValueError) as exc:
        raise DbusTransportError(
            "validation", "Invalid D-Bus request", str(exc)
        ) from exc

    timeout_s = _timeout_ms_to_seconds(timeout_ms)
    owns_connection = connection is None
    if connection is None:
        bus_addr = resolve_system_bus_address(address)
        try:
            sock = prep_socket(
                bus_addr,
                enable_fds=enable_fds,
                timeout=min(
                    _DEFAULT_AUTH_TIMEOUT_S, timeout_s or _DEFAULT_AUTH_TIMEOUT_S
                ),
            )
        except (
            OSError,
            TimeoutError,
            AuthenticationError,
            FDNegotiationError,
            RuntimeError,
        ) as exc:
            raise DbusTransportError(
                "unavailable",
                "System D-Bus is unavailable",
                str(exc) or "Could not connect to the system D-Bus.",
            ) from exc
        conn = DBusConnection(sock, enable_fds=enable_fds)
    else:
        conn = connection

    try:
        with DBusRouter(conn) as router:
            if not getattr(conn, "unique_name", None):
                hello_reply = Proxy(
                    message_bus,
                    router,
                    timeout=min(
                        _DEFAULT_AUTH_TIMEOUT_S, timeout_s or _DEFAULT_AUTH_TIMEOUT_S
                    ),
                ).Hello()
                conn.unique_name = hello_reply[0]
            msg = new_method_call(
                DBusAddress(path, bus_name=service, interface=interface),
                method,
                sig_str,
                body,
            )
            reply = router.send_and_get_reply(msg, timeout=timeout_s)
    except DBusErrorResponse as exc:
        raise _format_dbus_error_response(exc, f"{interface}.{method}") from exc
    except (
        OSError,
        TimeoutError,
        RouterClosed,
        AuthenticationError,
        FDNegotiationError,
        KeyError,
    ) as exc:
        raise DbusTransportError(
            "unavailable",
            "System D-Bus communication failed",
            f"{interface}.{method}: {str(exc) or type(exc).__name__}",
        ) from exc
    except SizeLimitError as exc:
        raise DbusTransportError(
            "call", "D-Bus message exceeded size limit", str(exc)
        ) from exc
    finally:
        if owns_connection:
            with contextlib.suppress(OSError):
                conn.close()

    if reply.header.message_type == MessageType.error:
        raise _format_dbus_error_response(
            DBusErrorResponse(reply), f"{interface}.{method}"
        )
    if reply.header.message_type != MessageType.method_return:
        raise DbusTransportError(
            "call",
            "D-Bus request failed",
            f"{interface}.{method} returned unexpected D-Bus message type {reply.header.message_type}.",
        )
    try:
        return unwrap_message_body(
            reply,
            max_depth=max_unwrap_depth,
            cap_exceeded_to_none=cap_exceeded_to_none,
        )
    except (TypeError, ValueError, KeyError, IndexError) as exc:
        raise DbusTransportError(
            "call",
            "D-Bus reply could not be decoded",
            f"{interface}.{method} reply could not be decoded: {exc}",
        ) from exc


_sip_isdeleted: Callable[[Any], bool] | None = None
_sip_isdeleted_loaded = False


def _get_sip_isdeleted() -> Callable[[Any], bool] | None:
    """Return PyQt6.sip.isdeleted when available.

    PyQt6 is a hard project dependency, but the D-Bus transport can be imported
    in non-GUI environments. Missing PyQt6/sip is treated as unavailable; a
    broken installed import is surfaced loudly.
    """
    global _sip_isdeleted, _sip_isdeleted_loaded
    if _sip_isdeleted_loaded:
        return _sip_isdeleted
    try:
        from PyQt6.sip import isdeleted
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        _sip_isdeleted = None
        _sip_isdeleted_loaded = True
        return None
    _sip_isdeleted = isdeleted
    _sip_isdeleted_loaded = True
    return _sip_isdeleted


def _create_qt_main_thread_relay() -> Any | None:
    """Create a Qt GUI-thread callback relay only when a QCoreApplication is active."""
    try:
        from PyQt6.QtCore import QCoreApplication, QObject, Qt, pyqtSignal, pyqtSlot
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        return None
    sip_isdeleted = _get_sip_isdeleted()

    app: Any = QCoreApplication.instance()
    if app is None or app.closingDown():
        return None

    class _QtMainThreadRelay(QObject):
        _invoke_requested = pyqtSignal(object, object)

        def __init__(self) -> None:
            super().__init__()
            app_thread = app.thread()
            if self.thread() is not app_thread:
                self.moveToThread(app_thread)
            self._invoke_requested.connect(
                self._invoke, Qt.ConnectionType.QueuedConnection
            )

        @pyqtSlot(object, object)
        def _invoke(
            self, callback: Callable[[tuple[Any, ...]], None], args: tuple[Any, ...]
        ) -> None:
            try:
                callback(args)
            except Exception:
                LOGGER.debug("D-Bus GUI-thread signal callback failed.", exc_info=True)

        def dispatch(
            self, callback: Callable[[tuple[Any, ...]], None], args: tuple[Any, ...]
        ) -> bool:
            current_app: Any = QCoreApplication.instance()
            if (
                current_app is None
                or current_app.closingDown()
                or (sip_isdeleted is not None and sip_isdeleted(self))
            ):
                return False
            try:
                self._invoke_requested.emit(callback, args)
            except RuntimeError:
                return False
            return True

    return _QtMainThreadRelay()


@dataclass(frozen=True, slots=True)
class _SignalSubscription:
    subscription_id: int
    service: str
    path: str
    interface: str
    signal: str
    callback: Callable[[tuple[Any, ...]], None]
    background: bool


_LIVE_BUSES: weakref.WeakSet[SystemDbusTransport] = weakref.WeakSet()
_LIVE_BUSES_LOCK = threading.Lock()


def _close_live_buses() -> None:
    with _LIVE_BUSES_LOCK:
        buses = list(_LIVE_BUSES)
    for bus in buses:
        try:
            bus.close()
        except Exception:
            LOGGER.debug(
                "Error closing live SystemDbusTransport at exit.", exc_info=True
            )


atexit.register(_close_live_buses)


class SystemDbusTransport:
    """Persistent thread-safe ``jeepney`` system-bus client with signal dispatch."""

    def __init__(
        self,
        *,
        enable_fds: bool = True,
        address: str | None = None,
        connection: DBusConnection | None = None,
        auth_timeout_s: float = _DEFAULT_AUTH_TIMEOUT_S,
        max_unwrap_depth: int = DEFAULT_MAX_UNWRAP_DEPTH,
    ) -> None:
        self._lock = threading.RLock()
        self._closed = False
        self._max_unwrap_depth = max_unwrap_depth
        self._owns_connection = connection is None
        self._qt_relay: Any | None = None
        self._qt_relay_lock = threading.Lock()

        if connection is None:
            bus_addr = resolve_system_bus_address(address)
            try:
                sock = prep_socket(
                    bus_addr, enable_fds=enable_fds, timeout=auth_timeout_s
                )
            except (
                OSError,
                TimeoutError,
                AuthenticationError,
                FDNegotiationError,
                RuntimeError,
            ) as exc:
                raise DbusTransportError(
                    "unavailable",
                    "System D-Bus is unavailable",
                    str(exc) or "The system D-Bus is unavailable to this application.",
                ) from exc
            self._conn = DBusConnection(sock, enable_fds=enable_fds)
        else:
            self._conn = connection

        self._router = DBusRouter(self._conn)
        try:
            if not getattr(self._conn, "unique_name", None):
                hello_reply = Proxy(
                    message_bus, self._router, timeout=auth_timeout_s
                ).Hello()
                self._conn.unique_name = hello_reply[0]
        except Exception as exc:
            self._router.close()
            if self._owns_connection:
                self._conn.close()
            raise DbusTransportError(
                "unavailable",
                "System D-Bus handshake failed",
                str(exc) or "Could not register on the system D-Bus.",
            ) from exc

        self._signal_queue: queue.SimpleQueue[Message | None] = queue.SimpleQueue()
        self._catch_all_filter = self._router.filter(
            MatchRule(type="signal"),
            queue=self._signal_queue,  # type: ignore[arg-type]
        )
        self._subscriptions: dict[int, _SignalSubscription] = {}
        self._by_key: dict[tuple[str, str, str], dict[int, _SignalSubscription]] = {}
        self._match_counts: dict[tuple[str, str, str, str], int] = {}
        self._owner_watches: set[str] = set()
        self._service_owners: dict[str, str] = {}
        self._next_sub_id = 0

        self._dispatcher_thread = threading.Thread(
            target=self._dispatch_loop,
            name="dendro-dbus-signals",
            daemon=True,
        )
        self._dispatcher_thread.start()
        self._finalizer = weakref.finalize(self, self._shutdown_sync)
        with _LIVE_BUSES_LOCK:
            _LIVE_BUSES.add(self)

    @property
    def unique_name(self) -> str:
        """Return this connection's bus-assigned unique name (e.g. ``:1.42``)."""
        return str(getattr(self._conn, "unique_name", "") or "")

    def close(self) -> None:
        """Stop signal dispatch, close the router, and close the socket cleanly."""
        self._finalizer()

    def _shutdown_sync(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._subscriptions.clear()
            self._by_key.clear()
            self._match_counts.clear()
            self._owner_watches.clear()
            self._service_owners.clear()

        self._signal_queue.put(None)
        if (
            self._dispatcher_thread.is_alive()
            and threading.current_thread() is not self._dispatcher_thread
        ):
            self._dispatcher_thread.join(timeout=2.0)

        try:
            self._catch_all_filter.close()
        except Exception:
            LOGGER.debug("Error closing D-Bus catch-all filter.", exc_info=True)
        try:
            self._router.close()
        except Exception:
            LOGGER.debug("Error closing D-Bus router.", exc_info=True)
        if self._owns_connection:
            try:
                self._conn.close()
            except OSError:
                LOGGER.debug("Error closing D-Bus socket.", exc_info=True)
        with self._qt_relay_lock:
            relay = self._qt_relay
            self._qt_relay = None
        if relay is not None:
            try:
                from PyQt6.sip import isdeleted as sip_isdeleted

                if not sip_isdeleted(relay):
                    relay.deleteLater()
            except Exception:
                LOGGER.debug("Error scheduling Qt signal relay cleanup.", exc_info=True)

    def call(
        self,
        service: str,
        path: str,
        interface: str,
        method: str,
        signatures: Sequence[str],
        arguments: Sequence[Any],
        *,
        timeout_ms: int | None = None,
    ) -> tuple[Any, ...]:
        """Invoke one typed D-Bus method and decode its reply arguments."""
        if self._closed:
            raise DbusTransportError(
                "unavailable",
                "System D-Bus is unavailable",
                "This D-Bus transport has already been closed.",
            )
        try:
            sig_str, body = marshal_arguments(signatures, arguments)
        except (TypeError, ValueError) as exc:
            raise DbusTransportError(
                "validation", "Invalid D-Bus request", str(exc)
            ) from exc

        msg = new_method_call(
            DBusAddress(path, bus_name=service, interface=interface),
            method,
            sig_str,
            body,
        )
        timeout_s = _timeout_ms_to_seconds(timeout_ms)
        try:
            reply = self._router.send_and_get_reply(msg, timeout=timeout_s)
        except DBusErrorResponse as exc:
            raise _format_dbus_error_response(exc, f"{interface}.{method}") from exc
        except (OSError, TimeoutError, RouterClosed, KeyError) as exc:
            raise DbusTransportError(
                "unavailable",
                "System D-Bus communication failed",
                f"{interface}.{method}: {str(exc) or type(exc).__name__}",
            ) from exc
        except SizeLimitError as exc:
            raise DbusTransportError(
                "call", "D-Bus message exceeded size limit", str(exc)
            ) from exc

        if reply.header.message_type == MessageType.error:
            raise _format_dbus_error_response(
                DBusErrorResponse(reply), f"{interface}.{method}"
            )
        if reply.header.message_type != MessageType.method_return:
            raise DbusTransportError(
                "call",
                "D-Bus request failed",
                f"{interface}.{method} returned an unexpected D-Bus message type.",
            )
        try:
            return unwrap_message_body(reply, max_depth=self._max_unwrap_depth)
        except (TypeError, ValueError, KeyError, IndexError) as exc:
            raise DbusTransportError(
                "call",
                "D-Bus reply could not be decoded",
                f"{interface}.{method} reply could not be decoded: {exc}",
            ) from exc

    def _add_bus_match(self, rule: MatchRule) -> None:
        reply = self._router.send_and_get_reply(
            message_bus.AddMatch(rule), timeout=_DEFAULT_AUTH_TIMEOUT_S
        )
        if reply.header.message_type == MessageType.error:
            raise _format_dbus_error_response(DBusErrorResponse(reply), "AddMatch")

    def _remove_bus_match(self, rule: MatchRule) -> None:
        reply = self._router.send_and_get_reply(
            message_bus.RemoveMatch(rule), timeout=_DEFAULT_AUTH_TIMEOUT_S
        )
        if reply.header.message_type == MessageType.error:
            raise _format_dbus_error_response(DBusErrorResponse(reply), "RemoveMatch")

    def _ensure_service_owner(self, service: str) -> None:
        with self._lock:
            if service in self._owner_watches:
                return
            self._owner_watches.add(service)

        owner_rule = MatchRule(
            type="signal",
            sender="org.freedesktop.DBus",
            interface="org.freedesktop.DBus",
            member="NameOwnerChanged",
        )
        owner_rule.add_arg_condition(0, service)
        try:
            self._add_bus_match(owner_rule)
        except Exception:
            LOGGER.debug(
                "Failed to add NameOwnerChanged match for %s.", service, exc_info=True
            )

        try:
            reply = self._router.send_and_get_reply(
                message_bus.GetNameOwner(service), timeout=_DEFAULT_AUTH_TIMEOUT_S
            )
            if reply.header.message_type == MessageType.method_return and reply.body:
                owner = str(reply.body[0] or "")
                if owner:
                    with self._lock:
                        self._service_owners[service] = owner
        except Exception:
            LOGGER.debug("GetNameOwner failed for %s.", service, exc_info=True)

    def subscribe(
        self,
        service: str,
        path: str,
        interface: str,
        signal: str,
        callback: Callable[[tuple[Any, ...]], None],
        *,
        background: bool = False,
    ) -> int:
        """Subscribe to a D-Bus signal and return its opaque subscription token."""
        if not callable(callback):
            raise TypeError("D-Bus signal callback must be callable.")
        with self._lock:
            if self._closed:
                raise DbusTransportError(
                    "unavailable",
                    "System D-Bus is unavailable",
                    "Cannot subscribe on a closed D-Bus transport.",
                )
            self._next_sub_id += 1
            sub_id = self._next_sub_id
            sub = _SignalSubscription(
                subscription_id=sub_id,
                service=service,
                path=path,
                interface=interface,
                signal=signal,
                callback=callback,
                background=background,
            )
            match_key = (service, path, interface, signal)
            need_add_match = self._match_counts.get(match_key, 0) == 0
            self._match_counts[match_key] = self._match_counts.get(match_key, 0) + 1
            self._subscriptions[sub_id] = sub
            self._by_key.setdefault((path, interface, signal), {})[sub_id] = sub

        if need_add_match:
            self._ensure_service_owner(service)
            rule = MatchRule(
                type="signal",
                sender=service,
                path=path,
                interface=interface,
                member=signal,
            )
            try:
                self._add_bus_match(rule)
            except Exception as exc:
                self.unsubscribe(sub_id)
                if isinstance(exc, DbusTransportError):
                    raise
                raise DbusTransportError(
                    "call",
                    "D-Bus signal subscription failed",
                    f"Could not subscribe to {interface}.{signal}: {exc}",
                ) from exc
        return sub_id

    def unsubscribe(self, token: object) -> None:
        """Remove a subscription returned by :meth:`subscribe`."""
        if not isinstance(token, int):
            return
        remove_rule: MatchRule | None = None
        with self._lock:
            sub = self._subscriptions.pop(token, None)
            if sub is None:
                return
            key = (sub.path, sub.interface, sub.signal)
            bucket = self._by_key.get(key)
            if bucket is not None:
                bucket.pop(token, None)
                if not bucket:
                    self._by_key.pop(key, None)
            match_key = (sub.service, sub.path, sub.interface, sub.signal)
            remaining = self._match_counts.get(match_key, 0) - 1
            if remaining <= 0:
                self._match_counts.pop(match_key, None)
                if not self._closed:
                    remove_rule = MatchRule(
                        type="signal",
                        sender=sub.service,
                        path=sub.path,
                        interface=sub.interface,
                        member=sub.signal,
                    )
            else:
                self._match_counts[match_key] = remaining

        if remove_rule is not None:
            try:
                self._remove_bus_match(remove_rule)
            except Exception:
                LOGGER.debug("Failed to remove D-Bus signal match.", exc_info=True)

    def _get_or_create_qt_relay(self) -> Any | None:
        with self._qt_relay_lock:
            if self._qt_relay is not None:
                sip_isdeleted = _get_sip_isdeleted()
                if sip_isdeleted is None or sip_isdeleted(self._qt_relay):
                    self._qt_relay = None
            if self._qt_relay is None:
                self._qt_relay = _create_qt_main_thread_relay()
            return self._qt_relay

    def _dispatch_gui_callback(
        self, callback: Callable[[tuple[Any, ...]], None], arguments: tuple[Any, ...]
    ) -> None:
        relay = self._get_or_create_qt_relay()
        if relay is not None and relay.dispatch(callback, arguments):
            return
        threading.Thread(
            target=self._safe_invoke,
            args=(callback, arguments),
            name="dendro-dbus-gui-fallback",
            daemon=True,
        ).start()

    @staticmethod
    def _safe_invoke(
        callback: Callable[[tuple[Any, ...]], None], arguments: tuple[Any, ...]
    ) -> None:
        try:
            callback(arguments)
        except Exception:
            LOGGER.debug("D-Bus signal callback failed.", exc_info=True)

    def _handle_owner_changed(self, msg: Message) -> None:
        body = tuple(msg.body or ())
        if len(body) >= 3 and all(isinstance(item, str) for item in body[:3]):
            name, _old_owner, new_owner = body[0], body[1], body[2]
            with self._lock:
                if name in self._owner_watches:
                    if new_owner:
                        self._service_owners[name] = new_owner
                    else:
                        self._service_owners.pop(name, None)

    def _dispatch_loop(self) -> None:
        while True:
            msg = self._signal_queue.get()
            if msg is None:
                return
            fields = msg.header.fields
            path = str(fields.get(HeaderFields.path, "") or "")
            interface = str(fields.get(HeaderFields.interface, "") or "")
            member = str(fields.get(HeaderFields.member, "") or "")
            sender = str(fields.get(HeaderFields.sender, "") or "")

            if interface == "org.freedesktop.DBus" and member == "NameOwnerChanged":
                self._handle_owner_changed(msg)
                continue

            with self._lock:
                if self._closed:
                    return
                subs = tuple(self._by_key.get((path, interface, member), {}).values())
                owners = dict(self._service_owners)

            if not subs:
                continue

            matching_subs = [
                sub
                for sub in subs
                if (expected := owners.get(sub.service)) is None
                or not sender
                or sender in {expected, sub.service}
            ]
            if not matching_subs:
                continue

            try:
                arguments = unwrap_message_body(msg, max_depth=self._max_unwrap_depth)
            except (TypeError, ValueError, KeyError, IndexError):
                continue

            for sub in matching_subs:
                if sub.background:
                    self._safe_invoke(sub.callback, arguments)
                else:
                    self._dispatch_gui_callback(sub.callback, arguments)


__all__ = (
    "DEFAULT_MAX_UNWRAP_DEPTH",
    "DbusErrorKind",
    "DbusTransportError",
    "SystemDbusTransport",
    "call_system_bus_once",
    "marshal_arguments",
    "marshal_variant_value",
    "resolve_system_bus_address",
    "unwrap_jeepney_value",
    "unwrap_message_body",
)
