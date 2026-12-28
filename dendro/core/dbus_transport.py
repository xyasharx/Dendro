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
import math
import os
import queue
import socket
import threading
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final, Literal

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
from jeepney.fds import FileDescriptor, NoFDError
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

_SYSTEM_BUS_SOCKET_CANDIDATES: Final[tuple[str, ...]] = (
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
)
_DEFAULT_AUTH_TIMEOUT_S: Final[float] = 5.0
_MAX_CALL_TIMEOUT_S: Final[float] = 2_147_483.0
_MAX_SIGNATURE_LENGTH: Final[int] = 255
_MAX_MARSHAL_DEPTH: Final[int] = 64
_MAX_UNIX_FD: Final[int] = 0x7FFFFFFF
DEFAULT_MAX_UNWRAP_DEPTH: Final[int] = 24
LOGGER = logging.getLogger(__name__)

_INT_LIMITS: Final[Mapping[str, tuple[int, int, str]]] = MappingProxyType(
    {
        "y": (0, 0xFF, "unsigned 8-bit"),
        "n": (-(2**15), 2**15 - 1, "signed 16-bit"),
        "q": (0, 0xFFFF, "unsigned 16-bit"),
        "i": (-(2**31), 2**31 - 1, "signed 32-bit"),
        "u": (0, 0xFFFFFFFF, "unsigned 32-bit"),
        "x": (-(2**63), 2**63 - 1, "signed 64-bit"),
        "t": (0, 2**64 - 1, "unsigned 64-bit"),
    }
)
_STRUCT_CODE_TO_SIG: Final[Mapping[str, str]] = MappingProxyType(
    {
        "B": "y",
        "h": "n",
        "H": "q",
        "i": "i",
        "I": "u",
        "q": "x",
        "Q": "t",
    }
)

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


def _validate_wire_type(wire_type: Any, *, allow_dict_entry: bool) -> Any:
    if isinstance(wire_type, DictEntry):
        if not allow_dict_entry:
            raise ValueError(
                "D-Bus dict entry signature is only valid as an array element."
            )
        for field_type in wire_type.fields:
            _validate_wire_type(field_type, allow_dict_entry=False)
        return wire_type
    if isinstance(wire_type, Struct):
        if not wire_type.fields:
            raise ValueError("Empty D-Bus struct '()' is not allowed.")
        for field_type in wire_type.fields:
            _validate_wire_type(field_type, allow_dict_entry=False)
        return wire_type
    if isinstance(wire_type, Array):
        _validate_wire_type(wire_type.elt_type, allow_dict_entry=True)
        return wire_type
    return wire_type


def _parse_single_complete_type(signature: str) -> Any:
    """Parse one complete D-Bus type signature without trailing tokens."""
    if not isinstance(signature, str):
        raise TypeError(f"D-Bus signature must be str, got {type(signature).__name__}.")
    if not signature:
        raise ValueError("D-Bus type signature must not be empty.")
    try:
        encoded_len = len(signature.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid D-Bus signature {signature!r}: {exc}") from exc
    if "\x00" in signature or encoded_len > _MAX_SIGNATURE_LENGTH:
        raise ValueError(f"Invalid D-Bus signature {signature!r}.")
    tokens = list(signature)
    try:
        wire_type = parse_signature(tokens)
    except (IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid D-Bus signature {signature!r}: {exc}") from exc
    if tokens:
        raise ValueError(
            f"D-Bus signature {signature!r} contains trailing characters {''.join(tokens)!r}."
        )
    return _validate_wire_type(wire_type, allow_dict_entry=False)


def _parse_signature_sequence(signature: str) -> tuple[Any, ...]:
    """Parse a concatenated D-Bus message signature into complete field types."""
    if not isinstance(signature, str):
        raise TypeError(f"D-Bus signature must be str, got {type(signature).__name__}.")
    if not signature:
        return ()
    try:
        encoded_len = len(signature.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid D-Bus signature {signature!r}: {exc}") from exc
    if "\x00" in signature or encoded_len > _MAX_SIGNATURE_LENGTH:
        raise ValueError(f"Invalid D-Bus signature {signature!r}.")
    tokens = list(signature)
    fields: list[Any] = []
    while tokens:
        try:
            wire_type = parse_signature(tokens)
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid D-Bus signature {signature!r}: {exc}") from exc
        fields.append(_validate_wire_type(wire_type, allow_dict_entry=False))
    return tuple(fields)


def _check_dbus_string(value: str, *, kind: str = "string") -> str:
    if "\x00" in value:
        raise ValueError(f"D-Bus {kind} cannot contain NUL bytes.")
    return value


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


def marshal_variant_value(value: Any, *, _depth: int = 0) -> tuple[str, Any]:
    """Encode a Python value into a typed ``jeepney`` ``(signature, value)`` variant."""
    if _depth > _MAX_MARSHAL_DEPTH:
        raise ValueError("D-Bus argument exceeded maximum nesting depth.")
    if isinstance(value, DbusInt64):
        return ("x", value.value)
    if isinstance(value, bool):
        return ("b", value)
    if isinstance(value, int):
        if value < -(2**31) or value >= 2**31:
            raise ValueError(
                "Integer option value is out of signed 32-bit range; use DbusInt64 for int64 options."
            )
        return ("i", int(value))
    if isinstance(value, float):
        return ("d", float(value))
    if isinstance(value, str):
        return ("s", _check_dbus_string(str(value), kind="variant string"))
    if isinstance(value, (bytes, bytearray)):
        return ("ay", bytes(value))
    if isinstance(value, Mapping):
        encoded: dict[str, tuple[str, Any]] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("D-Bus variant map keys must be strings.")
            clean_key = _check_dbus_string(str(key), kind="variant map key")
            encoded[clean_key] = marshal_variant_value(item, _depth=_depth + 1)
        return ("a{sv}", encoded)
    if isinstance(value, Sequence):
        items = list(value)
        if all(isinstance(item, str) for item in items):
            return (
                "as",
                [
                    _check_dbus_string(str(item), kind="variant string")
                    for item in items
                ],
            )
        return (
            "av",
            [marshal_variant_value(item, _depth=_depth + 1) for item in items],
        )
    raise TypeError(
        f"Unsupported D-Bus variant option value type: {type(value).__name__}"
    )


def _marshal_typed_value(wire_type: Any, value: Any, *, depth: int = 0) -> Any:
    if depth > _MAX_MARSHAL_DEPTH:
        raise ValueError("D-Bus argument exceeded maximum nesting depth.")
    if isinstance(wire_type, Variant):
        return marshal_variant_value(value, _depth=depth + 1)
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
        if fd > _MAX_UNIX_FD:
            raise ValueError(f"D-Bus file descriptor {fd} exceeds signed 32-bit range.")
        return int(fd)
    if isinstance(wire_type, FixedType):
        code = wire_type.struct_code
        if code == "d":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError("D-Bus double argument must be numeric.")
            try:
                return float(value)
            except OverflowError as exc:
                raise ValueError("D-Bus double argument overflows IEEE 754.") from exc
        return _validate_int_range(_STRUCT_CODE_TO_SIG[code], value)
    if isinstance(wire_type, StringType):
        if not isinstance(value, str):
            raise TypeError(
                f"D-Bus string/path/signature argument must be str, got {type(value).__name__}."
            )
        _check_dbus_string(value, kind="string/path/signature argument")
        wire_type.check_data(value)
        if wire_type.length_type.size == 1:
            _parse_signature_sequence(value)
        return str(value)
    if isinstance(wire_type, Array):
        elt = wire_type.elt_type
        if isinstance(elt, DictEntry):
            if not isinstance(value, Mapping):
                raise TypeError("D-Bus map argument must be a mapping.")
            key_type, val_type = elt.fields
            return {
                _marshal_typed_value(
                    key_type, k, depth=depth + 1
                ): _marshal_typed_value(val_type, v, depth=depth + 1)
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
        return [_marshal_typed_value(elt, item, depth=depth + 1) for item in value]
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
            _marshal_typed_value(field_type, item, depth=depth + 1)
            for field_type, item in zip(wire_type.fields, value, strict=True)
        )
    raise TypeError(f"Unsupported D-Bus wire type: {wire_type!r}")


def marshal_arguments(
    signatures: Sequence[str], arguments: Sequence[Any]
) -> tuple[str | None, tuple[Any, ...]]:
    """Validate and convert typed Python arguments into ``jeepney`` body values."""
    if isinstance(signatures, (str, bytes, bytearray)) or not isinstance(
        signatures, Sequence
    ):
        raise TypeError("D-Bus signatures must be a sequence of type strings.")
    if isinstance(arguments, (str, bytes, bytearray)) or not isinstance(
        arguments, Sequence
    ):
        raise TypeError("D-Bus arguments must be a sequence.")
    if len(signatures) != len(arguments):
        raise ValueError(
            f"Expected {len(signatures)} D-Bus argument(s), got {len(arguments)}."
        )
    if not signatures:
        return None, ()

    field_types = tuple(_parse_single_complete_type(sig) for sig in signatures)
    combined_sig = "".join(signatures)
    if len(combined_sig.encode("utf-8")) > _MAX_SIGNATURE_LENGTH:
        raise ValueError(
            f"Combined D-Bus signature exceeds {_MAX_SIGNATURE_LENGTH} bytes."
        )
    body = tuple(
        _marshal_typed_value(field_type, argument, depth=0)
        for field_type, argument in zip(field_types, arguments, strict=True)
    )
    return combined_sig, body


def _close_unconverted_fds(value: Any, *, depth: int = 0) -> None:
    if depth > _MAX_MARSHAL_DEPTH:
        return
    if isinstance(value, FileDescriptor):
        with contextlib.suppress(NoFDError, OSError):
            value.close()
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _close_unconverted_fds(key, depth=depth + 1)
            _close_unconverted_fds(item, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _close_unconverted_fds(item, depth=depth + 1)


def _close_raw_fds(raw_fds: Sequence[int]) -> None:
    for fd in raw_fds:
        with contextlib.suppress(OSError):
            os.close(fd)


def _unwrap_typed_value(
    wire_type: Any,
    value: Any,
    *,
    depth: int,
    max_depth: int,
    cap_exceeded_to_none: bool,
    extracted_fds: list[int] | None = None,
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
        inner_type = _parse_single_complete_type(inner_sig)
        return _unwrap_typed_value(
            inner_type,
            inner_value,
            depth=depth + 1,
            max_depth=max_depth,
            cap_exceeded_to_none=cap_exceeded_to_none,
            extracted_fds=extracted_fds,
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
                    extracted_fds=extracted_fds,
                ): _unwrap_typed_value(
                    val_type,
                    v,
                    depth=depth + 1,
                    max_depth=max_depth,
                    cap_exceeded_to_none=cap_exceeded_to_none,
                    extracted_fds=extracted_fds,
                )
                for k, v in value.items()
            }
        if isinstance(elt, FixedType) and elt.struct_code == "B":
            if not isinstance(value, (bytes, bytearray, memoryview)):
                raise TypeError("Expected bytes-like object for D-Bus byte array.")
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
                extracted_fds=extracted_fds,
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
                extracted_fds=extracted_fds,
            )
            for field_type, item in zip(wire_type.fields, value, strict=True)
        )

    if isinstance(value, FileDescriptor):
        raw_fd = value.to_raw_fd()
        if extracted_fds is not None:
            extracted_fds.append(raw_fd)
        return raw_fd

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
    wire_type = _parse_single_complete_type(signature)
    extracted_fds: list[int] = []
    try:
        return _unwrap_typed_value(
            wire_type,
            value,
            depth=0,
            max_depth=max_depth,
            cap_exceeded_to_none=cap_exceeded_to_none,
            extracted_fds=extracted_fds,
        )
    except BaseException:
        _close_raw_fds(extracted_fds)
        raise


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
        if body:
            raise ValueError(
                f"Reply has no signature but carried {len(body)} argument(s)."
            )
        return ()
    field_types = _parse_signature_sequence(signature)
    if len(field_types) != len(body):
        raise ValueError(
            f"Reply signature {signature!r} does not match {len(body)} argument(s)."
        )
    extracted_fds: list[int] = []
    try:
        return tuple(
            _unwrap_typed_value(
                field_type,
                item,
                depth=0,
                max_depth=max_depth,
                cap_exceeded_to_none=cap_exceeded_to_none,
                extracted_fds=extracted_fds,
            )
            for field_type, item in zip(field_types, body, strict=True)
        )
    except BaseException:
        _close_raw_fds(extracted_fds)
        raise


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
    if timeout_ms is None:
        return None
    if isinstance(timeout_ms, bool):
        raise TypeError("D-Bus timeout_ms must be an integer or None, not bool.")
    if timeout_ms < 0:
        return None
    try:
        seconds = float(timeout_ms) / 1000.0
    except OverflowError:
        return _MAX_CALL_TIMEOUT_S
    if not math.isfinite(seconds):
        return _MAX_CALL_TIMEOUT_S
    return min(_MAX_CALL_TIMEOUT_S, max(0.1, seconds))


class _ManagedDBusConnection(DBusConnection):
    """``DBusConnection`` that also closes ``jeepney``'s internal stop pipe.

    Upstream defect, still present in jeepney 0.9.0 (the newest release):
    ``jeepney/io/threading.py`` creates ``(_stop_r, _stop_w)`` in
    ``DBusConnection.__init__`` (lines 41-42) but ``DBusConnection.close()``
    (lines 101-104) only interrupts, then closes the selector and socket, so
    every connection leaks two pipe file descriptors - two per one-shot call and
    two per long-lived transport. Dendro opens a transport for the daemon, one
    for rpm-ostree and one for logind, plus a connection per bounded one-shot
    probe, so the leak is unbounded in a long-running session.

    Keep this override until the upstream ``close()`` closes the pipe; the
    regression tests in ``tests/test_dbus_dnf5_hardening.py`` fail if it is
    removed while jeepney still leaks.
    """

    def __init__(self, sock: socket.socket, enable_fds: bool = False) -> None:
        self._close_lock = threading.Lock()
        self._closed_once = False
        try:
            super().__init__(sock, enable_fds=enable_fds)
        except BaseException:
            selector = getattr(self, "selector", None)
            if selector is not None:
                with contextlib.suppress(Exception):
                    selector.close()
            for attr in ("_stop_r", "_stop_w"):
                fd = getattr(self, attr, -1)
                if isinstance(fd, int) and fd >= 0:
                    setattr(self, attr, -1)
                    with contextlib.suppress(OSError):
                        os.close(fd)
            raise

    def interrupt(self) -> None:
        with self._close_lock:
            stop_w = getattr(self, "_stop_w", -1)
            if self._closed_once or not isinstance(stop_w, int) or stop_w < 0:
                return
            os.write(stop_w, b"a")

    def reset_interrupt(self) -> None:
        with self._close_lock:
            if self._closed_once:
                return
            super().reset_interrupt()

    def close(self) -> None:
        with self._close_lock:
            if self._closed_once:
                return
            self._closed_once = True
            stop_r = getattr(self, "_stop_r", -1)
            stop_w = getattr(self, "_stop_w", -1)
            self._stop_r = -1
            self._stop_w = -1
        try:
            if isinstance(stop_w, int) and stop_w >= 0:
                with contextlib.suppress(OSError):
                    os.write(stop_w, b"a")
            try:
                self.selector.close()
            finally:
                self.sock.close()
        finally:
            for fd in (stop_r, stop_w):
                if isinstance(fd, int) and fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)


def _connect_system_bus(
    *,
    address: str | None,
    enable_fds: bool,
    auth_timeout_s: float,
    unavailable_detail: str,
) -> _ManagedDBusConnection:
    bus_addr = resolve_system_bus_address(address)
    try:
        sock = prep_socket(bus_addr, enable_fds=enable_fds, timeout=auth_timeout_s)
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
            str(exc) or unavailable_detail,
        ) from exc
    try:
        return _ManagedDBusConnection(sock, enable_fds=enable_fds)
    except Exception as exc:
        with contextlib.suppress(OSError):
            sock.close()
        raise DbusTransportError(
            "unavailable",
            "System D-Bus is unavailable",
            str(exc) or unavailable_detail,
        ) from exc
    except BaseException:
        with contextlib.suppress(OSError):
            sock.close()
        raise


def _ensure_hello(conn: DBusConnection, router: DBusRouter, timeout_s: float) -> None:
    if getattr(conn, "unique_name", None):
        return
    hello_reply = Proxy(message_bus, router, timeout=timeout_s).Hello()
    if not hello_reply or not isinstance(hello_reply[0], str) or not hello_reply[0]:
        raise DbusTransportError(
            "unavailable",
            "System D-Bus handshake failed",
            "System D-Bus Hello reply did not include a unique name.",
        )
    conn.unique_name = hello_reply[0]


def _build_method_call(
    service: str,
    path: str,
    interface: str,
    method: str,
    signatures: Sequence[str],
    arguments: Sequence[Any],
) -> Message:
    try:
        sig_str, body = marshal_arguments(signatures, arguments)
        return new_method_call(
            DBusAddress(path, bus_name=service, interface=interface),
            method,
            sig_str,
            body,
        )
    except (TypeError, ValueError) as exc:
        raise DbusTransportError(
            "validation", "Invalid D-Bus request", str(exc)
        ) from exc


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
    msg = _build_method_call(service, path, interface, method, signatures, arguments)
    timeout_s = _timeout_ms_to_seconds(timeout_ms)
    auth_timeout_s = min(_DEFAULT_AUTH_TIMEOUT_S, timeout_s or _DEFAULT_AUTH_TIMEOUT_S)
    owns_connection = connection is None
    conn: DBusConnection
    if connection is None:
        conn = _connect_system_bus(
            address=address,
            enable_fds=enable_fds,
            auth_timeout_s=auth_timeout_s,
            unavailable_detail="Could not connect to the system D-Bus.",
        )
    else:
        conn = connection

    try:
        with DBusRouter(conn) as router:
            _ensure_hello(conn, router, auth_timeout_s)
            reply = router.send_and_get_reply(msg, timeout=timeout_s)
    except DbusTransportError:
        raise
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
        _close_unconverted_fds(reply.body)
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
    except (TypeError, ValueError, KeyError, IndexError, NoFDError) as exc:
        _close_unconverted_fds(reply.body)
        raise DbusTransportError(
            "call",
            "D-Bus reply could not be decoded",
            f"{interface}.{method} reply could not be decoded: {exc}",
        ) from exc


_qt_lock = threading.Lock()
_sip_isdeleted: Callable[[Any], bool] | None = None
_sip_isdeleted_loaded = False
_qt_relay_cls: type[Any] | None = None


def _get_sip_isdeleted() -> Callable[[Any], bool] | None:
    """Return PyQt6.sip.isdeleted when available.

    PyQt6 is a hard project dependency, but the D-Bus transport can be imported
    in non-GUI environments. Missing PyQt6/sip is treated as unavailable; a
    broken installed import is surfaced loudly.
    """
    global _sip_isdeleted, _sip_isdeleted_loaded
    with _qt_lock:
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


def _get_qt_relay_class() -> type[Any]:
    global _qt_relay_cls
    with _qt_lock:
        if _qt_relay_cls is not None:
            return _qt_relay_cls
        from PyQt6.QtCore import QCoreApplication, QObject, Qt, pyqtSignal, pyqtSlot

        class _QtMainThreadRelay(QObject):
            _invoke_requested = pyqtSignal(object, object)

            def __init__(self, app: Any) -> None:
                super().__init__()
                app_thread = app.thread()
                if self.thread() is not app_thread:
                    self.moveToThread(app_thread)
                self._invoke_requested.connect(
                    self._invoke, Qt.ConnectionType.QueuedConnection
                )

            @pyqtSlot(object, object)
            def _invoke(
                self,
                callback: Callable[[tuple[Any, ...]], None],
                args: tuple[Any, ...],
            ) -> None:
                try:
                    callback(args)
                except Exception:
                    LOGGER.debug(
                        "D-Bus GUI-thread signal callback failed.", exc_info=True
                    )

            def dispatch(
                self,
                callback: Callable[[tuple[Any, ...]], None],
                args: tuple[Any, ...],
            ) -> bool:
                current_app: Any = QCoreApplication.instance()
                sip_isdeleted = _get_sip_isdeleted()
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

        _qt_relay_cls = _QtMainThreadRelay
        return _qt_relay_cls


def _create_qt_main_thread_relay() -> Any | None:
    """Create a Qt GUI-thread callback relay only when a QCoreApplication is active."""
    try:
        from PyQt6.QtCore import QCoreApplication
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        return None
    _get_sip_isdeleted()

    app: Any = QCoreApplication.instance()
    if app is None or app.closingDown():
        return None
    relay_cls = _get_qt_relay_class()
    return relay_cls(app)


@dataclass(frozen=True, slots=True)
class _SignalSubscription:
    subscription_id: int
    service: str
    path: str
    interface: str
    signal: str
    callback: Callable[[tuple[Any, ...]], None]
    background: bool


@dataclass(slots=True)
class _TransportResources:
    """Mutable resources owned by ``SystemDbusTransport`` for cycle-free cleanup."""

    lock: threading.RLock
    qt_relay_lock: threading.Lock
    conn: DBusConnection
    router: DBusRouter
    owns_connection: bool
    signal_queue: queue.SimpleQueue[Message | None]
    catch_all_filter: Any
    dispatcher_thread: threading.Thread | None = None
    closed: bool = False
    qt_relay: Any | None = None
    subscriptions: dict[int, _SignalSubscription] = field(default_factory=dict)
    by_key: dict[tuple[str, str, str], dict[int, _SignalSubscription]] = field(
        default_factory=dict
    )
    match_counts: dict[tuple[str, str, str, str], int] = field(default_factory=dict)
    owner_watches: set[str] = field(default_factory=set)
    service_owners: dict[str, str] = field(default_factory=dict)
    owner_versions: dict[str, int] = field(default_factory=dict)


def _shutdown_transport_resources(resources: _TransportResources) -> None:
    with resources.lock:
        if resources.closed:
            return
        resources.closed = True
        resources.subscriptions.clear()
        resources.by_key.clear()
        resources.match_counts.clear()
        resources.owner_watches.clear()
        resources.service_owners.clear()
        resources.owner_versions.clear()

    with resources.qt_relay_lock:
        relay = resources.qt_relay
        resources.qt_relay = None

    resources.signal_queue.put(None)
    thread = resources.dispatcher_thread
    if (
        thread is not None
        and thread.is_alive()
        and threading.current_thread() is not thread
    ):
        thread.join(timeout=2.0)

    # Drain any unread signal messages so embedded FileDescriptors close promptly.
    while True:
        try:
            queued = resources.signal_queue.get_nowait()
        except queue.Empty:
            break
        if queued is not None:
            _close_unconverted_fds(queued.body)

    # Stop the router thread before removing the catch-all filter. Upstream
    # ``jeepney/io/common.py`` dispatches by iterating ``MessageFilters.filters``
    # (``matches()``, lines 11-14) while ``FilterHandle.close()`` (lines 26-27)
    # deletes from that same dict, which raises "dictionary changed size during
    # iteration" if a filter is closed while the receiver is mid-dispatch.
    try:
        resources.router.close()
    except Exception:
        LOGGER.debug("Error closing D-Bus router.", exc_info=True)
    try:
        resources.catch_all_filter.close()
    except Exception:
        LOGGER.debug("Error closing D-Bus catch-all filter.", exc_info=True)
    if resources.owns_connection:
        try:
            resources.conn.close()
        except OSError:
            LOGGER.debug("Error closing D-Bus socket.", exc_info=True)
    if relay is not None:
        try:
            sip_isdeleted = _get_sip_isdeleted()
            if sip_isdeleted is not None and not sip_isdeleted(relay):
                from PyQt6.QtCore import QCoreApplication

                if QCoreApplication.instance() is not None:
                    relay.deleteLater()
        except Exception:
            LOGGER.debug("Error scheduling Qt signal relay cleanup.", exc_info=True)


def _dispatch_loop_worker(
    bus_ref: weakref.ref[SystemDbusTransport],
    signal_queue: queue.SimpleQueue[Message | None],
) -> None:
    while True:
        msg = signal_queue.get()
        if msg is None:
            return
        bus = bus_ref()
        if bus is None:
            _close_unconverted_fds(msg.body)
            return
        keep_running = bus._handle_signal_message(msg)
        del bus
        if not keep_running:
            return


def _sender_matches_service(
    sender: str, service: str, owners: Mapping[str, str]
) -> bool:
    if not sender:
        return False
    expected = owners.get(service)
    if expected is not None:
        return sender in {expected, service}
    return sender == service and (
        service.startswith(":") or service == "org.freedesktop.DBus"
    )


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
        lock = threading.RLock()
        qt_relay_lock = threading.Lock()
        self._lock = lock
        self._qt_relay_lock = qt_relay_lock
        self._match_lock = threading.Lock()
        self._owner_setup_lock = threading.Lock()
        self._max_unwrap_depth = max_unwrap_depth
        owns_connection = connection is None
        self._owns_connection = owns_connection

        conn: DBusConnection
        if connection is None:
            conn = _connect_system_bus(
                address=address,
                enable_fds=enable_fds,
                auth_timeout_s=auth_timeout_s,
                unavailable_detail="The system D-Bus is unavailable to this application.",
            )
        else:
            conn = connection
        self._conn = conn

        router: DBusRouter | None = None
        catch_all_filter: Any | None = None
        try:
            router = DBusRouter(conn)
            _ensure_hello(conn, router, auth_timeout_s)
            signal_queue: queue.SimpleQueue[Message | None] = queue.SimpleQueue()
            catch_all_filter = router.filter(
                MatchRule(type="signal"),
                queue=signal_queue,  # type: ignore[arg-type]
            )
        except BaseException as exc:
            if router is not None:
                with contextlib.suppress(Exception):
                    router.close()
            if catch_all_filter is not None:
                with contextlib.suppress(Exception):
                    catch_all_filter.close()
            if owns_connection:
                with contextlib.suppress(OSError):
                    conn.close()
            if isinstance(exc, DbusTransportError) or not isinstance(exc, Exception):
                raise
            raise DbusTransportError(
                "unavailable",
                "System D-Bus handshake failed",
                str(exc) or "Could not register on the system D-Bus.",
            ) from exc

        self._router = router
        self._resources = _TransportResources(
            lock=lock,
            qt_relay_lock=qt_relay_lock,
            conn=conn,
            router=router,
            owns_connection=owns_connection,
            signal_queue=signal_queue,
            catch_all_filter=catch_all_filter,
        )
        self._signal_queue = signal_queue
        self._catch_all_filter = catch_all_filter
        self._subscriptions = self._resources.subscriptions
        self._by_key = self._resources.by_key
        self._match_counts = self._resources.match_counts
        self._owner_watches = self._resources.owner_watches
        self._service_owners = self._resources.service_owners
        self._owner_versions = self._resources.owner_versions
        self._next_sub_id = 0

        dispatcher_thread = threading.Thread(
            target=_dispatch_loop_worker,
            args=(weakref.ref(self), signal_queue),
            name="dendro-dbus-signals",
            daemon=True,
        )
        self._resources.dispatcher_thread = dispatcher_thread
        self._dispatcher_thread = dispatcher_thread
        try:
            dispatcher_thread.start()
        except BaseException:
            _shutdown_transport_resources(self._resources)
            raise

        self._finalizer = weakref.finalize(
            self, _shutdown_transport_resources, self._resources
        )
        with _LIVE_BUSES_LOCK:
            _LIVE_BUSES.add(self)

    @property
    def _closed(self) -> bool:
        return self._resources.closed

    @property
    def _qt_relay(self) -> Any | None:
        return self._resources.qt_relay

    @_qt_relay.setter
    def _qt_relay(self, value: Any | None) -> None:
        self._resources.qt_relay = value

    @property
    def unique_name(self) -> str:
        """Return this connection's bus-assigned unique name (e.g. ``:1.42``)."""
        return str(getattr(self._conn, "unique_name", "") or "")

    def close(self) -> None:
        """Stop signal dispatch, close the router, and close the socket cleanly."""
        self._finalizer()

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
        if self._resources.closed:
            raise DbusTransportError(
                "unavailable",
                "System D-Bus is unavailable",
                "This D-Bus transport has already been closed.",
            )
        msg = _build_method_call(
            service, path, interface, method, signatures, arguments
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
            _close_unconverted_fds(reply.body)
            raise DbusTransportError(
                "call",
                "D-Bus request failed",
                f"{interface}.{method} returned an unexpected D-Bus message type.",
            )
        try:
            return unwrap_message_body(reply, max_depth=self._max_unwrap_depth)
        except (TypeError, ValueError, KeyError, IndexError, NoFDError) as exc:
            _close_unconverted_fds(reply.body)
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
        if service.startswith(":") or service == "org.freedesktop.DBus":
            return
        with self._owner_setup_lock:
            with self._lock:
                if self._resources.closed or service in self._owner_watches:
                    return
                start_version = self._owner_versions.get(service, 0)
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
                with self._lock:
                    self._owner_watches.discard(service)
                    self._service_owners.pop(service, None)
                LOGGER.debug(
                    "Failed to add NameOwnerChanged match for %s.",
                    service,
                    exc_info=True,
                )
                return

            try:
                reply = self._router.send_and_get_reply(
                    message_bus.GetNameOwner(service), timeout=_DEFAULT_AUTH_TIMEOUT_S
                )
                if (
                    reply.header.message_type == MessageType.method_return
                    and reply.body
                ):
                    owner = str(reply.body[0] or "")
                    if owner:
                        with self._lock:
                            if (
                                not self._resources.closed
                                and service in self._owner_watches
                                and self._owner_versions.get(service, 0)
                                == start_version
                            ):
                                self._service_owners[service] = owner
            except Exception:
                LOGGER.debug("GetNameOwner failed for %s.", service, exc_info=True)

    def _detach_subscription(
        self, token: int, *, send_remove_match: bool
    ) -> MatchRule | None:
        with self._lock:
            sub = self._subscriptions.pop(token, None)
            if sub is None:
                return None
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
                if send_remove_match and not self._resources.closed:
                    return MatchRule(
                        type="signal",
                        sender=sub.service,
                        path=sub.path,
                        interface=sub.interface,
                        member=sub.signal,
                    )
            else:
                self._match_counts[match_key] = remaining
        return None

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
        with self._match_lock:
            with self._lock:
                if self._resources.closed:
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
                    self._detach_subscription(sub_id, send_remove_match=False)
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
        if isinstance(token, bool) or not isinstance(token, int):
            return
        with self._match_lock:
            remove_rule = self._detach_subscription(token, send_remove_match=True)
            if remove_rule is not None:
                try:
                    self._remove_bus_match(remove_rule)
                except Exception:
                    LOGGER.debug("Failed to remove D-Bus signal match.", exc_info=True)

    def _get_or_create_qt_relay(self) -> Any | None:
        with self._qt_relay_lock:
            if self._resources.closed:
                return None
            relay = self._resources.qt_relay
            if relay is not None:
                sip_isdeleted = _get_sip_isdeleted()
                if sip_isdeleted is None or sip_isdeleted(relay):
                    relay = None
                    self._resources.qt_relay = None
            if relay is None:
                relay = _create_qt_main_thread_relay()
                self._resources.qt_relay = relay
            return relay

    def _dispatch_gui_callback(
        self, callback: Callable[[tuple[Any, ...]], None], arguments: tuple[Any, ...]
    ) -> None:
        if self._resources.closed:
            return
        relay = self._get_or_create_qt_relay()
        if relay is not None and relay.dispatch(callback, arguments):
            return
        if self._resources.closed:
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
                    self._owner_versions[name] = self._owner_versions.get(name, 0) + 1
                    if new_owner:
                        self._service_owners[name] = new_owner
                    else:
                        self._service_owners.pop(name, None)

    def _handle_signal_message(self, msg: Message) -> bool:
        fields = msg.header.fields
        path = str(fields.get(HeaderFields.path, "") or "")
        interface = str(fields.get(HeaderFields.interface, "") or "")
        member = str(fields.get(HeaderFields.member, "") or "")
        sender = str(fields.get(HeaderFields.sender, "") or "")

        if interface == "org.freedesktop.DBus" and member == "NameOwnerChanged":
            if sender == "org.freedesktop.DBus":
                self._handle_owner_changed(msg)
            _close_unconverted_fds(msg.body)
            return True

        with self._lock:
            if self._resources.closed:
                _close_unconverted_fds(msg.body)
                return False
            subs = tuple(self._by_key.get((path, interface, member), {}).values())
            owners = dict(self._service_owners)

        if not subs:
            _close_unconverted_fds(msg.body)
            return True

        matching_subs = [
            sub for sub in subs if _sender_matches_service(sender, sub.service, owners)
        ]
        if not matching_subs:
            _close_unconverted_fds(msg.body)
            return True

        try:
            arguments = unwrap_message_body(msg, max_depth=self._max_unwrap_depth)
        except (TypeError, ValueError, KeyError, IndexError, NoFDError):
            _close_unconverted_fds(msg.body)
            return True

        for sub in matching_subs:
            if sub.background:
                self._safe_invoke(sub.callback, arguments)
            else:
                self._dispatch_gui_callback(sub.callback, arguments)
        return True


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
