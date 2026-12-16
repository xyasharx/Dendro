# dendro/core/dnf5daemon_transport.py
"""``dnf5daemon-server`` transport built on :mod:`dendro.core.dbus_transport`."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final, Protocol

from jeepney.io.threading import DBusConnection

from dendro.core.dbus_transport import (
    DEFAULT_MAX_UNWRAP_DEPTH,
    DbusTransportError,
    SystemDbusTransport,
    marshal_arguments,
    marshal_variant_value,
)
from dendro.core.dnf5daemon_types import (
    SERVICE_NAME,
    Dnf5DaemonCallError,
    Dnf5DaemonError,
    Dnf5DaemonUnavailable,
    Dnf5DaemonUnsupportedError,
    Dnf5DaemonValidationError,
)

_MAX_UNWRAP_DEPTH: Final[int] = DEFAULT_MAX_UNWRAP_DEPTH


class DbusTransport(Protocol):
    """Minimal D-Bus surface used by :class:`Dnf5DaemonClient` and unit tests."""

    def call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: Sequence[str],
        arguments: Sequence[Any],
        timeout_ms: int | None = None,
    ) -> tuple[Any, ...]: ...

    def subscribe(
        self,
        path: str,
        interface: str,
        signal: str,
        callback: Callable[[tuple[Any, ...]], None],
    ) -> object: ...

    def unsubscribe(self, token: object) -> None: ...


def _map_transport_error(exc: DbusTransportError) -> Dnf5DaemonError:
    if exc.kind == "unavailable":
        title = (
            "DNF5 daemon is unavailable"
            if "service is unavailable" in exc.title.lower()
            or "system d-bus is unavailable" in exc.title.lower()
            else exc.title
        )
        return Dnf5DaemonUnavailable(title, exc.detail, dbus_name=exc.dbus_name)
    if exc.kind == "unsupported":
        return Dnf5DaemonUnsupportedError(
            "DNF5 daemon interface unsupported", exc.detail, dbus_name=exc.dbus_name
        )
    if exc.kind == "validation":
        return Dnf5DaemonValidationError(exc.title, exc.detail, dbus_name=exc.dbus_name)
    return Dnf5DaemonCallError(
        "DNF5 daemon request failed"
        if "could not be decoded" not in exc.title.lower()
        else "DNF5 daemon returned an unreadable reply",
        exc.detail,
        dbus_name=exc.dbus_name,
    )


class JeepneyDbusTransport:
    """Thread-safe ``org.rpm.dnf.v0`` system-bus transport backed by ``jeepney``."""

    def __init__(
        self,
        bus: SystemDbusTransport | None = None,
        *,
        address: str | None = None,
        connection: DBusConnection | None = None,
    ) -> None:
        if bus is not None:
            self._bus = bus
            self._owns_bus = False
        else:
            try:
                self._bus = SystemDbusTransport(
                    enable_fds=True,
                    address=address,
                    connection=connection,
                    max_unwrap_depth=_MAX_UNWRAP_DEPTH,
                )
            except DbusTransportError as exc:
                raise _map_transport_error(exc) from exc
            self._owns_bus = True

    @property
    def unique_name(self) -> str:
        """Return this bus connection's unique name (e.g. ``:1.42``)."""
        return self._bus.unique_name

    def close(self) -> None:
        """Close the underlying system-bus connection when owned by this transport."""
        if self._owns_bus:
            self._bus.close()

    def call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: Sequence[str],
        arguments: Sequence[Any],
        timeout_ms: int | None = None,
    ) -> tuple[Any, ...]:
        """Invoke a synchronous method on ``org.rpm.dnf.v0``."""
        try:
            return self._bus.call(
                SERVICE_NAME,
                path,
                interface,
                method,
                signatures,
                arguments,
                timeout_ms=timeout_ms,
            )
        except DbusTransportError as exc:
            raise _map_transport_error(exc) from exc

    def subscribe(
        self,
        path: str,
        interface: str,
        signal: str,
        callback: Callable[[tuple[Any, ...]], None],
    ) -> object:
        """Subscribe to a daemon signal delivered on the Qt GUI thread when active."""
        try:
            return self._bus.subscribe(
                SERVICE_NAME, path, interface, signal, callback, background=False
            )
        except DbusTransportError as exc:
            raise _map_transport_error(exc) from exc

    def subscribe_background(
        self,
        path: str,
        interface: str,
        signal: str,
        callback: Callable[[tuple[Any, ...]], None],
    ) -> object:
        """Subscribe to a daemon signal delivered directly on the D-Bus dispatcher thread."""
        try:
            return self._bus.subscribe(
                SERVICE_NAME, path, interface, signal, callback, background=True
            )
        except DbusTransportError as exc:
            raise _map_transport_error(exc) from exc

    def unsubscribe(self, token: object) -> None:
        """Remove a previously registered signal subscription."""
        self._bus.unsubscribe(token)


def _marshal_variant_value(value: Any) -> tuple[str, Any]:
    """Encode an option value into a ``jeepney`` ``(signature, value)`` pair."""
    return marshal_variant_value(value)


def _marshal_argument(signature: str, value: Any) -> Any:
    """Validate and encode a single typed D-Bus argument."""
    _sig, body = marshal_arguments((signature,), (value,))
    return body[0]


def _unwrap_dbus_value(value: Any, *, depth: int = 0) -> Any:
    """Normalize nested decoded D-Bus structures while enforcing bounded nesting."""
    if depth > _MAX_UNWRAP_DEPTH:
        raise ValueError("D-Bus reply exceeded maximum nesting depth.")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, Mapping):
        return {
            _unwrap_dbus_value(key, depth=depth + 1): _unwrap_dbus_value(
                item, depth=depth + 1
            )
            for key, item in value.items()
        }
    if isinstance(value, tuple):
        return tuple(_unwrap_dbus_value(item, depth=depth + 1) for item in value)
    if isinstance(value, list):
        return [_unwrap_dbus_value(item, depth=depth + 1) for item in value]
    return value


__all__ = (
    "DbusTransport",
    "JeepneyDbusTransport",
    "_marshal_argument",
    "_marshal_variant_value",
    "_unwrap_dbus_value",
)
