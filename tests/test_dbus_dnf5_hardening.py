# tests/test_dbus_dnf5_hardening.py
"""Regression tests for Component 8 D-Bus / DNF5 daemon hardening (QtGui-free)."""

from __future__ import annotations

import errno
import gc
import json
import os
import threading
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from jeepney import (
    DBusAddress,
    HeaderFields,
    Message,
    new_error,
    new_method_return,
    new_signal,
)
from jeepney.fds import FileDescriptor, NoFDError

import dendro.core.dbus_transport as dbus_transport
import dendro.core.dnf5daemon_parsers as parsers
import dendro.core.dnf5daemon_transport as dnf5_transport
import dendro.core.dnf5daemon_types as types_mod
from tests._dbus_wire_harness import FakeDBusDaemon


def _is_fd_open(fd: int) -> bool:
    try:
        os.fstat(fd)
        return True
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return False
        raise


def _wait_until(predicate: Any, *, timeout_s: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


class _ControllableBusDaemon(FakeDBusDaemon):
    """``FakeDBusDaemon`` subclass supporting AddMatch failures and Hello overrides."""

    def __init__(self, socket_path: Path) -> None:
        super().__init__(socket_path)
        self.fail_signal_add_match = False
        self.fail_owner_add_match = False
        self.empty_hello = False
        self.get_owner_entered = threading.Event()
        self.release_get_owner: threading.Event | None = None
        self.owner_add_match_attempts = 0
        self.signal_add_match_attempts = 0

    def __enter__(self) -> _ControllableBusDaemon:
        super().__enter__()
        return self

    def _dispatch_call(self, msg: Message, client_name: str) -> Message | None:
        fields = msg.header.fields
        interface = str(fields.get(HeaderFields.interface, "") or "")
        member = str(fields.get(HeaderFields.member, "") or "")
        body = tuple(msg.body or ())

        if interface == "org.freedesktop.DBus":
            if member == "Hello" and self.empty_hello:
                reply = new_method_return(msg, "s", ("",))
                reply.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                return reply
            if member == "AddMatch" and body:
                rule = str(body[0])
                if "NameOwnerChanged" in rule:
                    self.owner_add_match_attempts += 1
                    if self.fail_owner_add_match:
                        err = new_error(
                            msg,
                            "org.freedesktop.DBus.Error.AccessDenied",
                            "s",
                            ("owner match denied",),
                        )
                        err.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                        return err
                else:
                    self.signal_add_match_attempts += 1
                    if self.fail_signal_add_match:
                        err = new_error(
                            msg,
                            "org.freedesktop.DBus.Error.AccessDenied",
                            "s",
                            ("signal match denied",),
                        )
                        err.header.fields[HeaderFields.sender] = "org.freedesktop.DBus"
                        return err
            if member == "GetNameOwner" and self.release_get_owner is not None:
                self.get_owner_entered.set()
                self.release_get_owner.wait(timeout=3.0)
        return super()._dispatch_call(msg, client_name)


# ---------------------------------------------------------------------------
# Module exports & immutability
# ---------------------------------------------------------------------------


def test_c8_modules_expose_expected_all_and_frozen_tables() -> None:
    assert "Dnf5DaemonError" in types_mod.__all__
    assert "_size_attribute" in types_mod.__all__
    assert "_parse_transaction_problems" in parsers.__all__
    assert "_offline_rpm_diagnostic_guidance" in parsers.__all__

    for name in types_mod.__all__:
        assert hasattr(types_mod, name), f"dnf5daemon_types missing {name}"
    for name in parsers.__all__:
        assert hasattr(parsers, name), f"dnf5daemon_parsers missing {name}"

    for mapping in (
        dbus_transport._INT_LIMITS,
        dbus_transport._STRUCT_CODE_TO_SIG,
        types_mod._ADVISORY_SEVERITY_ORDER,
        parsers._HISTORY_PACKAGE_ACTION_ORDER,
        parsers._COMPS_PACKAGE_TYPE_LABELS,
        parsers._TRANSACTION_RUN_RESULT_DETAILS,
        parsers._SOLVER_RULE_TEMPLATES,
        parsers._PROTECTED_RULE_PREFIXES,
        parsers._GOAL_ACTION_NAMES,
    ):
        assert isinstance(mapping, MappingProxyType)
        with pytest.raises(TypeError):
            mapping["__mutate__"] = 1  # type: ignore[index]


# ---------------------------------------------------------------------------
# dbus_transport wire marshalling, unwrapping & timeout validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sigs", "args"),
    [
        (("()",), ((),)),
        (("{sv}",), ({"a": 1},)),
        (("s)(s",), ("a",)),
        (("s" * 256,), ("a",)),
        (("",), ("a",)),
        (("si",), ("a",)),
        (("s\x00",), ("a",)),
    ],
)
def test_marshal_arguments_rejects_malformed_signatures(
    sigs: tuple[str, ...], args: tuple[Any, ...]
) -> None:
    with pytest.raises(ValueError):
        dbus_transport.marshal_arguments(sigs, args)


def test_marshal_arguments_rejects_combined_signature_over_255_and_bare_str() -> None:
    with pytest.raises(ValueError):
        dbus_transport.marshal_arguments(("s",) * 256, ("a",) * 256)
    with pytest.raises(TypeError):
        dbus_transport.marshal_arguments("s", ("a",))
    with pytest.raises(TypeError):
        dbus_transport.marshal_arguments(("s",), "a")


def test_marshal_rejects_nul_double_overflow_large_fd_and_deep_nesting() -> None:
    with pytest.raises(ValueError):
        dbus_transport.marshal_arguments(("s",), ("abc\x00def",))
    with pytest.raises(ValueError):
        dbus_transport.marshal_variant_value({"k\x00": "v"})
    with pytest.raises(ValueError):
        dbus_transport.marshal_variant_value(["ok", "bad\x00"])
    with pytest.raises(ValueError):
        dbus_transport.marshal_arguments(("g",), ("s)(s",))
    with pytest.raises(ValueError):
        dbus_transport.marshal_arguments(("d",), (10**400,))
    with pytest.raises(ValueError):
        dbus_transport.marshal_arguments(("h",), (2**31,))

    nested: Any = "leaf"
    for _ in range(70):
        nested = {"k": nested}
    with pytest.raises(ValueError):
        dbus_transport.marshal_variant_value(nested)


def test_unwrap_rejects_trailing_variant_sig_non_bytes_ay_and_unsigned_body() -> None:
    with pytest.raises(ValueError):
        dbus_transport.unwrap_jeepney_value("v", ("sEXTRA", "hi"))
    with pytest.raises(ValueError):
        dbus_transport.unwrap_jeepney_value("v", ("", "hi"))
    with pytest.raises(ValueError):
        dbus_transport.unwrap_jeepney_value("v", ("()", ()))
    with pytest.raises(ValueError):
        dbus_transport.unwrap_jeepney_value("v", ("s" * 256, "hi"))
    with pytest.raises(TypeError):
        dbus_transport.unwrap_jeepney_value("ay", 4)
    with pytest.raises(TypeError):
        dbus_transport.unwrap_jeepney_value("ay", [1, 2])
    assert dbus_transport.unwrap_jeepney_value("ay", memoryview(b"ok")) == b"ok"

    msg = new_signal(
        DBusAddress("/org/example", interface="org.example.I"), "Ping", "s", ("x",)
    )
    msg.header.fields.pop(HeaderFields.signature, None)
    with pytest.raises(ValueError, match="no signature"):
        dbus_transport.unwrap_message_body(msg)

    spoof_msg = new_signal(
        DBusAddress("/org/example", interface="org.example.I"), "Ping", "s", ("x",)
    )
    spoof_msg.header.fields[HeaderFields.signature] = "s)(s"
    with pytest.raises(ValueError):
        dbus_transport.unwrap_message_body(spoof_msg)


def test_unwrap_closes_extracted_fds_on_later_decode_error() -> None:
    read_fd, write_fd = os.pipe()
    os.close(write_fd)
    wrapped = FileDescriptor(read_fd)
    msg = new_signal(
        DBusAddress("/org/example", interface="org.example.I"),
        "Data",
        None,
        (),
    )
    msg.header.fields[HeaderFields.signature] = "hv"
    msg.body = (wrapped, ("", "invalid-variant"))
    with pytest.raises(ValueError):
        dbus_transport.unwrap_message_body(msg)
    assert not _is_fd_open(read_fd)


def test_timeout_ms_to_seconds_rejects_bool_and_clamps_overflow() -> None:
    with pytest.raises(TypeError):
        dbus_transport._timeout_ms_to_seconds(True)
    assert (
        dbus_transport._timeout_ms_to_seconds(10**400)
        == dbus_transport._MAX_CALL_TIMEOUT_S
    )
    assert dbus_transport._timeout_ms_to_seconds(-1) is None
    assert dbus_transport._timeout_ms_to_seconds(None) is None


# ---------------------------------------------------------------------------
# dbus_transport wire lifecycle & security tests
# ---------------------------------------------------------------------------


def test_managed_connection_closes_stop_pipe_fds_and_is_idempotent(
    tmp_path: Path,
) -> None:
    sock_path = tmp_path / "bus.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        stop_r = getattr(bus._conn, "_stop_r", -1)
        stop_w = getattr(bus._conn, "_stop_w", -1)
        assert stop_r >= 0 and stop_w >= 0
        assert _is_fd_open(stop_r)
        assert _is_fd_open(stop_w)
        bus.close()
        assert bus._closed is True
        assert not _is_fd_open(stop_r)
        assert not _is_fd_open(stop_w)
        # Second close and interrupt after close are safe no-ops.
        bus._conn.interrupt()
        bus._conn.reset_interrupt()
        bus._conn.close()
        bus.close()


def test_call_system_bus_once_closes_stop_pipe_fds_and_validates_pre_connect(
    tmp_path: Path,
) -> None:
    with pytest.raises(dbus_transport.DbusTransportError) as exc_info:
        dbus_transport.call_system_bus_once(
            "org.example.Svc",
            "/org/example",
            "org.example.I",
            "bad member",
            address=f"unix:path={tmp_path / 'does-not-exist.sock'}",
        )
    assert exc_info.value.kind == "validation"

    sock_path = tmp_path / "once.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register("org.example.I", "Ping", lambda _m, _d: ("s", ("pong",)))
        fd_dir = Path("/proc/self/fd")
        before = len(list(fd_dir.iterdir()))
        for _ in range(6):
            res = dbus_transport.call_system_bus_once(
                "org.example.Svc",
                "/org/example",
                "org.example.I",
                "Ping",
                address=daemon.address,
            )
            assert res == ("pong",)
        after = len(list(fd_dir.iterdir()))
        # Allow minor transient tolerance for daemon accept cleanup, never 12 leaked FDs.
        assert after - before <= 2


def test_system_dbus_transport_gc_finalizer_closes_resources(tmp_path: Path) -> None:
    sock_path = tmp_path / "gc.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        stop_r = getattr(bus._conn, "_stop_r", -1)
        stop_w = getattr(bus._conn, "_stop_w", -1)
        del bus
        assert _wait_until(
            lambda: (gc.collect(), not _is_fd_open(stop_r) and not _is_fd_open(stop_w))[
                1
            ]
        )


def test_system_dbus_transport_partial_init_failure_closes_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sock_path = tmp_path / "init.sock"
    created_fds: list[tuple[int, int]] = []
    orig_connect = dbus_transport._connect_system_bus

    def _spy_connect(**kwargs: Any) -> Any:
        conn = orig_connect(**kwargs)
        created_fds.append((getattr(conn, "_stop_r", -1), getattr(conn, "_stop_w", -1)))
        return conn

    monkeypatch.setattr(dbus_transport, "_connect_system_bus", _spy_connect)
    with _ControllableBusDaemon(sock_path) as daemon:
        daemon.empty_hello = True
        with pytest.raises(dbus_transport.DbusTransportError) as exc_info:
            dbus_transport.SystemDbusTransport(address=daemon.address)
        assert exc_info.value.kind == "unavailable"
        assert len(created_fds) == 1
        assert not _is_fd_open(created_fds[0][0])
        assert not _is_fd_open(created_fds[0][1])

        daemon.empty_hello = False
        orig_start = threading.Thread.start

        def _fail_dispatcher_start(self: threading.Thread) -> None:
            if self.name == "dendro-dbus-signals":
                raise RuntimeError("no threads")
            orig_start(self)

        monkeypatch.setattr(threading.Thread, "start", _fail_dispatcher_start)
        with pytest.raises(RuntimeError, match="no threads"):
            dbus_transport.SystemDbusTransport(address=daemon.address)
        assert len(created_fds) == 2
        assert not _is_fd_open(created_fds[1][0])
        assert not _is_fd_open(created_fds[1][1])


def test_signal_sender_auth_spoofed_owner_and_unowned_service(tmp_path: Path) -> None:
    sock_path = tmp_path / "sig.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.service_owners.pop("org.rpm.dnf.v0", None)
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        try:
            received: list[tuple[Any, ...]] = []
            bus.subscribe(
                "org.rpm.dnf.v0",
                "/org/rpm/dnf/v0",
                "org.rpm.dnf.v0.Session",
                "Progress",
                received.append,
                background=True,
            )

            # Unowned service: fail closed for arbitrary sender.
            daemon.send_signal(
                sender=":1.666",
                path="/org/rpm/dnf/v0",
                interface="org.rpm.dnf.v0.Session",
                signal="Progress",
                signature="s",
                body=("unowned-spoof",),
            )
            # Spoofed NameOwnerChanged from non-bus sender must be ignored.
            daemon.send_signal(
                sender=":1.666",
                path="/org/freedesktop/DBus",
                interface="org.freedesktop.DBus",
                signal="NameOwnerChanged",
                signature="sss",
                body=("org.rpm.dnf.v0", "", ":1.666"),
            )
            daemon.send_signal(
                sender=":1.666",
                path="/org/rpm/dnf/v0",
                interface="org.rpm.dnf.v0.Session",
                signal="Progress",
                signature="s",
                body=("post-spoof",),
            )
            time.sleep(0.08)
            assert received == []

            # Legitimate NameOwnerChanged from org.freedesktop.DBus authorizes :1.55.
            daemon.send_signal(
                sender="org.freedesktop.DBus",
                path="/org/freedesktop/DBus",
                interface="org.freedesktop.DBus",
                signal="NameOwnerChanged",
                signature="sss",
                body=("org.rpm.dnf.v0", "", ":1.55"),
            )
            daemon.send_signal(
                sender=":1.55",
                path="/org/rpm/dnf/v0",
                interface="org.rpm.dnf.v0.Session",
                signal="Progress",
                signature="s",
                body=("real",),
            )
            assert _wait_until(lambda: received == [("real",)])

            # Unique-name subscriptions match directly without NameOwnerChanged.
            direct: list[tuple[Any, ...]] = []
            bus.subscribe(
                ":1.77",
                "/org/example",
                "org.example.I",
                "Tick",
                direct.append,
                background=True,
            )
            daemon.send_signal(
                sender=":1.77",
                path="/org/example",
                interface="org.example.I",
                signal="Tick",
                signature="s",
                body=("ok",),
            )
            assert _wait_until(lambda: direct == [("ok",)])
        finally:
            bus.close()


def test_stale_get_name_owner_does_not_overwrite_owner_changed(tmp_path: Path) -> None:
    sock_path = tmp_path / "race.sock"
    with _ControllableBusDaemon(sock_path) as daemon:
        daemon.service_owners["org.rpm.dnf.v0"] = ":1.old"
        daemon.release_get_owner = threading.Event()
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        try:
            done = threading.Event()

            def _sub() -> None:
                bus.subscribe(
                    "org.rpm.dnf.v0",
                    "/org/rpm/dnf/v0",
                    "org.rpm.dnf.v0.Session",
                    "Progress",
                    lambda _args: None,
                    background=True,
                )
                done.set()

            worker = threading.Thread(target=_sub, daemon=True)
            worker.start()
            assert daemon.get_owner_entered.wait(timeout=2.0)

            # While GetNameOwner(":1.old") is in flight, owner switches to ":1.new".
            daemon.send_signal(
                sender="org.freedesktop.DBus",
                path="/org/freedesktop/DBus",
                interface="org.freedesktop.DBus",
                signal="NameOwnerChanged",
                signature="sss",
                body=("org.rpm.dnf.v0", ":1.old", ":1.new"),
            )
            assert _wait_until(
                lambda: bus._service_owners.get("org.rpm.dnf.v0") == ":1.new"
            )
            daemon.release_get_owner.set()
            assert done.wait(timeout=2.0)
            assert bus._service_owners.get("org.rpm.dnf.v0") == ":1.new"
        finally:
            daemon.release_get_owner.set()
            bus.close()


def test_failed_add_match_skips_remove_match_and_bool_unsubscribe_ignored(
    tmp_path: Path,
) -> None:
    sock_path = tmp_path / "match.sock"
    with _ControllableBusDaemon(sock_path) as daemon:
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        try:
            daemon.fail_owner_add_match = True
            daemon.fail_signal_add_match = True
            with pytest.raises(dbus_transport.DbusTransportError) as exc_info:
                bus.subscribe(
                    "org.rpm.dnf.v0",
                    "/org/rpm/dnf/v0",
                    "org.rpm.dnf.v0.Session",
                    "Progress",
                    lambda _args: None,
                    background=True,
                )
            assert exc_info.value.kind == "unavailable"
            assert exc_info.value.dbus_name == "org.freedesktop.DBus.Error.AccessDenied"
            assert daemon.removed_rules == []
            assert "org.rpm.dnf.v0" not in bus._owner_watches

            # Subsequent subscribe retries both owner and signal AddMatch cleanly.
            daemon.fail_owner_add_match = False
            daemon.fail_signal_add_match = False
            token = bus.subscribe(
                "org.rpm.dnf.v0",
                "/org/rpm/dnf/v0",
                "org.rpm.dnf.v0.Session",
                "Progress",
                lambda _args: None,
                background=True,
            )
            assert token == 2 or token >= 1
            bus._subscriptions[1] = bus._subscriptions[token]
            bus.unsubscribe(True)
            assert 1 in bus._subscriptions
            bus._subscriptions.pop(1, None)
            bus.unsubscribe(token)
            assert len(daemon.removed_rules) == 1
        finally:
            bus.close()


def test_qt_relay_not_created_when_closed_and_call_handles_no_fd_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sock_path = tmp_path / "relay.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register("org.example.I", "GetFd", lambda _m, _d: ("s", ("ok",)))
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        monkeypatch.setattr(
            dbus_transport,
            "unwrap_message_body",
            lambda *_a, **_kw: (_ for _ in ()).throw(NoFDError("missing")),
        )
        with pytest.raises(dbus_transport.DbusTransportError) as exc_info:
            bus.call(
                "org.example.Svc", "/org/example", "org.example.I", "GetFd", (), ()
            )
        assert exc_info.value.kind == "call"

        called = False

        def _should_not_create() -> None:
            nonlocal called
            called = True

        monkeypatch.setattr(
            dbus_transport, "_create_qt_main_thread_relay", _should_not_create
        )
        bus.close()
        assert bus._get_or_create_qt_relay() is None
        assert called is False


def test_map_transport_error_returns_dnf5_daemon_error() -> None:
    err = dnf5_transport._map_transport_error(
        dbus_transport.DbusTransportError("call", "t", "d", dbus_name="org.e.Err")
    )
    assert isinstance(err, types_mod.Dnf5DaemonError)
    assert err.dbus_name == "org.e.Err"


# ---------------------------------------------------------------------------
# dnf5daemon_types hardening
# ---------------------------------------------------------------------------


def test_dnf5daemon_types_validation_and_size_helpers() -> None:
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod.TransactionRequest.from_values(installs="vim")  # type: ignore[arg-type]
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod._normalise_specs(bytearray(b"vim"), "install")  # type: ignore[arg-type]
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod._normalise_specs(("vim\x85bad",), "install")
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod._normalise_releasever("42\x9b")
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod._normalise_repository_id("fedora\x7f")
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod._normalise_spec_repo_ids([], ("vim",))  # type: ignore[arg-type]
    with pytest.raises(types_mod.Dnf5DaemonValidationError):
        types_mod._normalise_spec_repo_ids({"vim": bytearray(b"f")}, ("vim",))  # type: ignore[dict-item]
    with pytest.raises(types_mod.Dnf5DaemonCallError):
        types_mod._require_sequence(bytearray(b"abc"), "items")

    req = types_mod.TransactionRequest(upgrade_all=1)  # type: ignore[arg-type]
    assert req.upgrade_all is True

    bad_values: tuple[Any, ...] = (
        None,
        True,
        False,
        1.5,
        float("inf"),
        float("nan"),
        -5,
        "nope",
        {},
    )
    for bad in bad_values:
        assert types_mod._size_attribute(bad) == 0
        assert types_mod._coerce_nonnegative_int(bad) == 0
    assert types_mod._size_attribute(123) == 123

    # _single_line strips BiDi override characters and clamps length.
    cleaned = types_mod._single_line("hi\u202eevil\n\tline")
    assert "\u202e" not in cleaned
    assert len(types_mod._single_line("x" * 5000)) == 1024
    assert types_mod._single_line(None) == ""


def test_transaction_plan_skips_non_inbound_and_normalises_nevra_epoch() -> None:
    install_item = types_mod.TransactionItem(
        object_type="Package",
        action="Install",
        reason="User",
        attributes={},
        package={
            "name": "foo",
            "epoch": "(none)",
            "version": "1.0",
            "release": "1.fc42",
            "arch": "x86_64",
            "install_size": 1000,
            "download_size": 400,
        },
    )
    assert install_item.nevra == "foo-1.0-1.fc42.x86_64"

    skipped_item = types_mod.TransactionItem(
        object_type="Skipped",
        action="Upgrade",
        reason="broken",
        attributes={},
        package={"name": "bar", "install_size": 5000, "download_size": 2000},
    )
    reason_item = types_mod.TransactionItem(
        object_type="Package",
        action="Reason Change",
        reason="User",
        attributes={},
        package={"name": "baz", "install_size": 9000, "download_size": 3000},
    )
    remove_item = types_mod.TransactionItem(
        object_type="Package",
        action="Remove",
        reason="User",
        attributes={},
        package={"name": "old", "install_size": 250},
    )
    plan = types_mod.TransactionPlan(
        token="tok",
        session_path="/org/rpm/dnf/v0/s1",
        request=types_mod.TransactionRequest(installs=("foo",)),
        items=(install_item, skipped_item, reason_item, remove_item),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )
    assert types_mod._inbound_package_names(plan.items) == {"foo"}
    assert plan.install_size_delta_bytes == 750
    assert plan.download_size_total_bytes == 400


def test_repo_versions_kernels_and_advisories_hardening() -> None:
    older = types_mod.DnfPackageRecord(
        name="pkg",
        version="1.0",
        release="1.fc42",
        arch="x86_64",
        repository="@System",
        is_installed=True,
    )
    newer = types_mod.DnfPackageRecord(
        name="pkg",
        version="2.0",
        release="1.fc42",
        arch="x86_64",
        repository="@System",
        is_installed=True,
    )
    avail = types_mod.DnfPackageRecord(
        name="pkg",
        version="1.5",
        release="1.fc42",
        arch="x86_64",
        repository="fedora",
        is_installed=False,
    )
    versions = types_mod.build_package_repo_versions(
        (older, newer, avail), package_name="pkg", arch="x86_64"
    )
    assert [r.version for r in versions.installed] == ["2.0", "1.0"]
    assert versions.sync_direction == "downgrade"
    assert [r.version for r in versions.downgrades] == ["1.5"]

    assert types_mod._is_installonly_kernel_name("kernel-core") is True
    assert types_mod._is_installonly_kernel_name("kernel-headers") is False
    assert types_mod._is_installonly_kernel_name("kernel-tools") is False

    adv = types_mod.SecurityAdvisory(
        advisory_id="FEDORA-2026-1",
        title="Fix",
        advisory_type="security",
        severity="  Important  ",
        affected_packages=("  pkg-2.0-1.fc42.x86_64  ",),
    )
    assert adv.severity_key == 1
    assert "pkg.x86_64" in types_mod.advisory_affected_targets((adv,))

    assert types_mod._coerce_provides({"b", "a", "c"}) == ("a", "b", "c")

    inv = types_mod.InstalledKernelsInventory(
        running_kernel="6.12.0-1.fc42.x86_64",
        running_kernel_matched=False,
        groups=(),
        total_size_bytes=0,
    )
    with pytest.raises(TypeError):
        inv.older_removable_groups(True)
    with pytest.raises(ValueError):
        inv.older_removable_groups(float("inf"))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# dnf5daemon_parsers hardening
# ---------------------------------------------------------------------------


def test_parsers_hardening_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad_uids in (b"abc", bytearray(b"abc"), {"k": "v"}):
        prompt = parsers._key_import_prompt(("/s", "id", bad_uids, "fp", "https://e"))
        assert prompt.user_ids == ()

    with pytest.raises(types_mod.Dnf5DaemonCallError):
        parsers._parse_package_records(
            (
                [
                    {
                        "name": "p",
                        "version": "1",
                        "release": "1",
                        "arch": "noarch",
                        "install_size": float("inf"),
                    }
                ],
            ),
            "pkgs",
        )
    recs = parsers._parse_package_records(
        (
            [
                {
                    "name": "p",
                    "epoch": "(none)",
                    "version": "1",
                    "release": "1",
                    "arch": "noarch",
                    "install_size": 10,
                    "download_size": float("nan"),
                    "buildtime": 1.9,
                }
            ],
        ),
        "pkgs",
    )
    assert recs[0].epoch == "0"
    assert recs[0].download_size_bytes == 0
    assert recs[0].build_time == 0

    monkeypatch.setattr(
        json,
        "loads",
        lambda _s, **_kw: (_ for _ in ()).throw(RecursionError("deep")),
    )
    with pytest.raises(ValueError, match="Invalid package JSON line"):
        parsers._parse_fd_package_json_line("{}")
    monkeypatch.undo()

    with pytest.raises(ValueError, match="Invalid package JSON line"):
        parsers._parse_fd_package_json_line('{"name": NaN}')

    with pytest.raises(types_mod.Dnf5DaemonCallError) as exc_info:
        parsers._parse_recent_changes(
            ({"installed": [{"name": "p", "transaction_time": float("inf")}]},)
        )
    assert "recent_changes" in exc_info.value.detail

    txs = parsers._parse_history_transactions(
        ([{"id": 7, "installed": ["", {}, {"name": "vim"}]}],)
    )
    assert txs[0].altered_count == 1
    assert txs[0].actions == ("Install",)
    assert len(txs[0].packages) == 1

    # Non-ASCII digits and floats/huge digit strings in comps.
    assert parsers._parse_comps_package_type("\u00b2") == 0
    assert parsers._parse_comps_package_type(1.5) == 0
    assert parsers._parse_comps_package_type("9" * 5000) == 0
    groups = parsers._parse_comps_groups(
        ([{"groupid": "g", "order_int": float("inf")}],)
    )
    assert groups[0].order_int == 0

    # Offline error code with >4300 digits does not raise ValueError.
    huge_err = types_mod.Dnf5DaemonCallError(
        "Failed",
        f"offline rpm transaction test failed with code {'9' * 5000}.",
        dbus_name=types_mod.TRANSACTION_ERROR,
    )
    formatted = parsers._format_offline_transaction_error(huge_err)
    assert "No transaction was scheduled" in formatted.detail

    # Empty-after-sanitization elements fall back cleanly.
    assert (
        parsers._format_solver_rule(types_mod.DNFProblemRule.RULE_UNKNOWN, ["\x1b"])
        == "unknown solver problem"
    )
    assert parsers._format_solver_rule(9999, ["\u202e", "  "]) == "Solver rule 9999"

    with pytest.raises(types_mod.Dnf5DaemonCallError):
        parsers._parse_transaction_problems([{"action": -1, "problem": 0}])
    with pytest.raises(types_mod.Dnf5DaemonCallError):
        parsers._parse_transaction_problems([{"action": 1, "problem": -2}])

    # Deeply nested variant inside _parse_offline_status maps ValueError -> Dnf5DaemonCallError.
    deep: Any = "x"
    for _ in range(40):
        deep = {"k": deep}
    with pytest.raises(types_mod.Dnf5DaemonCallError):
        parsers._parse_offline_status((False, {"status": deep}))


def test_shutdown_stops_the_router_before_closing_the_signal_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Guards the jeepney ``MessageFilters`` mutation race.

    ``jeepney.io.common.MessageFilters.matches()`` iterates ``filters`` while
    ``FilterHandle.close()`` deletes from it, so closing the catch-all filter
    before the router thread stops raises "dictionary changed size during
    iteration" inside the receiver. ``_shutdown_transport_resources`` must keep
    router-first ordering; this test fails if the order is ever swapped.
    """
    order: list[str] = []
    from jeepney.io.common import FilterHandle

    orig_router_close = dbus_transport.DBusRouter.close
    orig_handle_close = FilterHandle.close

    def _record_router_close(self: Any) -> None:
        order.append("router")
        orig_router_close(self)

    def _record_filter_close(self: Any) -> None:
        order.append("filter")
        orig_handle_close(self)

    monkeypatch.setattr(dbus_transport.DBusRouter, "close", _record_router_close)
    monkeypatch.setattr(FilterHandle, "close", _record_filter_close)

    sock_path = tmp_path / "order.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        bus.close()

    assert order == ["router", "filter"]


@pytest.mark.parametrize(
    ("raised", "expected_detail"),
    [
        ("auth", "EXTERNAL authentication refused by the bus"),
        ("fd", "unix fd passing is not supported by this bus"),
    ],
)
def test_connect_maps_authentication_and_fd_negotiation_failures_to_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raised: str,
    expected_detail: str,
) -> None:
    """Auth and FD-negotiation errors are locatable, not generic failures.

    ``jeepney.auth`` raises ``AuthenticationError`` / ``FDNegotiationError`` from
    ``prep_socket``. Both mean "this bus is not usable here" (a sandbox without
    credentials, or a bus without ``NEGOTIATE_UNIX_FD``), so they must surface as
    the ``unavailable`` kind with the upstream message preserved.
    """
    from jeepney.auth import AuthenticationError, FDNegotiationError

    def _explode(*args: Any, **kwargs: Any) -> Any:
        if raised == "auth":
            raise AuthenticationError(b"EXTERNAL authentication refused by the bus")
        raise FDNegotiationError("unix fd passing is not supported by this bus")

    monkeypatch.setattr(dbus_transport, "prep_socket", _explode)

    with pytest.raises(dbus_transport.DbusTransportError) as exc_info:
        dbus_transport.SystemDbusTransport(
            address=f"unix:path={tmp_path / 'missing.sock'}"
        )

    error = exc_info.value
    assert error.kind == "unavailable"
    assert expected_detail in error.detail


def test_call_maps_oversize_messages_to_a_call_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reply that exceeds jeepney's size limit is a protocol error, not an outage.

    ``jeepney.low_level.SizeLimitError`` means the peer sent something Dendro
    cannot marshal or decode. Reporting it as ``unavailable`` would tell the user
    to restart the daemon or the bus, which cannot help; it must stay a ``call``
    error naming the limit.
    """
    from jeepney.low_level import SizeLimitError

    sock_path = tmp_path / "oversize.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        bus = dbus_transport.SystemDbusTransport(address=daemon.address)
        try:

            def _oversize(*args: Any, **kwargs: Any) -> Any:
                raise SizeLimitError("Message exceeds maximum size")

            monkeypatch.setattr(bus._router, "send_and_get_reply", _oversize)
            with pytest.raises(dbus_transport.DbusTransportError) as exc_info:
                bus.call(
                    "org.example.Svc",
                    "/org/example",
                    "org.example.I",
                    "Ping",
                    (),
                    (),
                )
            assert exc_info.value.kind == "call"
            assert "size limit" in exc_info.value.title.lower()
        finally:
            bus.close()
