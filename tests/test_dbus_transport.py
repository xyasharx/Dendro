# tests/test_dbus_transport.py
"""End-to-end wire-protocol tests for ``dendro.core.dbus_transport``."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

import pytest

from dendro.core import dbus_transport
from dendro.core.dbus_transport import (
    DbusTransportError,
    call_system_bus_once,
    marshal_arguments,
    marshal_variant_value,
    resolve_system_bus_address,
    unwrap_jeepney_value,
)
from dendro.core.dnf5daemon_transport import JeepneyDbusTransport, _unwrap_dbus_value
from dendro.core.dnf5daemon_types import (
    BASE_INTERFACE,
    GOAL_INTERFACE,
    HISTORY_INTERFACE,
    REPOSITORY_INTERFACE,
    RPM_INTERFACE,
    DbusInt64,
    Dnf5DaemonCallError,
    Dnf5DaemonUnavailable,
    Dnf5DaemonUnsupportedError,
    Dnf5DaemonValidationError,
)
from tests._dbus_wire_harness import FakeDBusDaemon


def test_marshal_variant_value_preserves_int32_vs_explicit_int64() -> None:
    assert marshal_variant_value(42) == ("i", 42)
    assert marshal_variant_value(DbusInt64(200)) == ("x", 200)
    assert marshal_variant_value(True) == ("b", True)
    assert marshal_variant_value(["fedora", "updates"]) == ("as", ["fedora", "updates"])
    assert marshal_variant_value({"limit": DbusInt64(50), "reverse": True}) == (
        "a{sv}",
        {"limit": ("x", 50), "reverse": ("b", True)},
    )
    with pytest.raises(ValueError, match="signed 32-bit"):
        marshal_variant_value(2**31)

    sig, body = marshal_arguments(
        ("a{sv}",),
        ({"limit": DbusInt64(50), "latest-limit": 1, "scope": ("all",)},),
    )
    assert sig == "a{sv}"
    assert body == (
        {
            "limit": ("x", 50),
            "latest-limit": ("i", 1),
            "scope": ("as", ["all"]),
        },
    )


def test_unwrap_jeepney_value_distinguishes_structs_from_variants() -> None:
    # A 2-field struct whose first field happens to be a string ("v") must NOT
    # be mistaken for a D-Bus variant (sig, value) wrapper.
    decoded = unwrap_jeepney_value("(ss)", ("i", "not-a-variant"))
    assert decoded == ("i", "not-a-variant")

    # Nested solver_problems inside aa{sv}: struct elements stay intact.
    problems = unwrap_jeepney_value(
        "aa{sv}",
        [
            {
                "action": ("u", 0),
                "problem": ("u", 1),
                "spec": ("s", "broken-pkg"),
                "solver_problems": (
                    "aa(uas)",
                    [
                        [
                            (
                                16,
                                [
                                    "libfoo.so.1()(64bit)",
                                    "broken-1-1.fc44.x86_64",
                                    "updates",
                                ],
                            ),
                        ]
                    ],
                ),
            }
        ],
    )
    assert problems == [
        {
            "action": 0,
            "problem": 1,
            "spec": "broken-pkg",
            "solver_problems": [
                [
                    (
                        16,
                        ["libfoo.so.1()(64bit)", "broken-1-1.fc44.x86_64", "updates"],
                    )
                ]
            ],
        }
    ]


def test_wire_roundtrip_handles_int64_nested_problems_and_unix_fd(
    tmp_path: Path,
) -> None:
    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        received_fd_lines: list[bytes] = []

        def handle_history_list(msg, _daemon):
            opts = msg.body[0]
            assert opts["limit"] == ("x", 25)
            assert opts["reverse"] == ("b", True)
            return (
                "aa{sv}",
                (
                    [
                        {
                            "transaction_id": ("t", 99),
                            "cmdline": ("s", "dnf install htop"),
                        }
                    ],
                ),
            )

        def handle_get_problems(_msg, _daemon):
            return (
                "aa{sv}",
                (
                    [
                        {
                            "action": ("u", 12),
                            "problem": ("u", 1),
                            "spec": ("s", "systemd"),
                            "solver_problems": (
                                "aa(uas)",
                                [[(26, ["systemd-258-1.fc44.x86_64"])]],
                            ),
                        }
                    ],
                ),
            )

        def handle_list_fd(msg, _daemon):
            _options, fd_handle = msg.body
            raw_fd = fd_handle.to_raw_fd()
            try:
                os.write(raw_fd, b'{"name":"bash","version":"5.2"}\n')
            finally:
                os.close(raw_fd)
            return ("s", ("transfer-77",))

        daemon.register(HISTORY_INTERFACE, "list", handle_history_list)
        daemon.register(GOAL_INTERFACE, "get_transaction_problems", handle_get_problems)
        daemon.register(RPM_INTERFACE, "list_fd", handle_list_fd)

        transport = JeepneyDbusTransport(address=daemon.address)
        try:
            assert transport.unique_name.startswith(":1.")

            history = transport.call(
                "/org/rpm/dnf/v0/session/1",
                HISTORY_INTERFACE,
                "list",
                ("a{sv}",),
                ({"limit": DbusInt64(25), "reverse": True},),
            )
            assert history == ([{"transaction_id": 99, "cmdline": "dnf install htop"}],)

            problems = transport.call(
                "/org/rpm/dnf/v0/session/1",
                GOAL_INTERFACE,
                "get_transaction_problems",
                (),
                (),
            )
            assert problems == (
                [
                    {
                        "action": 12,
                        "problem": 1,
                        "spec": "systemd",
                        "solver_problems": [[(26, ["systemd-258-1.fc44.x86_64"])]],
                    }
                ],
            )

            read_fd, write_fd = os.pipe()
            try:
                transfer = transport.call(
                    "/org/rpm/dnf/v0/session/1",
                    RPM_INTERFACE,
                    "list_fd",
                    ("a{sv}", "h"),
                    ({"scope": ["installed"]}, write_fd),
                )
            finally:
                os.close(write_fd)

            assert transfer == ("transfer-77",)
            try:
                received_fd_lines.append(os.read(read_fd, 4096))
            finally:
                os.close(read_fd)
            assert received_fd_lines == [b'{"name":"bash","version":"5.2"}\n']
        finally:
            transport.close()


def test_wire_signals_validate_sender_and_support_concurrent_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dbus_transport, "_create_qt_main_thread_relay", lambda: None)
    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        resolve_gate = threading.Event()

        def handle_resolve(_msg, bus):
            bus.send_signal(
                sender=":1.999",
                path="/org/rpm/dnf/v0/session/1",
                interface=REPOSITORY_INTERFACE,
                signal="repo_key_import_request",
                signature="ssasssx",
                body=(
                    "/org/rpm/dnf/v0/session/1",
                    "SPOOFED",
                    ["Spoof"],
                    "0000",
                    "https://evil.invalid",
                    1,
                ),
            )
            bus.send_signal(
                sender=":1.42",
                path="/org/rpm/dnf/v0/session/1",
                interface=REPOSITORY_INTERFACE,
                signal="repo_key_import_request",
                signature="ssasssx",
                body=(
                    "/org/rpm/dnf/v0/session/1",
                    "LEGIT123",
                    ["Fedora"],
                    "ABCD",
                    "https://example.invalid/key.asc",
                    2,
                ),
            )
            assert resolve_gate.wait(timeout=3.0)
            return ("a(sssa{sv}a{sv})u", ([], 0))

        confirmations: list[tuple[Any, ...]] = []

        def handle_confirm(msg, _bus):
            confirmations.append(msg.body)
            resolve_gate.set()
            return

        daemon.register(GOAL_INTERFACE, "resolve", handle_resolve)
        daemon.register(
            REPOSITORY_INTERFACE, "confirm_key_with_options", handle_confirm
        )

        transport = JeepneyDbusTransport(address=daemon.address)
        try:
            seen_prompts: list[tuple[Any, ...]] = []
            confirm_done = threading.Event()

            def on_prompt(args: tuple[Any, ...]) -> None:
                seen_prompts.append(args)
                transport.call(
                    "/org/rpm/dnf/v0/session/1",
                    REPOSITORY_INTERFACE,
                    "confirm_key_with_options",
                    ("s", "b", "a{sv}"),
                    (args[1], True, {"interactive": True}),
                )
                confirm_done.set()

            token = transport.subscribe(
                "/org/rpm/dnf/v0/session/1",
                REPOSITORY_INTERFACE,
                "repo_key_import_request",
                on_prompt,
            )

            bg_events: list[tuple[Any, ...]] = []
            bg_received = threading.Event()

            def on_dl(args: tuple[Any, ...]) -> None:
                bg_events.append(args)
                bg_received.set()

            bg_token = transport.subscribe_background(
                "/org/rpm/dnf/v0/session/1",
                BASE_INTERFACE,
                "download_add_new",
                on_dl,
            )
            daemon.send_signal(
                sender=":1.42",
                path="/org/rpm/dnf/v0/session/1",
                interface=BASE_INTERFACE,
                signal="download_add_new",
                signature="sst",
                body=("/org/rpm/dnf/v0/session/1", "htop", 1024),
            )
            assert bg_received.wait(timeout=2.0)
            assert bg_events == [("/org/rpm/dnf/v0/session/1", "htop", 1024)]

            reply = transport.call(
                "/org/rpm/dnf/v0/session/1",
                GOAL_INTERFACE,
                "resolve",
                ("a{sv}",),
                ({"allow_erasing": False},),
            )
            assert confirm_done.wait(timeout=2.0)
            assert reply == ([], 0)
            assert len(seen_prompts) == 1
            assert seen_prompts[0][1] == "LEGIT123"
            assert confirmations[0][0] == "LEGIT123"

            transport.unsubscribe(token)
            transport.unsubscribe(bg_token)
            assert any(
                "member='repo_key_import_request'" in r for r in daemon.removed_rules
            )
        finally:
            transport.close()


def test_wire_errors_and_depth_bounds_map_cleanly(tmp_path: Path) -> None:
    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register_error(
            GOAL_INTERFACE,
            "get_transaction_problems",
            "org.freedesktop.DBus.Error.UnknownMethod",
            "No such method",
        )
        daemon.register_error(
            RPM_INTERFACE,
            "install",
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied",
        )

        deep: Any = ("s", "leaf")
        for _ in range(30):
            deep = ("a{sv}", {"nested": deep})

        daemon.register(
            GOAL_INTERFACE,
            "deep_reply",
            lambda _m, _b: ("v", (deep,)),
        )

        transport = JeepneyDbusTransport(address=daemon.address)
        try:
            with pytest.raises(Dnf5DaemonUnsupportedError):
                transport.call(
                    "/org/rpm/dnf/v0/session/1",
                    GOAL_INTERFACE,
                    "get_transaction_problems",
                    (),
                    (),
                )
            with pytest.raises(Dnf5DaemonUnavailable, match="Permission denied"):
                transport.call(
                    "/org/rpm/dnf/v0/session/1",
                    RPM_INTERFACE,
                    "install",
                    ("as", "a{sv}"),
                    (["htop"], {}),
                )
            with pytest.raises(Dnf5DaemonCallError, match="maximum nesting depth"):
                transport.call(
                    "/org/rpm/dnf/v0/session/1",
                    GOAL_INTERFACE,
                    "deep_reply",
                    (),
                    (),
                )
            capped = call_system_bus_once(
                "org.rpm.dnf.v0",
                "/org/rpm/dnf/v0/session/1",
                GOAL_INTERFACE,
                "deep_reply",
                max_unwrap_depth=12,
                cap_exceeded_to_none=True,
                address=daemon.address,
            )
            assert capped[0] is not None
            with pytest.raises(Dnf5DaemonValidationError):
                transport.call(
                    "/org/rpm/dnf/v0/session/1",
                    RPM_INTERFACE,
                    "install",
                    ("as", "a{sv}"),
                    ("not-a-list", {}),
                )
        finally:
            transport.close()

    with pytest.raises(ValueError, match="maximum nesting depth"):
        nested_py: Any = "x"
        for _ in range(30):
            nested_py = {"k": nested_py}
        _unwrap_dbus_value(nested_py)


def test_wire_rapid_one_shot_calls_do_not_drop_pipelined_hello(tmp_path: Path) -> None:
    """Rapid one-shot connections must not lose Hello pipelined behind SASL BEGIN."""
    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register(GOAL_INTERFACE, "ping", lambda _m, _b: ("s", ("pong",)))
        for _ in range(25):
            assert call_system_bus_once(
                "org.rpm.dnf.v0",
                "/org/rpm/dnf/v0/session/1",
                GOAL_INTERFACE,
                "ping",
                address=daemon.address,
            ) == ("pong",)

    with pytest.raises(Dnf5DaemonUnavailable):
        JeepneyDbusTransport(address=f"unix:path={tmp_path / 'missing.sock'}")


def test_resolve_system_bus_address_honors_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/custom-dbus.sock")
    assert resolve_system_bus_address() == "/tmp/custom-dbus.sock"

    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", "tcp:host=127.0.0.1,port=1234")
    with pytest.raises(DbusTransportError, match="Unsupported DBUS_SYSTEM_BUS_ADDRESS"):
        resolve_system_bus_address()
