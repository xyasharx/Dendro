"""Pure-Python tests for systemd-logind reboot control & offline status types."""

from __future__ import annotations

import pytest

from dendro.core.dnf5daemon_types import (
    Dnf5DaemonValidationError,
    OfflineTransactionPhase,
    OfflineTransactionStatus,
    _normalise_offline_finish_action,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.system_reboot import (
    LOGIND_MANAGER_INTERFACE,
    LOGIND_MANAGER_PATH,
    LOGIND_SERVICE_NAME,
    JeepneyLogindTransport,
    RebootCapability,
    SystemRebootClient,
    SystemRebootError,
)


class FakeLogindTransport:
    """In-memory deterministic systemd-logind D-Bus transport."""

    def __init__(
        self,
        *,
        can_reboot_result: object = ("yes",),
        can_reboot_error: SystemRebootError | None = None,
        reboot_error: SystemRebootError | None = None,
    ) -> None:
        self.can_reboot_result = can_reboot_result
        self.can_reboot_error = can_reboot_error
        self.reboot_error = reboot_error
        self.calls: list[tuple[str, tuple[str, ...], tuple[object, ...], int]] = []

    def call_method(
        self,
        method: str,
        signatures: tuple[str, ...],
        arguments: tuple[object, ...],
        *,
        timeout_ms: int,
    ) -> tuple[object, ...]:
        self.calls.append((method, signatures, arguments, timeout_ms))
        if method == "CanReboot":
            if self.can_reboot_error is not None:
                raise self.can_reboot_error
            return self.can_reboot_result  # type: ignore[return-value]
        if method == "Reboot":
            if self.reboot_error is not None:
                raise self.reboot_error
            return ()
        raise AssertionError(f"Unexpected logind method call: {method}")


def _client_for(
    transport: FakeLogindTransport, env: HostEnvironment
) -> SystemRebootClient:
    return SystemRebootClient(
        transport=transport,
        environment_detector=lambda: env,
        flatpak_detector=lambda: env.is_flatpak,
    )


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        (HostEnvironment.traditional(), True),
        (
            HostEnvironment(
                kind=HostEnvironmentKind.TRADITIONAL_FEDORA,
                in_container=True,
                container_booted_systemd=True,
            ),
            True,
        ),
        (HostEnvironment.flatpak(), False),
        (
            HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True),
            False,
        ),
        (
            HostEnvironment(
                kind=HostEnvironmentKind.READ_ONLY_USR, bootc_composefs=True
            ),
            False,
        ),
        (
            HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, usr_read_only=True),
            False,
        ),
        (
            HostEnvironment(
                kind=HostEnvironmentKind.UNBOOTED_CONTAINER, in_container=True
            ),
            False,
        ),
    ],
)
def test_supports_host_reboot_control_strictly_requires_traditional_fedora(
    env: HostEnvironment, expected: bool
) -> None:
    assert env.supports_host_reboot_control is expected


@pytest.mark.parametrize(
    ("raw_state", "expected", "can_trigger", "inhibited"),
    [
        ("yes", RebootCapability.YES, True, False),
        ("challenge", RebootCapability.CHALLENGE, True, False),
        ("no", RebootCapability.NO, False, False),
        ("na", RebootCapability.NA, False, False),
        ("inhibited", RebootCapability.INHIBITED, False, True),
        ("inhibitor-blocked", RebootCapability.INHIBITOR_BLOCKED, False, True),
        (
            "challenge-inhibitor-blocked",
            RebootCapability.CHALLENGE_INHIBITOR_BLOCKED,
            False,
            True,
        ),
        ("something-else", RebootCapability.UNAVAILABLE, False, False),
    ],
)
def test_query_reboot_capability_maps_logind_states(
    raw_state: str,
    expected: RebootCapability,
    can_trigger: bool,
    inhibited: bool,
) -> None:
    transport = FakeLogindTransport(can_reboot_result=(raw_state,))
    client = _client_for(transport, HostEnvironment.traditional())

    cap = client.query_reboot_capability()

    assert cap is expected
    assert cap.can_trigger_immediately is can_trigger
    assert cap.is_inhibited is inhibited
    assert transport.calls == [("CanReboot", (), (), 10_000)]


def test_query_reboot_capability_returns_unavailable_on_transport_error() -> None:
    transport = FakeLogindTransport(
        can_reboot_error=SystemRebootError("unavailable", "no bus")
    )
    client = _client_for(transport, HostEnvironment.traditional())
    assert client.query_reboot_capability() is RebootCapability.UNAVAILABLE


@pytest.mark.parametrize(
    "env",
    [
        HostEnvironment.flatpak(),
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, bootc_composefs=True),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, usr_read_only=True),
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER, in_container=True),
    ],
)
def test_reboot_client_never_touches_logind_outside_traditional_host(
    env: HostEnvironment,
) -> None:
    transport = FakeLogindTransport(can_reboot_result=("yes",))
    client = _client_for(transport, env)

    assert client.query_reboot_capability() is RebootCapability.UNAVAILABLE
    with pytest.raises(SystemRebootError) as exc_info:
        client.trigger_reboot()

    assert transport.calls == []
    if env.is_flatpak:
        assert "Flatpak" in exc_info.value.title
    else:
        assert "unavailable" in exc_info.value.title.lower()


def test_flatpak_detector_overrides_host_environment_detector() -> None:
    transport = FakeLogindTransport(can_reboot_result=("yes",))
    client = SystemRebootClient(
        transport=transport,
        environment_detector=HostEnvironment.traditional,
        flatpak_detector=lambda: True,
    )

    assert client.query_reboot_capability() is RebootCapability.UNAVAILABLE
    with pytest.raises(SystemRebootError) as exc_info:
        client.trigger_reboot()
    assert "Flatpak" in exc_info.value.title
    assert transport.calls == []


@pytest.mark.parametrize("state", ["yes", "challenge"])
def test_trigger_reboot_invokes_logind_reboot_with_interactive_true(state: str) -> None:
    transport = FakeLogindTransport(can_reboot_result=(state,))
    client = _client_for(transport, HostEnvironment.traditional())

    client.trigger_reboot()

    assert transport.calls == [
        ("CanReboot", (), (), 10_000),
        ("Reboot", ("b",), (True,), 120_000),
    ]


@pytest.mark.parametrize(
    "state", ["inhibited", "inhibitor-blocked", "challenge-inhibitor-blocked"]
)
def test_trigger_reboot_reports_inhibitor_locks_without_sending_reboot(
    state: str,
) -> None:
    transport = FakeLogindTransport(can_reboot_result=(state,))
    client = _client_for(transport, HostEnvironment.traditional())

    with pytest.raises(SystemRebootError) as exc_info:
        client.trigger_reboot()

    assert "inhibited" in exc_info.value.title.lower()
    assert transport.calls == [("CanReboot", (), (), 10_000)]


@pytest.mark.parametrize("state", ["no", "na"])
def test_trigger_reboot_reports_disallowed_session_without_sending_reboot(
    state: str,
) -> None:
    transport = FakeLogindTransport(can_reboot_result=(state,))
    client = _client_for(transport, HostEnvironment.traditional())

    with pytest.raises(SystemRebootError) as exc_info:
        client.trigger_reboot()

    assert state in exc_info.value.detail
    assert transport.calls == [("CanReboot", (), (), 10_000)]


def test_jeepney_logind_transport_uses_one_shot_bus_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def fake_call_system_bus_once(*args: object, **kwargs: object):
        calls.append((args, kwargs))
        return ("yes",)

    monkeypatch.setattr(
        "dendro.core.system_reboot.call_system_bus_once",
        fake_call_system_bus_once,
    )

    transport = JeepneyLogindTransport()
    result = transport.call_method("CanReboot", (), (), timeout_ms=10_000)

    assert result == ("yes",)
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args == (
        LOGIND_SERVICE_NAME,
        LOGIND_MANAGER_PATH,
        LOGIND_MANAGER_INTERFACE,
        "CanReboot",
        (),
        (),
    )
    assert kwargs["timeout_ms"] == 10_000
    assert kwargs["enable_fds"] is False


def test_jeepney_logind_transport_wire_roundtrip_and_error_mapping(tmp_path) -> None:
    from tests._dbus_wire_harness import FakeDBusDaemon

    sock_path = tmp_path / "system.sock"
    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register(
            LOGIND_MANAGER_INTERFACE,
            "CanReboot",
            lambda _msg, _bus: ("s", ("yes",)),
        )
        daemon.register_error(
            LOGIND_MANAGER_INTERFACE,
            "Reboot",
            "org.freedesktop.DBus.Error.AccessDenied",
            "Interactive authentication required",
        )

        transport = JeepneyLogindTransport(address=daemon.address)
        assert transport.call_method("CanReboot", (), (), timeout_ms=5_000) == ("yes",)

        with pytest.raises(SystemRebootError) as exc_info:
            transport.call_method("Reboot", ("b",), (False,), timeout_ms=5_000)
        assert exc_info.value.dbus_name == "org.freedesktop.DBus.Error.AccessDenied"
        assert "authentication" in exc_info.value.detail.lower()


def test_offline_status_properties_and_finish_action_normalization() -> None:
    idle = OfflineTransactionStatus(
        pending=False,
        status="",
        phase=OfflineTransactionPhase.NONE,
    )
    assert idle.has_state is False
    assert idle.is_scheduled_for_boot is False
    assert idle.is_pre_staged is False
    assert idle.finish_action == "reboot"

    scheduled = OfflineTransactionStatus(
        pending=True,
        status="ready",
        phase=OfflineTransactionPhase.READY,
        poweroff_after=True,
        target_releasever="45",
        system_releasever="44",
    )
    assert scheduled.has_state is True
    assert scheduled.is_scheduled_for_boot is True
    assert scheduled.is_pre_staged is False
    assert scheduled.finish_action == "poweroff"

    pre_staged = OfflineTransactionStatus(
        pending=False,
        status="download-complete",
        phase=OfflineTransactionPhase.DOWNLOAD_COMPLETE,
    )
    assert pre_staged.has_state is True
    assert pre_staged.is_pre_staged is True
    assert pre_staged.is_scheduled_for_boot is False

    incomplete = OfflineTransactionStatus(
        pending=False,
        status="transaction-incomplete",
        phase=OfflineTransactionPhase.TRANSACTION_INCOMPLETE,
    )
    assert incomplete.has_state is True
    assert incomplete.is_incomplete is True

    assert _normalise_offline_finish_action(" PowerOff ") == "poweroff"
    assert _normalise_offline_finish_action("reboot") == "reboot"
    with pytest.raises(Dnf5DaemonValidationError):
        _normalise_offline_finish_action("halt")
    with pytest.raises(Dnf5DaemonValidationError):
        _normalise_offline_finish_action(123)  # type: ignore[arg-type]
