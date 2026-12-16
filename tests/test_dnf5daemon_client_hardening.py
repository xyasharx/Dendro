"""Hardening tests for DNF5 daemon client, progress, query, and offline modules."""

from __future__ import annotations

import ast
import json
import os
import threading
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from dendro.core import (
    dnf5daemon as dnf5daemon_mod,
)
from dendro.core import (
    dnf5daemon_offline as offline_mod,
)
from dendro.core import (
    dnf5daemon_progress as progress_mod,
)
from dendro.core import (
    dnf5daemon_queries as queries_mod,
)
from dendro.core.dnf5daemon import (
    BASE_INTERFACE,
    REPOSITORY_INTERFACE,
    ROOT_PATH,
    RPM_INTERFACE,
    SESSION_MANAGER_INTERFACE,
    WRITE_TO_FD_FINISHED_SIGNAL,
    Dnf5DaemonCallError,
    Dnf5DaemonClient,
    Dnf5DaemonPlanError,
    Dnf5DaemonValidationError,
    RepositoryKeyPrompt,
    TransactionItem,
    TransactionRequest,
    _is_protected_transaction_item,
)
from dendro.core.dnf5daemon_progress import _PlanProgress, _RepositoryKeyResponder
from dendro.core.host_environment import HostEnvironment
from tests.test_dnf5daemon import RecordingTransport, _FdAndHistoryTransport


class _SentinelInterrupt(BaseException):
    """Distinct BaseException subclass for unwind testing without SIGINT."""


def _make_client(
    transport: Any | None = None,
    **kwargs: Any,
) -> Dnf5DaemonClient:
    resolved_transport: Any = (
        transport if transport is not None else RecordingTransport()
    )
    return Dnf5DaemonClient(
        transport=resolved_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        **kwargs,
    )


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _tx_item(
    name: str,
    *,
    version: str = "6.13.9",
    release: str = "200.fc44",
    arch: str = "x86_64",
) -> TransactionItem:
    return TransactionItem(
        object_type="Package",
        action="Remove",
        reason="User",
        attributes={},
        package={"name": name, "version": version, "release": release, "arch": arch},
    )


# ---------------------------------------------------------------------------
# Module exports & hygiene
# ---------------------------------------------------------------------------


def test_single_logger_and_explicit_module_exports() -> None:
    tree = ast.parse(
        Path(dnf5daemon_mod.__file__).read_text(encoding="utf-8"),
        filename=dnf5daemon_mod.__file__,
    )
    logger_assigns = [
        node
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "LOGGER" for t in node.targets)
    ]
    assert len(logger_assigns) == 1

    assert set(progress_mod.__all__) >= {
        "_Dnf5DaemonProgressMixin",
        "_PlanProgress",
        "_RepositoryKeyResponder",
    }
    assert set(queries_mod.__all__) >= {
        "RepositoryListSignals",
        "RepositoryListWorker",
        "_Dnf5DaemonQueriesMixin",
        "_create_pipe",
    }
    assert offline_mod.__all__ == ("_Dnf5DaemonOfflineMixin",)
    assert isinstance(queries_mod._CACHE_CLEAN_ACTION_DESCRIPTIONS, MappingProxyType)
    assert isinstance(queries_mod._CACHE_CLEAN_ERROR_TITLES, MappingProxyType)


# ---------------------------------------------------------------------------
# Protected transaction item checks
# ---------------------------------------------------------------------------


def test_protected_transaction_item_kernel_edge_cases() -> None:
    protected = {
        "kernel-core",
        "kernel-core-6.13.9-200.fc44.x86_64",
        "kernel-core-6.13.10-200.fc44.x86_64+debug",
        "kernel-headers",
        "kernel-headers-6.13.9-200.fc44.x86_64",
    }
    # Older installonly kernel-core may be removed safely.
    assert not _is_protected_transaction_item(
        _tx_item("kernel-core", version="6.12.1"), protected
    )
    # Running kernel without arch metadata must remain protected.
    assert _is_protected_transaction_item(
        _tx_item("kernel-core", version="6.13.9", arch=""), protected
    )
    assert _is_protected_transaction_item(
        _tx_item("kernel-core", version="6.13.10", arch=""), protected
    )
    # Non-installonly kernel companions must not bypass unversioned protection.
    assert _is_protected_transaction_item(
        _tx_item("kernel-headers", version="6.12.1"), protected
    )
    # Non-ASCII digit after '-' must not trigger installonly bypass.
    assert _is_protected_transaction_item(
        _tx_item("kernel-core", version="6.12.1"),
        {"kernel-core", "kernel-core-²"},
    )


# ---------------------------------------------------------------------------
# Client lifecycle, retry delays, session path validation, BaseException unwind
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_delays", ["0.5", b"1", (True,), (0.1, False)])
def test_retry_delays_reject_invalid_types(bad_delays: Any) -> None:
    with pytest.raises(TypeError):
        _make_client(session_limit_retry_delays=bad_delays)


@pytest.mark.parametrize(
    "bad_delays", [(-0.1,), (float("nan"),), (float("inf"),), (float("-inf"),)]
)
def test_retry_delays_reject_invalid_values(bad_delays: tuple[float, ...]) -> None:
    with pytest.raises(ValueError):
        _make_client(session_limit_retry_delays=bad_delays)


@pytest.mark.parametrize(
    "bad_path",
    [
        ROOT_PATH,
        ROOT_PATH + "/",
        ROOT_PATH + "//session",
        ROOT_PATH + "/session/",
        ROOT_PATH + "/session\x00x",
        "/org/other/session/1",
    ],
)
def test_open_session_rejects_malformed_paths_and_releases_permit(
    bad_path: str,
) -> None:
    class _BadPathTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == SESSION_MANAGER_INTERFACE and method == "open_session":
                return (bad_path,)
            return super().call(path, interface, method, signatures, arguments)

    sem = threading.BoundedSemaphore(1)
    client = _make_client(_BadPathTransport(), session_semaphore=sem)
    with pytest.raises(Dnf5DaemonCallError, match="valid session object path"):
        client.list_repositories()
    assert sem._value == 1  # type: ignore[attr-defined]


def test_open_session_rejects_bare_string_optional_metadata_types() -> None:
    sem = threading.BoundedSemaphore(1)
    client = _make_client(session_semaphore=sem)
    with pytest.raises(Dnf5DaemonValidationError, match="optional_metadata_types"):
        client._open_session(
            load_system_repo=False,
            load_available_repos=True,
            optional_metadata_types="filelists",
        )
    assert sem._value == 1  # type: ignore[attr-defined]


@pytest.mark.parametrize("fail_close", [False, True])
def test_base_exception_unwinds_sessions_and_permits(
    monkeypatch: pytest.MonkeyPatch, fail_close: bool
) -> None:
    class _InterruptTransport(RecordingTransport):
        interrupt_on: str = ""
        close_calls: int = 0

        def call(self, path, interface, method, signatures, arguments):
            if method == "close_session":
                self.close_calls += 1
                if fail_close:
                    raise Dnf5DaemonCallError("Close failed", "bus gone")
            if method == self.interrupt_on:
                raise _SentinelInterrupt("stop")
            return super().call(path, interface, method, signatures, arguments)

    sem = threading.BoundedSemaphore(1)
    transport = _InterruptTransport()
    client = _make_client(transport, session_semaphore=sem)

    # 1. open_session
    transport.interrupt_on = "open_session"
    with pytest.raises(_SentinelInterrupt):
        client.list_repositories()
    assert sem._value == 1  # type: ignore[attr-defined]

    # 2. _with_session operation
    transport.interrupt_on = ""
    before_close = transport.close_calls
    with pytest.raises(_SentinelInterrupt):
        client._with_session(
            lambda _sp: (_ for _ in ()).throw(_SentinelInterrupt("op")),
            load_system_repo=False,
            load_available_repos=False,
        )
    assert transport.close_calls == before_close + 1
    assert sem._value == 1  # type: ignore[attr-defined]

    # 3. resolve
    transport.interrupt_on = "resolve"
    before_close = transport.close_calls
    with pytest.raises(_SentinelInterrupt):
        client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert transport.close_calls == before_close + 1
    assert sem._value == 1  # type: ignore[attr-defined]

    # 4. responder.watch
    transport.interrupt_on = ""
    before_close = transport.close_calls
    monkeypatch.setattr(
        _RepositoryKeyResponder,
        "watch",
        lambda *_a, **_kw: (_ for _ in ()).throw(_SentinelInterrupt("watch")),
    )
    with pytest.raises(_SentinelInterrupt):
        client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert transport.close_calls == before_close + 1
    assert sem._value == 1  # type: ignore[attr-defined]


def test_failing_key_responder_stop_still_closes_session_and_releases_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sem = threading.BoundedSemaphore(1)
    transport = RecordingTransport()
    client = _make_client(transport, session_semaphore=sem)
    original_stop = _RepositoryKeyResponder.stop

    def _boom_stop(self: _RepositoryKeyResponder) -> None:
        original_stop(self)
        raise RuntimeError("responder stop failed")

    monkeypatch.setattr(_RepositoryKeyResponder, "stop", _boom_stop)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    client.discard(plan)
    assert sem._value == 1  # type: ignore[attr-defined]
    assert any(c[2] == "close_session" for c in transport.calls)


def test_client_close_releases_permits_even_if_transport_close_raises() -> None:
    class _FailingCloseTransport(RecordingTransport):
        def close(self) -> None:
            raise RuntimeError("socket close failed")

    sem = threading.BoundedSemaphore(1)
    client = _make_client(_FailingCloseTransport(), session_semaphore=sem)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert sem._value == 0  # type: ignore[attr-defined]
    with pytest.raises(RuntimeError, match="socket close failed"):
        client.close()
    assert plan._closed is True
    assert sem._value == 1  # type: ignore[attr-defined]


@pytest.mark.parametrize("bad_code", [1.5, 0.0, float("inf"), float("nan")])
def test_resolve_rejects_float_result_codes_and_closes_session(bad_code: float) -> None:
    sem = threading.BoundedSemaphore(1)
    transport = RecordingTransport()
    transport.resolve_result = bad_code  # type: ignore[assignment]
    client = _make_client(transport, session_semaphore=sem)
    with pytest.raises(Dnf5DaemonCallError, match="floating-point"):
        client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert sem._value == 1  # type: ignore[attr-defined]
    assert transport.calls[-1][2] == "close_session"


def test_declined_key_notices_are_scoped_per_session_and_sanitized() -> None:
    client = _make_client()
    client._report_declined_key(
        RepositoryKeyPrompt(
            session_path=f"{ROOT_PATH}/s1",
            key_id="KEY1\nFAKE",
            user_ids=("uid",),
            fingerprint="FP1\x1b[31m",
            key_url="https://example.invalid",
        )
    )
    client._report_declined_key(
        RepositoryKeyPrompt(
            session_path=f"{ROOT_PATH}/s2",
            key_id="KEY2",
            user_ids=("uid",),
            fingerprint="FP2",
            key_url="https://example.invalid",
        )
    )
    s1 = client.take_declined_key_notices(session_path=f"{ROOT_PATH}/s1")
    assert len(s1) == 1
    assert "\n" not in s1[0] and "\x1b" not in s1[0]
    assert "KEY1 FAKE" in s1[0]
    # s2 remains intact after draining s1.
    s2 = client.take_declined_key_notices()
    assert len(s2) == 1 and "KEY2" in s2[0]
    assert client.take_declined_key_notices() == ()


# ---------------------------------------------------------------------------
# Progress & key responder hardening
# ---------------------------------------------------------------------------


def test_plan_progress_download_end_status_and_sanitization() -> None:
    session = f"{ROOT_PATH}/s1"
    logs: list[str] = []
    percents: list[int] = []
    tracker = _PlanProgress(session, logs.append, percents.append)
    tracker.download_add_new((session, "d1", "pkg1", 100))
    tracker.download_add_new((session, "d2", "pkg2", 100))
    logs.clear()

    # TransferStatus::ALREADYEXISTS (1) is not a failure.
    tracker.download_end((session, "d1", 1, "Already downloaded"))
    assert logs == []
    assert percents[-1] == 15

    # TransferStatus::SUCCESSFUL (0) finishes remaining entry to 30%.
    tracker.download_end((session, "d2", 0, ""))
    assert logs == []
    assert percents[-1] == 30

    # TransferStatus::ERROR (2) logs a sanitized single line.
    tracker.download_end((session, "d3", 2, "mirror down\nFake: ok\x1b[0m"))
    assert logs == ["Download failed: mirror down Fake: ok [0m\n"]


def test_plan_progress_bounds_floats_huge_ints_and_duplicate_completion() -> None:
    session = f"{ROOT_PATH}/s1"
    logs: list[str] = []
    percents: list[int] = []
    tracker = _PlanProgress(session, logs.append, percents.append)

    # Floats rejected.
    tracker.download_add_new((session, "bad", "pkg", 10.5))
    tracker.download_add_new((session, "bad2", "pkg", float("nan")))
    assert logs == []

    # Unknown-size download (total == 0) must not push progress past 30%.
    tracker.download_add_new((session, "known", "pkg", 100))
    tracker.download_progress((session, "unknown", 0, 10_000))
    assert percents == []

    # Huge ints do not raise OverflowError; phases stay clamped to [30, 90, 100].
    huge = 10**400
    tracker.download_progress((session, "known", huge, huge // 2))
    assert percents[-1] == 15
    tracker.transaction_before_begin((session, 1))
    tracker.transaction_action_stop((session, "a", 1))
    tracker.transaction_action_stop((session, "b", 1))
    assert percents[-1] == 90
    tracker.transaction_verify_progress((session, huge // 2, huge))
    assert percents[-1] == 95

    # Later True cannot overwrite an earlier False completion signal.
    logs.clear()
    tracker.transaction_after_complete((session, False))
    tracker.transaction_after_complete((session, True))
    assert tracker.completion_status() == (True, False)
    assert logs == ["RPM transaction reported a failure.\n"]


def test_key_responder_filters_session_path_and_stop_race() -> None:
    confirmations: list[tuple[str, str, bool]] = []
    declined: list[RepositoryKeyPrompt] = []
    imported: list[tuple[Any, ...]] = []
    responder = _RepositoryKeyResponder(
        confirm=lambda sp, kid, ok: confirmations.append((sp, kid, ok)),
        automatic=lambda: True,
        imported=imported.append,
        declined=declined.append,
    )
    transport: Any = RecordingTransport()
    session_a = f"{ROOT_PATH}/a"
    session_b = f"{ROOT_PATH}/b"
    responder.watch(transport, session_a)

    # Wrong session path is ignored for both request and imported signals.
    responder._requested((session_b, "KEYB", ["u"], "FP", "https://k", 0))
    responder._reported_imported((session_b, "KEYB", "FP"))
    assert confirmations == []
    assert imported == []

    # Matching session path is accepted.
    responder._requested((session_a, "KEYA", ["u"], "FP", "https://k", 0))
    assert confirmations == [(session_a, "KEYA", True)]

    # Race: stop() invoked while subscribe() is in flight drops the new token.
    race_responder = _RepositoryKeyResponder(
        confirm=lambda *_a: None,
        automatic=lambda: False,
    )

    class _RacingTransport(RecordingTransport):
        def subscribe(self, path, interface, signal, callback):
            token = super().subscribe(path, interface, signal, callback)
            race_responder.stop()
            return token

    race_transport: Any = _RacingTransport()
    race_responder.watch(race_transport, session_a)
    assert race_transport.callbacks == {}
    assert len(race_transport.unsubscribed) == 1

    # After stop(), signals are ignored.
    responder.stop()
    responder._requested((session_a, "KEYC", ["u"], "FP", "https://k", 0))
    assert len(confirmations) == 1


def test_attach_progress_rejects_plan_invalidated_during_subscribe_and_detach_no_transport() -> (
    None
):
    client = _make_client()
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    transport: RecordingTransport = client._transport  # type: ignore[assignment]
    original_subscribe = transport.subscribe

    def _invalidate_mid_subscribe(path, interface, signal, callback):
        token = original_subscribe(path, interface, signal, callback)
        if signal == "download_progress":
            plan._closed = True
        return token

    transport.subscribe = _invalidate_mid_subscribe  # type: ignore[method-assign]
    with pytest.raises(Dnf5DaemonPlanError, match="discarded") as exc_info:
        client.attach_progress(plan, lambda _l: None, lambda _p: None)
    assert exc_info.value.title == "Transaction preview expired"
    assert plan.token not in client._subscriptions
    # All 10 progress tokens were rolled back; only key watches remain.
    callbacks: dict[tuple[Any, ...], Any] = transport.callbacks  # type: ignore[assignment]
    assert {t[2] for t in callbacks} == {
        "repo_key_import_request",
        "repo_key_imported",
    }

    # detach_progress does not spawn a new transport when _transport is None.
    client._subscriptions[plan.token] = ["stale-token"]
    client._transport = None
    client.detach_progress(plan)
    assert plan.token not in client._subscriptions
    assert client._transport is None


def test_finalize_plan_closes_plan_on_base_exception_in_detach(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sem = threading.BoundedSemaphore(1)
    client = _make_client(session_semaphore=sem)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    monkeypatch.setattr(
        client,
        "detach_progress",
        lambda _p: (_ for _ in ()).throw(_SentinelInterrupt("detach")),
    )
    with pytest.raises(_SentinelInterrupt):
        client.close_after_execution(plan)
    assert plan._closed is True
    assert sem._value == 1  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Queries: FD stream bounds, stall recovery, thread start failure, validation
# ---------------------------------------------------------------------------


def test_list_packages_fd_enforces_line_stream_and_record_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Line limit exceeded (even with daemon reporting Broken pipe).
    monkeypatch.setattr(queries_mod, "_MAX_FD_LINE_BYTES", 64)
    big_line = (json.dumps({"name": "a" * 200}) + "\n").encode("utf-8")
    client = _make_client(_FdAndHistoryTransport(fd_chunks=[big_line]))
    with pytest.raises(Dnf5DaemonCallError, match="record exceeded 64 bytes"):
        client.list_packages_fd(scope="installed")

    # 2. Unterminated line exceeding line limit.
    client2 = _make_client(_FdAndHistoryTransport(fd_chunks=[b"{" + b"a" * 200]))
    with pytest.raises(Dnf5DaemonCallError, match="record exceeded 64 bytes"):
        client2.list_packages_fd(scope="installed")

    # 3. Record count limit.
    monkeypatch.setattr(queries_mod, "_MAX_FD_LINE_BYTES", 1024)
    monkeypatch.setattr(queries_mod, "_MAX_FD_RECORDS", 2)
    three = b'{"name":"a"}\n{"name":"b"}\n{"name":"c"}\n'
    client3 = _make_client(_FdAndHistoryTransport(fd_chunks=[three]))
    with pytest.raises(Dnf5DaemonCallError, match="exceeded 2 records"):
        client3.list_packages_fd(scope="installed")

    # 4. Total stream byte limit.
    monkeypatch.setattr(queries_mod, "_MAX_FD_RECORDS", 100)
    monkeypatch.setattr(queries_mod, "_MAX_FD_STREAM_BYTES", 30)
    client4 = _make_client(_FdAndHistoryTransport(fd_chunks=[three]))
    with pytest.raises(Dnf5DaemonCallError, match="exceeded 30 bytes"):
        client4.list_packages_fd(scope="installed")


def test_list_packages_fd_stalled_writer_without_cancel_event_stops_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(queries_mod, "_FD_STREAM_JOIN_TIMEOUT_S", 0.1)
    held_fds: list[int] = []

    class _StallTransport(_FdAndHistoryTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list_fd":
                held_fds.append(os.dup(int(arguments[1])))
                return ("stall-1",)
            return super().call(path, interface, method, signatures, arguments)

    before_fds = _open_fd_count()
    transport = _StallTransport()
    client = _make_client(transport)
    start = time.monotonic()
    try:
        with pytest.raises(Dnf5DaemonCallError, match="in time") as exc_info:
            client.list_packages_fd(scope="installed")
        assert exc_info.value.title == "DNF5 daemon package stream stalled"
        elapsed = time.monotonic() - start
        assert elapsed < 3.0
        # Reader thread exited and closed read_fd, so only held_fds[0] remains open.
        assert _open_fd_count() == before_fds + 1
    finally:
        for fd in held_fds:
            os.close(fd)
    assert _open_fd_count() == before_fds
    assert transport._callbacks == []


def test_list_packages_fd_thread_start_failure_cleans_fds_and_subscription(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_start = threading.Thread.start

    def _fail_reader_start(self: threading.Thread) -> None:
        if self.name == "dendro-rpm-list-fd-reader":
            raise RuntimeError("cannot start thread")
        original_start(self)

    monkeypatch.setattr(threading.Thread, "start", _fail_reader_start)
    before_fds = _open_fd_count()
    transport = _FdAndHistoryTransport()
    client = _make_client(transport)
    with pytest.raises(RuntimeError, match="cannot start thread"):
        client.list_packages_fd(scope="installed")
    assert _open_fd_count() == before_fds
    assert transport._callbacks == []


def test_create_pipe_fallback_closes_fds_on_set_inheritable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(os, "pipe2", raising=False)
    monkeypatch.setattr(
        os,
        "set_inheritable",
        lambda _fd, _flag: (_ for _ in ()).throw(OSError("boom")),
    )
    before_fds = _open_fd_count()
    with pytest.raises(OSError, match="boom"):
        queries_mod._create_pipe()
    assert _open_fd_count() == before_fds


def test_list_packages_fd_ignores_malformed_finished_signals() -> None:
    class _MalformedSignalTransport(_FdAndHistoryTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list_fd":
                for _p, sig_iface, sig_name, cb in list(self._callbacks):
                    if (
                        sig_iface == RPM_INTERFACE
                        and sig_name == WRITE_TO_FD_FINISHED_SIGNAL
                    ):
                        # Non-bool ok ("false" would have coerced to True) and non-str id.
                        cb(("false", "transfer-42", "ignored"))
                        cb((False, 123, "ignored"))
                return super().call(path, interface, method, signatures, arguments)
            return super().call(path, interface, method, signatures, arguments)

    client = _make_client(
        _MalformedSignalTransport(fd_chunks=[b'{"name":"ok"}\n'], fd_ok=True)
    )
    records = client.list_packages_fd(scope="installed")
    assert len(records) == 1 and records[0]["name"] == "ok"


def test_query_input_validation_rejects_bare_strings_and_bad_enums() -> None:
    transport = RecordingTransport()
    client = _make_client(transport)

    with pytest.raises(Dnf5DaemonValidationError, match="scope"):
        client.list_packages_fd(scope="bogus")
    for kw in (
        {"patterns": "vim"},
        {"patterns": b"vim"},
        {"patterns": [123]},
        {"package_attrs": "name"},
        {"whatprovides": "/usr/bin/rg"},
        {"repo": "fedora"},
        {"arch": "x86_64"},
        {"optional_metadata_types": "filelists"},
    ):
        with pytest.raises(Dnf5DaemonValidationError):
            client.list_packages_fd(**kw)  # type: ignore[arg-type]

    for bad_limit in (True, False, 1.5):
        with pytest.raises(TypeError, match="latest_limit"):
            client.list_packages_fd(latest_limit=bad_limit)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="32-bit"):
        client.list_packages_fd(latest_limit=2**31)

    with pytest.raises(Dnf5DaemonValidationError, match="scope"):
        client.list_groups(scope=123)  # type: ignore[arg-type]
    with pytest.raises(Dnf5DaemonValidationError):
        client.list_groups(patterns="fonts")
    with pytest.raises(Dnf5DaemonValidationError):
        client.list_groups(attributes="groupid")

    with pytest.raises(Dnf5DaemonValidationError):
        client.list_history(package_attrs="name")
    with pytest.raises(Dnf5DaemonValidationError):
        client.list_history(transaction_attrs="id")
    with pytest.raises(Dnf5DaemonValidationError):
        client.list_recent_changes(package_attrs="name")

    # Advisory validation runs BEFORE refresh expires metadata cache.
    with pytest.raises(Dnf5DaemonValidationError, match="availability"):
        client.list_security_advisories(refresh=True, availability="bogus")
    with pytest.raises(Dnf5DaemonValidationError):
        client.list_security_advisories(refresh=True, severities="critical")
    assert not any(c[1] == BASE_INTERFACE for c in transport.calls)
    assert transport.calls == []

    # Valid negative latest_limit and uppercase scope are accepted & normalized.
    fd_transport = _FdAndHistoryTransport(fd_chunks=[])
    fd_client = _make_client(fd_transport)
    assert fd_client.list_packages_fd(scope=" AVAILABLE ", latest_limit=-1) == ()
    fd_call = next(c for c in fd_transport.calls if c[2] == "list_fd")
    assert fd_call[4][0]["scope"] == "available"
    assert fd_call[4][0]["latest-limit"] == -1


def test_query_package_capabilities_normalizes_epoch_drops_none_and_respects_cancel() -> (
    None
):
    calls: list[dict[str, Any]] = []
    client = Dnf5DaemonClient.__new__(Dnf5DaemonClient)

    def _fake_list_fd(**kwargs: Any) -> tuple[dict[str, Any], ...]:
        calls.append(kwargs)
        return (
            {
                "name": "demo",
                "epoch": "2",
                "version": "1.0",
                "release": "1.fc44",
                "arch": "x86_64",
                "provides": ["wrong"],
            },
            {
                "name": "demo",
                "epoch": "(none)",
                "version": "1.0",
                "release": "1.fc44",
                "arch": "x86_64",
                "provides": ["right", None, "  "],
            },
        )

    client.list_packages_fd = _fake_list_fd  # type: ignore[method-assign]
    caps = client.query_package_capabilities(
        "demo", arch="x86_64", epoch="0", version="1.0", release="1.fc44"
    )
    assert caps.provides == ("right",)

    # Cancel event prevents the unfiltered fallback call after an empty repo-filtered call.
    cancel = threading.Event()
    retry_calls = 0

    def _empty_then_cancel(**_kwargs: Any) -> tuple[dict[str, Any], ...]:
        nonlocal retry_calls
        retry_calls += 1
        cancel.set()
        return ()

    client.list_packages_fd = _empty_then_cancel  # type: ignore[method-assign]
    with pytest.raises(Dnf5DaemonCallError):
        client.query_package_capabilities("demo", repo_id="fedora", cancel_event=cancel)
    assert retry_calls == 1


def test_list_repositories_whitespace_name_falls_back_to_id() -> None:
    class _WhitespaceRepoTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == REPOSITORY_INTERFACE and method == "list":
                return (
                    [
                        {
                            "id": "fedora",
                            "name": "   \t  ",
                            "enabled": True,
                            "baseurl": [],
                            "repofile": "/etc/yum.repos.d/fedora.repo",
                        }
                    ],
                )
            return super().call(path, interface, method, signatures, arguments)

    repos = _make_client(_WhitespaceRepoTransport()).list_repositories()
    assert len(repos) == 1
    assert repos[0].name == "fedora"


# ---------------------------------------------------------------------------
# Offline mixin
# ---------------------------------------------------------------------------


def test_offline_transaction_pending_delegates_to_status() -> None:
    class _OfflineTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if method == "get_status":
                return (True, {"status": "ready"})
            return super().call(path, interface, method, signatures, arguments)

    assert _make_client(_OfflineTransport()).offline_transaction_pending() is True
