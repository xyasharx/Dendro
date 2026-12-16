"""Protocol-level and QtGui-free hardening tests for DNF workers & controller."""

from __future__ import annotations

import ast
import inspect
import json
import os
import stat
import subprocess
import threading
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from PyQt6.QtCore import QRunnable, QThreadPool

from dendro.core import backend, dnf_workers, transaction_controller
from dendro.core.dnf5daemon import (
    GOAL_INTERFACE,
    SESSION_MANAGER_INTERFACE,
    Dnf5DaemonClient,
    Dnf5DaemonError,
    Dnf5DaemonUnavailable,
    Dnf5DaemonUnsupportedError,
    DnfCompsGroup,
    DnfPackageRecord,
    OfflineTransactionPhase,
    OfflineTransactionStatus,
    RecentChangesSummary,
    TransactionExecutionResult,
    TransactionItem,
    TransactionPlan,
    TransactionRequest,
)
from dendro.core.dnf5daemon_types import DnfCompsPackage, DnfHistoryTransaction
from dendro.core.dnf_workers import (
    CompsGroupPackageMetadataWorker,
    CompsGroupsQueryWorker,
    DnfHistoryInfoWorker,
    DnfHistoryWorker,
    InstalledKernelsQueryWorker,
    OfflineBootListSignals,
    OfflineBootListWorker,
    OfflineBootLogSignals,
    OfflineBootLogWorker,
    OfflineStatusQueryWorker,
    OrphanQueryWorker,
    PackageVersionsQueryWorker,
    RecentChangesWorker,
    RemotePackageSearchWorker,
    SecurityAdvisoryWorker,
    SystemRebootWorker,
    SystemUpdatesCheckWorker,
    UserInstalledQueryWorker,
    VersionlockQueryWorker,
    get_dnf_binary_path,
    parse_remote_search_query,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.operation_gate import HostOperationGate
from dendro.core.package_metadata import FedoraCompsCatalog
from dendro.core.package_types import HistoryPackageChange
from dendro.core.system_reboot import RebootCapability, SystemRebootError
from dendro.core.transaction_controller import (
    DnfTransactionController,
    TransactionState,
    _Operation,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable
from tests.test_dnf5daemon import RecordingTransport

REPO_ROOT = Path(__file__).resolve().parent.parent


class _InlineThreadPool:
    """Deterministic pool substitute running submitted tasks immediately inline."""

    def start(self, task: Any) -> None:
        task.run()


class _ManualQueueThreadPool:
    """Deterministic pool substitute letting tests interleave queued runnables."""

    def __init__(self) -> None:
        self.queue: deque[Any] = deque()

    def start(self, task: Any) -> None:
        self.queue.append(task)

    def run_next(self) -> Any:
        task = self.queue.popleft()
        task.run()
        return task

    def run_at(self, index: int) -> Any:
        items = list(self.queue)
        task = items.pop(index)
        self.queue = deque(items)
        task.run()
        return task


def _state_of(controller: DnfTransactionController) -> TransactionState:
    """Read ``controller.state`` without mypy retaining stale enum narrowing."""
    return controller.state


def _make_plan(name: str = "htop", token: str = "plan-1") -> TransactionPlan:
    request = TransactionRequest.from_values(installs=[name])
    item = TransactionItem(
        object_type="Package",
        action="Install",
        reason="User",
        attributes={},
        package={
            "name": name,
            "version": "1.0",
            "release": "1.fc44",
            "arch": "x86_64",
        },
    )
    return TransactionPlan(
        token=token,
        session_path=f"/org/rpm/dnf/v0/session/{token}",
        request=request,
        items=(item,),
        resolver_result=0,
        warnings=(),
        critical_removals=(),
    )


@dataclass
class _StubLifecycleClient:
    """Fake ``Dnf5DaemonClient`` exposing every hook called by the controller."""

    plans: list[TransactionPlan] = field(default_factory=lambda: [_make_plan()])
    execute_result: Any = field(
        default_factory=lambda: TransactionExecutionResult(False, True)
    )
    stage_result: Any = field(
        default_factory=lambda: TransactionExecutionResult(False, True)
    )
    execute_error: BaseException | None = None
    stage_error: BaseException | None = None
    attach_error: BaseException | None = None
    close_error: BaseException | None = None
    cancel_reply: tuple[bool, str] = (False, "RPM transaction already started")
    cancel_error: BaseException | None = None
    calls: list[tuple[str, Any]] = field(default_factory=list)
    _plan_index: int = 0

    def ensure_available(self) -> None:
        self.calls.append(("ensure_available", None))

    def resolve(
        self,
        _request: TransactionRequest,
        _protected: set[str],
        *,
        allow_erasing: bool = False,
    ) -> TransactionPlan:
        self.calls.append(("resolve", allow_erasing))
        plan = self.plans[min(self._plan_index, len(self.plans) - 1)]
        self._plan_index += 1
        return plan

    def attach_progress(
        self,
        plan: TransactionPlan,
        _log: Callable[[str], None],
        _progress: Callable[[int], None],
    ) -> None:
        self.calls.append(("attach_progress", plan.token))
        if self.attach_error is not None:
            raise self.attach_error

    def detach_progress(self, plan: TransactionPlan) -> None:
        self.calls.append(("detach_progress", plan.token))

    def execute(self, plan: TransactionPlan, *, comment: str = "") -> Any:
        self.calls.append(("execute", (plan.token, comment)))
        if self.execute_error is not None:
            raise self.execute_error
        return self.execute_result

    def execute_offline(
        self,
        plan: TransactionPlan,
        *,
        download_only: bool = False,
        finish_action: str = "reboot",
        comment: str = "",
    ) -> Any:
        self.calls.append(
            ("execute_offline", (plan.token, download_only, finish_action, comment))
        )
        if self.stage_error is not None:
            raise self.stage_error
        return self.stage_result

    def close_after_execution(self, plan: TransactionPlan) -> None:
        self.calls.append(("close_after_execution", plan.token))
        if self.close_error is not None:
            raise self.close_error

    def discard(self, plan: TransactionPlan) -> None:
        self.calls.append(("discard", plan.token))

    def request_cancellation(self, plan: TransactionPlan) -> tuple[bool, str]:
        self.calls.append(("request_cancellation", plan.token))
        if self.cancel_error is not None:
            raise self.cancel_error
        return self.cancel_reply

    def clean_cache(self, cache_type: str = "all") -> None:
        self.calls.append(("clean_cache", cache_type))


def _set_traditional_no_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    class _UnavailableDaemon:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __getattr__(self, _name: str) -> Callable[..., Any]:
            def _fail(*_args: Any, **_kwargs: Any) -> Any:
                raise Dnf5DaemonUnavailable("Daemon unavailable", "offline")

            return _fail

    monkeypatch.setattr(backend, "Dnf5DaemonClient", _UnavailableDaemon)


# ---------------------------------------------------------------------------
# Public interface, __all__, AST hygiene, and real Dnf5DaemonClient wiring
# ---------------------------------------------------------------------------


def test_public_exports_and_worker_hierarchy_and_no_runtime_asserts() -> None:
    for rel_path in (
        "dendro/core/dnf_workers.py",
        "dendro/core/transaction_controller.py",
    ):
        tree = ast.parse((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        assert [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)] == []

    for mod in (dnf_workers, transaction_controller):
        exported = getattr(mod, "__all__", ())
        assert exported
        for name in exported:
            assert hasattr(mod, name), f"{mod.__name__}.__all__ missing {name}"

    for expected in (
        "OfflineBootListSignals",
        "OfflineBootListWorker",
        "OfflineBootLogSignals",
        "OfflineBootLogWorker",
        "parse_remote_search_query",
    ):
        assert expected in dnf_workers.__all__
    assert set(transaction_controller.__all__) == {
        "DnfTransactionController",
        "TransactionRequest",
        "TransactionState",
    }

    worker_classes = (
        SecurityAdvisoryWorker,
        UserInstalledQueryWorker,
        OrphanQueryWorker,
        DnfHistoryWorker,
        DnfHistoryInfoWorker,
        RecentChangesWorker,
        SystemUpdatesCheckWorker,
        RemotePackageSearchWorker,
        OfflineStatusQueryWorker,
        OfflineBootListWorker,
        OfflineBootLogWorker,
        PackageVersionsQueryWorker,
        CompsGroupsQueryWorker,
        CompsGroupPackageMetadataWorker,
        SystemRebootWorker,
        InstalledKernelsQueryWorker,
        VersionlockQueryWorker,
    )
    for cls in worker_classes:
        assert issubclass(cls, ShutdownSafeRunnable)
        assert issubclass(cls, QRunnable)
        assert callable(getattr(cls, "cancel", None))
        assert callable(getattr(cls, "run", None))
    assert OfflineBootListSignals is not None
    assert OfflineBootLogSignals is not None


def test_real_dnf5_daemon_client_signatures_match_workers_and_controller() -> None:
    expected_methods: dict[str, tuple[str, ...]] = {
        "ensure_available": (),
        "resolve": ("allow_erasing",),
        "execute": ("comment",),
        "execute_offline": ("download_only", "finish_action", "comment"),
        "attach_progress": (),
        "detach_progress": (),
        "close_after_execution": (),
        "discard": (),
        "request_cancellation": (),
        "clean_cache": (),
        "set_repository_enabled": (),
        "schedule_offline_transaction": (),
        "cancel_offline_transaction": (),
        "clean_offline_transaction": (),
        "set_offline_finish_action": (),
        "list_security_advisories": ("availability", "types"),
        "list_packages_fd": ("cancel_event",),
        "list_history": ("limit", "contains_pkgs"),
        "list_recent_changes": ("since", "include_advisory", "all_advisories"),
        "list_available_updates_with_security_advisories": ("refresh",),
        "list_available_updates": ("refresh",),
        "list_package_versions": ("arch", "installed_evr", "cancel_event"),
        "list_installed_kernels": ("cancel_event",),
        "list_groups": ("scope", "with_hidden", "patterns", "contains_pkgs", "lang"),
        "get_offline_status": (),
        "close": (),
    }
    for method_name, required_kwargs in expected_methods.items():
        method = getattr(Dnf5DaemonClient, method_name, None)
        assert callable(method), f"Dnf5DaemonClient.{method_name} missing"
        params = inspect.signature(method).parameters
        for kw in required_kwargs:
            assert kw in params, f"Dnf5DaemonClient.{method_name} missing kwarg {kw}"


def test_controller_end_to_end_with_real_dnf5_daemon_client() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(
        transport=transport,  # type: ignore[arg-type]
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    gate = HostOperationGate()
    controller = DnfTransactionController(
        client,
        lambda: {"systemd"},
        thread_pool=_InlineThreadPool(),  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    plans: list[TransactionPlan] = []
    finished: list[tuple[bool, str]] = []
    controller.plan_ready.connect(plans.append)
    controller.transaction_finished.connect(lambda ok, err: finished.append((ok, err)))

    controller.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert _state_of(controller) is TransactionState.READY
    assert len(plans) == 1
    assert gate.active is not None

    controller.execute_ready_plan(comment="Hardening check")
    assert _state_of(controller) is TransactionState.IDLE
    assert finished == [(True, "")]
    assert gate.active is None

    iface_methods = [(iface, method) for _p, iface, method, _s, _a in transport.calls]
    assert (SESSION_MANAGER_INTERFACE, "open_session") in iface_methods
    assert (GOAL_INTERFACE, "resolve") in iface_methods
    assert (GOAL_INTERFACE, "do_transaction") in iface_methods
    assert (SESSION_MANAGER_INTERFACE, "close_session") in iface_methods
    do_tx_args = [
        args
        for _p, iface, method, _s, args in transport.calls
        if iface == GOAL_INTERFACE and method == "do_transaction"
    ]
    assert do_tx_args and do_tx_args[0][0]["comment"] == "Hardening check"
    assert transport.callbacks == {}
    assert len(transport.unsubscribed) == transport._next_token
    client.close()


# ---------------------------------------------------------------------------
# dnf_workers.py hardening
# ---------------------------------------------------------------------------


def test_get_dnf_binary_path_requires_executable_regular_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    non_exec = tmp_path / "dnf5"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o644)
    as_dir = tmp_path / "dnf-dir"
    as_dir.mkdir()
    exec_bin = tmp_path / "dnf-real"
    exec_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    exec_bin.chmod(stat.S_IRWXU)

    monkeypatch.setattr(
        dnf_workers, "_is_executable_file", lambda p: p == str(exec_bin)
    )
    monkeypatch.setattr(dnf_workers.shutil, "which", lambda name: str(non_exec))
    assert get_dnf_binary_path() == ""

    monkeypatch.setattr(dnf_workers.shutil, "which", lambda name: str(as_dir))
    assert get_dnf_binary_path() == ""

    monkeypatch.setattr(dnf_workers.shutil, "which", lambda name: str(exec_bin))
    assert get_dnf_binary_path() == str(exec_bin)


def test_is_executable_file_real_fs(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.write_text("x", encoding="utf-8")
    plain.chmod(0o644)
    folder = tmp_path / "folder"
    folder.mkdir(mode=0o755)
    runnable = tmp_path / "runnable"
    runnable.write_text("x", encoding="utf-8")
    runnable.chmod(0o755)

    assert dnf_workers._is_executable_file(str(plain)) is False
    assert dnf_workers._is_executable_file(str(folder)) is False
    assert dnf_workers._is_executable_file(str(tmp_path / "missing")) is False
    assert dnf_workers._is_executable_file(str(runnable)) is True


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", ("patterns", "")),
        ("   \t\n ", ("patterns", "")),
        ("whatprovides:", ("patterns", "")),
        ("provides:   ", ("patterns", "")),
        ("whatrequires: ", ("patterns", "")),
        ("whatprovides:/usr/bin/rg", ("whatprovides", "/usr/bin/rg")),
        ("provides:pkgconfig(zlib)", ("whatprovides", "pkgconfig(zlib)")),
        ("whatrequires:libssl.so.3", ("whatrequires", "libssl.so.3")),
        ("foo whatprovides:bar", ("whatprovides", "bar")),
        ("ripgrep", ("patterns", "*ripgrep*")),
        ("fast grep", ("patterns", "*fast*grep*")),
        ("python3-*", ("patterns", "python3-*")),
    ],
)
def test_parse_remote_search_query_handles_empty_and_prefixes(
    raw: str, expected: tuple[str, str]
) -> None:
    assert parse_remote_search_query(raw) == expected


def test_remote_search_cli_passes_equals_for_whatprovides_and_whatrequires(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_traditional_no_daemon(monkeypatch)
    monkeypatch.setattr(backend, "get_dnf_binary_path", lambda: "/usr/bin/dnf5")
    monkeypatch.setattr(backend, "_is_dnf5_binary", lambda _p: True)
    seen: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen.append((cmd, kwargs["env"]))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(dnf_workers.subprocess, "run", fake_run)

    for query, expected_tail in (
        ("whatprovides:-leading-cap", ["--whatprovides=-leading-cap"]),
        ("whatrequires:libc.so.6", ["--whatrequires=libc.so.6"]),
        ("-weird-pkg", ["--", "*-weird-pkg*"]),
    ):
        worker = RemotePackageSearchWorker(query)
        worker.run()
        cmd, env = seen[-1]
        assert cmd[-len(expected_tail) :] == expected_tail
        assert "--whatprovides" not in cmd
        assert "--whatrequires" not in cmd
        assert env["LC_ALL"] == "C"
        assert env["LANG"] == "C"


def test_remote_search_validates_limit_empty_nul_and_cancel_before_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError, match="limit"):
        RemotePackageSearchWorker("vim", limit=True)

    assert RemotePackageSearchWorker("vim", limit=-5).limit == 0

    called: list[str] = []

    class _RecordingClient:
        def list_packages_fd(self, **_kwargs: Any) -> list[Any]:
            called.append("daemon")
            return []

    for query, limit in (("", 10), ("   ", 10), ("vim", 0)):
        worker = RemotePackageSearchWorker(
            query,
            limit=limit,
            client_factory=_RecordingClient,  # type: ignore[arg-type]
        )
        results: list[tuple[str, list[Any]]] = []
        worker.signals.remote_search_finished.connect(
            lambda q, pkgs, out=results: out.append((q, pkgs))
        )
        worker.run()
        assert results == [(query.strip(), [])]
    assert called == []

    nul_worker = RemotePackageSearchWorker(
        "vim\x00evil",
        client_factory=_RecordingClient,  # type: ignore[arg-type]
    )
    errors: list[str] = []
    nul_worker.signals.error_occurred.connect(lambda _p, msg: errors.append(msg))
    nul_worker.run()
    assert len(errors) == 1 and "NUL" in errors[0]
    assert called == []

    # Cancel during daemon unavailability prevents spawning CLI fallback.
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)
    monkeypatch.setattr(backend, "get_dnf_binary_path", lambda: "/usr/bin/dnf5")
    monkeypatch.setattr(
        dnf_workers.subprocess,
        "run",
        lambda *_a, **_k: called.append("cli"),
    )

    worker_cancel = RemotePackageSearchWorker("htop")

    class _CancellingDaemon:
        def list_packages_fd(self, **_kwargs: Any) -> Any:
            worker_cancel.cancel()
            raise Dnf5DaemonUnavailable("down", "down")

    monkeypatch.setattr(backend, "Dnf5DaemonClient", _CancellingDaemon)
    worker_cancel.run()
    assert called == []


def test_dnf_history_worker_c_locale_limit_cancel_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError, match="limit"):
        DnfHistoryWorker(limit=False)

    nul_errors: list[str] = []
    nul_worker = DnfHistoryWorker(package_name="bash\x00x")
    nul_worker.signals.error_occurred.connect(lambda _p, msg: nul_errors.append(msg))
    nul_worker.run()
    assert len(nul_errors) == 1 and "NUL" in nul_errors[0]

    _set_traditional_no_daemon(monkeypatch)
    monkeypatch.setattr(backend, "get_dnf_binary_path", lambda: "/usr/bin/dnf5")
    monkeypatch.setattr(backend, "_is_dnf5_binary", lambda _p: True)

    three_rows = json.dumps(
        [
            {"id": i, "command_line": f"cmd {i}", "start_time": 1700000000 + i}
            for i in (3, 2, 1)
        ]
    )
    seen_envs: list[dict[str, str]] = []

    def _run_three(_cmd: list[str], **kw: Any) -> SimpleNamespace:
        seen_envs.append(kw["env"])
        return SimpleNamespace(returncode=0, stdout=three_rows, stderr="")

    monkeypatch.setattr(dnf_workers.subprocess, "run", _run_three)

    loaded: list[list[Any]] = []
    worker = DnfHistoryWorker(limit=2)
    worker.signals.history_loaded.connect(loaded.append)
    worker.run()
    assert [e.id for e in loaded[0]] == [3, 2]
    assert seen_envs[0]["LC_ALL"] == "C" and seen_envs[0]["LANG"] == "C"

    # limit=0 keeps all rows in CLI path too.
    loaded_all: list[list[Any]] = []
    worker_all = DnfHistoryWorker(limit=0)
    worker_all.signals.history_loaded.connect(loaded_all.append)
    worker_all.run()
    assert [e.id for e in loaded_all[0]] == [3, 2, 1]

    # Cancellation between failing --json probe and table fallback stops second call.
    cli_calls: list[list[str]] = []
    worker_mid = DnfHistoryWorker()

    def _run_cancel(cmd: list[str], **_kw: Any) -> SimpleNamespace:
        cli_calls.append(cmd)
        worker_mid.cancel()
        return SimpleNamespace(
            returncode=2, stdout="", stderr='Unknown argument "--json"'
        )

    monkeypatch.setattr(dnf_workers.subprocess, "run", _run_cancel)
    mid_errors: list[str] = []
    worker_mid.signals.error_occurred.connect(lambda _p, msg: mid_errors.append(msg))
    worker_mid.run()
    assert len(cli_calls) == 1
    assert mid_errors == []

    # Cancelled daemon error does not emit error_occurred.
    worker_err = DnfHistoryWorker()

    class _ErrDaemon:
        def list_history(self, **_kw: Any) -> Any:
            worker_err.cancel()
            raise Dnf5DaemonError("boom", "boom")

    monkeypatch.setattr(backend, "Dnf5DaemonClient", _ErrDaemon)
    err_seen: list[str] = []
    worker_err.signals.error_occurred.connect(lambda _p, msg: err_seen.append(msg))
    worker_err.run()
    assert err_seen == []


def test_dnf_history_info_worker_consistent_list_type_and_no_cli_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError, match="tx_id"):
        DnfHistoryInfoWorker(True)

    # CLI path emits a Python list (matching the daemon path) and sets LC_ALL=C.
    _set_traditional_no_daemon(monkeypatch)
    monkeypatch.setattr(backend, "get_dnf_binary_path", lambda: "/usr/bin/dnf5")
    monkeypatch.setattr(backend, "_is_dnf5_binary", lambda _p: True)
    payload = json.dumps(
        [
            {
                "id": 7,
                "packages": [
                    {
                        "nevra": "htop-3.3.0-1.fc44.x86_64",
                        "action": "Install",
                        "reason": "User",
                        "repository": "fedora",
                    }
                ],
            }
        ]
    )
    envs: list[dict[str, str]] = []

    def _run_info(_cmd: list[str], **kw: Any) -> SimpleNamespace:
        envs.append(kw["env"])
        return SimpleNamespace(returncode=0, stdout=payload, stderr="")

    monkeypatch.setattr(dnf_workers.subprocess, "run", _run_info)
    cli_loaded: list[tuple[int, object]] = []
    cli_worker = DnfHistoryInfoWorker(7)
    cli_worker.signals.history_info_loaded.connect(
        lambda tx, pkgs: cli_loaded.append((tx, pkgs))
    )
    cli_worker.run()
    assert len(cli_loaded) == 1
    assert cli_loaded[0][0] == 7
    assert isinstance(cli_loaded[0][1], list)
    assert envs[0]["LC_ALL"] == "C" and envs[0]["LANG"] == "C"

    # Non-CLI environment (Flatpak / immutable) retries with limit=0 and emits list.
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        backend,
        "get_host_environment",
        lambda: HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE),
    )
    monkeypatch.setattr(
        backend, "get_dnf_binary_path", dnf_workers._DEFAULT_GET_DNF_BINARY_PATH
    )
    history_calls: list[dict[str, Any]] = []
    target_tx = DnfHistoryTransaction(
        transaction_id=42,
        command_line="install vim",
        start_time=1700000000,
        end_time=1700000001,
        status="Ok",
        altered_count=1,
        actions=("Install",),
        packages=(
            HistoryPackageChange(
                name="vim", arch="x86_64", evr="9.1-1.fc44", action="Install"
            ),
        ),
    )

    class _PagedHistoryClient:
        def list_history(self, **kw: Any) -> tuple[DnfHistoryTransaction, ...]:
            history_calls.append(kw)
            return (target_tx,) if kw.get("limit") == 0 else ()

    daemon_loaded: list[tuple[int, object]] = []
    w = DnfHistoryInfoWorker(
        42,
        client_factory=_PagedHistoryClient,  # type: ignore[arg-type]
    )
    w.signals.history_info_loaded.connect(
        lambda tx, pkgs: daemon_loaded.append((tx, pkgs))
    )
    w.run()
    assert history_calls == [{}, {"limit": 0}]
    assert isinstance(daemon_loaded[0][1], list)

    # Not found even after limit=0 emits clear not-found error instead of CLI error.
    missing_errors: list[str] = []
    w_miss = DnfHistoryInfoWorker(
        999,
        client_factory=_PagedHistoryClient,  # type: ignore[arg-type]
    )
    w_miss.signals.error_occurred.connect(lambda _tx, msg: missing_errors.append(msg))
    w_miss.run()
    assert missing_errors == ["Transaction #999 was not found in DNF5 daemon history."]


def test_recent_changes_and_orphan_and_user_installed_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError, match="since"):
        RecentChangesWorker(since=True)

    for exc in (
        Dnf5DaemonUnsupportedError("u", "u"),
        Dnf5DaemonUnavailable("d", "d"),
        Dnf5DaemonError("e", "e"),
        RuntimeError("boom"),
    ):
        worker = RecentChangesWorker()

        class _FailClient:
            def __init__(
                self, err: BaseException = exc, target: RecentChangesWorker = worker
            ) -> None:
                self._err = err
                self._target = target

            def list_recent_changes(self, **_kw: Any) -> RecentChangesSummary:
                self._target.cancel()
                raise self._err

        worker._client_factory = _FailClient  # type: ignore[assignment]
        errs: list[str] = []
        worker.signals.error_occurred.connect(lambda _p, msg, out=errs: out.append(msg))
        worker.run()
        assert errs == []

    # OrphanQueryWorker pre-cancelled skips get_dnf_binary_path and subprocess.
    invoked: list[str] = []
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    def _record_bin() -> str:
        invoked.append("bin")
        return "/usr/bin/dnf5"

    def _record_run(*_a: Any, **_k: Any) -> SimpleNamespace:
        invoked.append("run")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(backend, "get_dnf_binary_path", _record_bin)
    monkeypatch.setattr(dnf_workers.subprocess, "run", _record_run)
    orphan_pre = OrphanQueryWorker()
    orphan_pre.cancel()
    orphan_pre.run()
    assert invoked == []

    # UserInstalledQueryWorker cancels before CLI fallback on daemon unavailability.
    closed: list[str] = []
    ui_worker = UserInstalledQueryWorker()

    class _UiFailClient:
        def list_packages_fd(self, **_kw: Any) -> Any:
            ui_worker.cancel()
            raise Dnf5DaemonUnavailable("down", "down")

        def close(self) -> None:
            closed.append("closed")

    ui_worker._client_factory = _UiFailClient  # type: ignore[assignment]
    ui_worker.run()
    assert closed == ["closed"]
    assert invoked == []


def test_security_advisory_and_updates_workers_honor_hooks_and_surface_typeerror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)
    closed: list[str] = []

    class _HookedAdvisoryClient:
        def list_security_advisories(self) -> tuple[str, ...]:
            return ("FEDORA-2026-99",)

        def close(self) -> None:
            closed.append("closed")

    monkeypatch.setattr(backend, "Dnf5DaemonClient", _HookedAdvisoryClient)
    adv_worker = SecurityAdvisoryWorker()
    adv_loaded: list[list[Any]] = []
    adv_worker.signals.security_advisories_loaded.connect(adv_loaded.append)
    adv_worker.run()
    assert adv_loaded == [["FEDORA-2026-99"]]
    assert closed == ["closed"]

    sample_update = (
        DnfPackageRecord(
            name="curl",
            epoch="0",
            version="8.10",
            release="1.fc44",
            arch="x86_64",
            repository="updates",
        ),
    )

    # Zero-arg advisory stub is detected via signature inspection.
    zero_arg_calls: list[str] = []

    class _ZeroArgAdvisoryClient:
        def list_available_updates(self, refresh: bool = False) -> tuple[Any, ...]:
            return sample_update

        def list_security_advisories(self) -> tuple[Any, ...]:
            zero_arg_calls.append("called")
            return ()

    u_zero = SystemUpdatesCheckWorker(
        client_factory=_ZeroArgAdvisoryClient  # type: ignore[arg-type]
    )
    u_zero_loaded: list[Any] = []
    u_zero.signals.system_updates_loaded.connect(u_zero_loaded.append)
    u_zero.run()
    assert zero_arg_calls == ["called"]
    assert len(u_zero_loaded) == 1

    # Internal TypeError inside keyword-accepting list_security_advisories must NOT be swallowed.
    class _BuggyAdvisoryClient:
        def __init__(self) -> None:
            self.calls = 0

        def list_available_updates(self, refresh: bool = False) -> tuple[Any, ...]:
            return sample_update

        def list_security_advisories(
            self, *, availability: str = "all", types: tuple[str, ...] = ()
        ) -> tuple[Any, ...]:
            self.calls += 1
            raise TypeError("internal serializer bug")

    buggy = _BuggyAdvisoryClient()
    u_bug = SystemUpdatesCheckWorker(
        client_factory=lambda: buggy  # type: ignore[arg-type, return-value]
    )
    u_errors: list[str] = []
    u_bug.signals.error_occurred.connect(lambda _p, msg: u_errors.append(msg))
    u_bug.run()
    assert buggy.calls == 1
    assert len(u_errors) == 1 and "internal serializer bug" in u_errors[0]


def test_comps_workers_filtering_sorting_fallback_error_and_evr_tiebreak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        backend,
        "get_host_environment",
        lambda: HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE),
    )
    groups = (
        DnfCompsGroup(
            groupid="zeta",
            name="Zeta Tools",
            uservisible=True,
            order_int=20,
            packages=(DnfCompsPackage(name="ripgrep"),),
        ),
        DnfCompsGroup(
            groupid="alpha-dev",
            name="Alpha Dev",
            uservisible=True,
            order_int=10,
            packages=(DnfCompsPackage(name="gcc"), DnfCompsPackage(name="ripgrep")),
        ),
        DnfCompsGroup(
            groupid="beta-other",
            name="Beta Other",
            uservisible=True,
            order_int=5,
            packages=(DnfCompsPackage(name="nano"),),
        ),
    )
    monkeypatch.setattr(
        FedoraCompsCatalog,
        "load_local_comps_groups",
        lambda _self, lang="": groups,
    )
    loaded: list[tuple[tuple[DnfCompsGroup, ...], str]] = []
    w = CompsGroupsQueryWorker(patterns=("*dev", "zeta"), contains_pkgs=("ripgrep",))
    w.signals.groups_loaded.connect(lambda g, notice: loaded.append((g, notice)))
    w.run()
    assert [g.groupid for g in loaded[0][0]] == ["alpha-dev", "zeta"]

    # Local fallback exception emits failed instead of escaping unhandled.
    monkeypatch.setattr(
        FedoraCompsCatalog,
        "load_local_comps_groups",
        lambda _self, lang="": (_ for _ in ()).throw(RuntimeError("corrupt cache")),
    )
    failed: list[tuple[str, str]] = []
    w_fail = CompsGroupsQueryWorker()
    w_fail.signals.failed.connect(lambda t, d: failed.append((t, d)))
    w_fail.run()
    assert len(failed) == 1 and "corrupt cache" in failed[0][1]

    # CompsGroupPackageMetadataWorker ignores junk records, sanitizes size/epoch,
    # and breaks same-arch ties by EVR.
    host_arch = os.uname().machine
    meta_records: list[Any] = [
        "not-a-mapping",
        {"name": "", "version": "1.0"},
        {
            "name": "clang",
            "epoch": "(none)",
            "version": "18.0",
            "release": "1.fc44",
            "arch": host_arch,
            "install_size": -50,
            "summary": "old",
        },
        {
            "name": "clang",
            "epoch": "0",
            "version": "19.2",
            "release": "1.fc44",
            "arch": host_arch,
            "install_size": True,
            "summary": "new",
        },
        {
            "name": "cmake",
            "epoch": "0",
            "version": "3.30",
            "release": "1.fc44",
            "arch": host_arch,
            "install_size": "not-an-int",
            "summary": "build",
        },
    ]

    class _MetaClient:
        def list_packages_fd(self, **_kw: Any) -> Iterator[Any]:
            yield from meta_records

    meta_out: list[tuple[str, dict[str, dict[str, Any]]]] = []
    mw = CompsGroupPackageMetadataWorker(
        "c-dev",
        ("clang", "cmake"),
        client_factory=_MetaClient,  # type: ignore[arg-type]
    )
    mw.signals.loaded.connect(lambda gid, data: meta_out.append((gid, data)))
    mw.run()
    assert meta_out[0][1]["clang"]["version"] == "19.2"
    assert meta_out[0][1]["clang"]["install_size"] == 0
    assert meta_out[0][1]["cmake"]["install_size"] == 0


def test_reboot_and_offline_and_kernel_and_version_workers_close_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    events: list[str] = []

    class _OfflineClient:
        def get_offline_status(self) -> OfflineTransactionStatus:
            return OfflineTransactionStatus(
                pending=True, status="ready", phase=OfflineTransactionPhase.READY
            )

        def close(self) -> None:
            events.append("offline-closed")

    class _RebootClient:
        def query_reboot_capability(self) -> RebootCapability:
            raise RuntimeError("logind blip")

        def trigger_reboot(self, *, interactive: bool = True) -> None:
            raise SystemRebootError("Denied", "inhibited")

        def close(self) -> None:
            events.append("reboot-closed")

    ow = OfflineStatusQueryWorker(
        client_factory=_OfflineClient,  # type: ignore[arg-type]
        reboot_client_factory=_RebootClient,  # type: ignore[arg-type]
    )
    ow_failed: list[str] = []
    ow.signals.failed.connect(lambda _t, d: ow_failed.append(d))
    ow.run()
    assert events == ["reboot-closed", "offline-closed"]
    assert ow_failed and "logind blip" in ow_failed[0]

    events.clear()
    rw = SystemRebootWorker(reboot_client_factory=_RebootClient)  # type: ignore[arg-type]
    rw_failed: list[tuple[str, str]] = []
    rw.signals.failed.connect(lambda t, d: rw_failed.append((t, d)))
    rw.run()
    assert events == ["reboot-closed"]
    assert rw_failed == [("Denied", "inhibited")]

    # InstalledKernelsQueryWorker closes owned client, never caller-supplied client.
    class _KernelClient:
        def __init__(self, tag: str) -> None:
            self.tag = tag

        def list_installed_kernels(self, **_kw: Any) -> tuple[str, ...]:
            return ("6.12.0",)

        def close(self) -> None:
            events.append(f"kernel-closed:{self.tag}")

    events.clear()
    shared = _KernelClient("shared")
    kw_shared = InstalledKernelsQueryWorker(client=shared)  # type: ignore[arg-type]
    kw_shared.run()
    assert events == []

    kw_owned = InstalledKernelsQueryWorker(
        client_factory=lambda: _KernelClient("owned")  # type: ignore[arg-type, return-value]
    )
    kw_owned.run()
    assert events == ["kernel-closed:owned"]

    # PackageVersionsQueryWorker honors backend.Dnf5DaemonClient & Flatpak override.
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: True)
    seen_env_flags: list[bool] = []

    class _FakeDefaultClient:
        def __init__(self, **kw: Any) -> None:
            seen_env_flags.append(bool(kw))

        def list_package_versions(self, *_a: Any, **_kw: Any) -> tuple[str, ...]:
            return ("1.0",)

        def close(self) -> None:
            events.append("versions-closed")

    events.clear()
    monkeypatch.setattr(backend, "Dnf5DaemonClient", _FakeDefaultClient)
    pv = PackageVersionsQueryWorker("bash")
    pv_loaded: list[tuple[str, Any]] = []
    pv.signals.loaded.connect(lambda n, v: pv_loaded.append((n, v)))
    pv.run()
    assert pv_loaded == [("bash", ("1.0",))]
    assert events == ["versions-closed"]


# ---------------------------------------------------------------------------
# transaction_controller.py hardening
# ---------------------------------------------------------------------------


def test_owned_thread_pool_reserves_at_least_two_threads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_max = QThreadPool.maxThreadCount
    monkeypatch.setattr(QThreadPool, "maxThreadCount", lambda self: 1)
    set_counts: list[int] = []
    original_set = QThreadPool.setMaxThreadCount

    def _record_set(self: QThreadPool, count: int) -> None:
        set_counts.append(count)
        original_set(self, count)

    monkeypatch.setattr(QThreadPool, "setMaxThreadCount", _record_set)
    ctrl = DnfTransactionController(
        _StubLifecycleClient(),  # type: ignore[arg-type]
        set,
    )
    try:
        assert set_counts == [2]
        assert original_max(ctrl._thread_pool) == 2
    finally:
        ctrl.shutdown()


@pytest.mark.parametrize("mode", ["execute", "stage"])
@pytest.mark.parametrize(
    ("primary_error", "cleanup_error", "expected_snippet"),
    [
        (RuntimeError("socket broken"), None, "socket broken"),
        (
            RuntimeError("socket broken"),
            OSError("close failed"),
            "Session cleanup also failed: OSError: close failed",
        ),
        (
            Dnf5DaemonError("RPM failed", "bad sig"),
            RuntimeError("detach boom"),
            "Session cleanup also failed: RuntimeError: detach boom",
        ),
    ],
)
def test_unexpected_execute_and_stage_errors_always_close_session(
    mode: str,
    primary_error: BaseException,
    cleanup_error: BaseException | None,
    expected_snippet: str,
) -> None:
    plan = _make_plan("vim", "plan-err")
    client = _StubLifecycleClient(plans=[plan], close_error=cleanup_error)
    if mode == "execute":
        client.execute_error = primary_error
    else:
        client.stage_error = primary_error

    gate = HostOperationGate()
    ctrl = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=_InlineThreadPool(),  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    finished: list[tuple[bool, str]] = []
    ctrl.transaction_finished.connect(lambda ok, detail: finished.append((ok, detail)))

    ctrl.resolve(plan.request)
    if mode == "execute":
        ctrl.execute_ready_plan()
    else:
        ctrl.stage_ready_plan()

    assert ("close_after_execution", "plan-err") in client.calls
    assert ctrl.state is TransactionState.IDLE
    assert ctrl.has_ready_plan is False
    assert gate.active is None
    assert len(finished) == 1 and finished[0][0] is False
    assert expected_snippet in finished[0][1]


@pytest.mark.parametrize(
    ("bad_result", "expected_text"),
    [
        (
            TransactionExecutionResult(True, False),
            "failure status",
        ),
        (
            "unexpected-string",
            "unexpected transaction result (str)",
        ),
    ],
)
def test_failed_or_malformed_execution_result_fails_and_closes(
    bad_result: Any, expected_text: str
) -> None:
    plan = _make_plan("git", "plan-bad")
    client = _StubLifecycleClient(plans=[plan], execute_result=bad_result)
    ctrl = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=_InlineThreadPool(),  # type: ignore[arg-type]
    )
    finished: list[tuple[bool, str]] = []
    ctrl.transaction_finished.connect(lambda ok, detail: finished.append((ok, detail)))

    ctrl.resolve(plan.request)
    ctrl.execute_ready_plan()

    assert ("close_after_execution", "plan-bad") in client.calls
    assert ctrl.state is TransactionState.IDLE
    assert len(finished) == 1 and finished[0][0] is False
    assert expected_text in finished[0][1]


def test_operations_after_shutdown_and_slot_errors_never_strand_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _StubLifecycleClient()
    gate = HostOperationGate()
    ctrl = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=_InlineThreadPool(),  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    assert ctrl.shutdown() is True

    with pytest.raises(Dnf5DaemonError, match="shut down"):
        ctrl.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert ctrl.state is TransactionState.IDLE
    assert gate.active is None
    assert ctrl._operations == {}

    with pytest.raises(Dnf5DaemonError, match="shut down"):
        ctrl.clean_cache()
    assert ctrl.state is TransactionState.IDLE
    assert gate.active is None

    # Partial connect_scoped_signal failure unwinds _operations, _tasks, and gate.
    ctrl2 = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=_InlineThreadPool(),  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    connect_calls = 0
    real_connect = transaction_controller.connect_scoped_signal

    def _fail_second(*args: Any, **kwargs: Any) -> Any:
        nonlocal connect_calls
        connect_calls += 1
        if connect_calls == 2:
            raise RuntimeError("signal connect exploded")
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(transaction_controller, "connect_scoped_signal", _fail_second)
    with pytest.raises(Dnf5DaemonError, match="signal connect exploded"):
        ctrl2.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert ctrl2.state is TransactionState.IDLE
    assert gate.active is None
    assert ctrl2._operations == {}
    assert ctrl2._tasks == {}
    monkeypatch.setattr(transaction_controller, "connect_scoped_signal", real_connect)

    # None thread pool also unwinds instead of silently stalling.
    ctrl2._thread_pool = None  # type: ignore[assignment]
    with pytest.raises(Dnf5DaemonError, match="worker scheduler is unavailable"):
        ctrl2.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert ctrl2.state is TransactionState.IDLE
    assert gate.active is None

    # execute_ready_plan unwinds to READY without calling detach_progress if
    # progress_changed.emit raises before attach_progress runs (e.g., deleted
    # QObject RuntimeError; avoid raising inside a live C++ Qt slot which calls
    # PyQt6's qFatal abort hook).
    class _FailingEmitter:
        def emit(self, *_args: Any) -> None:
            raise RuntimeError("wrapped C/C++ object has been deleted")

    class _FailingProgressController(DnfTransactionController):
        @property
        def progress_changed(self) -> Any:  # type: ignore[override]
            return _FailingEmitter()

    plan = _make_plan("fd-find", "plan-slot")
    client3 = _StubLifecycleClient(plans=[plan])
    ctrl3 = _FailingProgressController(
        client3,  # type: ignore[arg-type]
        set,
        thread_pool=_ManualQueueThreadPool(),  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    ctrl3.resolve(plan.request)
    ctrl3._thread_pool.run_next()  # type: ignore[attr-defined]
    assert ctrl3.state is TransactionState.READY

    with pytest.raises(RuntimeError, match="has been deleted"):
        ctrl3.execute_ready_plan()
    assert ctrl3.state is TransactionState.READY
    assert gate.active is not None
    assert not any(call[0] == "detach_progress" for call in client3.calls)
    assert ctrl3.shutdown() is True
    assert gate.active is None


def test_stale_cancel_for_finished_plan_cannot_corrupt_next_plan_state() -> None:
    plan_a = _make_plan("htop", "plan-a")
    plan_b = _make_plan("bat", "plan-b")
    client = _StubLifecycleClient(plans=[plan_a, plan_b])
    pool = _ManualQueueThreadPool()
    gate = HostOperationGate()
    ctrl = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=pool,  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    discarded: list[bool] = []
    logs: list[str] = []
    ctrl.plan_discarded.connect(lambda: discarded.append(True))
    ctrl.log_received.connect(logs.append)

    # Resolve & start Plan A execution, then queue cancellation.
    ctrl.resolve(plan_a.request)
    pool.run_next()
    ctrl.execute_ready_plan()
    ctrl.request_cancellation()
    assert ctrl.state is TransactionState.CANCELLING
    assert len(pool.queue) == 2  # [execute_a, cancel_a]

    # Plan A finishes BEFORE cancel_a runs -> stale cancel_a is dropped.
    pool.run_at(0)
    assert _state_of(ctrl) is TransactionState.IDLE
    assert ctrl._operations == {}

    # Now start Plan B resolve and request cancellation -> CANCELLING (no plan yet).
    ctrl.resolve(plan_b.request)
    ctrl.request_cancellation()
    assert _state_of(ctrl) is TransactionState.CANCELLING
    assert len(pool.queue) == 2  # [stale cancel_a, resolve_b]

    # Running the queued stale cancel_a is a complete no-op.
    log_count_before = len(logs)
    pool.run_at(0)
    assert _state_of(ctrl) is TransactionState.CANCELLING
    assert len(logs) == log_count_before

    # Even a directly delivered stale cancel reply for plan_a cannot flip state.
    ctrl._operations[999] = _Operation("cancel", "cancel package transaction", plan_a)
    ctrl._on_task_succeeded(999, (False, "too late"))
    assert _state_of(ctrl) is TransactionState.CANCELLING

    ctrl._operations[1000] = _Operation("cancel", "cancel package transaction", plan_a)
    ctrl._on_task_failed(1000, Dnf5DaemonError("err", "stale err"))
    assert _state_of(ctrl) is TransactionState.CANCELLING

    # Plan B finishes resolving and is cleanly discarded.
    pool.run_next()  # resolve_b -> queues discard_b
    pool.run_next()  # discard_b
    assert discarded == [True]
    assert _state_of(ctrl) is TransactionState.IDLE
    assert gate.active is None


def test_shutdown_validates_timeout_and_respects_shared_vs_owned_pool() -> None:
    gate = HostOperationGate()
    pool = _ManualQueueThreadPool()
    client = _StubLifecycleClient()
    ctrl_shared = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=pool,  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    with pytest.raises(TypeError, match="timeout_ms"):
        ctrl_shared.shutdown(timeout_ms=True)

    # While a task is still active on a shared pool, shutdown keeps the gate held.
    ctrl_shared.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert gate.active is not None
    assert ctrl_shared.shutdown() is True
    assert gate.active is not None
    gate.release("dnf5-daemon")

    # On a shared pool when READY (no task in flight), shutdown releases the gate.
    ctrl_ready = DnfTransactionController(
        client,  # type: ignore[arg-type]
        set,
        thread_pool=pool,  # type: ignore[arg-type]
        host_operation_gate=gate,
    )
    ctrl_ready.resolve(TransactionRequest.from_values(installs=["htop"]))
    pool.queue.clear()
    ctrl_ready._tasks.clear()
    ctrl_ready._operations.clear()
    ctrl_ready._plan = _make_plan("htop", "plan-ready")
    ctrl_ready._state = TransactionState.READY
    assert ctrl_ready.shutdown() is True
    assert ctrl_ready.state is TransactionState.IDLE
    assert ctrl_ready.has_ready_plan is False
    assert gate.active is None

    # Owned pool: shutdown waits and releases the gate once drained.
    started = threading.Event()
    release = threading.Event()

    class _BlockingClient(_StubLifecycleClient):
        def resolve(
            self,
            _request: TransactionRequest,
            _protected: set[str],
            *,
            allow_erasing: bool = False,
        ) -> TransactionPlan:
            started.set()
            assert release.wait(2.0)
            return _make_plan("htop", "plan-owned")

    ctrl_owned = DnfTransactionController(
        _BlockingClient(),  # type: ignore[arg-type]
        set,
        host_operation_gate=gate,
    )
    ctrl_owned.resolve(TransactionRequest.from_values(installs=["htop"]))
    assert started.wait(2.0)
    timer = threading.Timer(0.05, release.set)
    timer.start()
    try:
        assert ctrl_owned.shutdown(timeout_ms=2000) is True
    finally:
        timer.cancel()
    assert ctrl_owned.state is TransactionState.IDLE
    assert gate.active is None


def test_owned_pool_allows_concurrent_cancel_during_blocked_execute() -> None:
    exec_started = threading.Event()
    exec_release = threading.Event()
    cancel_reached = threading.Event()
    plan = _make_plan("htop", "plan-conc")

    class _ConcurrentClient(_StubLifecycleClient):
        def execute(self, p: TransactionPlan, *, comment: str = "") -> Any:
            exec_started.set()
            assert exec_release.wait(2.0)
            return TransactionExecutionResult(False, True)

        def request_cancellation(self, p: TransactionPlan) -> tuple[bool, str]:
            cancel_reached.set()
            exec_release.set()
            return (True, "")

    ctrl = DnfTransactionController(
        _ConcurrentClient(plans=[plan]),  # type: ignore[arg-type]
        set,
    )
    # Place plan directly into READY to avoid cross-thread Qt event loop reliance.
    ctrl._plan = plan
    ctrl._state = TransactionState.READY
    ctrl.execute_ready_plan()
    assert exec_started.wait(2.0)
    ctrl.request_cancellation()
    assert cancel_reached.wait(2.0)
    assert ctrl.shutdown(timeout_ms=2000) is True


def test_user_installed_and_orphan_cli_timeout_and_c_locale(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_traditional_no_daemon(monkeypatch)
    monkeypatch.setattr(backend, "get_dnf_binary_path", lambda: "/usr/bin/dnf5")
    envs: list[dict[str, str]] = []

    def _timeout(cmd: list[str], **kw: Any) -> Any:
        envs.append(kw["env"])
        raise subprocess.TimeoutExpired(cmd, 35)

    monkeypatch.setattr(dnf_workers.subprocess, "run", _timeout)
    for worker_cls in (UserInstalledQueryWorker, OrphanQueryWorker):
        w = worker_cls()
        errs: list[str] = []
        w.signals.error_occurred.connect(lambda _p, msg, out=errs: out.append(msg))
        w.run()
        assert len(errs) == 1
        assert envs[-1]["LC_ALL"] == "C" and envs[-1]["LANG"] == "C"
