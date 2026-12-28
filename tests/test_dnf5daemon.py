"""Contract tests for the typed DNF5 daemon client.

These tests use a transport seam instead of a live host daemon. They verify the
public D-Bus API shape and lifecycle deterministically; Fedora integration still
needs to exercise the installed service.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro.core.dnf5daemon import (
    ADVISORY_INTERFACE,
    BASE_INTERFACE,
    GOAL_INTERFACE,
    GROUP_INTERFACE,
    HISTORY_INTERFACE,
    OFFLINE_INTERFACE,
    REPOSITORY_INTERFACE,
    ROOT_PATH,
    RPM_INTERFACE,
    SESSION_MANAGER_INTERFACE,
    WRITE_TO_FD_FINISHED_SIGNAL,
    DbusInt64,
    Dnf5DaemonCallError,
    Dnf5DaemonClient,
    Dnf5DaemonPlanError,
    Dnf5DaemonResolutionError,
    Dnf5DaemonUnavailable,
    Dnf5DaemonUnsupportedError,
    Dnf5DaemonValidationError,
    DnfCompsGroup,
    DnfCompsPackage,
    DNFGoalAction,
    DNFGoalProblem,
    DnfHistoryTransaction,
    DnfPackageRecord,
    DNFProblemRule,
    DnfSolverProblemRule,
    DnfTransactionProblem,
    JeepneyDbusTransport,
    OfflineTransactionPhase,
    OfflineTransactionStatus,
    RepositoryKeyPrompt,
    SecurityAdvisory,
    TransactionRequest,
    _key_import_arguments,
    _key_import_prompt,
    _marshal_argument,
    _marshal_variant_value,
    _parse_offline_action_result,
    _parse_offline_status,
    _single_line,
    advisory_affected_targets,
    build_available_updates_map,
)
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.package_types import split_rpm_nevra


@dataclass
class RecordingTransport:
    """In-memory implementation of the documented D-Bus client seam."""

    resolve_items: list[Any] = field(
        default_factory=lambda: [
            (
                "Package",
                "Remove",
                "User",
                {},
                {
                    "name": "systemd",
                    "epoch": "0",
                    "version": "256",
                    "release": "1.fc44",
                    "arch": "x86_64",
                },
            ),
            (
                "Package",
                "Install",
                "User",
                {},
                {
                    "name": "café-🌳",
                    "epoch": "0",
                    "version": "1",
                    "release": "1",
                    "arch": "noarch",
                },
            ),
        ]
    )
    resolve_result: int = 0
    calls: list[tuple[str, str, str, tuple[str, ...], tuple[Any, ...]]] = field(
        default_factory=list
    )
    callbacks: dict[object, Callable[[tuple[Any, ...]], None]] = field(
        default_factory=dict
    )
    unsubscribed: list[object] = field(default_factory=list)
    _next_token: int = 0

    def call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: tuple[str, ...],
        arguments: tuple[Any, ...],
    ) -> tuple[Any, ...]:
        self.calls.append(
            (path, interface, method, tuple(signatures), tuple(arguments))
        )
        if interface == SESSION_MANAGER_INTERFACE and method == "open_session":
            return (f"{ROOT_PATH}/session/42",)
        if interface == SESSION_MANAGER_INTERFACE and method == "close_session":
            # A real transport drops a session's signal subscriptions with the
            # connection's object path; mirror that so escaped watches are
            # visible to callers that assert on leftover callbacks.
            closed_path = arguments[0] if arguments else ""
            for token in tuple(self.callbacks):
                if token[0] == closed_path:
                    self.callbacks.pop(token, None)
            return (True,)
        if interface == GOAL_INTERFACE and method == "resolve":
            return (self.resolve_items, self.resolve_result)
        if interface == GOAL_INTERFACE and method == "get_transaction_problems_string":
            return (["one optional package is unavailable"],)
        if interface == GOAL_INTERFACE and method == "cancel":
            return (False, "RPM transaction already started")
        if interface == RPM_INTERFACE and method == "list_fd":
            raise Dnf5DaemonUnsupportedError(
                "DNF5 daemon interface unsupported",
                "UnknownMethod: list_fd",
                dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
            )
        if interface == RPM_INTERFACE and method == "list":
            return (
                [
                    {
                        "name": "bash",
                        "version": "5.2",
                        "release": "9.fc44",
                        "arch": "x86_64",
                        "repo_id": "updates",
                    },
                ],
            )
        if interface == REPOSITORY_INTERFACE and method == "list":
            return (
                [
                    {
                        "id": "fedora",
                        "name": "Fedora",
                        "enabled": True,
                        "baseurl": "https://example.invalid/fedora",
                        "repofile": "/etc/yum.repos.d/fedora.repo",
                    },
                    {
                        "id": "third-party",
                        "name": "Third party",
                        "enabled": False,
                        "metalink": "https://example.invalid/meta",
                        "repofile": "/etc/yum.repos.d/third.repo",
                    },
                ],
            )
        if interface == BASE_INTERFACE and method == "clean_with_options":
            return (True, "")
        return ()

    def subscribe(
        self,
        path: str,
        interface: str,
        signal: str,
        callback: Callable[[tuple[Any, ...]], None],
    ) -> object:
        self._next_token += 1
        token = (path, interface, signal, self._next_token)
        self.callbacks[token] = callback
        return token

    def unsubscribe(self, token: object) -> None:
        self.unsubscribed.append(token)
        self.callbacks.pop(token, None)

    def emit(
        self, path: str, interface: str, signal: str, values: tuple[Any, ...]
    ) -> None:
        for token, callback in tuple(self.callbacks.items()):
            token_path, token_interface, token_signal, _token_id = token
            if (token_path, token_interface, token_signal) == (path, interface, signal):
                callback(values)


def _methods(transport: RecordingTransport) -> list[str]:
    return [
        method for _path, _interface, method, _signatures, _arguments in transport.calls
    ]


def test_request_normalizes_unicode_and_rejects_ambiguous_specs() -> None:
    request = TransactionRequest.from_values(
        installs=["café-🌳", "café-🌳"], removals=["old-package"]
    )
    assert request.installs == ("café-🌳",)
    assert request.removals == ("old-package",)

    with pytest.raises(Dnf5DaemonValidationError, match="leading/trailing whitespace"):
        TransactionRequest.from_values(installs=[" package"])
    with pytest.raises(Dnf5DaemonValidationError, match="control characters"):
        TransactionRequest.from_values(installs=["package\nnext"])
    with pytest.raises(Dnf5DaemonValidationError, match="incompatible actions"):
        TransactionRequest.from_values(installs=["same"], removals=["same"])


def test_resolve_execute_and_close_preserve_one_typed_plan() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport, flatpak_detector=lambda: False)
    request = TransactionRequest.from_values(
        installs=["café-🌳"], removals=["systemd"], upgrades=["bash"]
    )
    plan = client.resolve(request, {"systemd", "kernel"})

    assert plan.has_critical_system_removal is True
    assert plan.critical_removals == ("systemd",)
    assert "Remove: systemd-256-1.fc44.x86_64 (User)" in plan.preview_text()
    assert _methods(transport)[:5] == [
        "open_session",
        "upgrade",
        "install",
        "remove",
        "resolve",
    ]

    open_call = transport.calls[0]
    assert open_call[0:4] == (
        ROOT_PATH,
        SESSION_MANAGER_INTERFACE,
        "open_session",
        ("a{sv}",),
    )
    # ``locale`` is part of the session contract: the daemon runs each method
    # under ``newlocale()`` with it, so without it libdnf5's error messages come
    # back in the server's language rather than the user's.
    assert open_call[4] == (
        {
            "load_system_repo": True,
            "load_available_repos": True,
            "locale": "C.UTF-8",
        },
    )
    assert transport.calls[1][3:] == (("as", "a{sv}"), (("bash",), {}))
    assert transport.calls[2][3:] == (("as", "a{sv}"), (("café-🌳",), {}))
    assert transport.calls[3][3:] == (("as", "a{sv}"), (("systemd",), {}))

    logs: list[str] = []
    progress: list[int] = []
    client.attach_progress(plan, logs.append, progress.append)
    transport.emit(
        plan.session_path,
        RPM_INTERFACE,
        "transaction_before_begin",
        (plan.session_path, 2),
    )
    transport.emit(
        plan.session_path,
        RPM_INTERFACE,
        "transaction_after_complete",
        (plan.session_path, True),
    )
    result = client.execute(plan)
    assert result.completed_signal_received is True
    assert result.completed_successfully is True
    client.close_after_execution(plan)

    assert "do_transaction" in _methods(transport)
    assert _methods(transport)[-1] == "close_session"
    assert progress == [30, 100]
    assert any("Applying RPM transaction" in line for line in logs)
    # Ten progress callbacks plus the two repository key-prompt watches that
    # belong to the resolved session.
    assert len(transport.unsubscribed) == 12
    assert transport.callbacks == {}
    with pytest.raises(Dnf5DaemonPlanError, match="already been discarded"):
        client.execute(plan)


def test_partial_progress_subscription_failure_is_typed_and_cleans_registered_callbacks() -> (
    None
):
    class FailingSubscribeTransport(RecordingTransport):
        def subscribe(self, path, interface, signal, callback):
            if signal == "download_progress":
                raise RuntimeError("D-Bus signal subscription rejected")
            return super().subscribe(path, interface, signal, callback)

    transport = FailingSubscribeTransport()
    client = Dnf5DaemonClient(transport=transport)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    with pytest.raises(Dnf5DaemonCallError, match="D-Bus signal subscription rejected"):
        client.attach_progress(plan, lambda _line: None, lambda _percent: None)

    assert len(transport.unsubscribed) == 1
    # The failed progress subscription was rolled back; only the resolved
    # session's key-prompt watches remain, because the plan is still usable.
    assert {token[2] for token in transport.callbacks} == {
        "repo_key_import_request",
        "repo_key_imported",
    }
    client.discard(plan)
    assert transport.callbacks == {}
    assert _methods(transport)[-1] == "close_session"


def test_progress_unsubscribe_failure_is_retained_for_a_safe_retry() -> None:
    class RetryUnsubscribeTransport(RecordingTransport):
        def __init__(self) -> None:
            super().__init__()
            self.fail_once = True

        def unsubscribe(self, token: object) -> None:
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("temporary transport disconnect failure")
            super().unsubscribe(token)

    transport = RetryUnsubscribeTransport()
    client = Dnf5DaemonClient(transport=transport)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    client.attach_progress(plan, lambda _line: None, lambda _percent: None)

    with pytest.raises(
        Dnf5DaemonCallError, match="temporary transport disconnect failure"
    ):
        client.detach_progress(plan)

    client.detach_progress(plan)
    assert len(transport.unsubscribed) == 10
    # Progress callbacks are all gone; the resolved session's key-prompt watches
    # belong to the plan and are released by the discard below.
    assert {token[2] for token in transport.callbacks} == {
        "repo_key_import_request",
        "repo_key_imported",
    }
    client.discard(plan)
    assert transport.callbacks == {}


def _plan_item(
    action: str,
    name: str,
    *,
    version: str = "1",
    release: str = "1.fc44",
    arch: str = "x86_64",
) -> tuple[Any, ...]:
    return (
        "Package",
        action,
        "Dependency",
        {},
        {
            "name": name,
            "epoch": "0",
            "version": version,
            "release": release,
            "arch": arch,
        },
    )


def test_paired_replaced_actions_are_not_reported_as_removals() -> None:
    """``libdnf5`` emits ``Replaced`` for every routine upgrade.

    Counting those as removals made a normal ``upgrade`` look like a mass
    deletion, including of protected packages.
    """
    transport = RecordingTransport()
    transport.resolve_items = [
        _plan_item("Upgrade", "bash"),
        _plan_item("Replaced", "bash"),
        _plan_item("Upgrade", "kernel-core"),
        _plan_item("Replaced", "kernel-core"),
        _plan_item("Install", "htop"),
    ]
    client = Dnf5DaemonClient(transport=transport, flatpak_detector=lambda: False)
    plan = client.resolve(
        TransactionRequest.from_values(upgrades=["bash", "kernel-core", "htop"]),
        {"bash", "kernel-core"},
    )

    installs, removals, upgrades = plan.categorized_names()
    assert removals == []
    assert plan.critical_removals == ()
    assert plan.has_critical_system_removal is False
    assert len(upgrades) == 2
    assert installs == ["htop-1-1.fc44.x86_64"]
    assert "Remove:" not in plan.preview_text()


def test_cross_package_obsoletes_still_count_as_a_removal() -> None:
    transport = RecordingTransport()
    transport.resolve_items = [
        _plan_item("Install", "new-tool"),
        # No inbound action keeps "old-tool" installed: a real Obsoletes removal.
        _plan_item("Replaced", "old-tool"),
        _plan_item("Remove", "systemd"),
    ]
    client = Dnf5DaemonClient(transport=transport, flatpak_detector=lambda: False)
    plan = client.resolve(
        TransactionRequest.from_values(installs=["new-tool"], removals=["systemd"]),
        {"systemd"},
    )

    _installs, removals, _upgrades = plan.categorized_names()
    assert "old-tool-1-1.fc44.x86_64" in removals
    assert plan.critical_removals == ("systemd",)


def test_replaced_arch_sibling_is_not_escalated_into_a_critical_removal() -> None:
    """Multilib cleanup keeps the package name installed, so it is not a removal.

    An explicit removal of one architecture still arrives as a ``Remove`` item,
    so that case stays covered while a routine ``Replaced`` cannot raise a
    false "protected package will be removed" alarm.
    """
    transport = RecordingTransport()
    transport.resolve_items = [
        _plan_item("Upgrade", "glibc", arch="x86_64"),
        _plan_item("Replaced", "glibc", arch="i686"),
    ]
    client = Dnf5DaemonClient(transport=transport, flatpak_detector=lambda: False)
    plan = client.resolve(TransactionRequest.from_values(upgrades=["glibc"]), {"glibc"})

    _installs, removals, upgrades = plan.categorized_names()
    assert removals == []
    assert upgrades == ["glibc-1-1.fc44.x86_64"]
    assert plan.critical_removals == ()

    # The same package removed for real is still reported and still protected.
    transport.resolve_items = [_plan_item("Remove", "glibc", arch="i686")]
    plan = client.resolve(TransactionRequest.from_values(removals=["glibc"]), {"glibc"})
    _installs, removals, _upgrades = plan.categorized_names()
    assert removals == ["glibc-1-1.fc44.i686"]
    assert plan.critical_removals == ("glibc",)


def test_cleanup_failure_invalidates_a_plan_before_reporting_the_failure() -> None:
    class CloseFailureTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == SESSION_MANAGER_INTERFACE and method == "close_session":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (False,)
            return super().call(path, interface, method, signatures, arguments)

    transport = CloseFailureTransport()
    client = Dnf5DaemonClient(transport=transport)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    with pytest.raises(Dnf5DaemonCallError, match="refused to close"):
        client.close_after_execution(plan)
    with pytest.raises(Dnf5DaemonPlanError, match="already been discarded"):
        client.execute(plan)


def test_warning_resolution_closes_session_and_retains_notices() -> None:
    transport = RecordingTransport(resolve_items=[], resolve_result=1)
    client = Dnf5DaemonClient(transport=transport)
    plan = client.resolve(
        TransactionRequest.from_values(installs=["optional-package"]), set()
    )

    assert plan.warnings == ("one optional package is unavailable",)
    assert plan.has_changes is False
    assert _methods(transport) == [
        "open_session",
        "install",
        "resolve",
        "get_transaction_problems",
        "get_transaction_problems_string",
    ]
    client.discard(plan)
    assert _methods(transport)[-1] == "close_session"


def test_resolve_rejects_a_transaction_item_without_a_package_identity() -> None:
    transport = RecordingTransport(
        resolve_items=[("Package", "Remove", "User", {}, {})]
    )
    client = Dnf5DaemonClient(transport=transport)

    with pytest.raises(
        Dnf5DaemonCallError, match="missing its package or group identity"
    ):
        client.resolve(
            TransactionRequest.from_values(removals=["systemd"]), {"systemd"}
        )

    assert _methods(transport)[-1] == "close_session"


def test_invalid_resolve_output_closes_session_before_raising() -> None:
    transport = RecordingTransport(resolve_items=[], resolve_result=9)
    client = Dnf5DaemonClient(transport=transport)
    with pytest.raises(Exception, match="unsupported result code 9"):
        client.resolve(TransactionRequest.from_values(installs=["broken"]), set())
    assert _methods(transport)[-1] == "close_session"


def test_available_updates_request_every_attribute_the_parser_reads() -> None:
    """``package_attrs`` is a projection, not a hint.

    ``Rpm.list`` builds each package map from exactly the attributes named in
    ``package_attrs``, so an attribute the parser reads but the request omits is
    silently absent from every real reply. Because the parser falls back to
    empty values, that failure is invisible: ``summary`` and both size fields
    just became ``""``/``0`` for every upgrade candidate. This pins the request
    to the parser so the drift cannot recur.
    """
    transport = RecordingTransport()

    Dnf5DaemonClient(transport=transport).list_available_updates()

    request = next(
        arguments[0]
        for _path, interface, method, _signatures, arguments in transport.calls
        if interface == RPM_INTERFACE and method == "list"
    )
    requested = set(request["package_attrs"])

    # Each key _parse_package_records dereferences.
    for attribute in (
        "name",
        "epoch",
        "version",
        "release",
        "arch",
        "repo_id",
        "summary",
        "install_size",
        "download_size",
    ):
        assert attribute in requested, f"{attribute} is read but never requested"


def test_available_updates_reject_a_negative_daemon_package_size() -> None:
    class NegativeSizeTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "name": "bash",
                            "version": "5.2",
                            "release": "9.fc44",
                            "arch": "x86_64",
                            "install_size": -1,
                        }
                    ],
                )
            return super().call(path, interface, method, signatures, arguments)

    transport = NegativeSizeTransport()
    client = Dnf5DaemonClient(transport=transport)

    with pytest.raises(Dnf5DaemonCallError, match="negative package size"):
        client.list_available_updates()

    assert _methods(transport)[-1] == "close_session"


def test_repository_listing_rejects_a_non_boolean_enabled_state() -> None:
    class InvalidRepositoryTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == REPOSITORY_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "id": "fedora",
                            "name": "Fedora",
                            "enabled": "false",
                        }
                    ],
                )
            return super().call(path, interface, method, signatures, arguments)

    transport = InvalidRepositoryTransport()
    client = Dnf5DaemonClient(transport=transport)

    with pytest.raises(Dnf5DaemonCallError, match="enabled state that is not boolean"):
        client.list_repositories()

    assert _methods(transport)[-1] == "close_session"


def test_repository_methods_use_documented_options_and_close_each_session() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport)
    repositories = client.list_repositories()
    assert [repository.identifier for repository in repositories] == [
        "fedora",
        "third-party",
    ]
    assert repositories[1].baseurl == "https://example.invalid/meta"

    client.set_repository_enabled("third-party", True)
    client.set_repository_enabled("third-party", False)
    client.clean_cache()
    calls = transport.calls
    repo_list = next(
        call for call in calls if call[1:3] == (REPOSITORY_INTERFACE, "list")
    )
    assert repo_list[4][0]["enable_disable"] == "all"
    assert repo_list[4][0]["repo_attrs"] == (
        "name",
        "enabled",
        "baseurl",
        "metalink",
        "mirrorlist",
        "repofile",
    )
    assert any(
        call[2] == "enable_with_options"
        and call[4] == (("third-party",), {"interactive": True})
        for call in calls
    )
    assert any(
        call[2] == "disable_with_options"
        and call[4] == (("third-party",), {"interactive": True})
        for call in calls
    )
    assert any(
        call[2] == "clean_with_options" and call[4] == ("all", {"interactive": True})
        for call in calls
    )
    assert (
        _methods(transport).count("open_session")
        == _methods(transport).count("close_session")
        == 4
    )


def test_update_query_uses_daemon_package_list_and_daemon_cache_expiry() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport)

    updates = client.list_available_updates(refresh=True)

    assert [
        (update.name, update.version, update.release, update.repository)
        for update in updates
    ] == [
        ("bash", "5.2", "9.fc44", "updates"),
    ]
    list_call = next(
        call for call in transport.calls if call[1:3] == (RPM_INTERFACE, "list")
    )
    assert list_call[4] == (
        {
            "scope": "upgrades",
            "latest-limit": 1,
            "package_attrs": (
                "name",
                "epoch",
                "version",
                "release",
                "arch",
                "repo_id",
                "summary",
                "install_size",
                "download_size",
            ),
            "interactive": False,
        },
    )
    expiry_call = next(
        call
        for call in transport.calls
        if call[1:3] == (BASE_INTERFACE, "clean_with_options")
    )
    assert expiry_call[4] == ("expire-cache", {"interactive": False})
    assert (
        _methods(transport).count("open_session")
        == _methods(transport).count("close_session")
        == 2
    )


def test_update_query_preserves_a_nonzero_epoch_from_the_daemon() -> None:
    class EpochTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "name": "epoch-test",
                            "epoch": "7",
                            "version": "1.2",
                            "release": "3.fc44",
                            "arch": "x86_64",
                            "repo_id": "updates",
                        }
                    ],
                )
            return super().call(path, interface, method, signatures, arguments)

    updates = Dnf5DaemonClient(transport=EpochTransport()).list_available_updates()

    assert updates[0].epoch == "7"
    assert updates[0].name_arch == "epoch-test.x86_64"


def test_local_rpm_requires_readable_host_file_and_is_rejected_in_flatpak(
    tmp_path: Path,
) -> None:
    rpm = tmp_path / "local package.rpm"
    rpm.write_bytes(b"not an RPM; daemon validates the content")
    request = TransactionRequest.from_values(installs=[str(rpm)])
    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport, flatpak_detector=lambda: False)
    client.resolve(request, set())
    install_call = next(
        call for call in transport.calls if call[1:3] == (RPM_INTERFACE, "install")
    )
    assert install_call[4][0] == (str(rpm.resolve()),)

    flatpak_client = Dnf5DaemonClient(
        transport=RecordingTransport(), flatpak_detector=lambda: True
    )
    with pytest.raises(
        Dnf5DaemonValidationError, match="does not expose the host filesystem"
    ):
        flatpak_client.resolve(request, set())


def test_client_construction_is_read_only_until_daemon_capability_is_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class MissingTransport:
        def __init__(self) -> None:
            raise Dnf5DaemonUnavailable("DNF5 daemon is unavailable", "No system bus")

    monkeypatch.setattr("dendro.core.dnf5daemon.JeepneyDbusTransport", MissingTransport)
    client = Dnf5DaemonClient(environment_detector=HostEnvironment.traditional)
    with pytest.raises(Dnf5DaemonUnavailable, match="No system bus"):
        client.ensure_available()


def test_repository_list_worker_emits_one_terminal_result(qtbot) -> None:
    from dendro.core.dnf5daemon import DnfRepository, RepositoryListWorker

    class RepositoryClient:
        def list_repositories(self):
            return (
                DnfRepository(
                    "fedora", "Fedora", True, "", "/etc/yum.repos.d/fedora.repo"
                ),
            )

    worker = RepositoryListWorker(RepositoryClient())
    received: list[object] = []
    failures: list[tuple[str, str]] = []
    worker.signals.loaded.connect(received.append)
    worker.signals.failed.connect(
        lambda title, detail: failures.append((title, detail))
    )
    worker.run()

    assert len(received) == 1
    assert failures == []
    assert received[0][0].identifier == "fedora"


def test_repository_list_worker_translates_daemon_failure(qtbot) -> None:
    from dendro.core.dnf5daemon import RepositoryListWorker

    class FailingRepositoryClient:
        def list_repositories(self):
            raise Dnf5DaemonUnavailable(
                "DNF5 daemon is unavailable", "System bus denied access"
            )

    worker = RepositoryListWorker(FailingRepositoryClient())
    received: list[object] = []
    failures: list[tuple[str, str]] = []
    worker.signals.loaded.connect(received.append)
    worker.signals.failed.connect(
        lambda title, detail: failures.append((title, detail))
    )
    worker.run()

    assert received == []
    assert failures == [("DNF5 daemon is unavailable", "System bus denied access")]


def test_malformed_progress_signals_are_diagnostic_and_do_not_break_execution(
    caplog: pytest.LogCaptureFixture,
) -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    logs: list[str] = []
    progress: list[int] = []
    client.attach_progress(plan, logs.append, progress.append)

    with caplog.at_level("WARNING", logger="dendro.core.dnf5daemon"):
        transport.emit(
            plan.session_path,
            BASE_INTERFACE,
            "download_add_new",
            (plan.session_path, "id", "htop", -1),
        )
        transport.emit(
            plan.session_path,
            RPM_INTERFACE,
            "transaction_after_complete",
            (plan.session_path, "false"),
        )

    assert logs == []
    assert progress == []
    assert "download total is negative" in caplog.text
    assert "success is not boolean" in caplog.text

    transport.emit(
        plan.session_path,
        RPM_INTERFACE,
        "transaction_after_complete",
        (plan.session_path, False),
    )
    with pytest.raises(
        Dnf5DaemonCallError, match="completed the transaction with a failure status"
    ):
        client.execute(plan)
    client.close_after_execution(plan)


class KeyPromptTransport(RecordingTransport):
    """Transport that asks for an OpenPGP key decision while a call is open.

    The real daemon emits ``repo_key_import_request`` from inside the method that
    loads repository metadata and blocks until ``Repo.confirm_key_with_options``
    arrives.  This double reproduces that by invoking the prompt from inside the
    ``open_session`` call, exactly where a client has to already be listening.
    """

    def __init__(self) -> None:
        super().__init__()
        self.prompts: list[tuple[str, str]] = []
        self.confirmations: list[tuple[str, str, dict[str, Any]]] = []
        self.prompt_once = True
        self.fail_confirmation = False

    def call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: tuple[str, ...],
        arguments: tuple[Any, ...],
    ) -> tuple[Any, ...]:
        # ``open_session`` performs no libdnf5 work, so the prompt fires in the
        # first call that loads repository metadata (``Goal.resolve`` does that
        # through ``Session::fill_sack``).
        if interface == GOAL_INTERFACE and method == "resolve" and self.prompt_once:
            self.prompt_once = False
            self.emit(
                path,
                BASE_INTERFACE,
                "repo_key_import_request",
                (path, "ABCDEF12", ["1000"], "FINGERPRINT", "https://k", 0),
            )
        if interface == REPOSITORY_INTERFACE and method == "confirm_key_with_options":
            key_id, confirmed, options = arguments
            self.confirmations.append((key_id, confirmed, options))
            if self.fail_confirmation:
                raise RuntimeError("D-Bus refused the key confirmation")
            return ()
        return super().call(path, interface, method, signatures, arguments)


def test_key_prompt_is_declined_by_default_without_blocking_the_caller() -> None:
    """An unanswered prompt stalls the daemon for five minutes, so Dendro answers."""
    transport = KeyPromptTransport()
    client = Dnf5DaemonClient(transport=transport, key_import_policy=lambda: False)

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    assert transport.confirmations == [("ABCDEF12", False, {"interactive": True})]
    # The decline is explained on the plan instead of silently shrinking it.
    assert any("was not trusted" in warning for warning in plan.warnings)
    assert any("ABCDEF12" in warning for warning in plan.warnings)
    client.discard(plan)
    assert client.take_declined_key_notices() == ()


def test_automatic_key_import_confirms_without_shrinking_the_plan() -> None:
    transport = KeyPromptTransport()
    client = Dnf5DaemonClient(transport=transport, key_import_policy=lambda: True)

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    assert transport.confirmations == [("ABCDEF12", True, {"interactive": True})]
    assert plan.warnings == ()
    client.discard(plan)


def test_failed_key_confirmation_is_reported_rather_than_swallowed() -> None:
    transport = KeyPromptTransport()
    transport.fail_confirmation = True
    client = Dnf5DaemonClient(transport=transport, key_import_policy=lambda: True)

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    reason = next(warning for warning in plan.warnings if "ABCDEF12" in warning)
    assert "was not trusted" in reason
    client.discard(plan)


def test_key_watches_are_released_with_the_session_and_skip_read_only_sessions() -> (
    None
):
    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport)

    repositories = client.list_repositories()
    assert repositories
    # Repository listing loads no metadata, so nothing is watched and nothing leaks.
    assert transport.callbacks == {}
    assert "confirm_key_with_options" not in _methods(transport)

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert {token[2] for token in transport.callbacks} == {
        "repo_key_import_request",
        "repo_key_imported",
    }
    client.discard(plan)
    assert transport.callbacks == {}
    # No prompt appeared in this run, so nothing needed confirming.
    assert "confirm_key_with_options" not in _methods(transport)


def test_key_import_prompt_decoding_accepts_both_signal_shapes() -> None:
    """Older bindings emit a single user id where current ones emit a list."""
    current = _key_import_arguments(
        ("/session/1", "KEY", ["1000"], "FPR", "https://key", 0)
    )
    legacy = _key_import_arguments(
        ("/session/1", "KEY", "1000", "FPR", "https://key", 0)
    )
    assert current == legacy == ("/session/1", "KEY", "FPR")

    with pytest.raises(ValueError, match="at least five"):
        _key_import_arguments(("/session/1", "KEY"))
    with pytest.raises(ValueError, match="session object path"):
        _key_import_arguments(("", "KEY", ["1000"], "FPR", "https://key", 0))


def test_declined_key_notices_do_not_leak_into_a_later_resolve() -> None:
    transport = KeyPromptTransport()
    client = Dnf5DaemonClient(transport=transport, key_import_policy=lambda: False)

    first = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert any("not trusted" in warning for warning in first.warnings)
    client.discard(first)

    transport.prompt_once = False
    second = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert second.warnings == ()
    client.discard(second)


def test_daemon_text_cannot_forge_extra_console_lines() -> None:
    """Package and download text reaches the console, so newlines are flattened.

    A ``\\n`` in a package name would otherwise let the daemon print a line that
    looks like Dendro's own status output (for example a success message), and an
    unbounded value would let it flood the widget.
    """
    assert _single_line("evil\nFake: transaction succeeded") == (
        "evil Fake: transaction succeeded"
    )
    assert _single_line("a\tb\r\nc") == "a b c"
    assert _single_line("a\x00b\x1bc") == "a b c"
    assert len(_single_line("x" * 5000)) == 1024
    assert _single_line(None) == ""

    transport = RecordingTransport()
    client = Dnf5DaemonClient(transport=transport, flatpak_detector=lambda: False)
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    lines: list[str] = []
    client.attach_progress(plan, lines.append, lambda _percent: None)

    transport.emit(
        plan.session_path,
        RPM_INTERFACE,
        "transaction_action_start",
        (plan.session_path, "pkg\nFake: transaction succeeded", "", 0),
    )
    transport.emit(
        plan.session_path,
        RPM_INTERFACE,
        "transaction_script_error",
        (plan.session_path, "pkg\nFALSE LOG", "", 1),
    )
    client.detach_progress(plan)
    client.discard(plan)

    assert lines == [
        "Processing: pkg Fake: transaction succeeded\n",
        "Scriptlet error for pkg FALSE LOG (exit 1).\n",
    ]


def test_interactive_prompt_trusts_the_key_when_the_user_accepts() -> None:
    """Without this the only way to accept a key was a global setting."""
    transport = KeyPromptTransport()
    asked: list[RepositoryKeyPrompt] = []

    def ask(prompt: RepositoryKeyPrompt) -> bool:
        asked.append(prompt)
        return True

    client = Dnf5DaemonClient(
        transport=transport,
        key_import_policy=lambda: False,
        key_import_prompt=ask,
    )

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    assert transport.confirmations == [("ABCDEF12", True, {"interactive": True})]
    assert plan.warnings == ()
    assert len(asked) == 1
    prompt = asked[0]
    assert prompt.key_id == "ABCDEF12"
    assert prompt.fingerprint == "FINGERPRINT"
    assert prompt.key_url == "https://k"
    assert prompt.user_ids == ("1000",)
    client.discard(plan)


def test_interactive_prompt_declines_when_the_user_refuses() -> None:
    transport = KeyPromptTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        key_import_policy=lambda: False,
        key_import_prompt=lambda prompt: False,
    )

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    assert transport.confirmations == [("ABCDEF12", False, {"interactive": True})]
    assert any("was not trusted" in warning for warning in plan.warnings)
    client.discard(plan)


def test_stored_preference_wins_over_asking_the_user() -> None:
    """An automatic policy must not raise a dialog on every repository."""
    transport = KeyPromptTransport()
    asked: list[object] = []
    client = Dnf5DaemonClient(
        transport=transport,
        key_import_policy=lambda: True,
        key_import_prompt=lambda prompt: asked.append(prompt) or False,
    )

    client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    assert transport.confirmations == [("ABCDEF12", True, {"interactive": True})]
    assert asked == []


def test_a_prompt_that_raises_declines_the_key_instead_of_stranding_the_daemon() -> (
    None
):
    transport = KeyPromptTransport()

    def exploding_prompt(prompt: RepositoryKeyPrompt) -> bool:
        raise RuntimeError("the dialog could not be shown")

    client = Dnf5DaemonClient(
        transport=transport,
        key_import_policy=lambda: False,
        key_import_prompt=exploding_prompt,
    )

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    # The daemon still got an answer, and it was the safe one.
    assert transport.confirmations == [("ABCDEF12", False, {"interactive": True})]
    assert any("was not trusted" in warning for warning in plan.warnings)
    client.discard(plan)


def test_key_prompt_carries_multiple_signed_identities() -> None:
    prompt = _key_import_prompt(
        ("/s/1", "KEY", ["Alice <a@example.org>", "Bob <b@example.org>"], "FPR", "u", 0)
    )
    assert prompt.user_ids == ("Alice <a@example.org>", "Bob <b@example.org>")

    single = _key_import_prompt(("/s/1", "KEY", "Alice <a@example.org>", "FPR", "u", 0))
    assert single.user_ids == ("Alice <a@example.org>",)


def test_key_confirmation_uses_primary_connection_to_preserve_session_sender() -> None:
    """``dnf5daemon-server`` rejects session calls from another bus sender."""

    class NestedSpyTransport(KeyPromptTransport):
        def __init__(self) -> None:
            super().__init__()
            self.nested_calls: list[str] = []

        def call_nested(
            self,
            path: str,
            interface: str,
            method: str,
            signatures: tuple[str, ...],
            arguments: tuple[Any, ...],
        ) -> tuple[Any, ...]:
            self.nested_calls.append(method)
            raise AssertionError("Confirmation must use the session's primary sender")

    transport = NestedSpyTransport()
    client = Dnf5DaemonClient(transport=transport, key_import_policy=lambda: True)

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    assert transport.nested_calls == []
    assert transport.confirmations == [("ABCDEF12", True, {"interactive": True})]
    client.discard(plan)


def test_jeepney_dbus_transport_uses_single_system_bus_and_avoids_secondary_connections(
    tmp_path: Path,
) -> None:
    from tests._dbus_wire_harness import FakeDBusDaemon

    assert not hasattr(JeepneyDbusTransport, "_connection_for_nested")
    assert not hasattr(JeepneyDbusTransport, "call_nested")

    with FakeDBusDaemon(tmp_path / "system.sock") as daemon:
        seen_calls: list[tuple[str, tuple[Any, ...]]] = []

        def _handle_confirm(msg, _bus):
            seen_calls.append((msg.header.fields.get(1, ""), msg.body))
            return

        daemon.register(
            REPOSITORY_INTERFACE, "confirm_key_with_options", _handle_confirm
        )
        transport = JeepneyDbusTransport(address=daemon.address)
        try:
            result = transport.call(
                "/org/rpm/dnf/v0/session/1",
                REPOSITORY_INTERFACE,
                "confirm_key_with_options",
                ("s", "b", "a{sv}"),
                ("ABCDEF12", True, {"interactive": True}),
            )
            assert result == ()
            assert len(seen_calls) == 1
            assert seen_calls[0][0] == "/org/rpm/dnf/v0/session/1"
            assert seen_calls[0][1] == (
                "ABCDEF12",
                True,
                {"interactive": ("b", True)},
            )
        finally:
            transport.close()


def test_jeepney_dbus_transport_marshals_unix_fd_and_maps_unsupported_errors(
    tmp_path: Path,
) -> None:
    import os

    from jeepney.low_level import Endianness
    from jeepney.low_level import FileDescriptor as WireFileDescriptor

    from dendro.core.dbus_transport import DbusTransportError, SystemDbusTransport
    from tests._dbus_wire_harness import FakeDBusDaemon

    r_fd, w_fd = os.pipe()
    try:
        marshalled = _marshal_argument("h", w_fd)
    finally:
        os.close(r_fd)
        os.close(w_fd)
    assert marshalled == w_fd
    assert isinstance(
        WireFileDescriptor().serialise(w_fd, 0, Endianness.little, fds=[]), bytes
    )

    with FakeDBusDaemon(tmp_path / "system.sock") as daemon:
        for dbus_error in (
            "org.freedesktop.DBus.Error.UnknownInterface",
            "org.freedesktop.DBus.Error.UnknownMethod",
            "org.freedesktop.DBus.Error.UnknownObject",
        ):
            daemon.register_error(
                HISTORY_INTERFACE,
                "list",
                dbus_error,
                "interface or method unsupported",
            )
            bus = SystemDbusTransport(address=daemon.address)
            transport = JeepneyDbusTransport(bus=bus)
            try:
                with pytest.raises(Dnf5DaemonUnsupportedError) as exc_info:
                    transport.call(
                        "/org/rpm/dnf/v0/session/1",
                        HISTORY_INTERFACE,
                        "list",
                        (),
                        (),
                    )
                assert isinstance(exc_info.value, Dnf5DaemonCallError)
                assert exc_info.value.dbus_name == dbus_error
            finally:
                transport.close()
                bus.close()

    from dendro.core.dnf5daemon_transport import _map_transport_error

    raise_err = DbusTransportError("unsupported", "Unsupported", "missing")
    with pytest.raises(Dnf5DaemonUnsupportedError):
        raise _map_transport_error(raise_err)


class _FdAndHistoryTransport(RecordingTransport):
    """Transport double supporting Rpm.list_fd streaming and History.list."""

    def __init__(
        self,
        *,
        fd_chunks: list[bytes] = (),  # type: ignore[assignment]
        fd_ok: bool = True,
        fd_error: str = "",
        history_items: list[dict[str, Any]] = (),  # type: ignore[assignment]
        history_error: Exception | None = None,
        recent_changes_payload: dict[str, Any] | None = None,
        recent_changes_error: Exception | None = None,
    ) -> None:
        super().__init__()
        self.fd_chunks = list(fd_chunks)
        self.fd_ok = fd_ok
        self.fd_error = fd_error
        self.history_items = list(history_items)
        self.history_error = history_error
        self.recent_changes_payload = (
            dict(recent_changes_payload) if recent_changes_payload is not None else {}
        )
        self.recent_changes_error = recent_changes_error
        self._callbacks: list[
            tuple[str, str, str, Callable[[tuple[Any, ...]], None]]
        ] = []

    def subscribe(
        self,
        path: str,
        interface: str,
        signal_name: str,
        callback: Callable[[tuple[Any, ...]], None],
    ) -> object:
        token = (path, interface, signal_name, callback)
        self._callbacks.append(token)
        return token

    def unsubscribe(self, handle: object) -> None:
        if handle in self._callbacks:
            self._callbacks.remove(handle)  # type: ignore[arg-type]

    def call(
        self,
        path: str,
        interface: str,
        method: str,
        signatures: Any,
        arguments: Any,
    ) -> tuple[Any, ...]:
        import os

        if interface == RPM_INTERFACE and method == "list_fd":
            self.calls.append(
                (path, interface, method, tuple(signatures), tuple(arguments))
            )
            transfer_id = "transfer-42"
            dup_fd = os.dup(int(arguments[1]))
            ok = self.fd_ok
            err = self.fd_error
            try:
                for chunk in self.fd_chunks:
                    offset = 0
                    while offset < len(chunk):
                        offset += os.write(dup_fd, chunk[offset:])
            except BrokenPipeError:
                ok = False
                err = "Broken pipe"
            finally:
                os.close(dup_fd)
            for _p, sig_iface, sig_name, cb in list(self._callbacks):
                if (
                    sig_iface == RPM_INTERFACE
                    and sig_name == WRITE_TO_FD_FINISHED_SIGNAL
                ):
                    cb((ok, transfer_id, err))
            return (transfer_id,)

        if interface == HISTORY_INTERFACE and method == "list":
            self.calls.append(
                (path, interface, method, tuple(signatures), tuple(arguments))
            )
            if self.history_error is not None:
                raise self.history_error
            return (self.history_items,)

        if interface == HISTORY_INTERFACE and method == "recent_changes":
            self.calls.append(
                (path, interface, method, tuple(signatures), tuple(arguments))
            )
            if self.recent_changes_error is not None:
                raise self.recent_changes_error
            return (self.recent_changes_payload,)

        return super().call(path, interface, method, signatures, arguments)


def test_list_packages_fd_streams_chunked_ndjson_records() -> None:
    import json

    records_payload = [
        {
            "name": f"pkg-{idx}",
            "version": "1.2.3",
            "release": "1.fc44",
            "arch": "x86_64",
            "repo_id": "fedora",
            "install_size": 1024 + idx,
            "summary": f"Package number {idx} " + ("x" * 200),
            "provides": [f"pkg-{idx}(x86-64) = 1.2.3-1.fc44"],
        }
        for idx in range(320)
    ]
    raw_bytes = "".join(json.dumps(item) + "\n" for item in records_payload).encode(
        "utf-8"
    )
    assert len(raw_bytes) > 70_000
    # Split mid-UTF-8/line to prove buffering across pipe reads.
    chunks = [raw_bytes[:30_001], raw_bytes[30_001:65_537], raw_bytes[65_537:]]

    transport = _FdAndHistoryTransport(fd_chunks=chunks, fd_ok=True, fd_error="")
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: True,
        environment_detector=HostEnvironment.flatpak,
    )

    loaded = client.list_packages_fd(
        scope="available",
        patterns=("*pkg*",),
        package_attrs=("name", "version", "release", "arch", "repo_id"),
        latest_limit=1,
        load_system_repo=False,
        load_available_repos=True,
    )

    assert len(loaded) == 320
    assert loaded[0]["name"] == "pkg-0"
    assert loaded[-1]["name"] == "pkg-319"
    fd_calls = [
        c for c in transport.calls if c[1] == RPM_INTERFACE and c[2] == "list_fd"
    ]
    assert len(fd_calls) == 1
    assert fd_calls[0][3] == ("a{sv}", "h")
    assert fd_calls[0][4][0]["scope"] == "available"
    assert fd_calls[0][4][0]["patterns"] == ("*pkg*",)
    assert fd_calls[0][4][0]["latest-limit"] == 1


def test_list_packages_fd_surfaces_daemon_write_failure() -> None:
    transport = _FdAndHistoryTransport(
        fd_chunks=[b'{"name": "partial"}\n'],
        fd_ok=False,
        fd_error="pipe write failed on host",
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    with pytest.raises(Dnf5DaemonCallError) as exc_info:
        client.list_packages_fd(scope="installed")

    assert "pipe write failed on host" in exc_info.value.detail


def test_list_packages_fd_respects_cancel_event() -> None:
    import threading

    cancel = threading.Event()
    cancel.set()
    transport = _FdAndHistoryTransport(
        fd_chunks=[b'{"name": "ignored"}\n'],
        fd_ok=True,
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    loaded = client.list_packages_fd(scope="installed", cancel_event=cancel)
    assert loaded == ()
    assert transport.calls == []

    # Mid-stream cancellation also handles pipe EPIPE / write_to_fd_finished cleanly.
    mid_cancel = threading.Event()

    class _CancellingTransport(_FdAndHistoryTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list_fd":
                mid_cancel.set()
            return super().call(path, interface, method, signatures, arguments)

    mid_transport = _CancellingTransport(
        fd_chunks=[b'{"name": "pkg-1"}\n', b'{"name": "pkg-2"}\n'],
        fd_ok=True,
    )
    mid_client = Dnf5DaemonClient(
        transport=mid_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    assert mid_client.list_packages_fd(scope="installed", cancel_event=mid_cancel) == ()


def test_list_history_parses_transactions_and_actions() -> None:
    transport = _FdAndHistoryTransport(
        history_items=[
            {
                "id": 10,
                "start": 1761642000,
                "end": 1761642015,
                "description": "dnf5 install htop",
                "status": "Ok",
                "installed": [{"name": "htop"}],
                "upgraded": [],
                "removed": [],
                "downgraded": [],
                "reinstalled": [],
            },
            {
                "id": 12,
                "start": 1761643000,
                "end": 1761643050,
                "description": "dnf5 upgrade",
                "status": "Ok",
                "installed": [{"name": "kernel-core"}],
                "upgraded": [{"name": "bash"}, {"name": "glibc"}],
                "removed": [],
                "downgraded": [],
                "reinstalled": [],
            },
        ]
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: True,
        environment_detector=HostEnvironment.flatpak,
    )

    entries = client.list_history(limit=25)

    assert len(entries) == 2
    assert isinstance(entries[0], DnfHistoryTransaction)
    assert entries[0].transaction_id == 12
    assert entries[0].command_line == "dnf5 upgrade"
    assert entries[0].altered_count == 3
    assert entries[0].actions == ("Install", "Upgrade")
    assert entries[1].transaction_id == 10
    assert entries[1].actions == ("Install",)
    history_calls = [
        c for c in transport.calls if c[1] == HISTORY_INTERFACE and c[2] == "list"
    ]
    assert len(history_calls) == 1
    assert history_calls[0][4][0]["limit"] == DbusInt64(25)


def test_unwrap_dbus_value_handles_jeepney_containers_and_bounds_depth() -> None:
    from dendro.core.dbus_transport import unwrap_jeepney_value
    from dendro.core.dnf5daemon import _unwrap_dbus_value
    from dendro.core.dnf5daemon_transport import _MAX_UNWRAP_DEPTH

    decoded = unwrap_jeepney_value(
        "a{sv}",
        {
            "/org/rpm/dnf/v0/session/1": (
                "aa(uas)",
                [
                    [(26, ["systemd"])],
                ],
            ),
            "raw": ("ay", bytearray(b"\x00dnf\xff")),
        },
    )
    unwrapped = _unwrap_dbus_value(decoded)
    assert unwrapped == {
        "/org/rpm/dnf/v0/session/1": [[(26, ["systemd"])]],
        "raw": b"\x00dnf\xff",
    }

    nested: Any = "leaf"
    for _ in range(_MAX_UNWRAP_DEPTH + 2):
        nested = [nested]
    with pytest.raises(ValueError, match="maximum nesting depth"):
        _unwrap_dbus_value(nested)


def test_jeepney_dbus_transport_maps_unreadable_replies_and_ignores_bad_signal_payloads() -> (
    None
):
    from jeepney import Header, HeaderFields, Message, MessageType

    from dendro.core.dbus_transport import (
        DbusTransportError,
        unwrap_message_body,
    )
    from dendro.core.dnf5daemon_transport import JeepneyDbusTransport

    class _FakeBus:
        def call(self, *_args: Any, **_kwargs: Any) -> tuple[Any, ...]:
            raise DbusTransportError(
                "call",
                "D-Bus reply could not be decoded",
                "malformed variant signature",
            )

        def subscribe(self, *_args: Any, **_kwargs: Any) -> object:
            return object()

        def subscribe_background(self, *_args: Any, **_kwargs: Any) -> object:
            return object()

        def unsubscribe(self, _token: object) -> None:
            return None

        def close(self) -> None:
            return None

    transport = JeepneyDbusTransport(bus=_FakeBus())  # type: ignore[arg-type]
    with pytest.raises(Dnf5DaemonCallError) as exc_info:
        transport.call("/org/rpm/dnf/v0/session/1", GOAL_INTERFACE, "resolve", (), ())
    assert "malformed variant signature" in exc_info.value.detail

    # Excessively deep signal bodies raise ValueError in unwrap_message_body so
    # the dispatcher safely discards them without invoking callbacks.
    deep: Any = "leaf"
    for _ in range(10):
        deep = [deep]
    msg = Message(
        Header(
            endianness=1,
            message_type=MessageType.signal,
            flags=0,
            protocol_version=1,
            body_length=0,
            serial=1,
            fields={
                HeaderFields.path: "/org/rpm/dnf/v0/session/1",
                HeaderFields.interface: BASE_INTERFACE,
                HeaderFields.member: "download_end",
                HeaderFields.signature: "av",
            },
        ),
        (deep,),
    )
    with pytest.raises(TypeError):
        unwrap_message_body(msg, max_depth=4)


def test_list_available_updates_uses_list_fd_and_falls_back_on_unsupported() -> None:
    import json

    from dendro.core.dnf5daemon import Dnf5DaemonCallError

    records = [
        {
            "name": "mesa-dri-drivers",
            "epoch": "0",
            "version": "25.0",
            "release": "2.fc44",
            "arch": "x86_64",
            "repo_id": "updates",
            "summary": "Mesa DRI drivers",
            "install_size": 1200,
            "download_size": 400,
        }
    ]
    payload = "".join(json.dumps(r) + "\n" for r in records).encode("utf-8")
    fd_transport = _FdAndHistoryTransport(fd_chunks=[payload])
    fd_client = Dnf5DaemonClient(
        transport=fd_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    updates = fd_client.list_available_updates()

    assert len(updates) == 1
    assert updates[0].name_arch == "mesa-dri-drivers.x86_64"
    assert updates[0].version == "25.0"
    assert any(c[1:3] == (RPM_INTERFACE, "list_fd") for c in fd_transport.calls)
    assert not any(c[1:3] == (RPM_INTERFACE, "list") for c in fd_transport.calls)

    # Refresh also validates expire-cache in list_security_advisories.
    class _BadExpiryTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == BASE_INTERFACE and method == "clean_with_options":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (False, "metadata locked")
            return super().call(path, interface, method, signatures, arguments)

    advisory_client = Dnf5DaemonClient(
        transport=_BadExpiryTransport(),
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    with pytest.raises(Dnf5DaemonCallError, match="metadata locked"):
        advisory_client.list_security_advisories(refresh=True)


def test_list_history_defaults_and_resolve_allow_erasing() -> None:
    from dendro.core.dnf5daemon import Dnf5DaemonResolutionError

    transport = _FdAndHistoryTransport(history_items=[])
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    client.list_history()
    client.list_history(limit=50, reverse=True, include_packages=False)
    client.list_history(limit=0)

    history_calls = [
        c for c in transport.calls if c[1:3] == (HISTORY_INTERFACE, "list")
    ]
    assert len(history_calls) == 3
    assert history_calls[0][4][0]["limit"] == DbusInt64(200)
    assert history_calls[0][4][0]["reverse"] is False
    assert history_calls[0][4][0]["include_packages"] is True
    assert history_calls[0][4][0]["transaction_attrs"] == (
        "id",
        "start",
        "end",
        "user_id",
        "description",
        "status",
        "releasever",
        "comment",
    )
    assert history_calls[0][4][0]["package_attrs"] == (
        "name",
        "arch",
        "evr",
        "repo_id",
        "action",
        "reason",
    )
    assert history_calls[1][4][0]["limit"] == DbusInt64(50)
    assert history_calls[1][4][0]["reverse"] is True
    assert history_calls[1][4][0]["include_packages"] is False
    assert "package_attrs" not in history_calls[1][4][0]
    assert "limit" not in history_calls[2][4][0]

    with pytest.raises(TypeError):
        client.list_history(limit=True)

    transport.resolve_result = 2
    request = TransactionRequest.from_values(installs=["htop"])
    with pytest.raises(Dnf5DaemonResolutionError) as first_exc:
        client.resolve(request, set())
    assert first_exc.value.allow_erasing_attempted is False

    with pytest.raises(Dnf5DaemonResolutionError) as second_exc:
        client.resolve(request, set(), allow_erasing=True)
    assert second_exc.value.allow_erasing_attempted is True

    resolve_calls = [
        c for c in transport.calls if c[1:3] == (GOAL_INTERFACE, "resolve")
    ]
    assert resolve_calls[0][4][0]["allow_erasing"] is False
    assert resolve_calls[1][4][0]["allow_erasing"] is True


def test_dbus_int64_validation_and_jeepney_marshalling() -> None:
    assert DbusInt64(200).value == 200
    assert DbusInt64(2**63 - 1).value == 2**63 - 1
    assert DbusInt64(-(2**63)).value == -(2**63)
    with pytest.raises(TypeError):
        DbusInt64(True)
    with pytest.raises(ValueError, match="signed 64-bit"):
        DbusInt64(2**63)
    with pytest.raises(ValueError, match="signed 64-bit"):
        DbusInt64(-(2**63) - 1)

    assert _marshal_variant_value(DbusInt64(200)) == ("x", 200)
    assert _marshal_variant_value(1) == ("i", 1)
    assert _marshal_variant_value(True) == ("b", True)
    with pytest.raises(ValueError, match="signed 32-bit"):
        _marshal_variant_value(2**31)

    marshalled_map = _marshal_argument(
        "a{sv}",
        {
            "limit": DbusInt64(200),
            "latest-limit": 1,
            "reverse": False,
        },
    )
    assert marshalled_map == {
        "limit": ("x", 200),
        "latest-limit": ("i", 1),
        "reverse": ("b", False),
    }


def test_jeepney_dbus_transport_opens_distinct_buses_and_closes_cleanly(
    qapp,
    tmp_path: Path,
) -> None:
    from tests._dbus_wire_harness import FakeDBusDaemon

    with FakeDBusDaemon(tmp_path / "system.sock") as daemon:
        t1 = JeepneyDbusTransport(address=daemon.address)
        t2 = JeepneyDbusTransport(address=daemon.address)
        assert t1.unique_name != t2.unique_name

        token = t1.subscribe_background(
            "/org/rpm/dnf/v0/session/1",
            RPM_INTERFACE,
            WRITE_TO_FD_FINISHED_SIGNAL,
            lambda _args: None,
        )
        t1.unsubscribe(token)

        client = Dnf5DaemonClient(transport=t1)
        client.close()
        t2.close()

        assert t1._bus._closed is True
        assert t2._bus._closed is True
        with pytest.raises(Dnf5DaemonUnavailable):
            t1.call("/org/rpm/dnf/v0/session/1", GOAL_INTERFACE, "resolve", (), ())


def test_list_groups_queries_comps_interface_and_parses_members() -> None:
    transport = RecordingTransport()
    original_call = transport.call

    def fake_call(path, interface, method, signatures, arguments):
        if interface == GROUP_INTERFACE and method == "list":
            transport.calls.append((path, interface, method, signatures, arguments))
            return (
                [
                    {
                        "groupid": "fonts",
                        "name": "Fonts",
                        "installed": True,
                        "uservisible": True,
                        "repos": ["@System", "fedora"],
                        "packages": [
                            {
                                "name": "default-fonts-core-sans",
                                "type": 1,
                                "condition": "",
                            },
                            {
                                "name": "google-noto-sans-vf-fonts",
                                "type": 2,
                                "condition": "",
                            },
                        ],
                    }
                ],
            )
        return original_call(path, interface, method, signatures, arguments)

    transport.call = fake_call  # type: ignore[method-assign]
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: True,
        environment_detector=HostEnvironment.flatpak,
    )

    groups = client.list_groups(
        scope="all",
        with_hidden=True,
        patterns=("fonts",),
    )

    assert groups == (
        DnfCompsGroup(
            groupid="fonts",
            name="Fonts",
            installed=True,
            uservisible=True,
            repos=("@System", "fedora"),
            packages=(
                DnfCompsPackage(name="default-fonts-core-sans", package_type=1),
                DnfCompsPackage(name="google-noto-sans-vf-fonts", package_type=2),
            ),
        ),
    )
    group_calls = [c for c in transport.calls if c[1] == GROUP_INTERFACE]
    assert len(group_calls) == 1
    assert group_calls[0][2] == "list"
    assert group_calls[0][3] == ("a{sv}",)
    assert group_calls[0][4][0]["scope"] == "all"
    assert group_calls[0][4][0]["with_hidden"] is True
    assert group_calls[0][4][0]["patterns"] == ("fonts",)

    with pytest.raises(Dnf5DaemonValidationError, match="Unsupported Comps"):
        client.list_groups(scope="bogus")


def test_list_packages_fd_passes_optional_metadata_types_and_resolves_running_kernel_nevra() -> (
    None
):
    import json

    payload = (
        json.dumps(
            {
                "name": "ripgrep",
                "version": "14.1.0",
                "release": "1.fc44",
                "arch": "x86_64",
            }
        )
        + "\n"
    ).encode("utf-8")
    transport = _FdAndHistoryTransport(
        fd_chunks=[payload],
        fd_ok=True,
        fd_error="",
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    records = client.list_packages_fd(
        scope="available",
        load_system_repo=False,
        load_available_repos=True,
        optional_metadata_types=("filelists",),
    )
    assert len(records) == 1
    fd_open = transport.calls[0]
    assert fd_open[2] == "open_session"
    assert fd_open[4][0]["optional_metadata_types"] == ("filelists",)

    kernel_transport = RecordingTransport(
        resolve_items=[
            (
                "Package",
                "Remove",
                "User",
                {},
                {
                    "name": "kernel-modules",
                    "version": "6.12.1",
                    "release": "300.fc44",
                    "arch": "x86_64",
                },
            )
        ]
    )
    kernel_client = Dnf5DaemonClient(
        transport=kernel_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    plan = kernel_client.resolve(
        TransactionRequest.from_values(
            removals=["kernel-modules-6.12.1-300.fc44.x86_64"]
        ),
        {"kernel-modules-6.12.1-300.fc44.x86_64"},
    )
    assert plan.has_critical_system_removal is True
    assert plan.critical_removals == ("kernel-modules",)


def test_parse_offline_status_covers_all_phases_and_sanitizes_metadata() -> None:
    idle = _parse_offline_status((False, {}))
    assert idle == OfflineTransactionStatus(
        pending=False,
        status="",
        phase=OfflineTransactionPhase.NONE,
    )
    assert idle.has_state is False

    ready = _parse_offline_status(
        (
            True,
            {
                "status": "ready",
                "poweroff_after": True,
                "verb": "upgrade",
                "cmd_line": "dnf5\x1b[31m upgrade\n--offline",
                "target_releasever": "45",
                "system_releasever": "44",
                "cachedir": "/var/lib/dnf/system-upgrade",
            },
        )
    )
    assert ready.pending is True
    assert ready.phase is OfflineTransactionPhase.READY
    assert ready.poweroff_after is True
    assert ready.finish_action == "poweroff"
    assert ready.verb == "upgrade"
    assert "\x1b" not in ready.cmd_line
    assert ready.target_releasever == "45"
    assert ready.system_releasever == "44"

    pre_staged = _parse_offline_status(
        (False, {"status": "download-complete", "poweroff_after": False})
    )
    assert pre_staged.phase is OfflineTransactionPhase.DOWNLOAD_COMPLETE
    assert pre_staged.is_pre_staged is True
    assert pre_staged.is_scheduled_for_boot is False

    incomplete_tx = _parse_offline_status((False, {"status": "transaction-incomplete"}))
    assert incomplete_tx.phase is OfflineTransactionPhase.TRANSACTION_INCOMPLETE
    assert incomplete_tx.is_incomplete is True

    incomplete_dl = _parse_offline_status((False, {"status": "download-incomplete"}))
    assert incomplete_dl.phase is OfflineTransactionPhase.DOWNLOAD_INCOMPLETE
    assert incomplete_dl.is_incomplete is True

    legacy_pending = _parse_offline_status((True, {"status": "pending"}))
    assert legacy_pending.pending is True
    assert legacy_pending.phase is OfflineTransactionPhase.READY

    with pytest.raises(Dnf5DaemonCallError, match="did not return a pending flag"):
        _parse_offline_status(("invalid", {}))
    with pytest.raises(Dnf5DaemonCallError, match="status map"):
        _parse_offline_status((False, ["not a dict"]))


def test_parse_offline_action_result_rejects_failures_and_malformed_replies() -> None:
    _parse_offline_action_result("cancel", (True, ""))
    with pytest.raises(Dnf5DaemonCallError, match="Could not cancel"):
        _parse_offline_action_result("cancel", (False, "Could not cancel"))
    with pytest.raises(Dnf5DaemonCallError, match="boolean success flag"):
        _parse_offline_action_result("clean", ("yes",))


def test_execute_offline_supports_download_only_and_finish_action_fallback() -> None:
    class _OfflineExecTransport(RecordingTransport):
        def __init__(self, *, legacy_set_action: bool = False) -> None:
            super().__init__()
            self.legacy_set_action = legacy_set_action

        def call(self, path, interface, method, signatures, arguments):
            if (
                self.legacy_set_action
                and interface == OFFLINE_INTERFACE
                and method == "set_finish_action_with_options"
            ):
                self.calls.append((path, interface, method, signatures, arguments))
                raise Dnf5DaemonUnsupportedError(
                    "Unsupported",
                    "UnknownMethod",
                    dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                )
            if interface == OFFLINE_INTERFACE and method in {
                "set_finish_action_with_options",
                "set_finish_action",
            }:
                self.calls.append((path, interface, method, signatures, arguments))
                return (True, "")
            return super().call(path, interface, method, signatures, arguments)

    transport = _OfflineExecTransport(legacy_set_action=True)
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())

    with pytest.raises(Dnf5DaemonValidationError):
        client.execute_offline(plan, finish_action="halt")

    client.execute_offline(plan, download_only=True, finish_action="poweroff")
    client.close_after_execution(plan)

    goal_calls = [
        c
        for c in transport.calls
        if c[1] == GOAL_INTERFACE and c[2] == "do_transaction"
    ]
    assert goal_calls == [
        (
            plan.session_path,
            GOAL_INTERFACE,
            "do_transaction",
            ("a{sv}",),
            (
                {
                    "interactive": True,
                    "offline": True,
                    "comment": "Dendro",
                    "downloadonly": True,
                },
            ),
        )
    ]
    offline_calls = [c for c in transport.calls if c[1] == OFFLINE_INTERFACE]
    assert [c[2] for c in offline_calls] == [
        "set_finish_action_with_options",
        "set_finish_action",
    ]
    assert offline_calls[1][4] == ("poweroff",)


def test_offline_lifecycle_rpcs_and_legacy_fallbacks() -> None:
    class _LifecycleTransport(RecordingTransport):
        def __init__(self, *, legacy_methods: set[str] | None = None) -> None:
            super().__init__()
            self.legacy_methods = legacy_methods or set()

        def call(self, path, interface, method, signatures, arguments):
            if interface == OFFLINE_INTERFACE:
                self.calls.append((path, interface, method, signatures, arguments))
                if method in self.legacy_methods:
                    raise Dnf5DaemonUnsupportedError(
                        "Unsupported",
                        "Unknown method",
                        dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                    )
                if method == "get_status":
                    return (
                        False,
                        {
                            "status": "download-complete",
                            "poweroff_after": True,
                            "verb": "upgrade",
                            "target_releasever": "45",
                            "system_releasever": "44",
                            "cachedir": "/var/cache/libdnf5",
                        },
                    )
                return (True, "")
            return super().call(path, interface, method, signatures, arguments)

    transport = _LifecycleTransport(
        legacy_methods={"cancel_with_options", "clean_with_options"}
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    status = client.get_offline_status()
    assert status.phase is OfflineTransactionPhase.DOWNLOAD_COMPLETE
    assert status.poweroff_after is True
    open_args = transport.calls[0][4][0]
    assert open_args["load_system_repo"] is False
    assert open_args["load_available_repos"] is False
    assert transport.calls[-1][2] == "close_session"

    transport.calls.clear()
    client.schedule_offline_transaction()
    assert [c[2] for c in transport.calls] == [
        "open_session",
        "schedule_for_next_boot",
        "close_session",
    ]
    assert transport.calls[1][4] == ({"interactive": True},)

    transport.calls.clear()
    client.cancel_offline_transaction()
    assert [c[2] for c in transport.calls] == [
        "open_session",
        "cancel_with_options",
        "cancel",
        "close_session",
    ]

    transport.calls.clear()
    client.clean_offline_transaction()
    assert [c[2] for c in transport.calls] == [
        "open_session",
        "clean_with_options",
        "clean",
        "close_session",
    ]

    transport.calls.clear()
    client.set_offline_finish_action("poweroff")
    assert [c[2] for c in transport.calls] == [
        "open_session",
        "set_finish_action_with_options",
        "close_session",
    ]
    assert transport.calls[1][4] == ("poweroff", {"interactive": True})

    old_daemon_transport = _LifecycleTransport(
        legacy_methods={"schedule_for_next_boot"}
    )
    old_client = Dnf5DaemonClient(
        transport=old_daemon_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    with pytest.raises(Dnf5DaemonUnsupportedError, match=r"5\.4\.2"):
        old_client.schedule_offline_transaction()


def test_offline_mutations_refused_on_immutable_and_unbooted_environments() -> None:
    transport = RecordingTransport()
    for env in (
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, bootc_composefs=True),
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER, in_container=True),
    ):
        client = Dnf5DaemonClient(
            transport=transport,
            flatpak_detector=lambda: False,
            environment_detector=lambda e=env: e,
        )
        for fn in (
            client.schedule_offline_transaction,
            client.cancel_offline_transaction,
            client.clean_offline_transaction,
            lambda c=client: c.set_offline_finish_action("reboot"),
        ):
            with pytest.raises(Dnf5DaemonUnavailable):
                fn()
    assert transport.calls == []


def test_resolve_submits_reinstall_downgrade_and_distro_sync_safely() -> None:
    transport = RecordingTransport()
    transport.resolve_items = [
        _plan_item("Reinstall", "bash"),
        _plan_item("Downgrade", "mesa-dri-drivers"),
        _plan_item("Downgrade", "nano"),
    ]
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    request = TransactionRequest.from_values(
        reinstalls=["bash-1-1.fc44.x86_64"],
        downgrades=["mesa-dri-drivers-1-1.fc44.x86_64"],
        distro_syncs=["nano.x86_64"],
    )
    plan = client.resolve(request, set())

    rpm_calls = [
        (method, sigs, args)
        for _path, iface, method, sigs, args in transport.calls
        if iface == RPM_INTERFACE
    ]
    assert rpm_calls == [
        ("reinstall", ("as", "a{sv}"), (("bash-1-1.fc44.x86_64",), {})),
        (
            "downgrade",
            ("as", "a{sv}"),
            (("mesa-dri-drivers-1-1.fc44.x86_64",), {}),
        ),
        ("distro_sync", ("as", "a{sv}"), (("nano.x86_64",), {})),
    ]

    installs, removals, upgrades, reinstalls, downgrades = plan.grouped_names()
    assert installs == []
    assert removals == []
    assert upgrades == []
    assert reinstalls == ["bash-1-1.fc44.x86_64"]
    assert downgrades == [
        "mesa-dri-drivers-1-1.fc44.x86_64",
        "nano-1-1.fc44.x86_64",
    ]
    # Legacy 3-tuple helper keeps returning (installs, removals, upgrades)
    compat_in, compat_rm, compat_up = plan.categorized_names()
    assert compat_in == ["bash-1-1.fc44.x86_64"]
    assert compat_rm == []
    assert compat_up == [
        "mesa-dri-drivers-1-1.fc44.x86_64",
        "nano-1-1.fc44.x86_64",
    ]


def test_resolve_never_calls_distro_sync_with_empty_specs() -> None:
    transport = RecordingTransport()
    transport.resolve_items = [_plan_item("Install", "htop")]
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    client.resolve(TransactionRequest.from_values(installs=["htop.x86_64"]), set())

    called_methods = [
        method
        for _path, iface, method, _sigs, _args in transport.calls
        if iface == RPM_INTERFACE
    ]
    assert called_methods == ["install"]


def test_transaction_request_rejects_pairwise_conflicts_with_new_actions() -> None:
    with pytest.raises(Dnf5DaemonValidationError, match="incompatible actions"):
        TransactionRequest.from_values(
            reinstalls=["bash.x86_64"],
            distro_syncs=["bash.x86_64"],
        )
    with pytest.raises(Dnf5DaemonValidationError, match="incompatible actions"):
        TransactionRequest.from_values(
            downgrades=["foo-1.0-1.fc44.x86_64"],
            removals=["foo-1.0-1.fc44.x86_64"],
        )


def test_list_package_versions_streams_fd_and_builds_downgrades_and_sync() -> None:
    import os

    class _FdVersionTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list_fd":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                options, fd_val = arguments
                assert options["scope"] == "all"
                assert options["patterns"] == ("mesa",)
                assert "latest-limit" not in options
                lines = (
                    b'{"name":"mesa","epoch":"0","version":"24.3.1","release":"1.fc44","arch":"x86_64","repo_id":"@System","is_installed":true,"install_size":1024}\n'
                    b'{"name":"mesa","epoch":"0","version":"24.2.5","release":"2.fc44","arch":"x86_64","repo_id":"updates","is_installed":false,"download_size":5120}\n'
                    b'{"name":"mesa","epoch":"0","version":"24.2.0","release":"1.fc44","arch":"x86_64","repo_id":"fedora","is_installed":false,"download_size":4096}\n'
                    b'{"name":"mesa","epoch":"0","version":"24.1.0","release":"1.fc44","arch":"i686","repo_id":"fedora","is_installed":false,"download_size":3072}\n'
                )
                dup_fd = os.dup(fd_val)
                os.write(dup_fd, lines)
                os.close(dup_fd)
                transfer_id = "transfer-versions-1"
                self.emit(
                    path,
                    RPM_INTERFACE,
                    WRITE_TO_FD_FINISHED_SIGNAL,
                    (True, transfer_id, ""),
                )
                return (transfer_id,)
            return super().call(path, interface, method, signatures, arguments)

    transport = _FdVersionTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    versions = client.list_package_versions("mesa", arch="x86_64")

    assert [r.evr for r in versions.downgrades] == ["24.2.5-2.fc44", "24.2.0-1.fc44"]
    assert all(r.arch == "x86_64" for r in versions.downgrades)
    assert versions.sync_target is not None
    assert versions.sync_target.evr == "24.2.5-2.fc44"
    assert versions.sync_needed is True
    assert versions.sync_direction == "downgrade"


def test_list_package_versions_falls_back_to_rpm_list_on_legacy_daemon() -> None:
    class _LegacyListTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list_fd":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                raise Dnf5DaemonUnsupportedError(
                    "Unsupported",
                    "Unknown method list_fd",
                    dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                )
            if interface == RPM_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "name": "htop",
                            "epoch": "0",
                            "version": "3.3.0",
                            "release": "1.fc44",
                            "arch": "x86_64",
                            "repo_id": "@System",
                            "is_installed": True,
                        },
                        {
                            "name": "htop",
                            "epoch": "0",
                            "version": "3.4.0",
                            "release": "1.fc44",
                            "arch": "x86_64",
                            "repo_id": "updates",
                            "is_installed": False,
                            "download_size": 204800,
                        },
                        {
                            "name": "htop",
                            "epoch": "0",
                            "version": "3.2.2",
                            "release": "1.fc44",
                            "arch": "x86_64",
                            "repo_id": "fedora",
                            "is_installed": False,
                            "download_size": 190000,
                        },
                    ],
                )
            return super().call(path, interface, method, signatures, arguments)

    transport = _LegacyListTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    versions = client.list_package_versions(
        "htop", arch="x86_64", installed_evr=("0", "3.3.0", "1.fc44")
    )
    assert [r.evr for r in versions.downgrades] == ["3.2.2-1.fc44"]
    assert versions.sync_target is not None
    assert versions.sync_target.evr == "3.4.0-1.fc44"
    assert versions.sync_needed is True
    assert versions.sync_direction == "upgrade"


def test_list_package_versions_blocks_when_daemon_queries_unsupported() -> None:
    transport = RecordingTransport()
    for env in (
        HostEnvironment(kind=HostEnvironmentKind.ATOMIC_OSTREE, ostree_booted=True),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, bootc_composefs=True),
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER, in_container=True),
    ):
        client = Dnf5DaemonClient(
            transport=transport,
            flatpak_detector=lambda: False,
            environment_detector=lambda e=env: e,
        )
        with pytest.raises(Dnf5DaemonUnavailable):
            client.list_package_versions("htop")
    assert transport.calls == []


def test_list_available_updates_with_security_advisories_queries_same_session() -> None:
    class _UpdatesAndAdvisoryTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "name": "openssl",
                            "epoch": "1",
                            "version": "3.2.4",
                            "release": "1.fc44",
                            "arch": "x86_64",
                            "repo_id": "updates",
                            "is_installed": False,
                            "download_size": 4096,
                        },
                        {
                            "name": "htop",
                            "epoch": "0",
                            "version": "3.4.0",
                            "release": "1.fc44",
                            "arch": "x86_64",
                            "repo_id": "updates",
                            "is_installed": False,
                            "download_size": 2048,
                        },
                    ],
                )
            if interface == ADVISORY_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "advisoryid": "FEDORA-2026-SEC1",
                            "title": "Critical: openssl",
                            "type": "security",
                            "severity": "Critical",
                            "description": "Fixes CVE",
                            "references": [["CVE-2026-9999", "cve", "", ""]],
                            "collections": [
                                {
                                    "packages": [
                                        {
                                            "nevra": "openssl-1:3.2.4-1.fc44.x86_64",
                                            "applicability": "available",
                                        }
                                    ]
                                }
                            ],
                        }
                    ],
                )
            return super().call(path, interface, method, signatures, arguments)

    transport = _UpdatesAndAdvisoryTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    updates, advisories = client.list_available_updates_with_security_advisories()

    assert [u.name for u in updates] == ["openssl", "htop"]
    assert len(advisories) == 1
    assert advisories[0].advisory_id == "FEDORA-2026-SEC1"

    advisory_calls = [
        call
        for call in transport.calls
        if call[1] == ADVISORY_INTERFACE and call[2] == "list"
    ]
    assert len(advisory_calls) == 1
    options = advisory_calls[0][4][0]
    assert options["availability"] == "updates"
    assert list(options["types"]) == ["security"]
    session_calls_single = {
        call[0]
        for call in transport.calls
        if call[1] in (RPM_INTERFACE, ADVISORY_INTERFACE)
    }
    assert len(session_calls_single) == 1


def test_list_available_updates_with_security_advisories_degrades_on_advisory_error() -> (
    None
):
    class _AdvisoryFailsTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments):
            if interface == RPM_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (
                    [
                        {
                            "name": "bash",
                            "epoch": "0",
                            "version": "5.2.38",
                            "release": "1.fc44",
                            "arch": "x86_64",
                            "repo_id": "updates",
                            "is_installed": False,
                            "download_size": 1024,
                        }
                    ],
                )
            if interface == ADVISORY_INTERFACE and method == "list":
                raise Dnf5DaemonUnsupportedError(
                    "Unsupported", "Advisory interface unavailable"
                )
            return super().call(path, interface, method, signatures, arguments)

    client = Dnf5DaemonClient(
        transport=_AdvisoryFailsTransport(),
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    updates, advisories = client.list_available_updates_with_security_advisories()
    assert [u.name for u in updates] == ["bash"]
    assert advisories == ()


def test_split_rpm_nevra_and_build_available_updates_map_cross_referencing() -> None:
    assert split_rpm_nevra("systemd-udev-256.8-1.fc44.x86_64") == (
        "systemd-udev",
        "0",
        "256.8",
        "1.fc44",
        "x86_64",
    )
    assert split_rpm_nevra("openssl-1:3.2.4-1.fc44.x86_64") == (
        "openssl",
        "1",
        "3.2.4",
        "1.fc44",
        "x86_64",
    )
    assert split_rpm_nevra("invalid") is None

    updates = (
        DnfPackageRecord(
            name="openssl",
            epoch="0",
            version="3.2.5",
            release="1.fc44",
            arch="x86_64",
            repository="updates",
        ),
        DnfPackageRecord(
            name="curl",
            epoch="0",
            version="8.9.0",
            release="1.fc44",
            arch="x86_64",
            repository="updates",
        ),
        DnfPackageRecord(
            name="zlib",
            epoch="0",
            version="1.3.0",
            release="1.fc44",
            arch="x86_64",
            repository="updates",
        ),
        DnfPackageRecord(
            name="vim",
            epoch="0",
            version="9.1",
            release="2.fc44",
            arch="x86_64",
            repository="updates",
        ),
    )
    advisories = (
        SecurityAdvisory(
            advisory_id="FEDORA-2026-LOW",
            title="Low openssl",
            advisory_type="security",
            severity="Low",
            affected_packages=("openssl-3.2.4-1.fc44.x86_64",),
        ),
        SecurityAdvisory(
            advisory_id="FEDORA-2026-CRIT",
            title="Critical openssl",
            advisory_type="security",
            severity="Critical",
            affected_packages=("openssl-3.2.5-1.fc44.x86_64",),
        ),
        SecurityAdvisory(
            advisory_id="FEDORA-2026-MOD",
            title="Moderate curl",
            advisory_type="security",
            severity="Moderate",
            # Higher EVR than available update 8.9.0 -> should NOT match!
            affected_packages=("curl-8.10.0-1.fc44.x86_64",),
        ),
        SecurityAdvisory(
            advisory_id="FEDORA-2026-BUG",
            title="Bugfix zlib",
            advisory_type="bugfix",
            severity="Important",
            affected_packages=("zlib-1.3.0-1.fc44.x86_64",),
        ),
        SecurityAdvisory(
            advisory_id="FEDORA-2026-MULTI",
            title="Important vim",
            advisory_type="security",
            severity="Important",
            affected_packages=("vim-9.1-2.fc44.x86_64", "vim-9.1-2.fc44.i686"),
        ),
    )

    updates_map = build_available_updates_map(updates, advisories)
    assert updates_map["openssl.x86_64"].is_security is True
    assert updates_map["openssl.x86_64"].advisory_id == "FEDORA-2026-CRIT"
    assert updates_map["openssl.x86_64"].advisory_severity == "Critical"
    assert updates_map["curl.x86_64"].is_security is False
    assert updates_map["zlib.x86_64"].is_security is False
    assert updates_map["vim.x86_64"].is_security is True
    assert updates_map["vim.x86_64"].advisory_id == "FEDORA-2026-MULTI"

    targets = advisory_affected_targets(advisories)
    assert set(targets) == {
        "openssl.x86_64",
        "curl.x86_64",
        "zlib.x86_64",
        "vim.x86_64",
        "vim.i686",
    }
    assert targets["openssl.x86_64"][0].advisory_id == "FEDORA-2026-CRIT"
    assert targets["openssl.x86_64"][2] == "3.2.5-1.fc44"


def test_list_history_parses_package_diffs_and_filter_options() -> None:
    transport = _FdAndHistoryTransport(
        history_items=[
            {
                "id": 42,
                "start": 1700000000,
                "end": 1700000030,
                "user_id": 1000,
                "description": "dnf5 upgrade mesa",
                "status": "Ok",
                "releasever": "45",
                "comment": "security batch",
                "upgraded": [
                    {
                        "name": "mesa-dri-drivers",
                        "arch": "x86_64",
                        "evr": "25.1.2-1.fc45",
                        "original_evr": "25.1.1-1.fc45",
                        "repo_id": "updates",
                        "action": "Upgrade",
                        "reason": "Dependency",
                    }
                ],
                "installed": [
                    {
                        "name": "mesa-vulkan-drivers",
                        "arch": "x86_64",
                        "evr": "25.1.2-1.fc45",
                        "repo_id": "updates",
                        "action": "Install",
                        "reason": "User",
                    }
                ],
                "removed": [],
                "downgraded": [],
                "reinstalled": [],
            }
        ]
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    txs = client.list_history(since=1699900000, contains_pkgs=("mesa-dri-drivers",))
    assert len(txs) == 1
    tx = txs[0]
    assert tx.transaction_id == 42
    assert tx.user_id == 1000
    assert tx.releasever == "45"
    assert tx.comment == "security batch"
    assert tx.altered_count == 2
    assert set(tx.actions) == {"Upgrade", "Install"}
    assert len(tx.packages) == 2
    up = tx.packages[0]
    assert up.nevra == "mesa-dri-drivers-25.1.2-1.fc45.x86_64"
    assert up.original_nevra == "mesa-dri-drivers-25.1.1-1.fc45.x86_64"
    assert up.repo_id == "updates"
    assert up.reason == "Dependency"

    history_calls = [
        c for c in transport.calls if c[1:3] == (HISTORY_INTERFACE, "list")
    ]
    opts = history_calls[0][4][0]
    assert opts["since"] == DbusInt64(1699900000)
    assert opts["contains_pkgs"] == ("mesa-dri-drivers",)


def test_list_recent_changes_session_options_and_parsing() -> None:
    from dendro.core.dnf5daemon import Dnf5DaemonUnsupportedError

    transport = _FdAndHistoryTransport(
        recent_changes_payload={
            "upgraded": [
                {
                    "name": "openssl",
                    "arch": "x86_64",
                    "evr": "3.5.0-2.fc45",
                    "original_evr": "3.5.0-1.fc45",
                    "original_arch": "x86_64",
                    "summary": "Utilities from the general purpose cryptography library",
                    "from_repo_id": "updates",
                    "transaction_time": 1700001000,
                    "advisories": ["FEDORA-2026-9999"],
                }
            ],
            "installed": [
                {
                    "name": "ripgrep",
                    "arch": "x86_64",
                    "evr": "14.1.1-1.fc45",
                    "summary": "Line oriented search tool",
                    "from_repo_id": "fedora",
                    "transaction_time": 1700001000,
                }
            ],
            "downgraded": [],
            "removed": [
                {
                    "name": "old-pkg",
                    "arch": "noarch",
                    "evr": "1.0-1.fc44",
                    "transaction_time": 1700000500,
                }
            ],
        }
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    summary = client.list_recent_changes(since=1699000000, include_advisory=True)
    assert summary.total_count == 3
    assert summary.advisory_package_count == 1
    assert summary.upgraded[0].advisories == ("FEDORA-2026-9999",)
    assert summary.upgraded[0].original_evr == "3.5.0-1.fc45"
    assert summary.upgraded[0].repo_id == "updates"
    assert summary.installed[0].name == "ripgrep"
    assert summary.removed[0].name == "old-pkg"

    open_calls = [
        c
        for c in transport.calls
        if c[1:3] == (SESSION_MANAGER_INTERFACE, "open_session")
    ]
    assert open_calls[-1][4][0]["load_system_repo"] is True
    assert open_calls[-1][4][0]["load_available_repos"] is True

    recent_calls = [
        c for c in transport.calls if c[1:3] == (HISTORY_INTERFACE, "recent_changes")
    ]
    opts = recent_calls[0][4][0]
    assert opts["since"] == DbusInt64(1699000000)
    assert opts["include_advisory"] is True
    assert "from_repo_id" in opts["package_attrs"]

    # Without advisories, available repos need not be loaded.
    client.list_recent_changes(since=None, include_advisory=False)
    open_calls_after = [
        c
        for c in transport.calls
        if c[1:3] == (SESSION_MANAGER_INTERFACE, "open_session")
    ]
    assert open_calls_after[-1][4][0]["load_available_repos"] is False
    recent_calls_after = [
        c for c in transport.calls if c[1:3] == (HISTORY_INTERFACE, "recent_changes")
    ]
    assert "since" not in recent_calls_after[-1][4][0]

    # Unsupported DNF5 < 5.2.15 maps to Dnf5DaemonUnsupportedError cleanly.
    unsupported_transport = _FdAndHistoryTransport(
        recent_changes_error=Dnf5DaemonUnsupportedError(
            "DNF5 daemon interface unsupported",
            "UnknownMethod: recent_changes",
            dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
        )
    )
    unsupported_client = Dnf5DaemonClient(
        transport=unsupported_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    with pytest.raises(Dnf5DaemonUnsupportedError):
        unsupported_client.list_recent_changes()


def test_reverse_transaction_preview_inversion_and_safety() -> None:
    from dendro.core.dnf5daemon import (
        Dnf5DaemonError,
        build_reverse_transaction_preview,
        can_build_reverse_transaction,
    )
    from dendro.core.package_types import HistoryPackageChange

    changes = (
        HistoryPackageChange(
            name="htop",
            arch="x86_64",
            evr="3.3.0-1.fc45",
            action="Install",
            reason="User",
            repo_id="fedora",
        ),
        HistoryPackageChange(
            name="kernel-core",
            arch="x86_64",
            evr="6.17.1-1.fc45",
            action="Install",
            reason="User",
            repo_id="updates",
        ),
        HistoryPackageChange(
            name="nano",
            arch="x86_64",
            evr="8.2-1.fc45",
            action="Remove",
            reason="User",
            repo_id="@System",
        ),
        HistoryPackageChange(
            name="curl",
            arch="x86_64",
            evr="8.9.1-1.fc45",
            original_evr="8.9.0-2.fc45",
            action="Upgrade",
            reason="User",
            repo_id="updates",
        ),
        HistoryPackageChange(
            name="vim-minimal",
            arch="x86_64",
            evr="9.1-1.fc45",
            original_evr="9.1-2.fc45",
            action="Downgrade",
            reason="User",
            repo_id="fedora",
        ),
        HistoryPackageChange(
            name="bash",
            arch="x86_64",
            evr="5.2.37-1.fc45",
            action="Reinstall",
            reason="User",
            repo_id="fedora",
        ),
        HistoryPackageChange(
            name="gpg-pubkey",
            arch="(none)",
            evr="1234abcd-5678",
            action="Install",
            reason="External User",
        ),
    )

    assert can_build_reverse_transaction(changes) is True
    preview = build_reverse_transaction_preview(changes)
    assert preview.reversible_count == 5
    assert preview.request.removals == (
        "htop.x86_64",
        "kernel-core-6.17.1-1.fc45.x86_64",
    )
    assert preview.request.installs == ("nano-8.2-1.fc45.x86_64",)
    assert preview.request.downgrades == ("curl-8.9.0-2.fc45.x86_64",)
    assert preview.request.upgrades == ("vim-minimal-9.1-2.fc45.x86_64",)
    assert any("Reinstall" in item for item in preview.skipped_items)
    assert any("gpg-pubkey" in item for item in preview.skipped_items)

    # Purely non-reversible actions (Reinstall, Reason Change, gpg-pubkey) are rejected.
    only_non_reversible = (
        HistoryPackageChange(
            name="zlib",
            arch="x86_64",
            evr="1.3.1-2.fc45",
            action="Reason Change",
            reason="User",
        ),
        HistoryPackageChange(
            name="gpg-pubkey",
            arch="(none)",
            evr="1234abcd-5678",
            action="Install",
            reason="External User",
        ),
    )
    assert can_build_reverse_transaction(only_non_reversible) is False
    with pytest.raises(
        Dnf5DaemonError, match="does not contain any reversible"
    ) as exc_info:
        build_reverse_transaction_preview(only_non_reversible)
    assert exc_info.value.title == "No reversible package actions"


def test_parse_dnf5_history_info_json_and_history_workers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from dendro.core.backend import (
        DnfHistoryInfoWorker,
        DnfHistoryWorker,
        HistoryPackageChange,
        RecentChangesWorker,
        _parse_dnf5_history_info_json,
    )
    from dendro.core.dnf5daemon import (
        Dnf5DaemonUnsupportedError,
        RecentChangesSummary,
    )

    payload = json.dumps(
        [
            {
                "id": 99,
                "start_time": 1700000100,
                "end_time": 1700000110,
                "user_id": 0,
                "status": "Ok",
                "releasever": "45",
                "description": "dnf5 upgrade openssl",
                "comment": "",
                "packages": [
                    {
                        "nevra": "openssl-1:3.5.0-2.fc45.x86_64",
                        "action": "Upgrade",
                        "reason": "User",
                        "repository": "updates",
                    },
                    {
                        "nevra": "openssl-1:3.5.0-1.fc45.x86_64",
                        "action": "Replaced",
                        "reason": "User",
                        "repository": "@System",
                    },
                    {
                        "nevra": "openssl-libs-1:3.5.0-2.fc45.x86_64",
                        "action": "Install",
                        "reason": "Dependency",
                        "repository": "updates",
                    },
                ],
            }
        ]
    )
    parsed = _parse_dnf5_history_info_json(payload)
    assert len(parsed) == 2
    assert parsed[0].name == "openssl"
    assert parsed[0].evr == "1:3.5.0-2.fc45"
    assert parsed[0].original_evr == "1:3.5.0-1.fc45"
    assert parsed[0].repo_id == "updates"
    assert parsed[1].name == "openssl-libs"
    assert parsed[1].action == "Install"
    assert parsed[1].reason == "Dependency"

    # DnfHistoryWorker calls client.list_history() zero-arg when package_name is empty,
    # passes contains_pkgs=(package_name,) when scoped, and falls back to CLI
    # `--contains-pkgs=<pkg> --json` when daemon History.list is unsupported (<5.4).
    daemon_calls: list[dict[str, Any]] = []

    class _FakeHistoryClient:
        def list_history(self, **kwargs: Any) -> list[Any]:
            daemon_calls.append(kwargs)
            return []

    class _UnsupportedHistoryClient:
        def list_history(self, **kwargs: Any) -> list[Any]:
            daemon_calls.append(kwargs)
            raise Dnf5DaemonUnsupportedError("Unsupported", "History.list unsupported")

    loaded_results: list[list[Any]] = []
    worker_all = DnfHistoryWorker(client_factory=_FakeHistoryClient)
    worker_all.signals.history_loaded.connect(loaded_results.append)
    worker_all.run()
    assert daemon_calls[0] == {}
    assert loaded_results == [[]]

    cli_cmds: list[list[str]] = []

    def _fake_subprocess_run(cmd: list[str], **_kw: Any) -> Any:
        cli_cmds.append(cmd)
        if "info" in cmd:
            return SimpleNamespace(returncode=0, stdout=payload, stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "id": 99,
                        "command_line": "dnf5 upgrade openssl",
                        "start_time": 1700000100,
                        "altered_count": 2,
                        "actions": ["Upgrade"],
                        "status": "Ok",
                    }
                ]
            ),
            stderr="",
        )

    monkeypatch.setattr(
        "dendro.core.backend.get_dnf_binary_path", lambda: "/usr/bin/dnf5"
    )
    monkeypatch.setattr(
        "dendro.core.backend._is_dnf5_binary", lambda p: p == "/usr/bin/dnf5"
    )
    monkeypatch.setattr("dendro.core.backend.is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        "dendro.core.backend.get_host_environment",
        HostEnvironment.traditional,
    )
    monkeypatch.setattr("dendro.core.dnf_workers.subprocess.run", _fake_subprocess_run)

    worker_scoped = DnfHistoryWorker(
        package_name="openssl",
        limit=150,
        client_factory=_UnsupportedHistoryClient,
    )
    scoped_loaded: list[list[Any]] = []
    worker_scoped.signals.history_loaded.connect(scoped_loaded.append)
    worker_scoped.run()
    assert daemon_calls[1] == {"limit": 150, "contains_pkgs": ("openssl",)}
    assert cli_cmds and "--contains-pkgs=openssl" in cli_cmds[0]
    assert len(scoped_loaded) == 1 and scoped_loaded[0][0].id == 99

    # DnfHistoryInfoWorker parses info JSON cleanly.
    info_results: list[tuple[int, object]] = []
    info_worker = DnfHistoryInfoWorker(99)
    info_worker.signals.history_info_loaded.connect(
        lambda tx_id, pkgs: info_results.append((tx_id, pkgs))
    )
    info_worker.run()
    assert len(info_results) == 1
    assert info_results[0][0] == 99
    assert len(info_results[0][1]) == 2  # type: ignore[arg-type]

    # DnfHistoryInfoWorker prefers Dnf5DaemonClient.list_history when available.
    class _DaemonHistoryInfoClient:
        def list_history(self, **kwargs: Any) -> tuple[DnfHistoryTransaction, ...]:
            assert kwargs in ({}, {"limit": 0})
            return (
                DnfHistoryTransaction(
                    transaction_id=101,
                    command_line="dnf5 install htop",
                    start_time=1700000200,
                    end_time=1700000205,
                    status="Ok",
                    altered_count=1,
                    actions=("Install",),
                    packages=(
                        HistoryPackageChange(
                            name="htop",
                            arch="x86_64",
                            evr="3.3.0-1.fc45",
                            action="Install",
                            reason="User",
                        ),
                    ),
                ),
            )

    monkeypatch.setattr("dendro.core.backend.is_running_in_flatpak", lambda: True)
    monkeypatch.setattr(
        "dendro.core.backend.get_host_environment",
        lambda: HostEnvironment(kind=HostEnvironmentKind.FLATPAK_SANDBOX),
    )
    daemon_info_results: list[tuple[int, object]] = []
    daemon_info_worker = DnfHistoryInfoWorker(
        101, client_factory=_DaemonHistoryInfoClient
    )
    daemon_info_worker.signals.history_info_loaded.connect(
        lambda tx_id, pkgs: daemon_info_results.append((tx_id, pkgs))
    )
    daemon_info_worker.run()
    assert len(daemon_info_results) == 1
    assert daemon_info_results[0][0] == 101
    loaded_pkgs: Any = daemon_info_results[0][1]
    assert [pkg.name for pkg in loaded_pkgs] == ["htop"]

    # RecentChangesWorker emits RecentChangesSummary.
    expected_summary = RecentChangesSummary()

    class _FakeRecentClient:
        def list_recent_changes(self, **kwargs: Any) -> RecentChangesSummary:
            assert kwargs == {
                "since": 12345,
                "include_advisory": True,
                "all_advisories": False,
            }
            return expected_summary

    recent_results: list[object] = []
    recent_worker = RecentChangesWorker(
        since=12345,
        include_advisory=True,
        client_factory=_FakeRecentClient,
    )
    recent_worker.signals.recent_changes_loaded.connect(recent_results.append)
    recent_worker.run()
    assert recent_results == [expected_summary]


def test_repo_base_and_key_with_options_fall_back_to_legacy_methods() -> None:
    """5.2.16+ ``*_with_options`` methods fall back cleanly on older host daemons."""

    class _LegacyRepoBaseTransport(RecordingTransport):
        def __init__(self, *, confirm_error: Exception | None = None) -> None:
            super().__init__()
            self.confirm_error = confirm_error
            self.prompt_once = True
            self.legacy_confirmations: list[tuple[str, bool]] = []

        def call(self, path, interface, method, signatures, arguments):
            if interface == GOAL_INTERFACE and method == "resolve" and self.prompt_once:
                self.prompt_once = False
                self.emit(
                    path,
                    BASE_INTERFACE,
                    "repo_key_import_request",
                    (path, "ABCDEF12", ["1000"], "FINGERPRINT", "https://k", 0),
                )
            if interface == REPOSITORY_INTERFACE and method in {
                "enable_with_options",
                "disable_with_options",
            }:
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                raise Dnf5DaemonUnsupportedError(
                    "Unsupported",
                    f"Unknown method: {method}",
                    dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                )
            if interface == REPOSITORY_INTERFACE and method in {"enable", "disable"}:
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return ()
            if (
                interface == REPOSITORY_INTERFACE
                and method == "confirm_key_with_options"
            ):
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                if self.confirm_error is not None:
                    raise self.confirm_error
                return ()
            if interface == REPOSITORY_INTERFACE and method == "confirm_key":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                self.legacy_confirmations.append((arguments[0], arguments[1]))
                return ()
            if interface == BASE_INTERFACE and method == "clean_with_options":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                raise Dnf5DaemonUnsupportedError(
                    "Unsupported",
                    "Unknown method: clean_with_options",
                    dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                )
            if interface == BASE_INTERFACE and method == "clean":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return (True, "")
            return super().call(path, interface, method, signatures, arguments)

    transport = _LegacyRepoBaseTransport(
        confirm_error=Dnf5DaemonUnsupportedError(
            "Unsupported",
            "Unknown method: confirm_key_with_options",
            dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
        )
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        key_import_policy=lambda: True,
    )

    client.set_repository_enabled("third-party", True)
    client.set_repository_enabled("third-party", False)
    client.clean_cache()
    client.list_available_updates(refresh=True)

    assert [
        (c[1], c[2], c[3], c[4])
        for c in transport.calls
        if c[2]
        in {
            "enable_with_options",
            "enable",
            "disable_with_options",
            "disable",
            "clean_with_options",
            "clean",
        }
    ] == [
        (
            REPOSITORY_INTERFACE,
            "enable_with_options",
            ("as", "a{sv}"),
            (("third-party",), {"interactive": True}),
        ),
        (REPOSITORY_INTERFACE, "enable", ("as",), (("third-party",),)),
        (
            REPOSITORY_INTERFACE,
            "disable_with_options",
            ("as", "a{sv}"),
            (("third-party",), {"interactive": True}),
        ),
        (REPOSITORY_INTERFACE, "disable", ("as",), (("third-party",),)),
        (
            BASE_INTERFACE,
            "clean_with_options",
            ("s", "a{sv}"),
            ("all", {"interactive": True}),
        ),
        (BASE_INTERFACE, "clean", ("s",), ("all",)),
        (
            BASE_INTERFACE,
            "clean_with_options",
            ("s", "a{sv}"),
            ("expire-cache", {"interactive": False}),
        ),
        (BASE_INTERFACE, "clean", ("s",), ("expire-cache",)),
    ]

    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert transport.legacy_confirmations == [("ABCDEF12", True)]
    assert plan.warnings == ()
    client.discard(plan)

    # 5.2.16.0 registered confirm_key_with_options with signature "sb" instead of
    # "sba{sv}", returning InvalidArgs; fall back to Repo.confirm_key cleanly.
    sig_mismatch_transport = _LegacyRepoBaseTransport(
        confirm_error=Dnf5DaemonCallError(
            "DNF5 daemon request failed",
            "Invalid arguments",
            dbus_name="org.freedesktop.DBus.Error.InvalidArgs",
        )
    )
    sig_mismatch_client = Dnf5DaemonClient(
        transport=sig_mismatch_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        key_import_policy=lambda: True,
    )
    plan_5216 = sig_mismatch_client.resolve(
        TransactionRequest.from_values(installs=["htop"]), set()
    )
    assert sig_mismatch_transport.legacy_confirmations == [("ABCDEF12", True)]
    assert plan_5216.warnings == ()
    sig_mismatch_client.discard(plan_5216)

    # Non-InvalidArgs D-Bus errors (e.g. Failed/NotAuthorized) must NOT silently retry legacy confirm_key.
    auth_error_transport = _LegacyRepoBaseTransport(
        confirm_error=Dnf5DaemonCallError(
            "DNF5 daemon request failed",
            "Not authorized",
            dbus_name="org.freedesktop.DBus.Error.Failed",
        )
    )
    auth_error_client = Dnf5DaemonClient(
        transport=auth_error_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        key_import_policy=lambda: True,
    )
    plan_auth = auth_error_client.resolve(
        TransactionRequest.from_values(installs=["htop"]), set()
    )
    assert auth_error_transport.legacy_confirmations == []
    assert any("was not trusted" in warning for warning in plan_auth.warnings)
    auth_error_client.discard(plan_auth)


def test_structured_get_transaction_problems_classifies_protected_not_found_and_conflicts() -> (
    None
):
    """Structured Goal.get_transaction_problems drives allow_erasing & protected guards."""

    class _StructuredProblemsTransport(RecordingTransport):
        def __init__(self, payloads: list[dict[str, Any]]) -> None:
            super().__init__(resolve_items=[], resolve_result=2)
            self._payloads = payloads

        def call(self, path, interface, method, signatures, arguments):
            self.calls.append((path, interface, method, signatures, arguments))
            if interface == GOAL_INTERFACE and method == "get_transaction_problems":
                return (self._payloads,)
            return super().call(path, interface, method, signatures, arguments)

    # 1. Removal of protected system package -> requires_protected_removal=True, non-erasable
    protected_transport = _StructuredProblemsTransport(
        [
            {
                "action": int(DNFGoalAction.REMOVE),
                "problem": int(DNFGoalProblem.SOLVER_ERROR),
                "spec": "systemd",
                "solver_problems": [
                    [
                        (
                            int(DNFProblemRule.RULE_PKG_REMOVAL_OF_PROTECTED),
                            ["systemd-258-1.fc45.x86_64"],
                        )
                    ]
                ],
            }
        ]
    )
    client = Dnf5DaemonClient(transport=protected_transport)
    with pytest.raises(Dnf5DaemonResolutionError) as prot_exc:
        client.resolve(TransactionRequest.from_values(removals=["systemd"]), set())
    assert prot_exc.value.requires_protected_removal is True
    assert prot_exc.value.is_allow_erasing_actionable is False
    assert len(prot_exc.value.structured_problems) == 1
    assert "protected packages" in " ".join(prot_exc.value.problems).lower()
    # get_transaction_problems_string was NOT called because structured problems succeeded.
    assert "get_transaction_problems_string" not in _methods(protected_transport)

    # 2. Missing package spec (GoalProblem.NOT_FOUND) -> allow_erasing cannot fix it.
    not_found_transport = _StructuredProblemsTransport(
        [
            {
                "action": int(DNFGoalAction.INSTALL),
                "problem": int(DNFGoalProblem.NOT_FOUND),
                "spec": "nonexistent-pkg-xyz",
                "solver_problems": [],
            }
        ]
    )
    client_nf = Dnf5DaemonClient(transport=not_found_transport)
    with pytest.raises(Dnf5DaemonResolutionError) as nf_exc:
        client_nf.resolve(
            TransactionRequest.from_values(installs=["nonexistent-pkg-xyz"]), set()
        )
    assert nf_exc.value.requires_protected_removal is False
    assert nf_exc.value.is_allow_erasing_actionable is False
    assert any("nonexistent-pkg-xyz" in line for line in nf_exc.value.problems)

    # 3. Conflict / obsoletes solver error -> allow_erasing IS actionable.
    conflict_transport = _StructuredProblemsTransport(
        [
            {
                "action": int(DNFGoalAction.INSTALL),
                "problem": int(DNFGoalProblem.SOLVER_ERROR),
                "spec": "alt-pkg",
                "solver_problems": [
                    [
                        (
                            int(DNFProblemRule.RULE_PKG_CONFLICTS),
                            ["alt-pkg-1.0-1.fc45.x86_64", "old-pkg-1.0-1.fc45.x86_64"],
                        )
                    ]
                ],
            }
        ]
    )
    client_cf = Dnf5DaemonClient(transport=conflict_transport)
    with pytest.raises(Dnf5DaemonResolutionError) as cf_exc:
        client_cf.resolve(TransactionRequest.from_values(installs=["alt-pkg"]), set())
    assert cf_exc.value.requires_protected_removal is False
    assert cf_exc.value.is_allow_erasing_actionable is True


def test_get_transaction_problems_falls_back_to_string_when_unsupported() -> None:
    class _LegacyStringOnlyTransport(RecordingTransport):
        def __init__(self) -> None:
            super().__init__(resolve_items=[], resolve_result=2)

        def call(self, path, interface, method, signatures, arguments):
            self.calls.append((path, interface, method, signatures, arguments))
            if interface == GOAL_INTERFACE and method == "get_transaction_problems":
                raise Dnf5DaemonUnsupportedError(
                    "Unsupported",
                    "UnknownMethod: get_transaction_problems",
                    dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
                )
            if (
                interface == GOAL_INTERFACE
                and method == "get_transaction_problems_string"
            ):
                return (["conflicting requests"],)
            return super().call(path, interface, method, signatures, arguments)

    transport = _LegacyStringOnlyTransport()
    client = Dnf5DaemonClient(transport=transport)
    with pytest.raises(Dnf5DaemonResolutionError) as exc_info:
        client.resolve(TransactionRequest.from_values(installs=["foo"]), set())
    assert exc_info.value.problems == ("conflicting requests",)
    assert exc_info.value.structured_problems == ()
    assert exc_info.value.is_allow_erasing_actionable is True


def test_main_window_resolution_failed_skips_allow_erasing_when_not_actionable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core.dnf5daemon import TransactionRequest
    from dendro.ui import main_window_transactions as tx_ui

    shown_errors: list[tuple[str, str]] = []
    question_calls: list[tuple[str, str]] = []
    restarted_with_erasing: list[tuple[str, bool]] = []

    monkeypatch.setattr(
        tx_ui.QMessageBox,
        "question",
        staticmethod(
            lambda _parent, title, text, *_a, **_k: (
                question_calls.append((title, text))
                or tx_ui.QMessageBox.StandardButton.Yes
            )
        ),
    )

    def _make_window() -> Any:
        status_messages: list[str] = []
        win = SimpleNamespace(
            _pending_transaction_kind="install",
            _close_after_transaction=False,
            _repo_inline_error_handled=False,
            _last_transaction_upgrades=[],
            _last_transaction_removals=[],
            transaction_drawer=SimpleNamespace(finish_execution_mode=lambda _ok: None),
            transaction_controller=SimpleNamespace(is_busy=False, has_ready_plan=False),
            status_bar=SimpleNamespace(showMessage=status_messages.append),
            _show_transaction_error=lambda title, detail: shown_errors.append(
                (title, detail)
            ),
            _continue_close_if_requested=lambda: None,
            _begin_transaction_resolution=lambda _req, kind, *, allow_erasing=False: (
                restarted_with_erasing.append((kind, allow_erasing))
            ),
        )
        win._on_dnf_operation_failed = lambda title, detail: (
            tx_ui.MainWindowTransactionsMixin._on_dnf_operation_failed(
                win, title, detail
            )
        )
        return win

    protected_err = Dnf5DaemonResolutionError(
        "Problem: protected package",
        ("Problem: protected package",),
        structured_problems=(
            DnfTransactionProblem(
                action=int(DNFGoalAction.REMOVE),
                problem=int(DNFGoalProblem.SOLVER_ERROR),
                spec="systemd",
                solver_problems=(
                    (
                        DnfSolverProblemRule(
                            rule=int(DNFProblemRule.RULE_PKG_REMOVAL_OF_PROTECTED),
                            elements=("systemd",),
                        ),
                    ),
                ),
            ),
        ),
    )
    tx_ui.MainWindowTransactionsMixin._on_dnf_resolution_failed(
        _make_window(),
        TransactionRequest.from_values(removals=["systemd"]),
        protected_err,
    )
    assert shown_errors == [
        ("Protected System Package Cannot Be Removed", "Problem: protected package")
    ]
    assert question_calls == []
    assert restarted_with_erasing == []

    # Actionable solver conflict DOES offer allow_erasing confirmation.
    conflict_err = Dnf5DaemonResolutionError(
        "Problem: conflicting requests",
        ("Problem: conflicting requests",),
        structured_problems=(
            DnfTransactionProblem(
                action=int(DNFGoalAction.INSTALL),
                problem=int(DNFGoalProblem.SOLVER_ERROR),
                spec="alt-pkg",
                solver_problems=(
                    (
                        DnfSolverProblemRule(
                            rule=int(DNFProblemRule.RULE_PKG_CONFLICTS),
                            elements=("alt-pkg", "old-pkg"),
                        ),
                    ),
                ),
            ),
        ),
    )
    tx_ui.MainWindowTransactionsMixin._on_dnf_resolution_failed(
        _make_window(),
        TransactionRequest.from_values(installs=["alt-pkg"]),
        conflict_err,
    )
    assert len(question_calls) == 1
    assert restarted_with_erasing == [("install", True)]


def test_session_concurrency_guard_bounds_parallel_sessions() -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from dendro.core.dnf5daemon import MAX_CONCURRENT_DAEMON_SESSIONS

    assert MAX_CONCURRENT_DAEMON_SESSIONS == 3
    shared_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_DAEMON_SESSIONS)
    active_lock = threading.Lock()
    active_sessions = 0
    peak_sessions = 0
    next_id = 0

    class _ConcurrentTransport:
        def call(
            self,
            _path: str,
            interface: str,
            method: str,
            _signatures: tuple[str, ...],
            _arguments: tuple[Any, ...],
        ) -> tuple[Any, ...]:
            nonlocal active_sessions, peak_sessions, next_id
            if interface == SESSION_MANAGER_INTERFACE and method == "open_session":
                with active_lock:
                    active_sessions += 1
                    peak_sessions = max(peak_sessions, active_sessions)
                    assert active_sessions <= MAX_CONCURRENT_DAEMON_SESSIONS
                    next_id += 1
                    sid = next_id
                return (f"{ROOT_PATH}/session/{sid}",)
            if interface == SESSION_MANAGER_INTERFACE and method == "close_session":
                with active_lock:
                    active_sessions -= 1
                return (True,)
            if interface == REPOSITORY_INTERFACE and method == "list":
                import time

                time.sleep(0.03)
                return ([],)
            raise AssertionError(f"Unexpected call: {interface}.{method}")

        def subscribe(self, *_args: Any) -> object:
            return object()

        def unsubscribe(self, _token: object) -> None:
            return None

    transport = _ConcurrentTransport()

    def _run_query() -> tuple[Any, ...]:
        client = Dnf5DaemonClient(
            transport=transport,
            flatpak_detector=lambda: False,
            environment_detector=HostEnvironment.traditional,
            session_semaphore=shared_semaphore,
        )
        return client.list_repositories()

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _i: _run_query(), range(6)))

    assert len(results) == 6
    assert peak_sessions <= MAX_CONCURRENT_DAEMON_SESSIONS
    assert active_sessions == 0


def test_session_concurrency_guard_releases_permits_on_all_error_and_close_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    from dendro.core.dnf5daemon_progress import _RepositoryKeyResponder

    semaphore = threading.BoundedSemaphore(1)
    fail_watch = False
    original_watch = _RepositoryKeyResponder.watch

    def _patched_watch(
        responder: _RepositoryKeyResponder,
        watch_transport: Any,
        session_path: str,
    ) -> None:
        if fail_watch:
            raise RuntimeError("signal watch failed")
        original_watch(responder, watch_transport, session_path)

    monkeypatch.setattr(_RepositoryKeyResponder, "watch", _patched_watch)

    class _ErrorTransport(RecordingTransport):
        fail_open: bool = False
        fail_close: bool = False

        def call(
            self,
            path: str,
            interface: str,
            method: str,
            signatures: tuple[str, ...],
            arguments: tuple[Any, ...],
        ) -> tuple[Any, ...]:
            if (
                self.fail_open
                and interface == SESSION_MANAGER_INTERFACE
                and method == "open_session"
            ):
                raise Dnf5DaemonCallError("Failed", "generic open failure")
            if (
                self.fail_close
                and interface == SESSION_MANAGER_INTERFACE
                and method == "close_session"
            ):
                raise Dnf5DaemonCallError("Failed", "close_session refused")
            return super().call(path, interface, method, signatures, arguments)

    transport = _ErrorTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        session_semaphore=semaphore,
        session_limit_retry_delays=(),
    )

    # 1. open_session failure releases permit
    transport.fail_open = True
    with pytest.raises(Dnf5DaemonCallError):
        client.list_repositories()
    assert semaphore._value == 1  # type: ignore[attr-defined]
    transport.fail_open = False

    # 2. responder.watch failure closes the opened session and releases permit
    fail_watch = True
    with pytest.raises(RuntimeError, match="signal watch failed"):
        client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert _methods(transport)[-1] == "close_session"
    assert semaphore._value == 1  # type: ignore[attr-defined]
    fail_watch = False

    # 3. close_session failure still releases permit
    transport.fail_close = True
    with pytest.raises(Dnf5DaemonCallError, match="close_session refused"):
        client.list_repositories()
    assert semaphore._value == 1  # type: ignore[attr-defined]
    transport.fail_close = False

    # 4. client.close() releases permits held by un-discarded plans
    plan = client.resolve(TransactionRequest.from_values(installs=["htop"]), set())
    assert semaphore._value == 0  # type: ignore[attr-defined]
    client.close()
    assert plan._closed is True
    assert semaphore._value == 1  # type: ignore[attr-defined]


def test_open_session_retries_on_daemon_session_limit() -> None:
    import threading

    semaphore = threading.BoundedSemaphore(1)

    class _SessionLimitTransport(RecordingTransport):
        def __init__(self, failures_before_success: int) -> None:
            super().__init__()
            self.remaining_failures = failures_before_success

        def call(
            self,
            path: str,
            interface: str,
            method: str,
            signatures: tuple[str, ...],
            arguments: tuple[Any, ...],
        ) -> tuple[Any, ...]:
            if (
                interface == SESSION_MANAGER_INTERFACE
                and method == "open_session"
                and self.remaining_failures > 0
            ):
                self.remaining_failures -= 1
                raise Dnf5DaemonCallError(
                    "DNF5 daemon call failed",
                    "Cannot open new session - maximal number of simultaneously opened sessions achieved.",
                )
            return super().call(path, interface, method, signatures, arguments)

    # Succeeds once an external session frees up within retry budget
    transient = _SessionLimitTransport(failures_before_success=2)
    client = Dnf5DaemonClient(
        transport=transient,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        session_semaphore=semaphore,
        session_limit_retry_delays=(0.0, 0.0),
    )
    repos = client.list_repositories()
    assert len(repos) == 2
    assert transient.remaining_failures == 0
    assert semaphore._value == 1  # type: ignore[attr-defined]

    # Exhausting retry budget raises cleanly and releases semaphore
    exhausted = _SessionLimitTransport(failures_before_success=5)
    exhausted_client = Dnf5DaemonClient(
        transport=exhausted,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
        session_semaphore=semaphore,
        session_limit_retry_delays=(0.0, 0.0),
    )
    with pytest.raises(Dnf5DaemonCallError, match="maximal number"):
        exhausted_client.list_repositories()
    assert semaphore._value == 1  # type: ignore[attr-defined]


def test_comps_catalog_closes_owned_daemon_client_when_list_groups_missing(
    monkeypatch,
) -> None:
    import dendro.core.dnf5daemon as dnf5daemon_mod
    from dendro.core.comps_catalog import FedoraCompsCatalog

    closed = False

    class _NoListGroupsClient:
        def close(self) -> None:
            nonlocal closed
            closed = True

    monkeypatch.setattr(dnf5daemon_mod, "Dnf5DaemonClient", _NoListGroupsClient)

    catalog = FedoraCompsCatalog(load_comps=False)
    assert catalog.ensure_daemon_groups() is False
    assert closed is True


def test_build_package_repo_versions_preserves_same_nevra_across_repositories() -> None:
    from dendro.core.dnf5daemon_types import (
        DnfPackageRecord,
        build_package_repo_versions,
    )

    records = (
        DnfPackageRecord(
            name="helix",
            epoch="0",
            version="25.07",
            release="1.fc44",
            arch="x86_64",
            repository="fedora",
            is_installed=False,
        ),
        DnfPackageRecord(
            name="helix",
            epoch="0",
            version="25.07",
            release="1.fc44",
            arch="x86_64",
            repository="copr:custom:helix",
            is_installed=False,
        ),
        DnfPackageRecord(
            name="helix",
            epoch="0",
            version="25.07",
            release="1.fc44",
            arch="x86_64",
            repository="copr:custom:helix",
            is_installed=False,
        ),
        DnfPackageRecord(
            name="helix",
            epoch="0",
            version="25.01",
            release="1.fc44",
            arch="x86_64",
            repository="updates",
            is_installed=False,
        ),
    )

    versions = build_package_repo_versions(records, package_name="helix", arch="x86_64")
    assert [(r.full_nevra, r.repository) for r in versions.available] == [
        ("helix-25.07-1.fc44.x86_64", "copr:custom:helix"),
        ("helix-25.07-1.fc44.x86_64", "fedora"),
        ("helix-25.01-1.fc44.x86_64", "updates"),
    ]


def test_transaction_request_install_repo_ids_validation() -> None:
    req = TransactionRequest.from_values(
        installs=["helix-25.07-1.fc44.x86_64", "ripgrep.x86_64"],
        install_repo_ids={
            "helix-25.07-1.fc44.x86_64": ["copr:custom:helix", "copr:custom:helix"],
        },
    )
    assert dict(req.install_repo_ids) == {
        "helix-25.07-1.fc44.x86_64": ("copr:custom:helix",),
    }

    with pytest.raises(Dnf5DaemonValidationError, match="queued for installation"):
        TransactionRequest.from_values(
            installs=["ripgrep.x86_64"],
            install_repo_ids={"helix.x86_64": ["fedora"]},
        )

    with pytest.raises(Dnf5DaemonValidationError, match="Local RPM"):
        TransactionRequest.from_values(
            installs=["/tmp/example.rpm"],
            install_repo_ids={"/tmp/example.rpm": ["fedora"]},
        )

    with pytest.raises(Dnf5DaemonValidationError, match="sequence of IDs"):
        TransactionRequest.from_values(
            installs=["ripgrep.x86_64"],
            install_repo_ids={"ripgrep.x86_64": "fedora"},  # type: ignore[dict-item]
        )


def test_resolve_groups_install_calls_by_repo_ids() -> None:
    from dendro.core.dbus_transport import marshal_variant_value

    transport = RecordingTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    request = TransactionRequest.from_values(
        installs=[
            "ripgrep.x86_64",
            "helix-25.07-1.fc44.x86_64",
            "bat-0.25.0-1.fc44.x86_64",
        ],
        install_repo_ids={
            "helix-25.07-1.fc44.x86_64": ("copr:custom:helix",),
            "bat-0.25.0-1.fc44.x86_64": ("updates-testing",),
        },
    )
    plan = client.resolve(request, set())
    assert plan.request == request

    install_calls = [
        call for call in transport.calls if call[1:3] == (RPM_INTERFACE, "install")
    ]
    assert [(call[4][0], call[4][1]) for call in install_calls] == [
        (("ripgrep.x86_64",), {}),
        (("helix-25.07-1.fc44.x86_64",), {"repo_ids": ("copr:custom:helix",)}),
        (("bat-0.25.0-1.fc44.x86_64",), {"repo_ids": ("updates-testing",)}),
    ]
    assert marshal_variant_value(install_calls[1][4][1]) == (
        "a{sv}",
        {"repo_ids": ("as", ["copr:custom:helix"])},
    )


def test_clean_cache_supports_granular_modes_and_rejects_unknown_mode() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    client.clean_cache("expire-cache")
    client.clean_cache("packages")
    client.clean_cache("all")

    clean_calls = [
        call[4]
        for call in transport.calls
        if call[1:3] == (BASE_INTERFACE, "clean_with_options")
    ]
    assert clean_calls == [
        ("expire-cache", {"interactive": True}),
        ("packages", {"interactive": True}),
        ("all", {"interactive": True}),
    ]

    with pytest.raises(Dnf5DaemonValidationError):
        client.clean_cache("invalid-mode")


def test_execute_and_offline_forward_sanitized_transaction_comments() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    plan_online = client.resolve(
        TransactionRequest.from_values(installs=["ripgrep"]), set()
    )
    client.execute(plan_online, comment="  Before   Mesa\nupgrade  ")
    client.close_after_execution(plan_online)

    plan_blank = client.resolve(
        TransactionRequest.from_values(installs=["fd-find"]), set()
    )
    client.execute(plan_blank, comment="   ")
    client.close_after_execution(plan_blank)

    plan_offline = client.resolve(
        TransactionRequest.from_values(installs=["bat"]), set()
    )
    client.execute_offline(plan_offline, comment="Staged security batch")
    client.close_after_execution(plan_offline)

    do_tx_calls = [
        call[4][0]
        for call in transport.calls
        if call[1:3] == (GOAL_INTERFACE, "do_transaction")
    ]
    assert do_tx_calls == [
        {"interactive": True, "comment": "Before Mesa upgrade"},
        {"interactive": True, "comment": "Dendro"},
        {"interactive": True, "offline": True, "comment": "Staged security batch"},
    ]

    plan_bad = client.resolve(TransactionRequest.from_values(installs=["jq"]), set())
    with pytest.raises(Dnf5DaemonValidationError):
        client.execute(plan_bad, comment="bad\x00comment")
    client.discard(plan_bad)


def test_list_installed_kernels_groups_releases_and_protects_running_kernel() -> None:
    import json

    sample_records = [
        {
            "name": "kernel",
            "epoch": "0",
            "version": "6.14.2",
            "release": "300.fc44",
            "arch": "x86_64",
            "install_size": 0,
            "install_time": 1_750_000_200,
            "from_repo_id": "updates",
            "reason": "User",
            "provides": ["installonlypkg(kernel)"],
        },
        {
            "name": "kernel-core",
            "epoch": "0",
            "version": "6.14.2",
            "release": "300.fc44",
            "arch": "x86_64",
            "install_size": 72_000_000,
            "install_time": 1_750_000_200,
            "from_repo_id": "updates",
            "reason": "Dependency",
            "provides": [
                "installonlypkg(kernel)",
                "kernel-uname-r = 6.14.2-300.fc44.x86_64",
            ],
        },
        {
            "name": "kernel-core",
            "epoch": "0",
            "version": "6.13.9",
            "release": "200.fc44",
            "arch": "x86_64",
            "install_size": 71_000_000,
            "install_time": 1_748_000_100,
            "from_repo_id": "updates",
            "reason": "Dependency",
            "provides": [
                "installonlypkg(kernel)",
                "kernel-uname-r = 6.13.9-200.fc44.x86_64",
            ],
        },
        {
            "name": "kernel-core",
            "epoch": "0",
            "version": "6.12.4",
            "release": "200.fc44",
            "arch": "x86_64",
            "install_size": 70_000_000,
            "install_time": 1_745_000_000,
            "from_repo_id": "fedora",
            "reason": "Dependency",
            "provides": [
                "installonlypkg(kernel)",
                "kernel-uname-r = 6.12.4-200.fc44.x86_64",
            ],
        },
        {
            "name": "kernel-debug-core",
            "epoch": "0",
            "version": "6.14.2",
            "release": "300.fc44",
            "arch": "x86_64",
            "install_size": 95_000_000,
            "install_time": 1_750_000_300,
            "from_repo_id": "updates",
            "reason": "User",
            "provides": [
                "installonlypkg(kernel)",
                "kernel-uname-r = 6.14.2-300.fc44.x86_64+debug",
            ],
        },
        {
            "name": "kernel-headers",
            "epoch": "0",
            "version": "6.14.2",
            "release": "300.fc44",
            "arch": "x86_64",
            "install_size": 6_000_000,
            "install_time": 1_750_000_200,
            "from_repo_id": "updates",
            "reason": "Dependency",
            "provides": ["kernel-headers = 6.14.2-300.fc44"],
        },
    ]

    payload = ("\n".join(json.dumps(rec) for rec in sample_records) + "\n").encode(
        "utf-8"
    )
    transport = _FdAndHistoryTransport(fd_chunks=[payload])
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    inventory = client.list_installed_kernels(running_release="6.13.9-200.fc44.x86_64")

    assert inventory.running_kernel == "6.13.9-200.fc44.x86_64"
    assert inventory.running_kernel_matched is True
    assert [group.release_id for group in inventory.groups] == [
        "6.14.2-300.fc44.x86_64+debug",
        "6.14.2-300.fc44.x86_64",
        "6.13.9-200.fc44.x86_64",
        "6.12.4-200.fc44.x86_64",
    ]
    # Single-version kernel-headers is excluded.
    all_names = {pkg.name for group in inventory.groups for pkg in group.packages}
    assert "kernel-headers" not in all_names

    by_id = {group.release_id: group for group in inventory.groups}
    assert by_id["6.13.9-200.fc44.x86_64"].is_running is True
    assert by_id["6.13.9-200.fc44.x86_64"].is_removable is False
    assert by_id["6.14.2-300.fc44.x86_64"].is_latest is True
    assert by_id["6.14.2-300.fc44.x86_64+debug"].is_latest is True

    # Keep latest 2 in standard lane (6.14.2 + 6.13.9) -> only 6.12.4 selected.
    older = inventory.older_removable_groups(keep_latest=2)
    assert [group.release_id for group in older] == ["6.12.4-200.fc44.x86_64"]
    assert older[0].removal_specs == ("kernel-core-6.12.4-200.fc44.x86_64",)

    # Keep latest 1 -> 6.13.9 is still protected because it is the running kernel!
    older_k1 = inventory.older_removable_groups(keep_latest=1)
    assert [group.release_id for group in older_k1] == ["6.12.4-200.fc44.x86_64"]


def test_old_kernel_removal_does_not_trigger_false_critical_alert_when_running_kernel_protected() -> (
    None
):
    transport = RecordingTransport()
    transport.resolve_items = [
        _plan_item(
            "Remove",
            "kernel-core",
            version="6.12.4",
            release="200.fc44",
            arch="x86_64",
        )
    ]
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    protected = {
        "kernel",
        "kernel-core",
        "kernel-modules",
        "kernel-core-6.13.9-200.fc44.x86_64",
        "kernel-modules-6.13.9-200.fc44.x86_64",
    }
    old_plan = client.resolve(
        TransactionRequest.from_values(removals=["kernel-core-6.12.4-200.fc44.x86_64"]),
        protected,
    )
    assert old_plan.has_critical_system_removal is False
    client.discard(old_plan)

    # Removing the actually running kernel MUST still raise the critical warning.
    transport.resolve_items = [
        _plan_item(
            "Remove",
            "kernel-core",
            version="6.13.9",
            release="200.fc44",
            arch="x86_64",
        )
    ]
    running_plan = client.resolve(
        TransactionRequest.from_values(removals=["kernel-core-6.13.9-200.fc44.x86_64"]),
        protected,
    )
    assert running_plan.has_critical_system_removal is True
    assert running_plan.critical_removals == ("kernel-core",)
    client.discard(running_plan)


def test_resolve_groups_upgrade_and_distro_sync_by_repo_ids() -> None:
    transport = RecordingTransport()
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    request = TransactionRequest.from_values(
        upgrades=["ripgrep.x86_64", "bat.x86_64"],
        distro_syncs=["nano.x86_64", "helix.x86_64"],
        upgrade_repo_ids={"bat.x86_64": ("updates-testing",)},
        distro_sync_repo_ids={"helix.x86_64": ("copr:custom:helix",)},
    )
    plan = client.resolve(request, set())
    assert plan.request == request

    upgrade_calls = [
        call for call in transport.calls if call[1:3] == (RPM_INTERFACE, "upgrade")
    ]
    assert [(call[4][0], call[4][1]) for call in upgrade_calls] == [
        (("ripgrep.x86_64",), {}),
        (("bat.x86_64",), {"repo_ids": ("updates-testing",)}),
    ]

    sync_calls = [
        call for call in transport.calls if call[1:3] == (RPM_INTERFACE, "distro_sync")
    ]
    assert [(call[4][0], call[4][1]) for call in sync_calls] == [
        (("nano.x86_64",), {}),
        (("helix.x86_64",), {"repo_ids": ("copr:custom:helix",)}),
    ]

    with pytest.raises(Dnf5DaemonValidationError, match="queued"):
        TransactionRequest.from_values(
            upgrades=["ripgrep.x86_64"],
            upgrade_repo_ids={"helix.x86_64": ["fedora"]},
        )
    with pytest.raises(Dnf5DaemonValidationError, match="Local RPM"):
        TransactionRequest.from_values(
            distro_syncs=["/tmp/example.rpm"],
            distro_sync_repo_ids={"/tmp/example.rpm": ["fedora"]},
        )


def test_list_packages_fd_passes_interactive_and_advisory_filters() -> None:
    transport = _FdAndHistoryTransport(fd_chunks=[b'{"name": "demo"}\n'], fd_ok=True)
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )

    client.list_packages_fd(
        scope="available",
        patterns=("/tmp/demo.rpm",),
        interactive=True,
    )
    fd_call = next(
        c for c in transport.calls if c[1] == RPM_INTERFACE and c[2] == "list_fd"
    )
    assert fd_call[4][0]["interactive"] is True

    class _AdvisoryTransport(RecordingTransport):
        def call(self, path, interface, method, signatures, arguments, **kwargs):
            if interface == ADVISORY_INTERFACE and method == "list":
                self.calls.append(
                    (path, interface, method, tuple(signatures), tuple(arguments))
                )
                return ([],)
            return super().call(
                path, interface, method, signatures, arguments, **kwargs
            )

    rec_transport = _AdvisoryTransport()
    adv_client = Dnf5DaemonClient(
        transport=rec_transport,
        flatpak_detector=lambda: False,
        environment_detector=HostEnvironment.traditional,
    )
    adv_client.list_security_advisories(
        severities=("critical", "important"),
        contains_pkgs=("openssl",),
        reference_cves=("CVE-2026-0001",),
        reference_bzs=("2400001",),
        names=("FEDORA-2026-abcdef1234",),
    )
    adv_call = next(
        c for c in rec_transport.calls if c[1] == ADVISORY_INTERFACE and c[2] == "list"
    )
    opts = adv_call[4][0]
    assert opts["severities"] == ("critical", "important")
    assert opts["contains_pkgs"] == ("openssl",)
    assert opts["reference_cves"] == ("CVE-2026-0001",)
    assert opts["reference_bzs"] == ("2400001",)
    assert opts["names"] == ("FEDORA-2026-abcdef1234",)


def test_list_history_explains_the_5_4_3_requirement_when_the_daemon_lacks_it() -> None:
    """An old daemon must produce a version hint, not a generic D-Bus error.

    ``History.list`` was added in DNF5 5.4.3. The RPM declares a 5.4.10.0 floor,
    but the AppImage and the Flatpak drive whatever daemon the host runs, so the
    client still meets 5.2.x/5.3.x servers and has to say what is missing.
    """
    transport = _FdAndHistoryTransport(
        history_error=Dnf5DaemonUnsupportedError(
            "D-Bus interface or method unsupported",
            "History.list is not registered on this session object.",
            dbus_name="org.freedesktop.DBus.Error.UnknownMethod",
        )
    )
    client = Dnf5DaemonClient(
        transport=transport,
        flatpak_detector=lambda: True,
        environment_detector=HostEnvironment.flatpak,
    )

    with pytest.raises(Dnf5DaemonUnsupportedError) as exc_info:
        client.list_history(limit=5)

    error = exc_info.value
    assert isinstance(error, Dnf5DaemonCallError)
    assert error.title == "Transaction history requires DNF5 5.4.3+"
    assert "History.list" in error.detail
    assert "5.4.10.0" in error.detail
    assert error.dbus_name == "org.freedesktop.DBus.Error.UnknownMethod"
