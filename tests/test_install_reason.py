"""Tests for Feature 8 DNF5 install-reason helper, runner, parsers, model & filters."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro.core.backend_parsers import (
    _normalize_install_reason,
    _parse_install_reasons_fd_records,
)
from dendro.core.dnf5daemon import Dnf5DaemonValidationError
from dendro.core.dnf_workers import UserInstalledQueryWorker
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.mark_runner import (
    MarkRunner,
    describe_mark_helper_exit,
    validate_mark_inputs,
)
from dendro.core.models import (
    CustomUserRoles,
    DependencyTreeModel,
    PackageFilterProxyModel,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.package_types import PackageInfo, PackageState

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_mark_helper_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "dendro_mark_helper",
        PROJECT_ROOT / "tools" / "dendro-mark-helper.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pkg(
    name: str,
    *,
    version: str = "1.0",
    release: str = "1.fc44",
    arch: str = "x86_64",
    state: PackageState = PackageState.INSTALLED,
    is_user_installed: bool = False,
    install_reason: str = "",
) -> PackageInfo:
    return PackageInfo(
        name=name,
        version=version,
        arch=arch,
        summary=f"{name} summary",
        state=state,
        epoch="0",
        release=release,
        is_user_installed=is_user_installed,
        install_reason=install_reason,
    )


# ---------------------------------------------------------------------------
# Backend parsing & worker
# ---------------------------------------------------------------------------


def test_parse_install_reasons_fd_records_maps_all_dnf5_reasons() -> None:
    records = [
        {
            "name": "bash",
            "epoch": "0",
            "version": "5.2.15",
            "release": "5.fc44",
            "arch": "x86_64",
            "reason": "User",
        },
        {
            "name": "glibc",
            "epoch": "0",
            "version": "2.40",
            "release": "1.fc44",
            "arch": "x86_64",
            "reason": "Dependency",
        },
        {
            "name": "hunspell-en",
            "epoch": "0",
            "version": "0.20201207",
            "release": "10.fc44",
            "arch": "noarch",
            "reason": "Weak Dependency",
        },
        {
            "name": "libreoffice-core",
            "epoch": "1",
            "version": "24.8.0",
            "release": "1.fc44",
            "arch": "x86_64",
            "reason": "Group",
        },
        {
            "name": "local-tool",
            "epoch": "0",
            "version": "1.2.3",
            "release": "1.fc44",
            "arch": "x86_64",
            "reason": "External User",
        },
    ]
    user_nevras, reason_map = _parse_install_reasons_fd_records(records)

    assert _normalize_install_reason("Weak Dependency") == "weak"
    assert reason_map["bash-5.2.15-5.fc44.x86_64"] == "user"
    assert reason_map["glibc-2.40-1.fc44.x86_64"] == "dependency"
    assert reason_map["hunspell-en-0.20201207-10.fc44.noarch"] == "weak"
    assert reason_map["libreoffice-core-1:24.8.0-1.fc44.x86_64"] == "group"
    assert reason_map["local-tool-1.2.3-1.fc44.x86_64"] == "external"

    assert "bash-5.2.15-5.fc44.x86_64" in user_nevras
    assert "local-tool-1.2.3-1.fc44.x86_64" in user_nevras
    assert "glibc-2.40-1.fc44.x86_64" not in user_nevras
    assert "hunspell-en-0.20201207-10.fc44.noarch" not in user_nevras


def test_user_installed_query_worker_emits_install_reasons_and_userinstalled() -> None:
    class _StubClient:
        def list_packages_fd(self, **_kwargs):
            return [
                {
                    "name": "ripgrep",
                    "epoch": "0",
                    "version": "14.1.0",
                    "release": "1.fc44",
                    "arch": "x86_64",
                    "reason": "User",
                },
                {
                    "name": "pcre2",
                    "epoch": "0",
                    "version": "10.44",
                    "release": "1.fc44",
                    "arch": "x86_64",
                    "reason": "Dependency",
                },
            ]

    user_results: list[set[str]] = []
    reason_results: list[dict[str, str]] = []
    errors: list[str] = []

    worker = UserInstalledQueryWorker(client_factory=_StubClient)
    worker.signals.userinstalled_loaded.connect(user_results.append)
    worker.signals.install_reasons_loaded.connect(reason_results.append)
    worker.signals.error_occurred.connect(lambda _p, msg: errors.append(msg))
    worker.run()

    assert errors == []
    assert user_results == [{"ripgrep-14.1.0-1.fc44.x86_64"}]
    assert reason_results == [
        {
            "ripgrep-14.1.0-1.fc44.x86_64": "user",
            "pcre2-10.44-1.fc44.x86_64": "dependency",
        }
    ]


# ---------------------------------------------------------------------------
# Model & Proxy Filters
# ---------------------------------------------------------------------------


def test_model_and_proxy_filter_expose_and_match_install_reasons() -> None:
    p_user = _pkg("vim", is_user_installed=True, install_reason="user")
    p_dep = _pkg("libzstd", is_user_installed=False, install_reason="dependency")
    p_weak = _pkg("hunspell-en", is_user_installed=False, install_reason="weak")
    p_group = _pkg("gnome-terminal", is_user_installed=True, install_reason="group")

    model = DependencyTreeModel()
    model.set_packages([p_user, p_dep, p_weak, p_group])

    model.update_install_reasons(
        {
            p_user.full_nevra: "user",
            p_dep.full_nevra: "dependency",
            p_weak.full_nevra: "weak",
            p_group.full_nevra: "group",
        }
    )
    assert model.data(model.index(2, 0), CustomUserRoles.InstallReasonRole) == "weak"

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)

    def _visible_names(query: str) -> list[str]:
        proxy.set_search_query(query)
        return [proxy.index(row, 0).data() for row in range(proxy.rowCount())]

    assert _visible_names("status:user") == ["vim", "gnome-terminal"]
    assert _visible_names("status:dep") == ["libzstd", "hunspell-en"]
    assert _visible_names("status:dependency") == ["libzstd", "hunspell-en"]
    assert _visible_names("status:weak") == ["hunspell-en"]
    assert _visible_names("status:group") == ["gnome-terminal"]


# ---------------------------------------------------------------------------
# HostEnvironment capability & MarkRunner
# ---------------------------------------------------------------------------


def test_host_environment_mark_helper_capability() -> None:
    assert HostEnvironment.traditional().supports_mark_helper is True
    assert (
        HostEnvironment(
            HostEnvironmentKind.TRADITIONAL_FEDORA,
            in_container=True,
            container_booted_systemd=True,
        ).supports_mark_helper
        is True
    )
    assert (
        HostEnvironment(HostEnvironmentKind.ATOMIC_OSTREE).supports_mark_helper is False
    )
    assert (
        HostEnvironment(
            HostEnvironmentKind.ATOMIC_OSTREE, bootc_composefs=True
        ).supports_mark_helper
        is False
    )
    assert (
        HostEnvironment(HostEnvironmentKind.READ_ONLY_USR).supports_mark_helper is False
    )
    assert HostEnvironment.flatpak().supports_mark_helper is False
    assert (
        HostEnvironment(HostEnvironmentKind.UNBOOTED_CONTAINER).supports_mark_helper
        is False
    )


def test_validate_mark_inputs_and_exit_messages() -> None:
    reason, specs = validate_mark_inputs("weak", ["bash", "vim", "bash"])
    assert reason == "weak"
    assert specs == ("bash", "vim")

    for bad_reason in ("", "group", "external", "invalid"):
        with pytest.raises(ValueError):
            validate_mark_inputs(bad_reason, ["bash"])

    for bad_spec in ("", "-f", "foo*", "foo/bar", "a b", "a\nb"):
        with pytest.raises(ValueError):
            validate_mark_inputs("user", [bad_spec])

    with pytest.raises(ValueError):
        validate_mark_inputs("user", [f"pkg{i}" for i in range(65)])

    assert "cancelled" in describe_mark_helper_exit(126).lower()
    assert "not granted" in describe_mark_helper_exit(127).lower()


def test_mark_runner_respects_environment_gate_and_helper_presence(tmp_path) -> None:
    helper = tmp_path / "dendro-mark-helper"
    helper.write_text("#!/bin/sh\n", encoding="utf-8")
    helper.chmod(0o755)

    atomic_runner = MarkRunner(
        helper_path=str(helper),
        environment_detector=lambda: HostEnvironment(HostEnvironmentKind.ATOMIC_OSTREE),
    )
    with pytest.raises(Dnf5DaemonValidationError, match="Atomic"):
        atomic_runner.mark_packages("user", ["bash"])

    missing_runner = MarkRunner(
        helper_path=str(tmp_path / "missing-helper"),
        environment_detector=HostEnvironment.traditional,
    )
    with pytest.raises(Dnf5DaemonValidationError, match="not installed"):
        missing_runner.mark_packages("user", ["bash"])

    gate = HostOperationGate()
    assert gate.claim("dnf-tx", "DNF transaction") is None
    try:
        busy_runner = MarkRunner(
            helper_path=str(helper),
            environment_detector=HostEnvironment.traditional,
            host_operation_gate=gate,
        )
        with pytest.raises(Dnf5DaemonValidationError, match="DNF transaction"):
            busy_runner.mark_packages("user", ["bash"])
    finally:
        gate.release("dnf-tx")


# ---------------------------------------------------------------------------
# tools/dendro-mark-helper.py
# ---------------------------------------------------------------------------


def test_mark_helper_validation_and_libdnf5_system_repo_flow() -> None:
    mod = _load_mark_helper_module()

    assert mod.validate_reason("DEPENDENCY") == "dependency"
    assert mod.validate_specs(["bash-0:5.2-1.fc44.x86_64"]) == (
        "bash-0:5.2-1.fc44.x86_64",
    )

    with pytest.raises(mod.MarkHelperError, match="root privileges"):
        mod.run_helper(["mark", "user", "bash"], euid_getter=lambda: 1000)

    with pytest.raises(mod.MarkHelperError, match="Atomic"):
        mod.run_helper(
            ["mark", "user", "bash"],
            euid_getter=lambda: 0,
            immutable_check=lambda: "Disabled on Atomic.",
        )

    calls: list[tuple[str, Any]] = []

    class _FakeGoal:
        def __init__(self, _base):
            pass

        def add_rpm_reason_change(self, spec: str, reason: int) -> None:
            calls.append(("add_rpm_reason_change", (spec, reason)))

        def resolve(self):
            return SimpleNamespace(
                get_problems=lambda: 0,
                get_transaction_packages=lambda: ["bash"],
                set_description=lambda desc: calls.append(("set_description", desc)),
                run=lambda: 0,
            )

    class _FakeBase:
        def load_config(self) -> None:
            calls.append(("load_config", None))

        def setup(self) -> None:
            calls.append(("setup", None))

        def lock_system_repo(self, access: int, blocking: int) -> bool:
            calls.append(("lock_system_repo", (access, blocking)))
            return True

        def get_repo_sack(self):
            return SimpleNamespace(
                create_repos_from_system_configuration=lambda: calls.append(
                    ("create_repos_from_system_configuration", None)
                ),
                load_repos=lambda repo_type: calls.append(("load_repos", repo_type)),
            )

    fake_libdnf5 = SimpleNamespace(
        base=SimpleNamespace(
            Base=_FakeBase,
            Goal=_FakeGoal,
            GoalProblem_NO_PROBLEM=0,
            Transaction=SimpleNamespace(TransactionRunResult_SUCCESS=0),
        ),
        repo=SimpleNamespace(Repo=SimpleNamespace(Type_SYSTEM=99)),
        utils=SimpleNamespace(LockAccess_WRITE=1, LockBlocking_BLOCKING=2),
        transaction=SimpleNamespace(
            TransactionItemReason_USER=10,
            TransactionItemReason_DEPENDENCY=20,
            TransactionItemReason_WEAK_DEPENDENCY=30,
        ),
    )

    msg = mod.apply_libdnf5_mark("weak", ("bash",), libdnf5_module=fake_libdnf5)
    assert msg == "Marked 1 package(s) as 'weak'."
    assert ("load_repos", 99) in calls
    assert ("add_rpm_reason_change", ("bash", 30)) in calls
    assert ("lock_system_repo", (1, 2)) in calls
