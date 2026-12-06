"""Tests for DNF5 /etc/dnf/versionlock.toml parsing, helper, runner, model & filter."""

from __future__ import annotations

import importlib.util
import os
import tomllib
from pathlib import Path
from typing import Any

import pytest

from dendro.core.dnf_workers import VersionlockQueryWorker
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind
from dendro.core.models import (
    CustomUserRoles,
    DependencyTreeModel,
    PackageFilterProxyModel,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.package_types import PackageInfo, PackageState
from dendro.core.taxonomy import matching_sidebar_categories
from dendro.core.versionlock import (
    VersionlockSnapshot,
    format_package_evr,
    load_versionlock_snapshot,
    parse_versionlock_toml,
    serialize_versionlock_toml,
    summarize_package_versionlocks,
    validate_delete_mutation_inputs,
    validate_lock_mutation_inputs,
)
from dendro.core.versionlock_runner import (
    VersionlockRunner,
    describe_versionlock_helper_exit,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_helper_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "dendro_versionlock_helper",
        PROJECT_ROOT / "tools" / "dendro-versionlock-helper.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pkg(
    name: str = "bash",
    *,
    epoch: str = "0",
    version: str = "5.2.15",
    release: str = "5.fc44",
    arch: str = "x86_64",
    state: PackageState = PackageState.INSTALLED,
) -> PackageInfo:
    return PackageInfo(
        name=name,
        version=version,
        arch=arch,
        summary=f"{name} summary",
        state=state,
        epoch=epoch,
        release=release,
    )


def test_parse_versionlock_toml_valid_add_and_exclude_rules() -> None:
    raw = """
version = "1.0"

[[packages]]
name = "bash"
comment = "Pin working shell"
[[packages.conditions]]
key = "evr"
comparator = "="
value = "0:5.2.15-5.fc44"

[[packages]]
name = "kernel*"
[[packages.conditions]]
key = "evr"
comparator = "!="
value = "0:6.11.1-300.fc44"
[[packages.conditions]]
key = "arch"
comparator = "="
value = "x86_64"
"""
    snap = parse_versionlock_toml(raw, path="/etc/dnf/versionlock.toml")
    assert snap.parse_error == ""
    assert snap.schema_version == "1.0"
    assert len(snap.rules) == 2

    bash_rule, kernel_rule = snap.rules
    assert bash_rule.is_valid
    assert bash_rule.rule_kind == "lock"
    assert bash_rule.comment == "Pin working shell"
    assert kernel_rule.is_valid
    assert kernel_rule.rule_kind == "exclude"

    assert bash_rule.matches_package(_pkg("bash", version="5.2.15", release="5.fc44"))
    assert not bash_rule.matches_package(
        _pkg("bash", version="5.2.21", release="1.fc44")
    )
    assert kernel_rule.matches_package(
        _pkg("kernel-core", version="6.11.2", release="300.fc44")
    )
    assert not kernel_rule.matches_package(
        _pkg("kernel-core", version="6.11.1", release="300.fc44")
    )
    assert not kernel_rule.matches_package(
        _pkg("kernel-core", version="6.11.2", release="300.fc44", arch="aarch64")
    )


def test_parse_versionlock_toml_flags_invalid_schema_and_conditions() -> None:
    bad_schema = 'version = "2.0"\n[[packages]]\nname = "bash"\n'
    snap_bad = parse_versionlock_toml(bad_schema)
    assert "Unsupported versionlock schema version" in snap_bad.parse_error

    invalid_conds = """
version = "1.0"

[[packages]]
name = "openssl"
[[packages.conditions]]
key = "version"
comparator = "="
value = "3.2.1"

[[packages]]
name = "glibc"
[[packages.conditions]]
key = "arch"
comparator = "<"
value = "x86_64"

[[packages]]
name = "systemd"
[[packages.conditions]]
key = "epoch"
comparator = ">="
value = "abc"
"""
    snap = parse_versionlock_toml(invalid_conds)
    assert snap.parse_error == ""
    assert len(snap.rules) == 3
    assert all(not r.is_valid for r in snap.rules)
    assert "invalid condition key" in snap.rules[0].conditions[0].errors[0]
    assert "only supports" in snap.rules[1].conditions[0].errors[0]
    assert "unsigned integer" in snap.rules[2].conditions[0].errors[0]
    assert "contains invalid condition" in snap.rules[1].errors[0]
    assert "contains invalid condition" in snap.rules[2].errors[0]
    assert not snap.is_package_locked(_pkg("openssl"))


def test_evr_wildcard_and_epoch_conditions_and_serialization_roundtrip() -> None:
    snap = parse_versionlock_toml(
        """
version = "1.0"

[[packages]]
name = "vim-*"
[[packages.conditions]]
key = "evr"
comparator = "="
value = "2:9.1.*"

[[packages]]
name = "tar"
[[packages.conditions]]
key = "epoch"
comparator = ">="
value = "2"
"""
    )
    vim_rule, tar_rule = snap.rules
    assert vim_rule.matches_package(
        _pkg("vim-enhanced", epoch="2", version="9.1.400", release="1.fc44")
    )
    assert not vim_rule.matches_package(
        _pkg("vim-enhanced", epoch="1", version="9.1.400", release="1.fc44")
    )
    assert tar_rule.matches_package(_pkg("tar", epoch="2", version="1.35"))
    assert not tar_rule.matches_package(_pkg("tar", epoch="1", version="1.35"))

    rendered = serialize_versionlock_toml(snap.rules)
    parsed = tomllib.loads(rendered)
    assert parsed["version"] == "1.0"
    assert len(parsed["packages"]) == 2
    assert parsed["packages"][0]["name"] == "vim-*"
    assert format_package_evr("", "5.2.15", "5.fc44") == "0:5.2.15-5.fc44"


def test_load_versionlock_snapshot_handles_missing_unreadable_and_oversized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing_path = tmp_path / "missing.toml"
    snap_missing = load_versionlock_snapshot(str(missing_path))
    assert not snap_missing.exists
    assert not snap_missing.unreadable
    assert snap_missing.rules == ()

    unreadable_path = tmp_path / "locked.toml"
    unreadable_path.write_text('version = "1.0"\n', encoding="utf-8")

    def _raise_perm(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "open", _raise_perm)
    snap_perm = load_versionlock_snapshot(str(unreadable_path))
    assert snap_perm.unreadable
    assert "Permission" in snap_perm.unreadable_reason


def test_validate_lock_mutation_inputs_rejects_control_chars_and_bad_values() -> None:
    with pytest.raises(ValueError):
        validate_lock_mutation_inputs("bash\n", "0:5.2-1")
    with pytest.raises(ValueError):
        validate_lock_mutation_inputs("bash", "")
    with pytest.raises(ValueError):
        validate_lock_mutation_inputs("bash", "0:5.2-1", arch="x86 64")
    with pytest.raises(ValueError):
        validate_delete_mutation_inputs("bash\x00")
    assert validate_lock_mutation_inputs(
        "bash", "0:5.2-1", arch="x86_64", comment="ok"
    ) == (
        "bash",
        "0:5.2-1",
        "x86_64",
        "ok",
    )


def test_versionlock_helper_atomic_mutations_and_security_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    helper = _load_helper_module()
    dnf_dir = tmp_path / "dnf"
    dnf_dir.mkdir(mode=0o755)
    toml_path = dnf_dir / "versionlock.toml"

    # Non-root main() must refuse immediately.
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert helper.main(["clear"]) == 1

    # Immutable host rejection check.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "_immutable_host_rejection_reason", lambda: "OSTree")
    assert helper.main(["clear"]) == 1

    # Allow root + mutable host, trusting current test uid as dir owner.
    monkeypatch.setattr(helper, "_immutable_host_rejection_reason", lambda: None)
    real_fstat = os.fstat

    class _FakeStat:
        def __init__(self, st: os.stat_result) -> None:
            self._st = st

        def __getattr__(self, item: str) -> Any:
            if item == "st_uid":
                return 0
            return getattr(self._st, item)

    monkeypatch.setattr(os, "fstat", lambda fd: _FakeStat(real_fstat(fd)))
    monkeypatch.setattr(os, "fchown", lambda *_args: None)

    assert (
        helper.add_versionlock(
            "bash",
            "0:5.2.15-5.fc44",
            arch="x86_64",
            comment="keep bash",
            target_dir=str(dnf_dir),
        )
        == 0
    )
    # Duplicate add is idempotent.
    assert (
        helper.add_versionlock(
            "bash",
            "0:5.2.15-5.fc44",
            arch="x86_64",
            comment="keep bash",
            target_dir=str(dnf_dir),
        )
        == 0
    )
    # Exclude merges into existing != rule for kernel.
    assert (
        helper.exclude_versionlock(
            "kernel-core", "0:6.11.1-300.fc44", target_dir=str(dnf_dir)
        )
        == 0
    )
    assert (
        helper.exclude_versionlock(
            "kernel-core", "0:6.11.2-300.fc44", target_dir=str(dnf_dir)
        )
        == 0
    )

    doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert doc["version"] == "1.0"
    assert len(doc["packages"]) == 2
    assert len(doc["packages"][1]["conditions"]) == 2

    # Delete bash rule by name.
    assert helper.delete_versionlock("bash", target_dir=str(dnf_dir)) == 0
    doc_after_del = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert [entry["name"] for entry in doc_after_del["packages"]] == ["kernel-core"]

    # Clear leaves valid empty schema 1.0 TOML.
    assert helper.clear_versionlocks(target_dir=str(dnf_dir)) == 0
    doc_cleared = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert doc_cleared == {"version": "1.0"}

    # Symlink /etc/dnf directory must be rejected by O_NOFOLLOW.
    symlink_dir = tmp_path / "dnf-link"
    symlink_dir.symlink_to(dnf_dir)
    with pytest.raises(OSError):
        helper._open_trusted_directory(str(symlink_dir))


def test_versionlock_runner_host_gating_and_gate_serialization(
    tmp_path: Path,
) -> None:
    for env in (
        HostEnvironment.flatpak(),
        HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE,
            ostree_booted=True,
            usr_read_only=True,
        ),
        HostEnvironment(
            kind=HostEnvironmentKind.ATOMIC_OSTREE,
            bootc_composefs=True,
            usr_read_only=True,
        ),
        HostEnvironment(kind=HostEnvironmentKind.READ_ONLY_USR, usr_read_only=True),
        HostEnvironment(kind=HostEnvironmentKind.UNBOOTED_CONTAINER, in_container=True),
    ):
        runner = VersionlockRunner(
            helper_path="/usr/libexec/dendro-versionlock-helper",
            environment_detector=lambda e=env: e,
        )
        with pytest.raises(RuntimeError):
            runner.add_lock("bash", "0:5.2.15-5.fc44")

    fake_helper = tmp_path / "dendro-versionlock-helper"
    fake_helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_helper.chmod(0o755)
    gate = HostOperationGate()
    assert gate.claim("dnf5-transaction", "Applying package changes") is None
    runner_busy = VersionlockRunner(
        helper_path=str(fake_helper),
        environment_detector=HostEnvironment.traditional,
        host_operation_gate=gate,
    )
    with pytest.raises(RuntimeError, match="Cannot modify"):
        runner_busy.clear_all()
    gate.release("dnf5-transaction")
    assert "Authorization was cancelled" in describe_versionlock_helper_exit(126)


def test_versionlock_worker_model_proxy_and_taxonomy(tmp_path: Path) -> None:
    toml_file = tmp_path / "versionlock.toml"
    toml_file.write_text(
        'version = "1.0"\n[[packages]]\nname = "bash"\n'
        '[[packages.conditions]]\nkey = "evr"\ncomparator = "="\nvalue = "0:5.2.15-5.fc44"\n',
        encoding="utf-8",
    )

    loaded: list[VersionlockSnapshot] = []
    worker = VersionlockQueryWorker(path=str(toml_file))
    worker.signals.loaded.connect(loaded.append)
    worker.run()
    assert len(loaded) == 1
    snap = loaded[0]

    bash_pkg = _pkg("bash", version="5.2.15", release="5.fc44")
    zsh_pkg = _pkg("zsh", version="5.9", release="1.fc44")
    locked, summary = summarize_package_versionlocks(snap, "bash")
    assert locked and "bash" in summary

    model = DependencyTreeModel()
    model.set_packages([bash_pkg, zsh_pkg])
    model.update_versionlocks(snap)

    assert bash_pkg.is_versionlocked
    assert not zsh_pkg.is_versionlocked
    assert model.index(0, 0).data(CustomUserRoles.IsVersionlockedRole) is True
    assert model.index(1, 0).data(CustomUserRoles.IsVersionlockedRole) is False
    assert "versionlocked" in matching_sidebar_categories(bash_pkg)
    assert "versionlocked" not in matching_sidebar_categories(zsh_pkg)

    proxy = PackageFilterProxyModel()
    proxy.setSourceModel(model)
    proxy.set_search_query("status:locked")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data() == "bash"

    proxy.set_search_query("")
    proxy.set_category_filter("versionlocked")
    assert proxy.rowCount() == 1
    assert proxy.index(0, 0).data() == "bash"
