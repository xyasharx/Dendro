"""Tests for read-only %config RPMTAG_FILEFLAGS discovery and .rpmnew/.rpmsave drift."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro.core.config_drift import (
    RPMFILE_CONFIG,
    RPMFILE_NOREPLACE,
    ConfigDriftItem,
    ConfigDriftKind,
    ConfigDriftScanReport,
    InstalledConfigPath,
    compute_config_drift_diff,
    scan_config_drift,
)
from dendro.core.host_environment import HostEnvironment
from dendro.core.rpm_detail_workers import ConfigDriftScanWorker, PackageFilesWorker


def test_scan_config_drift_finds_rpmnew_rpmsave_and_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    etc_dir = tmp_path / "etc"
    etc_dir.mkdir()
    active_a = etc_dir / "foo.conf"
    active_a.write_text("listen=127.0.0.1\n", encoding="utf-8")
    rpmnew_a = etc_dir / "foo.conf.rpmnew"
    rpmnew_a.write_text("listen=0.0.0.0\n", encoding="utf-8")

    active_b = etc_dir / "bar.conf"
    active_b.write_text("mode=new\n", encoding="utf-8")
    rpmsave_b = etc_dir / "bar.conf.rpmsave"
    rpmsave_b.write_text("mode=old\n", encoding="utf-8")

    clean_c = etc_dir / "clean.conf"
    clean_c.write_text("ok=true\n", encoding="utf-8")

    secret_d = etc_dir / "secret.conf"
    secret_d.write_text("secret=1\n", encoding="utf-8")
    secret_rpmnew = etc_dir / "secret.conf.rpmnew"
    secret_rpmnew.write_text("secret=2\n", encoding="utf-8")

    real_lstat = os.lstat

    def _fake_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if str(path) == str(secret_rpmnew):
            raise PermissionError(13, "Permission denied")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _fake_lstat)

    entries = [
        InstalledConfigPath("foo", "foo-1.0-1.fc44.x86_64", str(active_a), True),
        InstalledConfigPath("bar", "bar-1.0-1.fc44.x86_64", str(active_b), False),
        InstalledConfigPath("clean", "clean-1.0-1.fc44.x86_64", str(clean_c), True),
        InstalledConfigPath("secret", "secret-1.0-1.fc44.x86_64", str(secret_d), True),
    ]
    report = scan_config_drift(config_paths=entries, scanned_packages=4)

    assert report.scanned_packages == 4
    assert report.scanned_config_files == 4
    assert report.rpmnew_count == 1
    assert report.rpmsave_count == 1
    assert report.unreadable_count == 1
    assert len(report.items) == 3

    by_pkg = {item.package_name: item for item in report.items}
    assert by_pkg["foo"].kind == ConfigDriftKind.RPMNEW
    assert by_pkg["bar"].kind == ConfigDriftKind.RPMSAVE
    assert by_pkg["secret"].kind == ConfigDriftKind.UNREADABLE
    assert "[UNREADABLE]" in by_pkg["secret"].display_path


def test_compute_config_drift_diff_handles_text_identical_missing_binary_and_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active = tmp_path / "app.conf"
    active.write_text("alpha=1\nbeta=2\n", encoding="utf-8")
    rpmnew = tmp_path / "app.conf.rpmnew"
    rpmnew.write_text("alpha=1\nbeta=3\ngamma=4\n", encoding="utf-8")

    diff = compute_config_drift_diff(
        ConfigDriftItem(
            package_name="app",
            package_nevra="app-1-1.x86_64",
            config_path=str(active),
            sibling_path=str(rpmnew),
            kind=ConfigDriftKind.RPMNEW,
            is_noreplace=True,
        )
    )
    assert not diff.is_identical
    assert not diff.is_binary
    assert diff.added_lines == 2
    assert diff.removed_lines == 1
    assert "-beta=2" in diff.diff_text
    assert "+beta=3" in diff.diff_text

    # Identical content
    rpmnew.write_text("alpha=1\nbeta=2\n", encoding="utf-8")
    diff_same = compute_config_drift_diff(
        ConfigDriftItem(
            package_name="app",
            package_nevra="app-1-1.x86_64",
            config_path=str(active),
            sibling_path=str(rpmnew),
            kind=ConfigDriftKind.RPMNEW,
        )
    )
    assert diff_same.is_identical

    # Binary detection
    rpmnew.write_bytes(b"\x00\x01binary")
    diff_bin = compute_config_drift_diff(
        ConfigDriftItem(
            package_name="app",
            package_nevra="app-1-1.x86_64",
            config_path=str(active),
            sibling_path=str(rpmnew),
            kind=ConfigDriftKind.RPMNEW,
        )
    )
    assert diff_bin.is_binary

    # Missing left side + rpmsave ordering
    active.unlink()
    rpmsave = tmp_path / "app.conf.rpmsave"
    rpmsave.write_text("old=1\n", encoding="utf-8")
    diff_missing = compute_config_drift_diff(
        ConfigDriftItem(
            package_name="app",
            package_nevra="app-1-1.x86_64",
            config_path=str(active),
            sibling_path=str(rpmsave),
            kind=ConfigDriftKind.RPMSAVE,
        )
    )
    assert diff_missing.right_missing
    assert "-old=1" in diff_missing.diff_text

    # Unreadable root-owned file surfaces [UNREADABLE] cleanly
    active.write_text("root_secret=1\n", encoding="utf-8")
    real_os_open = os.open

    def _deny_active(file: Any, *args: Any, **kwargs: Any) -> Any:
        if str(file) == str(active):
            raise PermissionError(13, "Permission denied")
        return real_os_open(file, *args, **kwargs)

    monkeypatch.setattr(os, "open", _deny_active)
    diff_perm = compute_config_drift_diff(
        ConfigDriftItem(
            package_name="app",
            package_nevra="app-1-1.x86_64",
            config_path=str(active),
            sibling_path=str(rpmsave),
            kind=ConfigDriftKind.RPMSAVE,
        )
    )
    assert diff_perm.right_unreadable
    assert "[UNREADABLE]" in diff_perm.unreadable_detail


def test_package_files_worker_uses_rpmtag_fileflags_for_is_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core import backend, rpm_detail_workers

    stdout = (
        f"/etc/foo.conf\x1f120\x1f100644\x1f{RPMFILE_CONFIG | RPMFILE_NOREPLACE}\n"
        "/etc/not-config.txt\x1f64\x1f100644\x1f0\n"
        f"/var/lib/state.cfg\x1f42\x1f100644\x1f{RPMFILE_CONFIG}\n"
    )
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        backend,
        "create_rpm_transaction_set",
        lambda: None,
    )
    monkeypatch.setattr(
        rpm_detail_workers.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
    )

    loaded: list[tuple[str, list[Any]]] = []
    worker = PackageFilesWorker("foo-1.0-1.x86_64")
    worker.signals.package_files_loaded.connect(
        lambda name, files: loaded.append((name, files))
    )
    worker.run()

    assert len(loaded) == 1
    files = loaded[0][1]
    assert [f.is_config for f in files] == [True, False, True]


def test_config_drift_scan_worker_gating_and_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core import backend, rpm_detail_workers

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: True)
    errors: list[str] = []
    w_flatpak = ConfigDriftScanWorker()
    w_flatpak.signals.error_occurred.connect(errors.append)
    w_flatpak.run()
    assert len(errors) == 1 and "Flatpak" in errors[0]

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        backend,
        "get_host_environment",
        HostEnvironment.traditional,
    )
    expected = ConfigDriftScanReport(
        items=(),
        scanned_packages=10,
        scanned_config_files=5,
        rpmnew_count=0,
        rpmsave_count=0,
        unreadable_count=0,
    )
    monkeypatch.setattr(
        rpm_detail_workers,
        "scan_config_drift",
        lambda **_kw: expected,
    )
    reports: list[ConfigDriftScanReport] = []
    w_ok = ConfigDriftScanWorker()
    w_ok.signals.loaded.connect(reports.append)
    w_ok.run()
    assert reports == [expected]
