"""Regression tests for Component 10 RPM inspection, workers, and config drift hardening."""

from __future__ import annotations

import errno
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro.core import (
    backend,
    config_drift,
    rpm_dep_workers,
    rpm_detail_workers,
    rpm_inspection,
    rpm_workers,
)
from dendro.core.config_drift import (
    RPMFILE_CONFIG,
    RPMFILE_NOREPLACE,
    ConfigDriftItem,
    ConfigDriftKind,
    InstalledConfigPath,
    collect_installed_config_paths,
    compute_config_drift_diff,
    scan_config_drift,
)
from dendro.core.package_types import (
    LocalRpmInspectionResult,
    PackageInfo,
    PackageState,
    RpmSignatureState,
)


class _TrackedLock:
    """Re-entrant lock recording whether teardown/calls happen under the lock."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.depth = 0
        self.release_depths: list[int] = []

    def __enter__(self) -> _TrackedLock:
        self._lock.acquire()
        self.depth += 1
        return self

    def __exit__(self, *_args: object) -> None:
        self.depth -= 1
        self._lock.release()


class _TrackedResource:
    """Object whose ``__del__`` records ``lock.depth`` at release time."""

    def __init__(self, lock: _TrackedLock, items: list[Any] | None = None) -> None:
        self._lock = lock
        self._items = items or []

    def __iter__(self):
        return iter(self._items)

    def dbMatch(self, *_args: object) -> _TrackedResource:
        return _TrackedResource(self._lock, list(self._items))

    def __del__(self) -> None:
        self._lock.release_depths.append(self._lock.depth)


# ---------------------------------------------------------------------------
# config_drift.py
# ---------------------------------------------------------------------------


def test_config_drift_exports_all_public_symbols() -> None:
    expected = {
        "MAX_DIFF_FILE_BYTES",
        "RPMFILE_CONFIG",
        "RPMFILE_GHOST",
        "RPMFILE_NOREPLACE",
        "ConfigDriftDiff",
        "ConfigDriftItem",
        "ConfigDriftKind",
        "ConfigDriftScanReport",
        "InstalledConfigPath",
        "collect_installed_config_paths",
        "compute_config_drift_diff",
        "scan_config_drift",
    }
    assert set(config_drift.__all__) == expected
    for symbol in config_drift.__all__:
        assert hasattr(config_drift, symbol)


def test_config_drift_cli_builds_full_nevra_and_skips_pseudo_packages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_drift, "create_rpm_transaction_set", lambda: None)
    stdout = (
        f"foo\x1f0:1.2.3-4.fc44.x86_64\x1f/etc/foo.conf\x1f{RPMFILE_CONFIG | RPMFILE_NOREPLACE}\n"
        f"bar\x1f2:3.0-1.fc44.noarch\x1f/etc/bar.conf\x1f{RPMFILE_CONFIG}\n"
        f"gpg-pubkey\x1f0:deadbeef-1\x1f/etc/ignored.conf\x1f{RPMFILE_CONFIG}\n"
        f"baz\x1f0:1.0-1.fc44.x86_64\x1f/etc/bad\x00.conf\x1f{RPMFILE_CONFIG}\n"
        "binpkg\x1f0:1.0-1.fc44.x86_64\x1f/usr/bin/app\x1f0\n"
    )
    monkeypatch.setattr(
        config_drift.subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
    )

    paths, scanned = collect_installed_config_paths()
    assert scanned == 4
    assert [(p.package_name, p.package_nevra, p.is_noreplace) for p in paths] == [
        ("foo", "foo-1.2.3-4.fc44.x86_64", True),
        ("bar", "bar-2:3.0-1.fc44.noarch", False),
    ]


def test_config_drift_cli_raises_on_nonzero_exit_even_with_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_drift, "create_rpm_transaction_set", lambda: None)
    monkeypatch.setattr(
        config_drift.subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(
            returncode=1, stdout="package ghost is not installed\n", stderr=""
        ),
    )

    with pytest.raises(RuntimeError, match="ghost is not installed"):
        collect_installed_config_paths(package_name="ghost")


def test_config_drift_rejects_nul_package_name_and_honors_cancel_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(RuntimeError, match="invalid package name"):
        collect_installed_config_paths(package_name="bash\x00evil")

    called = False

    def _boom(*_a: object, **_kw: object) -> object:
        nonlocal called
        called = True
        return None

    monkeypatch.setattr(config_drift, "create_rpm_transaction_set", _boom)
    assert collect_installed_config_paths(cancel_check=lambda: True) == ([], 0)
    assert not called


def test_config_drift_native_skips_malformed_and_boolean_header_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_rpm = SimpleNamespace(
        RPMFILE_CONFIG=RPMFILE_CONFIG,
        RPMFILE_NOREPLACE=RPMFILE_NOREPLACE,
        RPMTAG_FILEFLAGS="flags",
        RPMTAG_FILENAMES="files",
        RPMTAG_DIRNAMES="dirs",
        RPMTAG_BASENAMES="bases",
        RPMTAG_DIRINDEXES="idx",
        RPMTAG_NAME="name",
        RPMTAG_VERSION="ver",
        RPMTAG_RELEASE="rel",
        RPMTAG_ARCH="arch",
        RPMTAG_EPOCH="epoch",
    )
    headers: list[dict[str, object]] = [
        {"name": "boolflag", "flags": [True], "files": ["/etc/a.conf"]},
        {"name": "badflag", "flags": ["nope"], "files": ["/etc/b.conf"]},
        {"name": "missingdirs", "flags": [RPMFILE_CONFIG]},
        {
            "name": "boolidx",
            "flags": [RPMFILE_CONFIG],
            "dirs": ["/etc/"],
            "bases": ["c.conf"],
            "idx": [False],
        },
        {
            "name": "good",
            "ver": "1.0",
            "rel": "1.fc44",
            "arch": "noarch",
            "flags": [RPMFILE_CONFIG],
            "files": ["/etc/good.conf"],
        },
    ]

    class _Ts:
        def dbMatch(self, *_args: object) -> list[dict[str, object]]:
            return headers

    monkeypatch.setattr(config_drift, "rpm", fake_rpm)
    monkeypatch.setattr(config_drift, "create_rpm_transaction_set", _Ts)

    paths, scanned = collect_installed_config_paths()
    assert scanned == 5
    assert [(p.package_name, p.package_nevra, p.config_path) for p in paths] == [
        ("good", "good-1.0-1.fc44.noarch", "/etc/good.conf")
    ]


def test_config_drift_scan_does_not_open_clean_configs_and_skips_bad_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = tmp_path / "clean.conf"
    clean.write_text("ok=1\n", encoding="utf-8")
    dirty = tmp_path / "dirty.conf"
    dirty.write_text("ok=1\n", encoding="utf-8")
    (tmp_path / "dirty.conf.rpmnew").write_text("ok=2\n", encoding="utf-8")

    opened: list[str] = []
    real_open = os.open

    def _spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        opened.append(str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", _spy_open)

    entries = [
        InstalledConfigPath("clean", "clean-1-1.noarch", str(clean), True),
        InstalledConfigPath("dirty", "dirty-1-1.noarch", str(dirty), True),
        InstalledConfigPath("rel", "rel-1-1.noarch", "relative.conf", True),
        InstalledConfigPath("nul", "nul-1-1.noarch", f"{tmp_path}/a\x00b", True),
    ]
    report = scan_config_drift(config_paths=entries, scanned_packages=4)
    assert report.scanned_config_files == 2
    assert len(report.items) == 1
    assert str(clean) not in opened
    assert str(dirty) in opened


def test_config_drift_diff_and_probe_do_not_block_on_fifo_and_handle_eloop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fifo = tmp_path / "pipe.conf.rpmnew"
    os.mkfifo(fifo)
    active = tmp_path / "pipe.conf"
    active.write_text("a=1\n", encoding="utf-8")

    item = ConfigDriftItem(
        package_name="demo",
        package_nevra="demo-1-1.noarch",
        config_path=str(active),
        sibling_path=str(fifo),
        kind=ConfigDriftKind.RPMNEW,
    )
    diff = compute_config_drift_diff(item)
    assert diff.right_unreadable
    assert "Not a regular file" in diff.unreadable_detail

    link = tmp_path / "link.conf.rpmnew"
    link.symlink_to(active)
    link_item = ConfigDriftItem(
        package_name="demo",
        package_nevra="demo-1-1.noarch",
        config_path=str(active),
        sibling_path=str(link),
        kind=ConfigDriftKind.RPMNEW,
    )
    link_diff = compute_config_drift_diff(link_item)
    assert link_diff.right_unreadable
    assert "Symbolic link" in link_diff.unreadable_detail

    nul_diff = compute_config_drift_diff(
        ConfigDriftItem(
            package_name="demo",
            package_nevra="demo-1-1.noarch",
            config_path=f"{tmp_path}/bad\x00.conf",
            sibling_path=str(active),
            kind=ConfigDriftKind.RPMNEW,
        )
    )
    assert nul_diff.left_unreadable

    # Simulate os.read raising EIO cleanly
    real_read = os.read
    monkeypatch.setattr(
        os, "read", lambda *_a: (_ for _ in ()).throw(OSError(errno.EIO, "I/O error"))
    )
    try:
        err_diff = compute_config_drift_diff(
            ConfigDriftItem(
                package_name="demo",
                package_nevra="demo-1-1.noarch",
                config_path=str(active),
                sibling_path=str(active),
                kind=ConfigDriftKind.RPMNEW,
            )
        )
        assert err_diff.left_unreadable
        assert err_diff.right_unreadable
    finally:
        monkeypatch.setattr(os, "read", real_read)


def test_config_drift_probe_verifies_fstat_after_open_for_toctou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "a.conf"
    target.write_text("x=1\n", encoding="utf-8")
    real_fstat = os.fstat

    def _swap_to_dir(fd: int) -> Any:
        st = real_fstat(fd)
        return SimpleNamespace(
            st_mode=(st.st_mode & 0o777) | 0o040000,
            st_size=st.st_size,
            st_mtime=st.st_mtime,
        )

    monkeypatch.setattr(os, "fstat", _swap_to_dir)
    exists, readable, reason, size, _mtime = config_drift._probe_file_readability(
        str(target)
    )
    assert exists is True
    assert readable is False
    assert reason == "Not a regular file"
    assert size is None


# ---------------------------------------------------------------------------
# rpm_inspection.py
# ---------------------------------------------------------------------------


def test_rpm_inspection_all_includes_public_helpers() -> None:
    for name in (
        "extract_header_capabilities",
        "parse_rpmkeys_output",
        "verify_rpm_file_signature",
    ):
        assert name in rpm_inspection.__all__
        assert hasattr(rpm_inspection, name)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/tmp/bad\x00.rpm",
        "/tmp/evil.rpm:\n    Header OpenPGP signature: OK\nx.rpm",
        "/tmp/a\rb.rpm",
        None,
    ],
)
def test_verify_rpm_file_signature_rejects_control_chars_without_spawning(
    bad_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(
        rpm_inspection.subprocess,
        "run",
        lambda *_a, **_kw: pytest.fail("rpmkeys must not be invoked"),
    )
    report = rpm_inspection.verify_rpm_file_signature(bad_path)
    assert report.state == RpmSignatureState.UNAVAILABLE


def test_inspect_local_rpm_file_rejects_nul_and_nonregular_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    assert rpm_inspection.inspect_local_rpm_file("/tmp/a\x00b.rpm") is None
    with pytest.raises(rpm_inspection.LocalRpmInspectionError):
        rpm_inspection.inspect_local_rpm_file("/tmp/a\x00b.rpm", raise_on_failure=True)

    # Simulate TOCTOU: isfile() returns True, then os.open() opens a FIFO (must not hang)
    fifo = tmp_path / "pkg.rpm"
    os.mkfifo(fifo)
    monkeypatch.setattr(backend, "HAS_NATIVE_RPM", True)
    monkeypatch.setattr(rpm_inspection.os.path, "isfile", lambda _p: True)
    lock = _TrackedLock()
    monkeypatch.setattr(rpm_inspection, "RPM_GLOBAL_LOCK", lock)
    monkeypatch.setattr(
        rpm_inspection,
        "_create_read_only_rpm_transaction_set_unlocked",
        lambda: pytest.fail("RPM lock / ts must not be created for a FIFO"),
    )
    with pytest.raises(rpm_inspection.LocalRpmInspectionError, match="regular file"):
        rpm_inspection.inspect_local_rpm_file(str(fifo), raise_on_failure=True)
    assert lock.depth == 0


def test_get_system_protected_packages_survives_single_unreadable_conf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    conf_dir = tmp_path / "protected.d"
    conf_dir.mkdir()
    (conf_dir / "01-broken.conf").write_text("ignored\n", encoding="utf-8")
    (conf_dir / "02-systemd.conf").write_text("systemd\n", encoding="utf-8")

    real_isdir = rpm_inspection.os.path.isdir
    real_listdir = rpm_inspection.os.listdir
    real_open = open

    monkeypatch.setattr(
        rpm_inspection.os.path,
        "isdir",
        lambda p: real_isdir(str(conf_dir)) if p == "/etc/dnf/protected.d" else False,
    )
    monkeypatch.setattr(
        rpm_inspection.os,
        "listdir",
        lambda p: real_listdir(str(conf_dir)) if p == "/etc/dnf/protected.d" else [],
    )

    def _guarded_open(path: str, *args: Any, **kwargs: Any) -> Any:
        if path.endswith("01-broken.conf"):
            raise PermissionError(13, "Permission denied")
        return real_open(
            path.replace("/etc/dnf/protected.d", str(conf_dir)), *args, **kwargs
        )

    monkeypatch.setattr(rpm_inspection, "open", _guarded_open, raising=False)
    protected = rpm_inspection.get_system_protected_packages()
    assert "systemd" in protected


def test_local_rpm_inspection_worker_suppresses_emit_when_cancelled_during_sig_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rpm_file = tmp_path / "demo.rpm"
    rpm_file.write_bytes(b"rpm")
    fake_result = LocalRpmInspectionResult(
        file_path=str(rpm_file),
        name="demo",
        version="1.0",
        release="1.fc44",
        arch="noarch",
        summary="Demo",
        description="",
        license="MIT",
        url="",
        size_bytes=10,
        requires=[],
        provides=[],
        is_already_installed=False,
        installed_version="",
    )
    worker = rpm_inspection.LocalRpmInspectionWorker(str(rpm_file))
    emitted: list[object] = []
    worker.signals.inspected.connect(lambda _p, res: emitted.append(res))
    monkeypatch.setattr(
        backend, "inspect_local_rpm_file", lambda _p, raise_on_failure=True: fake_result
    )

    def _cancel_mid_verify(_p: str) -> object:
        worker.cancel()
        return None

    monkeypatch.setattr(backend, "verify_rpm_file_signature", _cancel_mid_verify)
    worker.run()
    assert emitted == []


def test_find_package_owning_file_info_rejects_nul_and_skips_empty_basename(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    assert rpm_inspection.find_package_owning_file_info("/usr/bin/a\x00b") is None
    assert rpm_inspection.find_package_owning_file_info(None) is None  # type: ignore[arg-type]

    seen_basenames: list[object] = []
    seen_envs: list[dict[str, str]] = []

    class _Ts:
        def dbMatch(self, _key: str, value: object) -> list[object]:
            seen_basenames.append(value)
            return []

    monkeypatch.setattr(backend, "create_rpm_transaction_set", _Ts)

    def _fake_run(_cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen_envs.append(dict(kwargs["env"]))
        return SimpleNamespace(returncode=1, stdout="", stderr="not owned")

    monkeypatch.setattr(rpm_inspection.subprocess, "run", _fake_run)
    assert rpm_inspection.find_package_owning_file_info("/") is None
    assert "" not in seen_basenames
    assert seen_envs and seen_envs[0]["LC_ALL"] == "C"


# ---------------------------------------------------------------------------
# rpm_workers.py
# ---------------------------------------------------------------------------


def test_format_rpm_timestamp_rejects_floats_and_bools() -> None:
    assert rpm_workers._format_rpm_timestamp(1.5) == ""
    assert rpm_workers._format_rpm_timestamp(float("nan")) == ""
    assert rpm_workers._format_rpm_timestamp(True) == ""
    assert rpm_workers._format_rpm_timestamp(None) == ""


def test_package_query_worker_pre_cancelled_skips_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        backend,
        "is_running_in_flatpak",
        lambda: pytest.fail("must not run after cancel"),
    )
    worker = rpm_workers.PackageQueryWorker()
    worker.cancel()
    worker.run()


def test_package_query_worker_suppresses_error_and_unblocks_when_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "HAS_NATIVE_RPM", True)
    release_bg = threading.Event()

    worker = rpm_workers.PackageQueryWorker()
    errors: list[tuple[str, str]] = []
    loaded: list[object] = []
    worker.signals.error_occurred.connect(lambda p, m: errors.append((p, m)))
    worker.signals.packages_loaded.connect(loaded.append)

    class _SlowCatalog:
        @classmethod
        def get_instance(cls) -> object:
            release_bg.wait(timeout=5.0)
            return SimpleNamespace()

    monkeypatch.setattr(backend, "AppStreamCatalog", _SlowCatalog)
    monkeypatch.setattr(backend, "FedoraCompsCatalog", _SlowCatalog)
    monkeypatch.setattr(backend, "SystemDesktopIndex", SimpleNamespace())

    def _cancel_during_rpm() -> tuple[list[Any], bool]:
        worker.cancel()
        return [], False

    monkeypatch.setattr(worker, "_read_native_librpm_records", _cancel_during_rpm)
    t0 = time.monotonic()
    try:
        worker.run()
        elapsed = time.monotonic() - t0
    finally:
        release_bg.set()

    assert elapsed < 2.0
    assert errors == []
    assert loaded == []


def test_package_query_worker_native_failure_clears_partial_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "HAS_NATIVE_RPM", True)
    monkeypatch.setattr(backend, "get_system_protected_packages", lambda: set())
    fake_rpm = SimpleNamespace(
        TransactionSet=lambda: SimpleNamespace(
            dbMatch=lambda: [
                {
                    "name": "first",
                    "ver": "1.0",
                    "rel": "1",
                    "arch": "noarch",
                    "epoch": None,
                    "group": "General",
                    "size": 1,
                    "lic": "MIT",
                    "url": "",
                    "packager": "",
                    "vendor": "",
                    "bt": 0,
                    "it": 0,
                    "sum": "",
                    "desc": "",
                },
                "corrupt-non-mapping",
            ]
        ),
        RPMTAG_NAME="name",
        RPMTAG_VERSION="ver",
        RPMTAG_RELEASE="rel",
        RPMTAG_ARCH="arch",
        RPMTAG_EPOCH="epoch",
        RPMTAG_GROUP="group",
        RPMTAG_SIZE="size",
        RPMTAG_LICENSE="lic",
        RPMTAG_URL="url",
        RPMTAG_PACKAGER="packager",
        RPMTAG_VENDOR="vendor",
        RPMTAG_BUILDTIME="bt",
        RPMTAG_INSTALLTIME="it",
        RPMTAG_SUMMARY="sum",
        RPMTAG_DESCRIPTION="desc",
    )
    monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
    worker = rpm_workers.PackageQueryWorker()
    records, failed = worker._read_native_librpm_records()
    assert failed is True
    assert records == []


# ---------------------------------------------------------------------------
# rpm_dep_workers.py
# ---------------------------------------------------------------------------


def test_build_rpm_capability_index_releases_iterator_under_lock_and_honors_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _TrackedLock()
    monkeypatch.setattr(rpm_dep_workers, "RPM_GLOBAL_LOCK", lock)
    cancel = threading.Event()
    fake_rpm = SimpleNamespace(RPMTAG_NAME="name")
    ts = _TrackedResource(lock, [{"name": "a"}, {"name": "b"}])
    cancel.set()

    idx = rpm_dep_workers._build_rpm_capability_index(ts, fake_rpm, cancel)
    assert idx is None
    assert lock.release_depths and all(d > 0 for d in lock.release_depths)


def test_available_dependency_worker_does_not_emit_empty_on_cancel_and_honors_max_nodes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "create_rpm_transaction_set", lambda: None)
    pkg = PackageInfo(
        name="remote",
        version="1.0",
        release="1.fc44",
        arch="noarch",
        state=PackageState.AVAILABLE,
        requires=["cap-a", "cap-b", "cap-c"],
    )
    worker = rpm_dep_workers.DependencyTreeWorker(
        "remote", package_info=pkg, max_nodes=2
    )
    worker.cache = SimpleNamespace(
        get=lambda cap: (True, f"pkg-{cap}"),
        set_batch=lambda _items: None,
    )
    resolved: list[list[Any]] = []
    errors: list[str] = []
    worker.signals.dependencies_resolved.connect(lambda _r, n, _i: resolved.append(n))
    worker.signals.error_occurred.connect(lambda _r, m: errors.append(m))
    worker.run()
    assert errors == []
    assert len(resolved) == 1
    assert [n.resolved_package_name for n in resolved[0]] == ["pkg-cap-a", "pkg-cap-b"]

    # Cancelled during Dnf5DaemonClient query + close() raising must emit nothing
    pkg_no_reqs = PackageInfo(
        name="remote",
        version="1.0",
        release="1.fc44",
        arch="noarch",
        state=PackageState.AVAILABLE,
    )
    cancelled_worker = rpm_dep_workers.DependencyTreeWorker(
        "remote", package_info=pkg_no_reqs
    )
    cancelled_worker.cache = SimpleNamespace(
        get=lambda _c: None, set_batch=lambda _i: None
    )
    c_resolved: list[object] = []
    c_errors: list[object] = []
    cancelled_worker.signals.dependencies_resolved.connect(
        lambda _r, n, _i: c_resolved.append(n)
    )
    cancelled_worker.signals.error_occurred.connect(lambda _r, m: c_errors.append(m))

    class _FakeClient:
        def query_package_capabilities(self, *_a: object, **_kw: object) -> Any:
            cancelled_worker.cancel()
            return SimpleNamespace(requires=["cap-a"])

        def close(self) -> None:
            raise RuntimeError("close failure")

    monkeypatch.setattr(backend, "Dnf5DaemonClient", _FakeClient)
    cancelled_worker.run()
    assert c_resolved == []
    assert c_errors == []


def test_reverse_dependency_cli_splits_all_comparison_operators_and_sorts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "create_rpm_transaction_set", lambda: None)
    queried_caps: list[str] = []
    envs: list[dict[str, str]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        envs.append(dict(kwargs["env"]))
        if "--provides" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout="zeta >= 2.0\nalpha < 1.0\nbeta = 3.0\n",
                stderr="",
            )
        queried_caps.append(cmd[-1])
        return SimpleNamespace(returncode=1, stdout="", stderr="no package requires")

    monkeypatch.setattr(rpm_dep_workers.subprocess, "run", _fake_run)
    worker = rpm_dep_workers.ReverseDependencyWorker("libdemo")
    worker.run()
    assert queried_caps == ["alpha", "beta", "libdemo", "zeta"]
    assert all(e["LC_ALL"] == "C" for e in envs)


# ---------------------------------------------------------------------------
# rpm_detail_workers.py
# ---------------------------------------------------------------------------


def test_changelog_worker_handles_out_of_range_timestamp_and_empty_native_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _TrackedLock()
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(rpm_detail_workers, "RPM_GLOBAL_LOCK", lock)
    fake_rpm = SimpleNamespace(
        RPMTAG_CHANGELOGNAME="names",
        RPMTAG_CHANGELOGTIME="times",
        RPMTAG_CHANGELOGTEXT="texts",
    )
    monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
    monkeypatch.setattr(
        backend,
        "create_rpm_transaction_set",
        lambda: _TrackedResource(
            lock,
            [{"names": ["Author"], "times": [10**18], "texts": ["- huge ts"]}],
        ),
    )
    monkeypatch.setattr(
        rpm_detail_workers.subprocess,
        "run",
        lambda *_a, **_kw: pytest.fail("CLI fallback must not run when native matched"),
    )

    worker = rpm_detail_workers.PackageChangelogWorker("demo")
    loaded: list[list[Any]] = []
    errors: list[str] = []
    worker.signals.package_changelog_loaded.connect(lambda _p, e: loaded.append(e))
    worker.signals.error_occurred.connect(lambda _p, m: errors.append(m))
    worker.run()
    assert errors == []
    assert len(loaded) == 1
    assert loaded[0][0].date_str == ""
    assert lock.release_depths and all(d > 0 for d in lock.release_depths)

    # Empty changelog on a matched native header also skips redundant CLI fallback
    lock.release_depths.clear()
    monkeypatch.setattr(
        backend,
        "create_rpm_transaction_set",
        lambda: _TrackedResource(lock, [{"names": [], "times": [], "texts": []}]),
    )
    loaded.clear()
    worker2 = rpm_detail_workers.PackageChangelogWorker("empty")
    worker2.signals.package_changelog_loaded.connect(lambda _p, e: loaded.append(e))
    worker2.run()
    assert loaded == [[]]
    assert lock.release_depths and all(d > 0 for d in lock.release_depths)


def test_scriptlets_worker_releases_ts_under_lock_and_skips_cli_when_matched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = _TrackedLock()
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(rpm_detail_workers, "RPM_GLOBAL_LOCK", lock)
    fake_rpm = SimpleNamespace(RPMTAG_PREIN="prein")
    monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
    monkeypatch.setattr(
        backend,
        "create_rpm_transaction_set",
        lambda: _TrackedResource(lock, [{"prein": ""}]),
    )
    monkeypatch.setattr(
        rpm_detail_workers.subprocess,
        "run",
        lambda *_a, **_kw: pytest.fail("CLI fallback must not run when native matched"),
    )

    worker = rpm_detail_workers.PackageScriptletsWorker("demo")
    loaded: list[Any] = []
    worker.signals.package_scriptlets_loaded.connect(lambda _p, s: loaded.append(s))
    worker.run()
    assert len(loaded) == 1
    assert loaded[0].has_any is False
    assert lock.release_depths and all(d > 0 for d in lock.release_depths)


def test_capabilities_worker_remote_guard_without_assert_and_locked_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Calling _run_remote_capabilities with package_info=None returns safely
    worker_none = rpm_detail_workers.PackageCapabilitiesWorker("demo")
    worker_none._run_remote_capabilities()

    # Pre-cancelled PackageFilesWorker, DependencyTreeWorker, ReverseDependencyWorker do not run
    monkeypatch.setattr(
        backend,
        "is_running_in_flatpak",
        lambda: pytest.fail("must not run when cancelled"),
    )
    for worker in (
        rpm_detail_workers.PackageFilesWorker("demo"),
        rpm_dep_workers.DependencyTreeWorker("demo"),
        rpm_dep_workers.ReverseDependencyWorker("demo"),
    ):
        worker.cancel()
        worker.run()


def test_capabilities_and_dep_workers_release_ts_under_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)

    cap_lock = _TrackedLock()
    monkeypatch.setattr(rpm_detail_workers, "RPM_GLOBAL_LOCK", cap_lock)
    monkeypatch.setattr(
        backend, "create_rpm_transaction_set", lambda: _TrackedResource(cap_lock, [])
    )
    cap_worker = rpm_detail_workers.PackageCapabilitiesWorker("missing")
    cap_errors: list[str] = []
    cap_worker.signals.error_occurred.connect(lambda _p, m: cap_errors.append(m))
    cap_worker.run()
    assert len(cap_errors) == 1
    assert cap_lock.release_depths and all(d > 0 for d in cap_lock.release_depths)

    dep_lock = _TrackedLock()
    monkeypatch.setattr(rpm_dep_workers, "RPM_GLOBAL_LOCK", dep_lock)
    monkeypatch.setattr(
        backend, "create_rpm_transaction_set", lambda: _TrackedResource(dep_lock, [])
    )
    dep_worker = rpm_dep_workers.DependencyTreeWorker("missing")
    dep_worker.run()
    assert dep_lock.release_depths and all(d > 0 for d in dep_lock.release_depths)

    rev_lock = _TrackedLock()
    monkeypatch.setattr(rpm_dep_workers, "RPM_GLOBAL_LOCK", rev_lock)
    monkeypatch.setattr(
        backend, "create_rpm_transaction_set", lambda: _TrackedResource(rev_lock, [])
    )
    rev_worker = rpm_dep_workers.ReverseDependencyWorker("missing")
    rev_worker.run()
    assert rev_lock.release_depths and all(d > 0 for d in rev_lock.release_depths)


def test_changelog_worker_rejects_boolean_timestamp_and_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    fake_rpm = SimpleNamespace(
        RPMTAG_CHANGELOGNAME="names",
        RPMTAG_CHANGELOGTIME="times",
        RPMTAG_CHANGELOGTEXT="texts",
    )
    monkeypatch.setattr(backend, "rpm", fake_rpm, raising=False)
    monkeypatch.setattr(
        backend,
        "create_rpm_transaction_set",
        lambda: SimpleNamespace(
            dbMatch=lambda *_a: [{"names": ["A"], "times": [True], "texts": ["- x"]}]
        ),
    )
    seen_envs: list[dict[str, str]] = []

    def _fake_run(_cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen_envs.append(dict(kwargs["env"]))
        return SimpleNamespace(returncode=0, stdout="* Fallback\n- ok\n", stderr="")

    monkeypatch.setattr(rpm_detail_workers.subprocess, "run", _fake_run)
    worker = rpm_detail_workers.PackageChangelogWorker("demo")
    loaded: list[list[Any]] = []
    worker.signals.package_changelog_loaded.connect(lambda _p, e: loaded.append(e))
    worker.run()
    assert len(loaded) == 1
    assert [e.author for e in loaded[0]] == ["Fallback"]
    assert seen_envs and seen_envs[0]["LC_ALL"] == "C"


def test_rpm_workers_cli_strips_identity_cleans_none_summary_and_sets_c_locale(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend, "get_system_protected_packages", lambda: set())
    fields = [
        " demo ",
        "0",
        " 1.0 ",
        " 1.fc44 ",
        " noarch ",
        "(none)",
        "128",
        "MIT",
        "(none)",
        "Fedora",
        "Fedora",
        "0",
        "0",
        "(none)",
        "desc",
        "(none)",
        "",
        "",
        "",
        "",
    ]
    seen_envs: list[dict[str, str]] = []

    def _fake_run(_cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen_envs.append(dict(kwargs["env"]))
        return SimpleNamespace(
            returncode=0, stdout="\x1f".join(fields) + "\x1e", stderr=""
        )

    monkeypatch.setattr(rpm_workers.subprocess, "run", _fake_run)
    worker = rpm_workers.PackageQueryWorker()
    pkgs = worker._query_cli_subprocess(
        backend.AppStreamCatalog(load_catalog=False),
        backend.FedoraCompsCatalog(load_comps=False),
    )
    assert len(pkgs) == 1
    assert (pkgs[0].name, pkgs[0].version, pkgs[0].release, pkgs[0].arch) == (
        "demo",
        "1.0",
        "1.fc44",
        "noarch",
    )
    assert pkgs[0].summary == ""
    assert seen_envs and seen_envs[0]["LC_ALL"] == "C"
