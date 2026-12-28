"""Regression tests for Component 4 core backend, types, parsers, and cache."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from dendro.core import backend, package_types
from dendro.core.backend_parsers import (
    REMOTE_QUERY_FIELD_SEPARATOR,
    REMOTE_QUERY_RECORD_SEPARATOR,
    _classify_local_rpm_manifest,
    _parse_dnf5_history_info_json,
    _parse_dnf5_history_json,
    _parse_install_reasons_fd_records,
    _parse_remote_fd_records,
    _parse_remote_list_field,
    _parse_remote_package_records,
    parse_rpm_verify_line,
)
from dendro.core.capability_cache import SQLiteCapabilityCache
from dendro.core.package_types import (
    PackageInfo,
    compare_rpm_evr,
    rpm_vercmp,
    split_rpm_nevra,
)


def test_capability_cache_configures_busy_timeout_and_wal(tmp_path: Path) -> None:
    cache = SQLiteCapabilityCache(db_path=tmp_path / "caps.sqlite3")
    conn = cache._get_connection()
    assert conn.execute("PRAGMA busy_timeout;").fetchone() == (5000,)
    assert conn.execute("PRAGMA journal_mode;").fetchone() == ("wal",)
    cache.close()


def test_capability_cache_treats_cache_file_schema_as_untrusted(tmp_path: Path) -> None:
    # The cache DB sits in user-writable ~/.cache storage, so every connection
    # must disable trusted schema (no function/vtab invocation from triggers,
    # views, CHECK constraints, or index expressions) and enable defensive mode.
    cache = SQLiteCapabilityCache(db_path=tmp_path / "caps.sqlite3")
    conn = cache._get_connection()
    assert conn.execute("PRAGMA trusted_schema;").fetchone() == (0,)
    # ``PRAGMA defensive`` is a no-op (empty result) on SQLite builds that do
    # not know the pragma; where it is queryable it must read back as ON.
    defensive = conn.execute("PRAGMA defensive;").fetchone()
    assert defensive is None or defensive == (1,)
    cache.close()


def test_capability_cache_default_dir_is_private(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    cache = SQLiteCapabilityCache()
    cache.close()
    cache_dir = xdg / "dendro"
    assert cache_dir.is_dir()
    assert stat.S_IMODE(os.stat(cache_dir).st_mode) & 0o077 == 0


def test_capability_cache_closes_connection_when_pragma_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cache = SQLiteCapabilityCache(db_path=tmp_path / "caps.sqlite3")
    cache.close()
    closed: list[bool] = []

    class _FailingConn:
        def execute(self, sql: str, *_args: Any) -> Any:
            if "journal_mode" in sql:
                raise sqlite3.OperationalError("database is locked")
            return None

        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(sqlite3, "connect", lambda *_a, **_kw: _FailingConn())
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        cache._get_connection()
    assert closed == [True]
    assert cache._connections == {}


def test_capability_cache_closes_recycled_thread_connection(tmp_path: Path) -> None:
    cache = SQLiteCapabilityCache(db_path=tmp_path / "caps.sqlite3")
    closed: list[bool] = []

    class _StaleConn:
        def close(self) -> None:
            closed.append(True)

    tid = threading.get_ident()
    cache.close()
    cache._connections[tid] = _StaleConn()  # type: ignore[assignment]
    cache._get_connection()
    assert closed == [True]
    cache.close()


def test_capability_cache_skips_invalid_items_without_poisoning_disk(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "caps.sqlite3"
    cache = SQLiteCapabilityCache(db_path=db_path)
    cache.set_batch(
        [
            ("", True, "pkg"),
            ("(64bit)", False, ""),
            ("valid-cap", True, "valid-pkg"),
        ]
    )
    cache.close()

    reopened = SQLiteCapabilityCache(db_path=db_path)
    assert reopened.get("") is None
    assert reopened.get("(64bit)") is None
    assert reopened.get("valid-cap") == (True, "valid-pkg")
    assert reopened._disk_cache_enabled is True
    reopened.close()


def test_capability_cache_concurrent_ops_preserve_disk_cache(tmp_path: Path) -> None:
    cache = SQLiteCapabilityCache(db_path=tmp_path / "concurrent.sqlite3")
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def _writer(worker_id: int) -> None:
        try:
            barrier.wait(timeout=5)
            for idx in range(40):
                cache.set_batch(
                    [(f"cap-{worker_id}-{idx}", True, f"pkg-{worker_id}-{idx}")]
                )
        except BaseException as exc:  # pragma: no cover - assertion target
            errors.append(exc)

    def _reader() -> None:
        try:
            barrier.wait(timeout=5)
            for idx in range(60):
                cache.get(f"cap-0-{idx % 40}")
        except BaseException as exc:  # pragma: no cover - assertion target
            errors.append(exc)

    def _invalidator() -> None:
        try:
            barrier.wait(timeout=5)
            for _ in range(15):
                cache.invalidate()
                cache.close()
        except BaseException as exc:  # pragma: no cover - assertion target
            errors.append(exc)

    threads = [
        threading.Thread(target=_writer, args=(0,)),
        threading.Thread(target=_writer, args=(1,)),
        threading.Thread(target=_reader),
        threading.Thread(target=_invalidator),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
        assert not thread.is_alive()

    assert errors == []
    assert cache._disk_cache_enabled is True
    cache.close()


def test_capability_cache_does_not_resurrect_stale_batch_after_invalidate(
    tmp_path: Path,
) -> None:
    cache = SQLiteCapabilityCache(db_path=tmp_path / "stale.sqlite3")
    with cache._io_lock:
        writer = threading.Thread(
            target=cache.set_batch,
            args=([("old-cap", True, "old-pkg")],),
        )
        writer.start()
        # Wait until writer updates L1 and blocks on _io_lock.
        deadline = time.monotonic() + 5.0
        while "old-cap" not in cache._memory_cache:
            assert time.monotonic() < deadline
            time.sleep(0.001)
        cache.invalidate()
    writer.join(timeout=5)
    assert not writer.is_alive()
    assert cache.get("old-cap") is None
    cache.close()


@pytest.mark.parametrize(
    ("lhs", "rhs", "expected"),
    [
        ("1.0~", "1.0", -1),
        ("1.0~~", "1.0~", -1),
        ("1.0~rc1", "1.0^git1", -1),
        ("1.0^", "1.0^git1", -1),
        ("1.0^", "1.0^^", -1),
        ("1.0^", "1.0.0^", -1),
        ("1.00", "1.0", 0),
        ("1.0-", "1.0+", 0),
        ("1.0a", "1.0A", 1),
    ],
)
def test_rpm_vercmp_extended_edge_cases(lhs: str, rhs: str, expected: int) -> None:
    assert rpm_vercmp(lhs, rhs) == expected
    assert rpm_vercmp(rhs, lhs) == -expected


def test_compare_rpm_evr_rejects_python_int_epoch_quirks() -> None:
    # Python int("1_0") == 10, whereas RPM treats '_' as a segment separator (1 < 2).
    assert compare_rpm_evr(("1_0", "1.0", "1"), ("2", "1.0", "1")) == -1
    assert compare_rpm_evr(("01", "1.0", "1"), ("1", "1.0", "1")) == 0
    # Unicode Arabic-Indic digit must not be parsed as ASCII epoch integer 2.
    assert compare_rpm_evr(("\u0662", "1.0", "1"), ("1", "1.0", "1")) == -1


def test_split_rpm_nevra_exported_and_validates_epoch_and_whitespace() -> None:
    assert "split_rpm_nevra" in package_types.__all__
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
    for invalid in (
        "",
        "invalid",
        "foo-:1.0-1.fc44.x86_64",
        "foo-abc:1.0-1.fc44.x86_64",
        "foo-1:2:3-1.fc44.x86_64",
        "foo bar-1.0-1.fc44.x86_64",
        "foo-1.0-1.fc44.",
    ):
        assert split_rpm_nevra(invalid) is None


def test_package_info_format_version_normalises_epoch() -> None:
    for raw_epoch in ("", "   ", "(none)", "0"):
        pkg = PackageInfo(
            name="demo", version="1.2", release="3.fc45", arch="noarch", epoch=raw_epoch
        )
        assert pkg.format_version(show_epoch=True) == "0:1.2-3.fc45"
        assert pkg.full_nevra == "demo-1.2-3.fc45.noarch"


def test_parse_remote_package_records_extended_without_includes_provides_flag() -> None:
    fs = REMOTE_QUERY_FIELD_SEPARATOR
    rs = REMOTE_QUERY_RECORD_SEPARATOR
    fields = [
        "demo",
        "0",
        "1.0",
        "1.fc45",
        "x86_64",
        "fedora",
        "1024",
        "Demo summary",
        "Line one\nLine two",
        "Unspecified",
        "demo-1.0-1.fc45.src.rpm",
        "Fedora Project",
        "MIT",
        "https://example.org",
        "demo = 1.0\nlibdemo.so.1()(64bit)",
        "libc.so.6()(64bit)",
        "/usr/bin/demo\n/usr/lib64/libdemo.so.1",
    ]
    records = _parse_remote_package_records(
        fs.join(fields) + rs,
        includes_provides=False,
        includes_extended=True,
    )
    assert len(records) == 1
    assert records[0].provides == ("demo = 1.0", "libdemo.so.1()(64bit)")
    assert records[0].description == "Line one\nLine two"


def test_parse_remote_list_and_fd_size_validation() -> None:
    assert _parse_remote_list_field(["a", None, "  ", "b"], field_name="provides") == (
        "a",
        "b",
    )
    for bad_size in (True, 12.5):
        with pytest.raises(RuntimeError, match="invalid size"):
            _parse_remote_fd_records(
                [
                    {
                        "name": "demo",
                        "version": "1.0",
                        "release": "1.fc45",
                        "arch": "noarch",
                        "install_size": bad_size,
                    }
                ]
            )


def test_parse_install_reasons_excludes_normalized_weak_reason() -> None:
    user_nevras, reasons = _parse_install_reasons_fd_records(
        [
            {
                "name": "hint-pkg",
                "epoch": "0",
                "version": "1.0",
                "release": "1.fc45",
                "arch": "noarch",
                "reason": "weak",
            }
        ]
    )
    assert reasons == {"hint-pkg-1.0-1.fc45.noarch": "weak"}
    assert "hint-pkg-1.0-1.fc45.noarch" not in user_nevras


def test_parse_rpm_verify_line_handles_crlf_and_unreadable() -> None:
    changed = parse_rpm_verify_line("S.5....T.  c /etc/demo.conf\r\n")
    assert changed is not None
    assert changed.path == "/etc/demo.conf"
    assert changed.is_config is True
    assert changed.size_differs and changed.digest_differs and changed.mtime_differs

    unreadable = parse_rpm_verify_line("missing   c /etc/shadow (Permission denied)\n")
    assert unreadable is not None
    assert unreadable.is_unreadable is True
    assert unreadable.is_missing is False
    assert unreadable.annotation == "Permission denied"


def test_classify_local_rpm_manifest_catches_anatomy_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core import backend_parsers

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise ValueError("corrupt file list")

    monkeypatch.setattr(
        backend_parsers.PackagePhysicalAnatomy, "from_file_paths", staticmethod(_boom)
    )
    assert (
        _classify_local_rpm_manifest(
            name="broken",
            summary="Broken",
            description="Broken",
            directories=(),
            basenames=("/usr/bin/broken",),
            provides=(),
        )
        is None
    )


def test_history_json_parsers_preserve_cross_package_replaced_and_handle_depth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dendro.core import backend_parsers

    payload = json.dumps(
        [
            {
                "id": 10,
                "packages": [
                    {
                        "nevra": "old-pkg-1.0-1.fc45.x86_64",
                        "action": "Replaced",
                        "reason": "User",
                        "repository": "@System",
                    },
                    {
                        "nevra": "new-pkg-2.0-1.fc45.x86_64",
                        "action": "Install",
                        "reason": "User",
                        "repository": "updates",
                    },
                ],
            }
        ]
    )
    changes = _parse_dnf5_history_info_json(payload)
    assert [(c.name, c.action) for c in changes] == [
        ("new-pkg", "Install"),
        ("old-pkg", "Replaced"),
    ]

    summary_payload = json.dumps(
        [
            {
                "id": 10,
                "start_time": 1700000100,
                "command_line": "dnf5 swap old-pkg new-pkg",
                "status": "Ok",
                "actions": [None, "Install", ""],
                "altered_count": 2,
            }
        ]
    )
    entries = _parse_dnf5_history_json(summary_payload)
    assert entries[0].action == "Install"

    # CPython 3.14+ raises _json's recursion limit beyond 2000 via C-stack checks,
    # so inject RecursionError directly to exercise the exact handler everywhere.
    def _raise_recursion(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(backend_parsers.json, "loads", _raise_recursion)
    with pytest.raises(RuntimeError, match="nesting depth exceeded"):
        _parse_dnf5_history_json("[]")
    with pytest.raises(RuntimeError, match="nesting depth exceeded"):
        _parse_dnf5_history_info_json("[]")


def test_backend_facade_all_exports_exist() -> None:
    missing = [name for name in backend.__all__ if not hasattr(backend, name)]
    assert missing == []
