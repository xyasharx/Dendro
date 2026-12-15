"""Tests for DNF5 offline transaction diagnostics (state probe + journal logs)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from dendro.core.dnf5daemon_types import (
    OfflineTransactionPhase,
    OfflineTransactionStatus,
)
from dendro.core.offline_diagnostics import (
    OFFLINE_FINISHED_MESSAGE_ID,
    OFFLINE_STARTED_MESSAGE_ID,
    OfflineAttemptOutcome,
    OfflineCurrentStateKind,
    classify_offline_status,
    format_offline_boot_command,
    list_offline_boot_entries,
    offline_log_unavailable_hint,
    probe_invalidated_offline_state,
    read_offline_boot_log,
    read_offline_state_file,
)


def _state_file(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "offline-transaction-state.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_read_offline_state_file_missing_returns_none(tmp_path: Path) -> None:
    assert read_offline_state_file(str(tmp_path / "missing.toml")) is None


def test_read_offline_state_file_parses_valid_state(tmp_path: Path) -> None:
    path = _state_file(
        tmp_path,
        """
[offline-transaction-state]
state_version = 2
status = "download-complete"
cachedir = "/var/cache/libdnf5"
target_releasever = "45"
system_releasever = "44"
verb = "system-upgrade download"
cmd_line = "dnf5 system-upgrade download --releasever=45"
poweroff_after = false
module_platform_id = "platform:f45"
rpmdb_cookie = "cookie123"
""".lstrip(),
    )

    snapshot = read_offline_state_file(str(path))

    assert snapshot is not None
    assert snapshot.read_error == ""
    assert snapshot.is_readable is True
    assert snapshot.is_pending_status is True
    assert snapshot.status == "download-complete"
    assert snapshot.target_releasever == "45"
    assert snapshot.system_releasever == "44"
    assert snapshot.verb == "system-upgrade download"
    assert snapshot.cmd_line == "dnf5 system-upgrade download --releasever=45"
    assert snapshot.poweroff_after is False
    assert snapshot.module_platform_id == "platform:f45"
    assert snapshot.rpmdb_cookie_present is True


def test_read_offline_state_file_reports_malformed_and_unsupported(
    tmp_path: Path,
) -> None:
    malformed = _state_file(tmp_path, "not = [toml")
    malformed_snapshot = read_offline_state_file(str(malformed))
    assert malformed_snapshot is not None
    assert malformed_snapshot.read_error != ""
    assert malformed_snapshot.is_readable is False

    wrong_header = _state_file(tmp_path, "[something-else]\nstatus='ready'\n")
    wrong_header_snapshot = read_offline_state_file(str(wrong_header))
    assert wrong_header_snapshot is not None
    assert wrong_header_snapshot.read_error == "missing state header"

    unsupported = _state_file(
        tmp_path,
        """
[offline-transaction-state]
state_version = 99
status = "ready"
""".lstrip(),
    )
    unsupported_snapshot = read_offline_state_file(str(unsupported))
    assert unsupported_snapshot is not None
    assert unsupported_snapshot.status == "ready"
    assert unsupported_snapshot.read_error.startswith("unsupported state version")


def test_probe_invalidated_offline_state_detects_hidden_pending_state(
    tmp_path: Path,
) -> None:
    path = _state_file(
        tmp_path,
        """
[offline-transaction-state]
state_version = 2
status = "ready"
cachedir = "/var/cache/libdnf5"
target_releasever = "45"
system_releasever = "44"
verb = "upgrade"
cmd_line = "dnf5 upgrade --offline"
poweroff_after = true
module_platform_id = "platform:f45"
rpmdb_cookie = "cookie123"
""".lstrip(),
    )
    hidden = OfflineTransactionStatus(
        pending=False, status="", phase=OfflineTransactionPhase.NONE
    )

    probed = probe_invalidated_offline_state(hidden, state_path=str(path))

    assert probed.phase is OfflineTransactionPhase.INVALIDATED
    assert probed.pending is False
    assert probed.has_state is True
    assert probed.is_invalidated is True
    assert probed.is_scheduled_for_boot is False
    assert probed.cmd_line == "dnf5 upgrade --offline"
    assert probed.target_releasever == "45"
    assert probed.system_releasever == "44"
    assert probed.poweroff_after is True
    assert probed.cachedir == "/var/cache/libdnf5"


def test_probe_invalidated_offline_state_keeps_visible_or_non_pending_states(
    tmp_path: Path,
) -> None:
    visible = OfflineTransactionStatus(
        pending=True,
        status="ready",
        phase=OfflineTransactionPhase.READY,
    )
    assert (
        probe_invalidated_offline_state(visible, state_path=str(tmp_path / "nope"))
        is visible
    )

    not_pending = _state_file(
        tmp_path,
        """
[offline-transaction-state]
state_version = 2
status = "transaction-incomplete"
cmd_line = "dnf5 upgrade --offline"
""".lstrip(),
    )
    hidden = OfflineTransactionStatus(
        pending=False, status="", phase=OfflineTransactionPhase.NONE
    )
    # transaction-incomplete is not a pending/prepared status; daemon would expose it.
    assert (
        probe_invalidated_offline_state(hidden, state_path=str(not_pending)) == hidden
    )


def test_probe_invalidated_offline_state_ignores_read_errors_and_oserror(
    tmp_path: Path,
) -> None:
    hidden = OfflineTransactionStatus(
        pending=False, status="", phase=OfflineTransactionPhase.NONE
    )

    broken = _state_file(tmp_path, "not = [toml")
    assert probe_invalidated_offline_state(hidden, state_path=str(broken)) == hidden

    def boom(_path: str):
        raise OSError("permission denied")

    assert probe_invalidated_offline_state(hidden, state_reader=boom) == hidden


def test_classify_offline_status_covers_requested_states() -> None:
    assert classify_offline_status(None) is OfflineCurrentStateKind.NONE
    assert (
        classify_offline_status(
            OfflineTransactionStatus(False, "", OfflineTransactionPhase.NONE)
        )
        is OfflineCurrentStateKind.NONE
    )
    assert (
        classify_offline_status(
            OfflineTransactionStatus(True, "ready", OfflineTransactionPhase.READY)
        )
        is OfflineCurrentStateKind.SCHEDULED
    )
    assert (
        classify_offline_status(
            OfflineTransactionStatus(
                False, "download-complete", OfflineTransactionPhase.DOWNLOAD_COMPLETE
            )
        )
        is OfflineCurrentStateKind.PRE_STAGED
    )
    assert (
        classify_offline_status(
            OfflineTransactionStatus(
                False,
                "transaction-incomplete",
                OfflineTransactionPhase.TRANSACTION_INCOMPLETE,
            )
        )
        is OfflineCurrentStateKind.ATTEMPTED_INCOMPLETE
    )
    assert (
        classify_offline_status(
            OfflineTransactionStatus(
                False,
                "download-incomplete",
                OfflineTransactionPhase.DOWNLOAD_INCOMPLETE,
            )
        )
        is OfflineCurrentStateKind.DOWNLOAD_INCOMPLETE
    )
    assert (
        classify_offline_status(
            OfflineTransactionStatus(
                False, "ready", OfflineTransactionPhase.INVALIDATED
            )
        )
        is OfflineCurrentStateKind.INVALIDATED
    )


def _completed(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(
        args=["journalctl"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_list_offline_boot_entries_groups_started_and_finished_markers() -> None:
    boot_a = "a" * 32
    boot_b = "b" * 32
    lines = [
        {
            "MESSAGE_ID": OFFLINE_STARTED_MESSAGE_ID,
            "_BOOT_ID": boot_a,
            "__REALTIME_TIMESTAMP": "1710000000000000",
            "SYSTEM_RELEASEVER": "44",
            "TARGET_RELEASEVER": "45",
        },
        {
            "MESSAGE_ID": OFFLINE_FINISHED_MESSAGE_ID,
            "_BOOT_ID": boot_a,
            "__REALTIME_TIMESTAMP": "1710003600000000",
        },
        {
            "MESSAGE_ID": OFFLINE_STARTED_MESSAGE_ID,
            "_BOOT_ID": boot_b,
            "__REALTIME_TIMESTAMP": "1710100000000000",
            "SYSTEM_RELEASEVER": "45",
            "TARGET_RELEASEVER": "45",
        },
    ]
    stdout = "\n".join(json.dumps(line) for line in lines)
    calls: list[list[str]] = []

    def runner(args, **kwargs):
        calls.append(list(args))
        return _completed(stdout=stdout)

    result = list_offline_boot_entries(runner=runner)

    assert result.error == ""
    assert len(result.entries) == 2
    assert result.entries[0].boot_id == boot_b
    assert result.entries[0].outcome is OfflineAttemptOutcome.STARTED_NOT_FINISHED
    assert result.entries[0].releasever_transition == "45"
    assert result.entries[1].boot_id == boot_a
    assert result.entries[1].outcome is OfflineAttemptOutcome.COMPLETED
    assert result.entries[1].releasever_transition == "44 → 45"
    assert calls
    command = calls[0]
    assert "journalctl" in command[0]
    assert f"MESSAGE_ID={OFFLINE_STARTED_MESSAGE_ID}" in command
    assert f"MESSAGE_ID={OFFLINE_FINISHED_MESSAGE_ID}" in command


def test_list_offline_boot_entries_handles_empty_and_errors() -> None:
    no_entries = list_offline_boot_entries(
        runner=lambda args, **kwargs: _completed(stderr="No entries", returncode=1)
    )
    assert no_entries.entries == ()
    assert no_entries.error == ""

    missing = list_offline_boot_entries(
        runner=lambda args, **kwargs: (_ for _ in ()).throw(
            FileNotFoundError("journalctl")
        )
    )
    assert missing.entries == ()
    assert "journalctl is not available" in missing.error

    timeout = list_offline_boot_entries(
        runner=lambda args, **kwargs: (_ for _ in ()).throw(
            subprocess.TimeoutExpired(cmd="journalctl", timeout=15)
        )
    )
    assert "Timed out" in timeout.error

    denied = list_offline_boot_entries(
        runner=lambda args, **kwargs: _completed(
            stderr="permission denied", returncode=1
        )
    )
    assert denied.entries == ()
    assert "permission denied" in denied.error


def test_read_offline_boot_log_validates_id_and_reads_log() -> None:
    bad = read_offline_boot_log("../../etc/passwd")
    assert bad.error == "Invalid offline log boot identifier."
    assert bad.command == ()

    boot_id = "c" * 32
    calls: list[list[str]] = []

    def runner(args, **kwargs):
        calls.append(list(args))
        return _completed(stdout="2026-12-10T10:00:00+0000 host dnf5[1]: started\n")

    result = read_offline_boot_log(boot_id, runner=runner)

    assert result.boot_id == boot_id
    assert result.error == ""
    assert "dnf5[1]: started" in result.text
    assert calls[0][1:4] == ["--no-pager", "--boot", boot_id]
    assert calls[0][0].endswith("journalctl")
    assert "--unit" in calls[0]
    assert "dnf5-offline-transaction.service" in calls[0]


def test_read_offline_boot_log_falls_back_when_unit_log_empty() -> None:
    boot_id = "d" * 32
    calls: list[list[str]] = []

    def runner(args, **kwargs):
        calls.append(list(args))
        if "--unit" in args:
            return _completed(stdout="", returncode=0)
        return _completed(stdout="marker line\n", returncode=0)

    result = read_offline_boot_log(boot_id, runner=runner)

    assert result.error == ""
    assert result.text == "marker line"
    assert len(calls) == 2
    assert f"MESSAGE_ID={OFFLINE_STARTED_MESSAGE_ID}" in calls[1]


def test_read_offline_boot_log_reports_missing_journalctl() -> None:
    boot_id = "e" * 32
    result = read_offline_boot_log(
        boot_id,
        runner=lambda args, **kwargs: (_ for _ in ()).throw(
            FileNotFoundError("journalctl")
        ),
    )
    assert "journalctl is not available" in result.error
    assert result.text == ""


def test_read_offline_boot_log_truncates_large_output() -> None:
    boot_id = "f" * 32
    noisy = "\n".join(f"line {i}" for i in range(100))

    result = read_offline_boot_log(
        boot_id,
        runner=lambda args, **kwargs: _completed(stdout=noisy),
        max_lines=10,
        max_bytes=1024,
    )

    assert result.truncated is True
    assert "line 99" in result.text
    assert "line 0" not in result.text


def test_format_and_hints() -> None:
    boot_id = "1" * 32
    assert boot_id in format_offline_boot_command(boot_id)
    assert format_offline_boot_command("bad") == "dnf5 offline log"
    assert "Flatpak" in offline_log_unavailable_hint(is_flatpak=True)
    assert "dnf5 offline log" in offline_log_unavailable_hint(is_flatpak=False)


def test_offline_status_worker_uses_probe_for_hidden_invalidated_state(
    monkeypatch,
) -> None:
    from dendro.core import backend
    from dendro.core.dnf_workers import OfflineStatusQueryWorker
    from dendro.core.host_environment import HostEnvironment
    from dendro.core.system_reboot import RebootCapability

    class _FakeOfflineClient:
        def get_offline_status(self):
            return OfflineTransactionStatus(
                pending=False, status="", phase=OfflineTransactionPhase.NONE
            )

        def close(self) -> None:
            pass

    invalidated = OfflineTransactionStatus(
        pending=False,
        status="ready",
        phase=OfflineTransactionPhase.INVALIDATED,
        cmd_line="dnf5 upgrade --offline",
    )
    probe_calls: list[OfflineTransactionStatus] = []

    def fake_probe(status: OfflineTransactionStatus) -> OfflineTransactionStatus:
        probe_calls.append(status)
        return invalidated

    monkeypatch.setattr(backend, "is_running_in_flatpak", lambda: False)
    monkeypatch.setattr(backend, "get_host_environment", HostEnvironment.traditional)

    loaded: list[tuple[OfflineTransactionStatus, RebootCapability]] = []
    worker = OfflineStatusQueryWorker(
        client_factory=_FakeOfflineClient,
        reboot_client_factory=lambda: (_ for _ in ()).throw(
            AssertionError("no reboot query")
        ),
        state_probe=fake_probe,
    )
    worker.signals.loaded.connect(lambda st, cap: loaded.append((st, cap)))
    worker.run()

    assert len(probe_calls) == 1
    assert loaded == [(invalidated, RebootCapability.UNAVAILABLE)]


def test_parse_offline_status_recognizes_invalidated_phase() -> None:
    from dendro.core.dnf5daemon_parsers import _parse_offline_status

    status = _parse_offline_status((False, {"status": "invalidated"}))
    assert status.phase is OfflineTransactionPhase.INVALIDATED
    assert status.is_invalidated is True
    assert status.has_state is True
