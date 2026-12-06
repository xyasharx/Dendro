"""Tests for Feature 7 Flatpak mask, history, and repair backends."""

from __future__ import annotations

import subprocess

import pytest

from dendro.core import flatpak_advanced as fa
from dendro.core.flatpak_cancel import CancellableRunner, FlatpakCancelled
from dendro.core.flatpak_common import FLATPAK_BINARY, FlatpakUninstallError
from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventoryError
from dendro.core.operation_gate import HostOperationGate


def _proc(rc: int = 0, stdout: bytes = b"", stderr: bytes = b""):
    return subprocess.CompletedProcess(
        args=[FLATPAK_BINARY], returncode=rc, stdout=stdout, stderr=stderr
    )


def _version_aware_runner(calls: list[list[str]], *, rc: int = 0, stderr: bytes = b""):
    def _runner(cmd, **_kwargs):
        calls.append(list(cmd))
        if cmd == [FLATPAK_BINARY, "--version"]:
            return _proc(0, stdout=b"Flatpak 1.16.6\n")
        return _proc(rc, stderr=stderr)

    return _runner


# ---------------------------------------------------------------------------
# flatpak mask
# ---------------------------------------------------------------------------


def test_validate_mask_pattern_accepts_refs_and_globs_and_rejects_unsafe() -> None:
    assert fa.validate_mask_pattern(" org.mozilla.firefox ") == "org.mozilla.firefox"
    assert (
        fa.validate_mask_pattern("org.gnome.Platform//47") == "org.gnome.Platform//47"
    )
    assert fa.validate_mask_pattern("org.freedesktop.*") == "org.freedesktop.*"

    for bad in ("", "   ", "-rf", "--remove", "foo bar", "a\nb", "foo..bar", "a\\b"):
        with pytest.raises(ValueError):
            fa.validate_mask_pattern(bad)


def test_build_mask_commands_respect_scope_and_remove_flag() -> None:
    assert fa.build_mask_list_command("user") == [FLATPAK_BINARY, "--user", "mask"]
    assert fa.build_mask_add_command("org.mozilla.firefox", "user") == [
        FLATPAK_BINARY,
        "--user",
        "mask",
        "--",
        "org.mozilla.firefox",
    ]
    assert fa.build_mask_remove_command("org.mozilla.firefox", "system") == [
        FLATPAK_BINARY,
        "--system",
        "mask",
        "--remove",
        "--",
        "org.mozilla.firefox",
    ]


def test_parse_flatpak_mask_output_ignores_blank_and_deduplicates() -> None:
    raw = "org.mozilla.firefox\n\norg.mozilla.firefox\norg.gnome.Platform//47\n"
    parsed = fa.parse_flatpak_mask_output(raw, "user")
    assert [e.pattern for e in parsed] == [
        "org.mozilla.firefox",
        "org.gnome.Platform//47",
    ]
    assert all(e.scope == "user" for e in parsed)


def test_flatpak_entry_is_masked_matches_exact_id_full_ref_and_globs() -> None:
    entry = FlatpakEntry(
        kind="app",
        name="Firefox",
        application_id="org.mozilla.firefox",
        version="135.0",
        branch="stable",
        arch="x86_64",
        origin="flathub",
        installation="user",
        ref="app/org.mozilla.firefox/x86_64/stable",
        installed_size_text="300.0 MB",
        installed_size_bytes=300_000_000,
        runtime="org.freedesktop.Platform/x86_64/24.08",
    )
    assert fa.flatpak_entry_is_masked(
        entry, [fa.FlatpakMaskEntry("org.mozilla.firefox", "user")]
    )
    assert fa.flatpak_entry_is_masked(
        entry, [fa.FlatpakMaskEntry("org.mozilla.*", "user")]
    )
    assert fa.flatpak_entry_is_masked(
        entry, [fa.FlatpakMaskEntry("app/org.mozilla.firefox/x86_64/stable", "user")]
    )
    assert not fa.flatpak_entry_is_masked(
        entry, [fa.FlatpakMaskEntry("org.mozilla.firefox", "system")]
    )


def test_load_flatpak_masks_collects_available_scopes_when_one_warns() -> None:
    def _runner(cmd, **_kwargs):
        if "--user" in cmd:
            return _proc(0, stdout=b"org.mozilla.firefox\n")
        return _proc(1, stderr=b"system repo unreadable")

    entries = fa.load_flatpak_masks(
        ["user", "system"],
        runner=_runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert len(entries) == 1
    assert entries[0].pattern == "org.mozilla.firefox"
    assert entries[0].scope == "user"


def test_load_flatpak_masks_raises_when_all_scopes_fail() -> None:
    with pytest.raises(FlatpakInventoryError):
        fa.load_flatpak_masks(
            ["user"],
            runner=lambda *_a, **_kw: _proc(1, stderr=b"boom"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )


def test_run_flatpak_mask_change_claims_gate_for_system_and_validates_version() -> None:
    gate = HostOperationGate()
    calls: list[list[str]] = []
    msg = fa.run_flatpak_mask_change(
        "org.mozilla.firefox",
        "system",
        remove=False,
        gate=gate,
        runner=_version_aware_runner(calls),
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "Pinned" in msg
    assert gate.active is None
    assert any("--system" in c and "mask" in c for c in calls)


def test_run_flatpak_mask_change_refuses_when_gate_busy() -> None:
    gate = HostOperationGate()
    assert gate.claim("dnf-tx", "DNF transaction") is None
    try:
        with pytest.raises(FlatpakUninstallError, match="DNF transaction"):
            fa.run_flatpak_mask_change(
                "org.mozilla.firefox",
                "system",
                remove=True,
                gate=gate,
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            )
    finally:
        gate.release("dnf-tx")


def test_run_flatpak_mask_change_refuses_sandbox_and_missing_binary() -> None:
    gate = HostOperationGate()
    with pytest.raises(FlatpakUninstallError, match="sandbox"):
        fa.run_flatpak_mask_change(
            "org.mozilla.firefox",
            "user",
            gate=gate,
            in_sandbox=lambda: True,
        )
    with pytest.raises(FlatpakUninstallError, match="not installed"):
        fa.run_flatpak_mask_change(
            "org.mozilla.firefox",
            "user",
            gate=gate,
            in_sandbox=lambda: False,
            binary_present=lambda: False,
        )


# ---------------------------------------------------------------------------
# flatpak history
# ---------------------------------------------------------------------------


def test_build_flatpak_history_command_and_parse_records() -> None:
    cmd = fa.build_flatpak_history_command("system", since="2026-01-01")
    assert cmd[:4] == [FLATPAK_BINARY, "--system", "history", "--reverse"]
    assert "--since=2026-01-01" in cmd

    row = "\t".join(
        [
            "2026-12-01 10:00:00 +0000",
            "update",
            "app/org.mozilla.firefox/x86_64/stable",
            "org.mozilla.firefox",
            "x86_64",
            "stable",
            "system",
            "flathub",
            "aaaa1111bbbb2222cccc",
            "dddd3333eeee4444ffff",
            "root",
            "flatpak",
        ]
    )
    parsed = fa.parse_flatpak_history_output(row + "\n")
    assert len(parsed) == 1
    entry = parsed[0]
    assert entry.time == "2026-12-01 10:00:00 +0000"
    assert entry.change == "update"
    assert entry.application == "org.mozilla.firefox"
    assert entry.old_commit == "aaaa1111bbbb2222cccc"
    assert entry.commit == "dddd3333eeee4444ffff"
    assert entry.commit_transition == "aaaa1111bbbb -> dddd3333eeee"


def test_load_flatpak_history_parses_multiple_rows_and_rejects_bad_since() -> None:
    rows = "\n".join(
        [
            "\t".join(
                [
                    "2026-12-02 09:00:00 +0000",
                    "install",
                    "app/org.gnome.Calculator/x86_64/stable",
                    "org.gnome.Calculator",
                    "x86_64",
                    "stable",
                    "user",
                    "flathub",
                    "",
                    "1111222233334444",
                    "alice",
                    "flatpak",
                ]
            ),
            "\t".join(
                [
                    "2026-12-01 08:00:00 +0000",
                    "update",
                    "runtime/org.gnome.Platform/x86_64/47",
                    "org.gnome.Platform",
                    "x86_64",
                    "47",
                    "system",
                    "fedora",
                    "0000111122223333",
                    "9999888877776666",
                    "root",
                    "dendro",
                ]
            ),
        ]
    )

    entries = fa.load_flatpak_history(
        None,
        runner=lambda *_a, **_kw: _proc(0, stdout=(rows + "\n").encode("utf-8")),
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert [e.application for e in entries] == [
        "org.gnome.Calculator",
        "org.gnome.Platform",
    ]

    with pytest.raises(FlatpakInventoryError, match="--since"):
        fa.load_flatpak_history(
            None,
            since="2026-01-01;rm -rf /",
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )


# ---------------------------------------------------------------------------
# flatpak repair
# ---------------------------------------------------------------------------


def test_build_flatpak_repair_command_enforces_dry_run_for_system() -> None:
    with pytest.raises(FlatpakUninstallError, match="root privileges"):
        fa.build_flatpak_repair_command("system", dry_run=False)

    assert fa.build_flatpak_repair_command(
        "system", dry_run=True, reinstall_all=True
    ) == [
        FLATPAK_BINARY,
        "repair",
        "--system",
        "--dry-run",
        "--reinstall-all",
    ]
    assert fa.build_flatpak_repair_command(
        "user", dry_run=False, reinstall_all=True
    ) == [
        FLATPAK_BINARY,
        "repair",
        "--user",
        "--reinstall-all",
    ]


def test_run_flatpak_repair_reports_issues_and_manual_system_command() -> None:
    streamed: list[str] = []
    report = fa.run_flatpak_repair(
        "system",
        dry_run=True,
        reinstall_all=True,
        on_line=streamed.append,
        runner=lambda *_a, **_kw: _proc(
            0,
            stdout=b"Working on the system installation at /var/lib/flatpak\nChecking remotes...\nPruning objects\n",
        ),
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert report.scope == "system"
    assert report.dry_run is True
    assert report.issues_found == 1
    assert report.manual_command == "sudo flatpak repair --system --reinstall-all"
    assert len(streamed) == 3


def test_run_flatpak_repair_uses_cancellable_runner_when_cancelled() -> None:
    cancellable = CancellableRunner()
    cancellable.cancel()

    with pytest.raises(FlatpakCancelled):
        fa.run_flatpak_repair(
            "user",
            dry_run=True,
            cancellable=cancellable,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
