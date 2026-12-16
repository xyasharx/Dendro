# tests/test_flatpak_management_hardening.py
"""Protocol-level, headless hardening tests for Component 15 Flatpak modules.

Covers ``flatpak_maintenance``, ``flatpak_remotes``, ``flatpak_permissions``,
and ``flatpak_advanced`` using only ``PyQt6.QtCore`` (never ``QtGui``/``QtWidgets``).
"""

from __future__ import annotations

import ast
import math
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from PyQt6.QtCore import Qt

from dendro.core import flatpak_advanced as fa
from dendro.core import flatpak_maintenance as fm
from dendro.core import flatpak_permissions as fp
from dendro.core import flatpak_remotes as fr
from dendro.core.flatpak_cancel import (
    CANCELLED_DETAIL,
    CancellableRunner,
    FlatpakCancelled,
)
from dendro.core.flatpak_common import FLATPAK_BINARY, FlatpakUninstallError
from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventoryError
from dendro.core.flatpak_progress import FlatpakProgress
from dendro.core.operation_gate import HostOperationGate

REPO_ROOT = Path(__file__).resolve().parent.parent

_INVALID_TIMEOUTS: tuple[Any, ...] = (
    0,
    -1,
    -0.01,
    float("nan"),
    float("inf"),
    float("-inf"),
    True,
    False,
    "10",
)


def _ok_proc(
    stdout: Any = b"", stderr: Any = b"", returncode: int = 0
) -> subprocess.CompletedProcess[Any]:
    return subprocess.CompletedProcess([FLATPAK_BINARY], returncode, stdout, stderr)


def _make_entry(
    *,
    kind: str = "app",
    app_id: str = "org.mozilla.firefox",
    arch: str = "x86_64",
    branch: str = "stable",
    installation: str = "system",
) -> FlatpakEntry:
    return FlatpakEntry(
        kind=kind,
        name=app_id,
        application_id=app_id,
        version="1.0",
        branch=branch,
        arch=arch,
        origin="flathub",
        installation=installation,
        ref=f"{kind}/{app_id}/{arch}/{branch}",
        runtime="org.freedesktop.Platform/x86_64/24.08" if kind == "app" else "",
        installed_size_text="10 MB",
        installed_size_bytes=10_000_000,
    )


def _version_runner(version: str = "1.18.6", calls: list[list[str]] | None = None):
    def _run(cmd, **_kwargs):
        if calls is not None:
            calls.append(list(cmd))
        if cmd == [FLATPAK_BINARY, "--version"]:
            return _ok_proc(f"Flatpak {version}\n".encode())
        return _ok_proc()

    return _run


# ---------------------------------------------------------------------------
# 1. Headless QtGui-free import & UI label-key parity
# ---------------------------------------------------------------------------


def test_c15_modules_import_without_qtgui() -> None:
    """All four C15 modules must import cleanly without pulling in QtGui/QtWidgets."""
    script = (
        "import sys; "
        f"sys.path.insert(0, {str(REPO_ROOT)!r}); "
        "import dendro.core.flatpak_maintenance, "
        "dendro.core.flatpak_remotes, "
        "dendro.core.flatpak_permissions, "
        "dendro.core.flatpak_advanced; "
        "loaded = [m for m in ('PyQt6.QtGui', 'PyQt6.QtWidgets') if m in sys.modules]; "
        "assert not loaded, f'Unexpected GUI imports: {loaded}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


def test_permissions_widget_labels_match_static_permission_tokens() -> None:
    """Every static token in C15 must match a key in _translated_permission_labels."""
    widget_path = REPO_ROOT / "dendro" / "ui" / "flatpak_permissions_widget.py"
    tree = ast.parse(widget_path.read_text(encoding="utf-8"), filename=str(widget_path))
    label_keys: set[str] | None = None
    for node in tree.body:
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "_translated_permission_labels"
        ):
            for stmt in node.body:
                if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Dict):
                    label_keys = {
                        k.value
                        for k in stmt.value.keys
                        if isinstance(k, ast.Constant) and isinstance(k.value, str)
                    }
    assert label_keys is not None
    expected_tokens = (
        fp.VALID_SHARES | fp.VALID_SOCKETS | fp.VALID_DEVICES | fp.VALID_FEATURES
    )
    assert expected_tokens <= label_keys
    assert "session-dbus" not in label_keys
    assert "system-dbus" not in label_keys


# ---------------------------------------------------------------------------
# 2. Upstream Flatpak permissions parity & validation
# ---------------------------------------------------------------------------


def test_socket_permissions_match_flatpak_context_c() -> None:
    """Upstream flatpak_context_sockets uses session-bus/system-bus, not -dbus."""
    assert "session-bus" in fp.VALID_SOCKETS
    assert "system-bus" in fp.VALID_SOCKETS
    assert "session-dbus" not in fp.VALID_SOCKETS
    assert "system-dbus" not in fp.VALID_SOCKETS

    assert fp.build_override_toggle_command(
        "org.example.App", "sockets", "session-bus", enabled=True
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--socket=session-bus",
        "org.example.App",
    ]
    assert fp.build_override_toggle_command(
        "org.example.App", "sockets", "system-bus", enabled=False
    ) == [
        FLATPAK_BINARY,
        "--user",
        "override",
        "--nosocket=system-bus",
        "org.example.App",
    ]
    for bad in ("session-dbus", "system-dbus"):
        with pytest.raises(ValueError, match="Unsupported socket"):
            fp.build_override_toggle_command(
                "org.example.App", "sockets", bad, enabled=True
            )


@pytest.mark.parametrize(
    "valid",
    [
        "all",
        "vnd:0000",
        "vnd:1234",
        "vnd:1234+dev:5678",
        "dev:5678+vnd:1234",
        "cls:03:*",
        "cls:06:01+vnd:0fd9+dev:0060",
    ],
)
def test_validate_usb_query_accepts_upstream_valid(valid: str) -> None:
    assert fp.validate_usb_query(valid) == valid


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        None,
        123,
        "all+vnd:1234",
        "all+all",
        "dev:5678",
        "cls:03:*+dev:5678",
        "vnd:1234+vnd:5678",
        "cls:03:*+cls:06:*",
        "vnd:123",
        "vnd:123g",
        "cls:03:1",
        "all+" * 20 + "all",
    ],
)
def test_validate_usb_query_rejects_upstream_invalid(invalid: Any) -> None:
    with pytest.raises(ValueError):
        fp.validate_usb_query(invalid)


def test_parse_flatpak_permissions_ini_handles_gkeyfile_and_errors() -> None:
    ini = "# comment line\n[Environment]\nKEEP_CASE=100%value;with;semicolons\nEMPTY=\n"
    parsed = fp.parse_flatpak_permissions_ini(ini)
    assert parsed["Environment"]["KEEP_CASE"] == "100%value;with;semicolons"
    assert parsed["Environment"]["EMPTY"] == ""
    assert fp.parse_flatpak_permissions_ini("") == {}

    with pytest.raises(FlatpakInventoryError, match="could not be parsed"):
        fp.parse_flatpak_permissions_ini("orphan line without section header")
    with pytest.raises(FlatpakInventoryError, match="could not be parsed"):
        fp.parse_flatpak_permissions_ini("[Context]\nbad_line_no_equals\n")
    with pytest.raises(FlatpakInventoryError, match="must be text"):
        fp.parse_flatpak_permissions_ini(b"[Context]\n")  # type: ignore[arg-type]


def test_parse_flatpak_permission_show_sanitizes_and_preserves_rows() -> None:
    raw = (
        "Table\tObject\tApp\tPermissions\tData\n"
        "\tskip_empty_table\torg.example.App\tread\t\n"
        "documents\ta1b2\torg.example.App\t\t\x1b[31m(b'/tmp/a\u2028b.txt',)\x1b[0m\n"
        "notifications\tnotifications\torg.example.App\tyes,no\t-\n"
    )
    rows = fp.parse_flatpak_permission_show(raw)
    assert len(rows) == 2
    assert rows[0].table == "documents"
    assert rows[0].permissions == ()
    assert "\x1b" not in rows[0].data
    assert "/tmp/a" in rows[0].data and "b.txt" in rows[0].data
    assert rows[1].permissions == ("yes", "no")
    assert rows[1].data == ""

    with pytest.raises(FlatpakInventoryError, match="must be text"):
        fp.parse_flatpak_permission_show(None)  # type: ignore[arg-type]


def test_combine_permissions_merges_unset_env_usb_and_a11y() -> None:
    eff = (
        "[Context]\n"
        "sockets=wayland;session-bus;\n"
        "unset-environment=A;B;\n"
        "[USB Devices]\n"
        "enumerable-devices=vnd:1111;\n"
        "hidden-devices=cls:03:*;\n"
    )
    ovr = (
        "[Context]\n"
        "unset-environment=B;C;\n"
        "[USB Devices]\n"
        "enumerable-devices=vnd:1111;vnd:2222;\n"
        "hidden-devices=vnd:3333;\n"
        "[Accessibility Bus Policy]\n"
        "org.example.App.Sandboxed.*=own\n"
    )
    combined = fp.combine_permissions("org.example.App", eff, ovr)
    assert "session-bus" in combined.sockets
    assert combined.unset_environment == ("A", "B", "C")
    assert combined.usb_enumerable == ("vnd:1111", "vnd:2222")
    assert combined.usb_hidden == ("cls:03:*", "vnd:3333")
    assert len(combined.a11y_bus) == 1
    assert combined.a11y_bus[0].name == "org.example.App.Sandboxed.*"
    assert combined.a11y_bus[0].overridden is True


def test_permission_validators_reject_control_chars_and_non_strings() -> None:
    for fn in (
        fp.validate_app_id,
        fp.validate_env_key,
        fp.validate_env_value,
        fp.validate_dbus_name,
        fp.validate_filesystem_token,
        fp.validate_persist_token,
    ):
        with pytest.raises(ValueError):
            fn(None)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            fn(42)  # type: ignore[arg-type]

    for bad_val in ("a\x7fb", "a\x9bb", "x" * 4097):
        with pytest.raises(ValueError):
            fp.validate_env_value(bad_val)
    for bad_bus in ("single", "org..Foo", "org.foo.", "org.foo.\x7f"):
        with pytest.raises(ValueError):
            fp.validate_dbus_name(bad_bus)
    for bad_persist in (".", "a\\b", "a/\x7fb", "a" * 513):
        with pytest.raises(ValueError):
            fp.validate_persist_token(bad_persist)
    with pytest.raises(ValueError):
        fp.validate_app_id("a.b." + "c" * 260)


def test_run_flatpak_permission_command_validates_argv_and_timeout() -> None:
    for bad_cmd in (
        [],
        "/usr/bin/flatpak --user override --reset org.example.App",
        b"cmd",
        ["/bin/true"],
    ):
        with pytest.raises(ValueError):
            fp.run_flatpak_permission_command(
                bad_cmd,  # type: ignore[arg-type]
                action_noun="resetting",
                target_name="App",
                success_message="done",
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            )
    for bad_timeout in _INVALID_TIMEOUTS:
        with pytest.raises(ValueError):
            fp.run_flatpak_permission_command(
                [FLATPAK_BINARY, "--user", "override", "--reset", "org.example.App"],
                action_noun="resetting",
                target_name="App",
                success_message="done",
                timeout=bad_timeout,
            )


def test_load_flatpak_app_permissions_shared_deadline_and_error_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [100.0]
    monkeypatch.setattr(fm.time, "monotonic", lambda: clock[0])
    calls: list[tuple[list[str], float]] = []

    def _runner(cmd, **kwargs):
        calls.append((list(cmd), kwargs["timeout"]))
        clock[0] += 0.6  # exhaust 0.5s total budget on first query
        return _ok_proc(b"[Context]\nshared=network;\n")

    with pytest.raises(FlatpakInventoryError, match="within 1 seconds"):
        fp.load_flatpak_app_permissions(
            "org.example.App",
            runner=_runner,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
            timeout=0.5,
        )
    assert len(calls) == 1

    # Non-zero exit with invalid UTF-8 on stdout still surfaces stderr cleanly.
    with pytest.raises(FlatpakInventoryError, match="not installed"):
        fp.load_flatpak_app_permissions(
            "org.example.App",
            runner=lambda *_a, **_k: _ok_proc(b"\xff\xfe", b"error: not installed", 1),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )

    # Non-bytes stdout is rejected with FlatpakInventoryError.
    with pytest.raises(FlatpakInventoryError, match="unexpected stdout"):
        fp.load_flatpak_app_permissions(
            "org.example.App",
            runner=lambda *_a, **_k: _ok_proc("not-bytes"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )

    # Corrupt INI from override --show fails as FlatpakInventoryError, not ParsingError.
    seq = iter(
        [
            _ok_proc(b"[Context]\nshared=network;\n"),
            _ok_proc(b"corrupt ini without section"),
            _ok_proc(b""),
        ]
    )
    with pytest.raises(FlatpakInventoryError, match="could not be parsed"):
        fp.load_flatpak_app_permissions(
            "org.example.App",
            runner=lambda *_a, **_k: next(seq),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )


# ---------------------------------------------------------------------------
# 3. Shared gate uniqueness, < 1.19 Polkit hint, cancellation, partial failure
# ---------------------------------------------------------------------------


def test_overlapping_system_operations_use_distinct_gate_owners() -> None:
    gate = HostOperationGate()
    entered = threading.Event()
    release = threading.Event()
    first_owner: list[str] = []

    def _blocking_runner(cmd, **_kwargs):
        if cmd == [FLATPAK_BINARY, "--version"]:
            return _ok_proc(b"Flatpak 1.19.0\n")
        assert gate.active is not None
        first_owner.append(gate.active.owner)
        entered.set()
        assert release.wait(timeout=5)
        return _ok_proc()

    t = threading.Thread(
        target=lambda: fm.run_flatpak_update_all(
            ("system",),
            gate=gate,
            runner=_blocking_runner,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    )
    t.start()
    try:
        assert entered.wait(timeout=5)
        contenders = [
            lambda: fm.run_flatpak_unused_cleanup(
                ("system",),
                gate=gate,
                runner=_version_runner("1.19.0"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            ),
            lambda: fr.run_flatpak_add_remote(
                "flathub",
                "https://dl.flathub.org/repo/flathub.flatpakrepo",
                scope="system",
                gate=gate,
                runner=_version_runner("1.19.0"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            ),
            lambda: fr.run_flatpak_toggle_remote(
                "flathub",
                enabled=False,
                scope="system",
                gate=gate,
                runner=_version_runner("1.19.0"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            ),
            lambda: fr.run_flatpak_delete_remote(
                "flathub",
                scope="system",
                gate=gate,
                runner=_version_runner("1.19.0"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            ),
            lambda: fr.run_flatpak_install_app(
                "flathub",
                "org.example.App",
                scope="system",
                gate=gate,
                runner=_version_runner("1.19.0"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            ),
            lambda: fa.run_flatpak_mask_change(
                "org.example.App",
                "system",
                gate=gate,
                runner=_version_runner("1.19.0"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            ),
        ]
        for call in contenders:
            with pytest.raises(FlatpakUninstallError, match="Another system operation"):
                call()
            assert gate.active is not None
            assert gate.active.owner == first_owner[0]
    finally:
        release.set()
        t.join(timeout=5)
    assert gate.active is None


def test_precancelled_cancellable_aborts_before_version_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(*_a, **_k):
        raise AssertionError("subprocess.Popen should not have been called")

    monkeypatch.setattr(subprocess, "Popen", _boom)
    monkeypatch.setattr(subprocess, "run", _boom)

    gate = HostOperationGate()
    cancelled = CancellableRunner()
    cancelled.cancel()

    for call in (
        lambda: fm.run_flatpak_unused_cleanup(
            ("system",),
            gate=gate,
            cancellable=cancelled,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda: fm.run_flatpak_update_all(
            ("system",),
            gate=gate,
            cancellable=cancelled,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda: fr.run_flatpak_install_app(
            "flathub",
            "org.example.App",
            scope="system",
            gate=gate,
            cancellable=cancelled,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda: fr.run_flatpak_add_remote(
            "flathub",
            "https://dl.flathub.org/repo/flathub.flatpakrepo",
            scope="system",
            gate=gate,
            cancellable=cancelled,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda: fa.run_flatpak_mask_change(
            "org.example.App",
            "system",
            gate=gate,
            cancellable=cancelled,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
    ):
        with pytest.raises(FlatpakCancelled):
            call()
        assert gate.active is None


def test_polkit_hint_applies_only_to_yes_commands_before_1_19() -> None:
    def _denied_runner(version: str):
        def _run(cmd, **_kwargs):
            if cmd == [FLATPAK_BINARY, "--version"]:
                return _ok_proc(f"Flatpak {version}\n".encode())
            return _ok_proc(
                b"",
                b"error: Flatpak system operation Deploy not allowed for user\n",
                1,
            )

        return _run

    gate = HostOperationGate()
    for call in (
        lambda r: fm.run_flatpak_update_all(
            ("system",),
            gate=gate,
            runner=r,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda r: fm.run_flatpak_unused_cleanup(
            ("system",),
            gate=gate,
            runner=r,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda r: fr.run_flatpak_install_app(
            "flathub",
            "org.example.App",
            scope="system",
            gate=gate,
            runner=r,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
    ):
        with pytest.raises(FlatpakUninstallError) as old_err:
            call(_denied_runner("1.18.6"))
        assert "before 1.19" in old_err.value.detail

        with pytest.raises(FlatpakUninstallError) as new_err:
            call(_denied_runner("1.19.0"))
        assert "before 1.19" not in new_err.value.detail

    # Commands without -y must never emit the misleading -y hint even on 1.18.6.
    for non_yes_call in (
        lambda: fr.run_flatpak_add_remote(
            "flathub",
            "https://dl.flathub.org/repo/flathub.flatpakrepo",
            scope="system",
            gate=gate,
            runner=_denied_runner("1.18.6"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        lambda: fa.run_flatpak_mask_change(
            "org.example.App",
            "system",
            gate=gate,
            runner=_denied_runner("1.18.6"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
    ):
        with pytest.raises(FlatpakUninstallError) as err:
            non_yes_call()
        assert "before 1.19" not in err.value.detail


def test_maintenance_partial_failure_and_cancellation() -> None:
    gate = HostOperationGate()

    def _fail_system(cmd, **_kwargs):
        if cmd == [FLATPAK_BINARY, "--version"]:
            return _ok_proc(b"Flatpak 1.19.0\n")
        if "--user" in cmd:
            return _ok_proc()
        return _ok_proc(b"", b"error: network down", 1)

    with pytest.raises(FlatpakUninstallError) as caught:
        fm.run_flatpak_update_all(
            ("user", "system"),
            gate=gate,
            runner=_fail_system,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    assert "Already completed: user." in caught.value.detail
    assert "Nothing was changed." not in caught.value.detail
    assert gate.active is None

    def _cancel_system(cmd, **_kwargs):
        if cmd == [FLATPAK_BINARY, "--version"]:
            return _ok_proc(b"Flatpak 1.19.0\n")
        if "--user" in cmd:
            return _ok_proc()
        raise FlatpakCancelled()

    with pytest.raises(FlatpakCancelled) as cancelled:
        fm.run_flatpak_unused_cleanup(
            ("user", "system"),
            gate=gate,
            runner=_cancel_system,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    assert cancelled.value.detail == CANCELLED_DETAIL
    assert gate.active is None


def test_bare_string_scopes_and_empty_scopes_rejected_cleanly() -> None:
    with pytest.raises(ValueError, match="not a string"):
        fm.normalize_scopes("user")
    with pytest.raises(ValueError, match="not a string"):
        fm.load_unused_flatpak_runtimes(
            "user", in_sandbox=lambda: False, binary_present=lambda: True
        )
    with pytest.raises(ValueError, match="not a string"):
        fr.load_flatpak_remotes(
            "user", in_sandbox=lambda: False, binary_present=lambda: True
        )
    with pytest.raises(ValueError, match="not a string"):
        fa.load_flatpak_masks(
            "user", in_sandbox=lambda: False, binary_present=lambda: True
        )
    with pytest.raises(ValueError, match="not a string"):
        fm.FlatpakUnusedPreviewWorker(1, "user")
    with pytest.raises(ValueError, match="not a string"):
        fa.FlatpakMasksWorker(1, scopes="user")
    with pytest.raises(FlatpakUninstallError, match="not a string"):
        fm.run_flatpak_update_all(
            "user", gate=None, in_sandbox=lambda: False, binary_present=lambda: True
        )
    assert (
        fm.run_flatpak_unused_cleanup(
            (), gate=None, in_sandbox=lambda: False, binary_present=lambda: True
        )
        == "No unused runtimes to remove."
    )
    calls: list[list[str]] = []
    msg = fm.run_flatpak_update_all(
        (),
        gate=None,
        runner=_version_runner("1.19.0", calls),
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "user" in msg
    assert calls == [[FLATPAK_BINARY, "--user", "update", "-y"]]


def test_cancellable_passed_as_runner_streams_progress_and_clears_on_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_popen = subprocess.Popen

    def _fake_popen(cmd, **kwargs):
        if "--version" in cmd:
            script = "print('Flatpak 1.19.0')"
        else:
            script = "print('Updating... 50% 1.0 MB/s')\nprint('Updates complete.')\n"
        return real_popen([sys.executable, "-c", script], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    runner = CancellableRunner()
    snaps: list[FlatpakProgress] = []
    fm.run_flatpak_update_all(
        ("system",),
        gate=HostOperationGate(),
        runner=runner,
        on_progress=snaps.append,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert snaps and snaps[-1].finished_ok is True
    assert runner._on_line is None


# ---------------------------------------------------------------------------
# 4. Remotes validation, parsing, deduplication, and deadline
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        None,
        123,
        "",
        "https://@example.com/repo.flatpakrepo",
        "https://:@example.com/repo.flatpakrepo",
        "https://user:pass@example.com/repo.flatpakrepo",
        "https://example.com:99999/repo.flatpakrepo",
        "https://example.com:abc/repo.flatpakrepo",
        "https://example.com\\repo.flatpakrepo",
        "https://example.com/\x7f",
        "https://example.com/\x9b",
        "https://example.com/\u202e",
        "https://example.com/" + "a" * 2040,
    ],
)
def test_validate_remote_url_strict(bad_url: Any) -> None:
    with pytest.raises(ValueError) as caught:
        fr.validate_remote_url(bad_url)
    if isinstance(bad_url, str) and len(bad_url) > 2048:
        assert "too long" in str(caught.value)


def test_remotes_parse_sanitizes_and_preserves_nbsp() -> None:
    raw_remotes = (
        "flathub\t\x1b]9;4;1;50\x07Flathub\thttps://dl.flathub.org\t-\t-\toci\t-\n"
    )
    remotes = fr.parse_flatpak_remotes_output(raw_remotes, "system")
    assert remotes[0].title == "Flathub"
    assert "\x1b" not in remotes[0].title

    overlong_id = "org.example." + "a" * 250
    raw_apps = (
        "App\tLine1\u2028Line2\x1b[31m!\x1b[0m\torg.example.App\t1.0\tstable\tx86_64\t"
        "flathub\tapp/org.example.App/x86_64/stable\t10\u00a0MB\t2\u00a0MB\n"
        f"Huge\tdesc\t{overlong_id}\t1.0\tstable\tx86_64\t"
        f"flathub\tapp/{overlong_id}/x86_64/stable\t1\u00a0MB\t1\u00a0MB\n"
    )
    apps = fr.parse_flatpak_remote_ls_output(raw_apps)
    assert len(apps) == 1
    assert apps[0].installed_size_bytes == 10_000_000
    assert "\x1b" not in apps[0].description

    with pytest.raises(FlatpakInventoryError, match="must be text"):
        fr.parse_flatpak_remotes_output(b"")  # type: ignore[arg-type]
    with pytest.raises(FlatpakInventoryError, match="must be text"):
        fr.parse_flatpak_remote_ls_output(b"")  # type: ignore[arg-type]


def test_load_flatpak_remotes_dedupes_scopes_and_install_sanitizes_label() -> None:
    calls: list[list[str]] = []

    def _run(cmd, **_kwargs):
        calls.append(list(cmd))
        return _ok_proc(b"flathub\tFlathub\thttps://dl.flathub.org\t-\t-\tsystem\t-\n")

    remotes = fr.load_flatpak_remotes(
        ("system", "default", "SYSTEM"),
        runner=_run,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert len(calls) == 1
    assert len(remotes) == 1

    msg = fr.run_flatpak_install_app(
        "flathub",
        "org.example.App",
        app_display_name="\x1b[31mEvil\nName\x1b[0m",
        scope="user",
        gate=None,
        runner=lambda *_a, **_k: _ok_proc(),
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert "\x1b" not in msg and "\n" not in msg
    assert "Evil Name" in msg

    with pytest.raises(FlatpakInventoryError, match="Invalid Flatpak remote"):
        fr.load_flatpak_remote_apps(
            None,  # type: ignore[arg-type]
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )


def test_load_flatpak_remote_apps_enforces_size_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fr, "_MAX_REMOTE_LS_OUTPUT_BYTES", 32)
    with pytest.raises(FlatpakInventoryError, match="exceeded safe size limit"):
        fr.load_flatpak_remote_apps(
            "flathub",
            runner=lambda *_a, **_k: _ok_proc(b"x" * 64),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )


# ---------------------------------------------------------------------------
# 5. Advanced: mask matching, history, and repair
# ---------------------------------------------------------------------------


def test_mask_matching_semantics_and_custom_installation() -> None:
    app = _make_entry(kind="app", app_id="org.mozilla.firefox", installation="system")
    runtime = _make_entry(
        kind="runtime",
        app_id="org.gnome.Platform",
        branch="47",
        installation="default",
    )
    extra = _make_entry(kind="app", app_id="org.mozilla.firefox", installation="extra")

    assert fa.flatpak_entry_is_masked(
        app, [fa.FlatpakMaskEntry("app/org.mozilla.firefox", "system")]
    )
    assert fa.flatpak_entry_is_masked(app, [fa.FlatpakMaskEntry("app/*", "default")])
    assert not fa.flatpak_entry_is_masked(
        runtime, [fa.FlatpakMaskEntry("app/*", "system")]
    )
    assert fa.flatpak_entry_is_masked(
        runtime, [fa.FlatpakMaskEntry("org.gnome.Platform//47", "system")]
    )
    assert not fa.flatpak_entry_is_masked(app, [fa.FlatpakMaskEntry("app/", "system")])
    # Custom named installation must NOT match a system-wide mask.
    assert not fa.flatpak_entry_is_masked(extra, [fa.FlatpakMaskEntry("*", "system")])
    # ? and [...] are literals, not fnmatch wildcards.
    assert not fa.flatpak_entry_is_masked(
        app, [fa.FlatpakMaskEntry("org.mozilla.firefo?", "system")]
    )
    assert not fa.flatpak_entry_is_masked(
        app, [fa.FlatpakMaskEntry("org.mozilla.firefo[x]", "system")]
    )
    # Adversarial repeated stars finish immediately (no exponential backtracking).
    assert not fa.flatpak_entry_is_masked(
        _make_entry(app_id="org.a." + "a" * 80 + "b"),
        [fa.FlatpakMaskEntry("org.a." + "*a" * 30 + "c", "system")],
    )

    with pytest.raises(ValueError):
        fa.validate_mask_pattern("app/org.foo.Bar/x86_64/stable/extra")
    with pytest.raises(ValueError):
        fa.validate_mask_pattern(None)  # type: ignore[arg-type]


def test_mask_and_history_parsers_strip_ansi_and_preserve_u2028() -> None:
    masks = fa.parse_flatpak_mask_output("  \x1b[32morg.example.App\x1b[0m\n", "user")
    assert masks == (fa.FlatpakMaskEntry("org.example.App", "user"),)

    row = "\t".join(
        [
            "Dec  1 10:00:00",
            "install",
            "app/org.example.App/x86_64/stable",
            "org.example.App",
            "x86_64",
            "stable",
            "user",
            "flathub",
            "",
            "abc123",
            "alice",
            "flatpak\u2028tool",
        ]
    )
    entries = fa.parse_flatpak_history_output(row)
    assert len(entries) == 1
    assert "flatpak" in entries[0].tool and "tool" in entries[0].tool

    with pytest.raises(FlatpakInventoryError):
        fa.parse_flatpak_mask_output(b"", "user")  # type: ignore[arg-type]
    with pytest.raises(FlatpakInventoryError):
        fa.parse_flatpak_history_output(b"")  # type: ignore[arg-type]


def test_run_flatpak_repair_streams_stderr_and_bounds_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_popen = subprocess.Popen

    def _fake_popen(_cmd, **kwargs):
        script = (
            "import sys\n"
            "print('\\x1b[32mChecking remotes...\\x1b[0m', flush=True)\n"
            'print("Can\'t load object deadbeef: missing", file=sys.stderr)\n'
        )
        return real_popen([sys.executable, "-c", script], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    runner = CancellableRunner()
    seen: list[str] = []
    report = fa.run_flatpak_repair(
        "system",
        dry_run=True,
        on_line=seen.append,
        cancellable=runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert runner._on_line is None
    assert report.issues_found == 1
    assert report.manual_command == "sudo flatpak repair --system"
    assert any(line == "Checking remotes..." for line in seen)
    assert all("\x1b" not in line for line in seen)

    # Sub-second timeout formats as "1 seconds", never "0 seconds".
    def _timeout_runner(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    with pytest.raises(FlatpakUninstallError, match="within 1 seconds"):
        fa.run_flatpak_repair(
            "user",
            runner=_timeout_runner,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
            timeout=0.2,
        )

    # Non-CancellableRunner giant output is bounded without raising or OOMing.
    monkeypatch.setattr(fa, "MAX_CAPTURE_BYTES", 32)
    bounded = fa.run_flatpak_repair(
        "user",
        runner=lambda *_a, **_k: _ok_proc(b"a" * 1000, None, 0),
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert len(bounded.lines[0]) == 32


# ---------------------------------------------------------------------------
# 6. All 11 Qt workers: autoDelete, default cancellation, deleted-QObject guard
# ---------------------------------------------------------------------------


def test_all_c15_workers_set_auto_delete_and_default_cancellable() -> None:
    read_workers = [
        fm.FlatpakUnusedPreviewWorker(1),
        fr.FlatpakRemotesWorker(2),
        fr.FlatpakRemoteAppsWorker(3, "flathub"),
        fp.FlatpakPermissionsWorker(4, "org.example.App"),
        fa.FlatpakMasksWorker(5),
        fa.FlatpakHistoryWorker(6),
    ]
    action_workers = [
        fm.FlatpakMaintenanceWorker(7, "update", action=lambda: "ok"),
        fr.FlatpakRemoteActionWorker(8, "install", action=lambda: "ok"),
        fp.FlatpakPermissionActionWorker(9, action=lambda: "ok"),
        fa.FlatpakMaskActionWorker(10, "org.example.App", "user"),
        fa.FlatpakRepairWorker(11, "user"),
    ]
    for worker in (*read_workers, *action_workers):
        assert worker.autoDelete() is True
    for worker in read_workers:
        assert isinstance(worker._cancellable, CancellableRunner)
    assert (
        read_workers[2]._cancellable._max_capture_bytes
        == fr._MAX_REMOTE_LS_OUTPUT_BYTES + 1
    )
    assert isinstance(action_workers[3]._cancellable, CancellableRunner)
    assert isinstance(action_workers[4].cancellable, CancellableRunner)


def test_repair_worker_midflight_cancel_terminates_real_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_popen = subprocess.Popen

    def _slow_popen(_cmd, **kwargs):
        return real_popen(
            [
                sys.executable,
                "-c",
                "import time; print('Checking...', flush=True); time.sleep(30)",
            ],
            **kwargs,
        )

    monkeypatch.setattr(subprocess, "Popen", _slow_popen)

    runner = CancellableRunner(kill_after=0.5)
    worker = fa.FlatpakRepairWorker(
        1,
        "user",
        dry_run=True,
        cancellable=runner,
        action=lambda emit: fa.run_flatpak_repair(
            "user",
            dry_run=True,
            on_line=emit,
            cancellable=runner,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
    )
    got_line = threading.Event()
    finished: list[Any] = []
    failed: list[str] = []
    worker.signals.line_received.connect(
        lambda _s, _l: got_line.set(), Qt.ConnectionType.DirectConnection
    )
    worker.signals.finished.connect(
        lambda _s, r: finished.append(r), Qt.ConnectionType.DirectConnection
    )
    worker.signals.failed.connect(
        lambda _s, d: failed.append(d), Qt.ConnectionType.DirectConnection
    )

    start = time.monotonic()
    t = threading.Thread(target=worker.run)
    t.start()
    try:
        assert got_line.wait(timeout=5)
        worker.cancel()
        t.join(timeout=5)
    finally:
        if t.is_alive():
            worker.cancel()
            t.join(timeout=5)
    assert not t.is_alive()
    assert time.monotonic() - start < 5
    assert finished == []
    assert failed == []


def test_readonly_worker_handles_external_vs_worker_cancel() -> None:
    ext = CancellableRunner()
    ext.cancel()
    failed: list[tuple[int, str]] = []
    loaded: list[Any] = []
    w1 = fm.FlatpakUnusedPreviewWorker(
        7,
        loader=lambda: fm.load_unused_flatpak_runtimes(
            ("user",),
            runner=ext,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        ),
        cancellable=ext,
    )
    w1.signals.loaded.connect(lambda s, p: loaded.append((s, p)))
    w1.signals.failed.connect(lambda s, d: failed.append((s, d)))
    w1.run()
    assert loaded == []
    assert failed == [(7, CANCELLED_DETAIL)]

    failed.clear()
    ext2 = CancellableRunner()
    w2 = fm.FlatpakUnusedPreviewWorker(
        8,
        loader=lambda: (_ for _ in ()).throw(FlatpakCancelled()),
        cancellable=ext2,
    )
    w2.signals.failed.connect(lambda s, d: failed.append((s, d)))
    w2.cancel()
    assert ext2.cancel_requested is True
    w2.run()
    assert failed == []


def test_streaming_workers_ignore_deleted_qobject_and_reraise_other_errors() -> None:
    class _FailingEmitter:
        def __init__(self, exc: RuntimeError) -> None:
            self._exc = exc

        def emit(self, *_args: Any) -> None:
            raise self._exc

    class _FakeSignals:
        def __init__(self, exc: RuntimeError) -> None:
            self.progress = _FailingEmitter(exc)
            self.line_received = _FailingEmitter(exc)

    deleted_exc = RuntimeError("wrapped C/C++ object of type QObject has been deleted")
    other_exc = RuntimeError("unexpected slot failure")
    snap = FlatpakProgress()

    mw = fm.FlatpakMaintenanceWorker(1, "update", action=lambda: "ok")
    mw.signals = _FakeSignals(deleted_exc)  # type: ignore[assignment]
    mw.report_progress(snap)
    mw.signals = _FakeSignals(other_exc)  # type: ignore[assignment]
    with pytest.raises(RuntimeError, match="unexpected slot failure"):
        mw.report_progress(snap)

    rw = fr.FlatpakRemoteActionWorker(2, "install", action=lambda: "ok")
    rw.signals = _FakeSignals(deleted_exc)  # type: ignore[assignment]
    rw.report_progress(snap)
    rw.signals = _FakeSignals(other_exc)  # type: ignore[assignment]
    with pytest.raises(RuntimeError, match="unexpected slot failure"):
        rw.report_progress(snap)

    rep_report = fa.FlatpakRepairReport("user", True, False, (), 0, (), 0)
    rep_w = fa.FlatpakRepairWorker(
        3,
        "user",
        action=lambda emit: (emit("hello"), rep_report)[1],
    )

    # Replace line_received on a subclass container without patching Qt's C++ slot.
    class _DeletedLineSignals:
        def __init__(self) -> None:
            self.line_received = _FailingEmitter(deleted_exc)
            self.finished_calls: list[Any] = []
            self.failed_calls: list[Any] = []

        @property
        def finished(self):
            class _Ok:
                def emit(_self, *args: Any) -> None:
                    self.finished_calls.append(args)

            return _Ok()

        @property
        def failed(self):
            class _Ok:
                def emit(_self, *args: Any) -> None:
                    self.failed_calls.append(args)

            return _Ok()

    ds = _DeletedLineSignals()
    rep_w.signals = ds  # type: ignore[assignment]
    rep_w.run()
    assert len(ds.finished_calls) == 1
    assert ds.failed_calls == []

    # Non-deleted RuntimeError from line_received is NOT swallowed silently.
    ds.line_received = _FailingEmitter(other_exc)
    rep_w2 = fa.FlatpakRepairWorker(
        4,
        "user",
        action=lambda emit: (emit("hello"), rep_report)[1],
    )
    rep_w2.signals = ds  # type: ignore[assignment]
    rep_w2.run()
    assert len(ds.failed_calls) == 1
    assert "RuntimeError" in ds.failed_calls[0][1]


def test_timeout_validation_across_c15_entrypoints() -> None:
    assert math.isfinite(fm.UNUSED_PREVIEW_TIMEOUT_SECONDS)
    for bad in _INVALID_TIMEOUTS:
        with pytest.raises(ValueError):
            fm.load_unused_flatpak_runtimes(timeout=bad)
        with pytest.raises(ValueError):
            fm.run_flatpak_unused_cleanup(("user",), gate=None, timeout=bad)
        with pytest.raises(ValueError):
            fm.run_flatpak_update_all(("user",), gate=None, timeout=bad)
        with pytest.raises(ValueError):
            fr.load_flatpak_remotes(timeout=bad)
        with pytest.raises(ValueError):
            fr.load_flatpak_remote_apps("flathub", timeout=bad)
        with pytest.raises(ValueError):
            fr.run_flatpak_add_remote(
                "flathub",
                "https://dl.flathub.org/repo/flathub.flatpakrepo",
                gate=None,
                timeout=bad,
            )
        with pytest.raises(ValueError):
            fr.run_flatpak_install_app(
                "flathub", "org.example.App", gate=None, timeout=bad
            )
        with pytest.raises(ValueError):
            fp.load_flatpak_app_permissions("org.example.App", timeout=bad)
        with pytest.raises(ValueError):
            fa.load_flatpak_masks(timeout=bad)
        with pytest.raises(ValueError):
            fa.run_flatpak_mask_change("org.example.App", "user", timeout=bad)
        with pytest.raises(ValueError):
            fa.load_flatpak_history(timeout=bad)
        with pytest.raises(ValueError):
            fa.run_flatpak_repair("user", timeout=bad)
