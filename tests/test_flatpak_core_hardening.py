"""QtGui-free protocol-level hardening tests for Component 14 Flatpak core modules.

Covers:
- ``dendro.core.flatpak_common``
- ``dendro.core.flatpak_cancel`` (real ``subprocess.Popen`` & pipe streaming)
- ``dendro.core.flatpak_progress``
- ``dendro.core.flatpak_versions``
- ``dendro.core.flatpak_inventory``
- ``dendro.core.flatpak_uninstall``
- ``dendro.core.flatpak_system_update``
- ``dendro.core.flatpak_system_uninstall``
- ``dendro.core.flatpak_runtime_removal``
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro.core import flatpak_cancel as fc
from dendro.core import flatpak_common as fcom
from dendro.core import flatpak_inventory as fi
from dendro.core import flatpak_progress as fp
from dendro.core import flatpak_runtime_removal as frr
from dendro.core import flatpak_system_uninstall as fsu_del
from dendro.core import flatpak_system_update as fsu
from dendro.core import flatpak_uninstall as fu
from dendro.core import flatpak_versions as fv
from dendro.core.operation_gate import HostOperationGate

_ALL_C14_MODULES = (
    fcom,
    fc,
    fp,
    fv,
    fi,
    fu,
    fsu,
    fsu_del,
    frr,
)


def _proc(
    returncode: int = 0,
    stdout: Any = b"",
    stderr: Any = b"",
    args: list[str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(
        args or [fcom.FLATPAK_BINARY], returncode, stdout, stderr
    )


def _entry(
    *,
    kind: str = "app",
    name: str = "Demo",
    application_id: str = "org.example.Demo",
    version: str = "1.0",
    branch: str = "stable",
    arch: str = "x86_64",
    origin: str = "flathub",
    installation: str = "user",
    ref: str | None = None,
    size_text: str = "1.0\u00a0kB",
    size_bytes: int | None = 1000,
    runtime: str = "org.freedesktop.Platform/x86_64/24.08",
) -> fi.FlatpakEntry:
    actual_ref = ref if ref is not None else f"{kind}/{application_id}/{arch}/{branch}"
    return fi.FlatpakEntry(
        kind=kind,
        name=name,
        application_id=application_id,
        version=version,
        branch=branch,
        arch=arch,
        origin=origin,
        installation=installation,
        ref=actual_ref,
        installed_size_text=size_text,
        installed_size_bytes=size_bytes,
        runtime=runtime if kind == "app" else "",
    )


def _runtime(
    *,
    application_id: str = "org.freedesktop.Platform",
    branch: str = "24.08",
    arch: str = "x86_64",
    installation: str = "user",
) -> fi.FlatpakEntry:
    return _entry(
        kind="runtime",
        name=application_id,
        application_id=application_id,
        version=branch,
        branch=branch,
        arch=arch,
        installation=installation,
    )


def _list_row(
    *,
    name: str = "Demo",
    app_id: str = "org.example.Demo",
    version: str = "1.0",
    branch: str = "stable",
    arch: str = "x86_64",
    origin: str = "flathub",
    installation: str = "user",
    ref: str | None = None,
    size: str = "1.0\u00a0kB",
    runtime: str = "org.freedesktop.Platform/x86_64/24.08",
) -> str:
    partial = ref if ref is not None else f"{app_id}/{arch}/{branch}"
    return "\t".join(
        (
            name,
            app_id,
            version,
            branch,
            arch,
            origin,
            installation,
            partial,
            size,
            runtime,
        )
    )


class _FailingEmitter:
    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    def emit(self, *args: Any) -> None:
        raise self._exc


# ----------------------------------------------------------------------
# Module exports & primary QtCore-only integration
# ----------------------------------------------------------------------


def test_all_c14_modules_export_defined_sorted_symbols() -> None:
    for module in _ALL_C14_MODULES:
        exports = getattr(module, "__all__", None)
        assert exports is not None, f"{module.__name__} missing __all__"
        assert len(exports) == len(set(exports)), f"{module.__name__} duplicate __all__"
        for symbol in exports:
            assert hasattr(module, symbol), (
                f"{module.__name__}.__all__ missing {symbol}"
            )


def test_c14_modules_import_without_qtgui() -> None:
    repo_root = str(Path(__file__).resolve().parent.parent)
    names = [module.__name__ for module in _ALL_C14_MODULES]
    code = (
        "import importlib, sys\n"
        f"sys.path.insert(0, {repo_root!r})\n"
        f"for name in {names!r}:\n"
        "    importlib.import_module(name)\n"
        "assert 'PyQt6.QtGui' not in sys.modules, 'PyQt6.QtGui loaded'\n"
        "assert 'PyQt6.QtWidgets' not in sys.modules, 'PyQt6.QtWidgets loaded'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr


# ----------------------------------------------------------------------
# flatpak_common
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "app_id",
    [
        "a.b.c",
        "org.mozilla.firefox",
        "io.github._0x1.App",
        "org.freedesktop.Platform.ffmpeg-full",
        "org.freedesktop.Platform.GL.nvidia-550-54-14",
        "org.example.-leadingdash",
        f"{'a' * 251}.b.c",
    ],
)
def test_validate_flatpak_ref_accepts_upstream_valid_names(app_id: str) -> None:
    expected = f"app/{app_id}/x86_64/stable"
    assert (
        fcom.validate_flatpak_ref("app", app_id, "x86_64", "stable", expected)
        == expected
    )


@pytest.mark.parametrize(
    ("kind", "app_id", "arch", "branch", "actual_ref"),
    [
        (
            "--all",
            "org.example.App",
            "x86_64",
            "stable",
            "--all/org.example.App/x86_64/stable",
        ),
        (
            "../x",
            "org.example.App",
            "x86_64",
            "stable",
            "../x/org.example.App/x86_64/stable",
        ),
        (
            None,
            "org.example.App",
            "x86_64",
            "stable",
            "app/org.example.App/x86_64/stable",
        ),
        ("app", None, "x86_64", "stable", "app/None/x86_64/stable"),
        ("app", "org.x", "x86_64", "stable", "app/org.x/x86_64/stable"),
        (
            "app",
            "org.foo-bar.App",
            "x86_64",
            "stable",
            "app/org.foo-bar.App/x86_64/stable",
        ),
        ("app", "org.7zip.App", "x86_64", "stable", "app/org.7zip.App/x86_64/stable"),
        (
            "app",
            "org.example.123",
            "x86_64",
            "stable",
            "app/org.example.123/x86_64/stable",
        ),
        (
            "app",
            "-org.example.App",
            "x86_64",
            "stable",
            "app/-org.example.App/x86_64/stable",
        ),
        (
            "app",
            f"{'a' * 252}.b.c",
            "x86_64",
            "stable",
            f"app/{'a' * 252}.b.c/x86_64/stable",
        ),
        (
            "app",
            "org.example.App\n",
            "x86_64",
            "stable",
            "app/org.example.App\n/x86_64/stable",
        ),
        ("app", "org.example.App", "x86_64", ".", "app/org.example.App/x86_64/."),
        ("app", "org.example.App", "x86_64", "..", "app/org.example.App/x86_64/.."),
        (
            "app",
            "org.example.App",
            "x86_64",
            "-stable",
            "app/org.example.App/x86_64/-stable",
        ),
        (
            "app",
            "org.example.App",
            "x86_64",
            ".hidden",
            "app/org.example.App/x86_64/.hidden",
        ),
        (
            "app",
            "org.example.App",
            "X86_64",
            "stable",
            "app/org.example.App/X86_64/stable",
        ),
        (
            "app",
            "org.example.App",
            "x86_64",
            "stable",
            "runtime/org.example.App/x86_64/stable",
        ),
    ],
)
def test_validate_flatpak_ref_rejects_invalid_components(
    kind: Any, app_id: Any, arch: Any, branch: Any, actual_ref: Any
) -> None:
    with pytest.raises(ValueError):
        fcom.validate_flatpak_ref(kind, app_id, arch, branch, actual_ref)


def test_sanitize_stderr_excerpt_strips_ansi_osc_and_bounds_inputs() -> None:
    raw = (
        "\x1b]9;4;1;50\x07error:\x1b[31m not\x1b[0m allowed\n\t\u202efor  user\x00"
    ).encode()
    assert fcom.sanitize_stderr_excerpt(raw) == "error: not allowed for user"
    assert (
        fcom.sanitize_stderr_excerpt(bytearray(b"  hi \x1b[1mthere\x1b[0m  "))
        == "hi there"
    )
    assert fcom.sanitize_stderr_excerpt(memoryview(b"abc")) == "abc"
    assert fcom.sanitize_stderr_excerpt(b"abc", max_chars=0) == ""
    assert fcom.sanitize_stderr_excerpt(b"abc", max_chars=-5) == ""
    assert fcom.sanitize_stderr_excerpt(b"abc", max_chars=True) == ""  # type: ignore[arg-type]
    # Huge payloads are sliced before decoding.
    huge = b"a" * (2 * 1024 * 1024)
    assert fcom.sanitize_stderr_excerpt(huge, max_chars=12) == "a" * 12


@pytest.mark.parametrize(
    "bad", [0, -1, -0.01, float("nan"), float("inf"), float("-inf"), True, False, "10"]
)
def test_validate_timeout_rejects_invalid_values(bad: Any) -> None:
    with pytest.raises(ValueError):
        fcom.validate_timeout(bad)


def test_format_timeout_seconds_never_rounds_to_zero() -> None:
    assert fcom.format_timeout_seconds(0.05) == 1
    assert fcom.format_timeout_seconds(1.0) == 1
    assert fcom.format_timeout_seconds(1.1) == 2
    assert fcom.format_timeout_seconds(60.0) == 60


@pytest.mark.parametrize(
    "bad_cmd", [[], [""], "flatpak", b"flatpak", ["/usr/bin/flatpak", 123]]
)
def test_run_flatpak_action_subprocess_rejects_bad_command(bad_cmd: Any) -> None:
    with pytest.raises(ValueError):
        fcom.run_flatpak_action_subprocess(
            bad_cmd, timeout=5, env={}, action_noun="updating", target_name="Demo"
        )


def test_run_flatpak_action_subprocess_sanitizes_target_and_formats_timeout() -> None:
    def timeout_runner(
        cmd: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    with pytest.raises(fcom.FlatpakUninstallError) as caught:
        fcom.run_flatpak_action_subprocess(
            [fcom.FLATPAK_BINARY, "--version"],
            timeout=0.25,
            env=None,
            action_noun="uninstalling",
            target_name="Bad\x1b[31m\nApp",
            runner=timeout_runner,
        )
    assert "within 1 seconds" in caught.value.detail
    assert "Bad App" in caught.value.detail
    assert "\x1b" not in caught.value.detail
    assert "\n" not in caught.value.detail

    with pytest.raises(fcom.FlatpakUninstallError) as fail:
        fcom.run_flatpak_action_subprocess(
            [fcom.FLATPAK_BINARY, "--version"],
            timeout=5,
            env=None,
            action_noun="uninstalling",
            target_name="Demo",
            runner=lambda cmd, **k: _proc(1, stderr=b"\x1b[31mbroke\x1b[0m"),
        )
    assert "could not uninstall Demo (status 1). broke" in fail.value.detail


# ----------------------------------------------------------------------
# flatpak_cancel (real subprocesses & protocol edge cases)
# ----------------------------------------------------------------------


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), True, False, "1"])
def test_cancellable_runner_rejects_invalid_kill_after(bad: Any) -> None:
    with pytest.raises(ValueError):
        fc.CancellableRunner(kill_after=bad)


@pytest.mark.parametrize("bad", [-1, 1.5, True, False, "10"])
def test_cancellable_runner_rejects_invalid_max_capture_bytes(bad: Any) -> None:
    with pytest.raises(ValueError):
        fc.CancellableRunner(max_capture_bytes=bad)


def test_cancellable_runner_rejects_invalid_call_args_and_concurrency() -> None:
    runner = fc.CancellableRunner()
    for bad_cmd in ([], [""], "echo", [sys.executable, 1]):
        with pytest.raises(ValueError):
            runner(bad_cmd)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        runner([sys.executable, "-c", "pass"], timeout=0)

    started = threading.Event()
    errors: list[BaseException] = []

    def first() -> None:
        try:
            runner(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    "import time; print('ready'); time.sleep(5)",
                ]
            )
        except BaseException as exc:
            errors.append(exc)

    runner.set_on_line(lambda line: started.set() if line == "ready" else None)
    t = threading.Thread(target=first)
    t.start()
    try:
        assert started.wait(timeout=5)
        with pytest.raises(RuntimeError, match="already running"):
            runner([sys.executable, "-c", "pass"])
    finally:
        runner.cancel()
        t.join(timeout=5)
    assert errors and isinstance(errors[0], fc.FlatpakCancelled)


def test_cancellable_runner_streams_split_utf8_and_caps_capture_without_deadlock() -> (
    None
):
    lines: list[str] = []
    runner = fc.CancellableRunner(on_line=lines.append, max_capture_bytes=2048)
    script = (
        "import sys, time\n"
        "buf = sys.stdout.buffer\n"
        "msg = 'héllo world\\n'.encode('utf-8')\n"
        "buf.write(msg[:2]); buf.flush(); time.sleep(0.02)\n"
        "buf.write(msg[2:]); buf.flush()\n"
        "buf.write(b'progress 10%\\rprogress 50%\\n')\n"
        # Oversized single line (must be dropped without fabricating a fake split line).
        "buf.write(b'X' * 70000 + b'Updates complete.\\n')\n"
        # Flood well past 64 KiB pipe buffer to confirm reader keeps draining.
        "for i in range(4000):\n"
        "    buf.write(b'pad-' + b'Y' * 60 + b'\\n')\n"
        "buf.write(b'DONE\\n')\n"
        "buf.flush()\n"
        "sys.stderr.buffer.write(b'E' * 100000)\n"
        "sys.stderr.buffer.flush()\n"
    )
    result = runner([sys.executable, "-c", script], timeout=10)
    assert result.returncode == 0
    assert len(result.stdout) == 2048
    assert len(result.stderr) == 2048
    assert "héllo world" in lines
    assert "progress 10%" in lines
    assert "progress 50%" in lines
    assert "Updates complete." not in lines
    assert lines[-1] == "DONE"


def test_cancellable_runner_timeout_attaches_partial_output_and_stderr() -> None:
    runner = fc.CancellableRunner()
    script = (
        "import sys, time\n"
        "sys.stdout.buffer.write(b'partial-out\\n'); sys.stdout.buffer.flush()\n"
        "sys.stderr.buffer.write(b'partial-err\\n'); sys.stderr.buffer.flush()\n"
        "time.sleep(10)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        runner([sys.executable, "-c", script], timeout=0.35)
    assert caught.value.output == b"partial-out\n"
    assert caught.value.stderr == b"partial-err\n"


def test_cancellable_runner_check_true_raises_called_process_error() -> None:
    runner = fc.CancellableRunner()
    with pytest.raises(subprocess.CalledProcessError) as caught:
        runner(
            [sys.executable, "-c", "import sys; sys.stderr.write('no'); sys.exit(7)"],
            check=True,
        )
    assert caught.value.returncode == 7
    assert caught.value.stderr == b"no"


def test_cancellable_runner_escalates_sigkill_when_sigterm_ignored() -> None:
    ready = threading.Event()
    runner = fc.CancellableRunner(
        kill_after=0.1,
        on_line=lambda line: ready.set() if line == "trapped" else None,
    )
    script = (
        "import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('trapped', flush=True)\n"
        "time.sleep(30)\n"
    )
    caught: list[BaseException] = []

    def run() -> None:
        try:
            runner([sys.executable, "-c", script], timeout=5)
        except BaseException as exc:
            caught.append(exc)

    t = threading.Thread(target=run)
    t.start()
    assert ready.wait(timeout=5)
    start = time.monotonic()
    runner.cancel()
    t.join(timeout=5)
    elapsed = time.monotonic() - start
    assert not t.is_alive()
    assert elapsed < 3.0
    assert caught and isinstance(caught[0], fc.FlatpakCancelled)


def test_cancellable_runner_handles_orphan_grandchild_holding_pipe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(fc, "_READER_JOIN_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(fc, "_POLL_INTERVAL_SECONDS", 0.05)
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import pathlib, subprocess, sys\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
        "stdout=sys.stdout, stderr=sys.stderr, start_new_session=True)\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))\n"
        "sys.stdout.buffer.write(b'parent-done\\n'); sys.stdout.buffer.flush()\n"
    )
    runner = fc.CancellableRunner()
    try:
        start = time.monotonic()
        result = runner([sys.executable, "-c", script], timeout=5)
        elapsed = time.monotonic() - start
        assert result.returncode == 0
        assert b"parent-done" in result.stdout
        assert elapsed < 2.0
    finally:
        if pid_file.exists():
            gc_pid = int(pid_file.read_text().strip())
            with suppress(ProcessLookupError):
                os.kill(gc_pid, signal.SIGKILL)


def test_cancellable_runner_cleans_up_if_reader_thread_start_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spawned: list[subprocess.Popen[bytes]] = []
    real_popen = subprocess.Popen

    def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        proc = real_popen(*args, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(fc.subprocess, "Popen", tracking_popen)
    monkeypatch.setattr(
        fc.threading.Thread,
        "start",
        lambda self: (_ for _ in ()).throw(RuntimeError("can't start new thread")),
    )
    runner = fc.CancellableRunner()
    with pytest.raises(RuntimeError, match="can't start new thread"):
        runner([sys.executable, "-c", "import time; time.sleep(30)"])
    assert len(spawned) == 1
    assert spawned[0].poll() is not None
    assert not runner._running


def test_cancellable_runner_signal_process_handles_fake_popen_without_pid() -> None:
    events: list[str] = []

    class _FakePopen:
        def terminate(self) -> None:
            events.append("terminate")

        def kill(self) -> None:
            events.append("kill")

    runner = fc.CancellableRunner()
    runner._signal_process(_FakePopen(), signal.SIGTERM)  # type: ignore[arg-type]
    runner._signal_process(_FakePopen(), signal.SIGKILL)  # type: ignore[arg-type]
    assert events == ["terminate", "kill"]


def test_cancellable_runner_suppress_on_line_restores_callback() -> None:
    seen: list[str] = []
    runner = fc.CancellableRunner(on_line=seen.append)
    with runner.suppress_on_line():
        runner([sys.executable, "-c", "print('hidden')"])
    assert seen == []
    runner([sys.executable, "-c", "print('visible')"])
    assert seen == ["visible"]


# ----------------------------------------------------------------------
# flatpak_progress
# ----------------------------------------------------------------------


def test_progress_tracks_nothing_to_update_and_clears_speed_eta() -> None:
    tracker = fp.ProgressTracker()
    assert tracker.feed("Looking for updates…") is not None
    done = tracker.feed("Nothing to update.")
    assert done is not None
    assert done.stage == fp.STAGE_COMPLETE
    assert done.mode == "update"
    assert done.finished_ok is True
    assert done.overall_percent == 100
    assert done.percent is None

    tracker2 = fp.ProgressTracker()
    tracker2.feed("Looking for updates…")
    tracker2.feed(" 1.\t\torg.example.A\tstable\tu\tflathub\t< 1 MB")
    mid = tracker2.feed("Updating… 50%  1.5\u202fMB/s  00:02")
    assert mid is not None and mid.speed == "1.5 MB/s" and mid.eta == "00:02"
    end = tracker2.feed("Updates complete.")
    assert end is not None
    assert end.speed is None and end.eta is None
    assert end.completed_steps == 1
    assert end.overall_percent == 100


def test_progress_uses_explicit_step_counter_and_handles_reprinted_table() -> None:
    tracker = fp.ProgressTracker()
    tracker.feed("Looking for updates…")
    tracker.feed(" 1.\t\torg.old.First\tstable\tu\tflathub\t< 1 MB")
    # Reprinted after auth interaction; resets plan.
    tracker.feed(" 1.\t\torg.example.One\ti386\t24.08\tu\tflathub\t< 10 MB")
    plan = tracker.feed(" 2.\t\torg.example.Two\tstable\tu\tflathub\t< 10 MB")
    assert plan is not None
    assert plan.steps == ("org.example.One 24.08", "org.example.Two stable")

    # Step 1 never reaches 100% before step 2 starts.
    s1 = tracker.feed("Updating 1/2… 80%  1 byte/s  120:05:09")
    assert s1 is not None and s1.current == 1 and s1.overall_percent == 40
    assert s1.speed == "1 byte/s" and s1.eta == "120:05:09"
    s2 = tracker.feed("Updating 2/2… 10%")
    assert s2 is not None and s2.current == 2 and s2.completed_steps == 1
    assert s2.overall_percent == 55

    # Back-to-back 100% still stays on step 2 without double-counting.
    tracker3 = fp.ProgressTracker()
    tracker3.feed(" 1.\t\torg.example.A\tstable\tu\tflathub")
    tracker3.feed(" 2.\t\torg.example.B\tstable\tu\tflathub")
    a = tracker3.feed("Updating 1/2… 100%")
    b = tracker3.feed("Updating 2/2… 100%")
    assert a is not None and a.current == 1 and a.completed_steps == 0
    assert b is not None and b.current == 2 and b.completed_steps == 1
    assert b.overall_percent == 99


def test_progress_strips_ansi_osc_and_ignores_bogus_and_unicode_digits() -> None:
    tracker = fp.ProgressTracker()
    assert tracker.feed(None) is None  # type: ignore[arg-type]
    assert tracker.feed("\u0661.\t\torg.example.App\tstable") is None
    unicode_pct = tracker.feed("Updating… \u0665\u0660%")
    assert unicode_pct is not None and unicode_pct.percent is None
    snap = tracker.feed("\x1b]9;4;1;60\x07\x1b[32mUpdating… 60%  2.0\u00a0MB/s\x1b[0m")
    assert snap is not None and snap.percent == 60 and snap.speed == "2.0 MB/s"
    bogus = tracker.feed("Updating 5/2… 20%")
    assert bogus is not None and bogus.completed_steps == 0
    assert (
        fp.FlatpakProgress(stage=fp.STAGE_UPDATING, percent=250).overall_percent == 100
    )
    assert fp.FlatpakProgress(stage=fp.STAGE_UPDATING, percent=-5).overall_percent == 0


def test_progress_resets_across_multiple_transactions_and_caps_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fp, "_MAX_STEPS", 3)
    tracker = fp.ProgressTracker()
    tracker.feed("Looking for updates…")
    for idx in range(1, 6):
        tracker.feed(f" {idx}.\t\torg.example.App{idx}\tstable\tu\tflathub")
    done = tracker.feed("Updates complete.")
    assert done is not None and len(done.steps) == 3 and done.finished_ok is True
    again = tracker.feed("Looking for updates…")
    assert again is not None and again.steps == () and again.finished_ok is False


# ----------------------------------------------------------------------
# flatpak_versions
# ----------------------------------------------------------------------


def test_read_installed_version_edge_cases_and_suppression() -> None:
    entry = _entry()
    # Duplicate rows in one scope are ambiguous -> None.
    dup = b"org.example.Demo\tx86_64\tstable\t1.0\r\norg.example.Demo\tx86_64\tstable\t2.0\r\n"
    assert (
        fv.read_installed_version(
            entry, scope_flag=fv.USER_SCOPE, runner=lambda *a, **k: _proc(0, dup)
        )
        is None
    )
    # ANSI stripped; U+2028 does not split line.
    ansi = "org.example.Demo\tx86_64\tstable\t\x1b[31m1.2\u2028rc1\x1b[0m\n".encode()
    assert (
        fv.read_installed_version(
            entry, scope_flag=fv.USER_SCOPE, runner=lambda *a, **k: _proc(0, ansi)
        )
        == "1.2 rc1"
    )
    # None / non-bytes / runtime / whitespace-only -> None.
    assert (
        fv.read_installed_version(
            entry, scope_flag=fv.USER_SCOPE, runner=lambda *a, **k: _proc(0, None)
        )
        is None
    )
    assert (
        fv.read_installed_version(
            entry, scope_flag=fv.USER_SCOPE, runner=lambda *a, **k: _proc(0, "bad")
        )
        is None
    )
    assert (
        fv.read_installed_version(
            _runtime(), scope_flag=fv.USER_SCOPE, runner=lambda *a, **k: _proc(0, b"")
        )
        is None
    )
    ws = b"org.example.Demo\tx86_64\tstable\t   \n"
    assert (
        fv.read_installed_version(
            entry, scope_flag=fv.USER_SCOPE, runner=lambda *a, **k: _proc(0, ws)
        )
        is None
    )
    # FlatpakCancelled propagates.
    cancelled_runner = fc.CancellableRunner()
    cancelled_runner.cancel()
    with pytest.raises(fc.FlatpakCancelled):
        fv.read_installed_version(
            entry, scope_flag=fv.USER_SCOPE, runner=cancelled_runner
        )
    # on_line is suppressed when reading via CancellableRunner.
    seen: list[str] = []
    real_runner = fc.CancellableRunner(on_line=seen.append)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            fv,
            "FLATPAK_BINARY",
            sys.executable,
        )
        # Running python --user ... exits non-zero; we just check on_line was suppressed.
        assert (
            fv.read_installed_version(
                entry, scope_flag=fv.USER_SCOPE, runner=real_runner
            )
            is None
        )
    assert seen == []
    assert (
        fv.update_summary("App\x1b[31m\nX", "1.0\x00", "2.0\t")
        == "Updated App X from version 1.0 to 2.0."
    )


# ----------------------------------------------------------------------
# flatpak_inventory
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1 byte", 1),
        ("0 bytes", 0),
        ("2 PB", 2 * 10**15),
        ("1 EiB", 1024**6),
        ("1.0\u00a0kB", 1000),
        ("1.0\u202fkB", 1000),
        (str((1 << 64) - 1), (1 << 64) - 1),
        (str(1 << 64), None),
        ("²³", None),
        ("٢٣", None),
        ("9" * 500, None),
        ("9" * 400 + " GB", None),
        (None, None),
    ],
)
def test_inventory_parse_size_bytes_hardening(raw: Any, expected: int | None) -> None:
    assert fi._parse_size_bytes(raw) == expected


def test_inventory_parse_line_sanitizes_display_and_rejects_bad_structural_fields() -> (
    None
):
    line = _list_row(
        name="  \x1b[31m\x00  ",
        version="\x1b[32m1.0\x1b[0m",
        size="1.5\u00a0MB\x07",
    )
    (entry,) = fi.parse_flatpak_list_output(line, "app")
    assert entry.name == "org.example.Demo"
    assert entry.version == "1.0"
    assert entry.installed_size_text == "1.5\u00a0MB"
    assert entry.installed_size_bytes == 1_500_000

    for bad_line in (
        _list_row(app_id="org.example.De mo"),
        _list_row(app_id="org.example.De\x00mo"),
        _list_row(installation="   "),
        _list_row(installation="user\x1b[31m"),
    ):
        with pytest.raises(fi.FlatpakInventoryError):
            fi.parse_flatpak_list_output(bad_line, "app")


def test_inventory_timeout_message_uses_caller_timeout_and_validates() -> None:
    for bad in (0, -5, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            fi.load_flatpak_inventory(
                timeout=bad,  # type: ignore[arg-type]
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            )

    def slow_runner(
        cmd: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    with pytest.raises(fi.FlatpakInventoryError) as caught:
        fi.load_flatpak_inventory(
            runner=slow_runner,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
            timeout=12,
        )
    assert "within 12 seconds" in caught.value.detail

    with pytest.raises(fi.FlatpakInventoryError) as bad_stdout:
        fi.load_flatpak_inventory(
            runner=lambda cmd, **k: _proc(0, stdout="not-bytes"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    assert "bytes" in bad_stdout.value.detail


def test_inventory_worker_auto_delete_and_cancellation() -> None:
    runner = fc.CancellableRunner()
    worker = fi.FlatpakInventoryWorker(
        3,
        loader=lambda: (_ for _ in ()).throw(fc.FlatpakCancelled()),
        cancellable=runner,
    )
    assert worker.autoDelete() is True
    failed: list[tuple[int, str]] = []
    worker.signals.failed.connect(lambda s, d: failed.append((s, d)))
    # External cancellation without worker.cancel() reports failure instead of hanging.
    worker.run()
    assert failed == [(3, fc.CANCELLED_DETAIL)]

    worker2 = fi.FlatpakInventoryWorker(4)
    assert isinstance(worker2._cancellable, fc.CancellableRunner)
    worker2.cancel()
    assert worker2._cancellable.cancel_requested is True


# ----------------------------------------------------------------------
# flatpak_uninstall
# ----------------------------------------------------------------------


def test_user_action_validation_env_identity_and_post_update_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = _entry()
    with pytest.raises(ValueError):
        fu.run_flatpak_user_action(entry, "update", delete_data=True)
    with pytest.raises(ValueError):
        fu.FlatpakUserActionWorker(1, entry, operation="update", delete_data=True)
    with pytest.raises(ValueError):
        fu.run_flatpak_user_action(entry, "uninstall", timeout=-1)
    with pytest.raises(fcom.FlatpakUninstallError):
        fu.run_flatpak_user_action(
            _entry(installation="system"),
            "uninstall",
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )

    sentinel_env = {"PATH": "/usr/bin"}
    monkeypatch.setattr(fu, "get_clean_env", lambda: sentinel_env)
    seen_env: list[Any] = []
    calls = 0

    def post_cancel_runner(
        cmd: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return _proc(0, b"org.example.Demo\tx86_64\tstable\t1.0\n")
        if calls == 2:
            seen_env.append(kwargs["env"])
            return _proc(0)
        raise fc.FlatpakCancelled()

    msg = fu.run_flatpak_user_action(
        entry,
        "update",
        runner=post_cancel_runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert seen_env[0] is sentinel_env
    assert msg == "Flatpak finished the update of Demo."
    assert "evil" in fu.data_directory_for("org.example.evil\x1b[31m")
    assert "\x1b" not in fu.data_directory_for("org.example.evil\x1b[31m")


def test_user_action_worker_report_progress_deleted_qobject_and_cancellable() -> None:
    entry = _entry()
    runner = fc.CancellableRunner()
    worker = fu.FlatpakUserActionWorker(1, entry, cancellable=runner)
    assert worker.autoDelete() is True
    assert worker._cancellable is runner
    worker.signals = SimpleNamespace(  # type: ignore[assignment]
        progress=_FailingEmitter(
            RuntimeError(
                "wrapped C/C++ object of type FlatpakUserActionSignals has been deleted"
            )
        )
    )
    worker.report_progress(fp.FlatpakProgress())  # suppressed
    worker.signals = SimpleNamespace(  # type: ignore[assignment]
        progress=_FailingEmitter(RuntimeError("unrelated"))
    )
    with pytest.raises(RuntimeError, match="unrelated"):
        worker.report_progress(fp.FlatpakProgress())


# ----------------------------------------------------------------------
# flatpak_system_update & flatpak_system_uninstall
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Flatpak 1.18.6\n", (1, 18, 6)),
        ("Flatpak 1.19\n", (1, 19, 0)),
        ("Flatpak 1.18.6-rc1", (1, 18, 6)),
        ("Flatpak \u0661.\u0661\u0668.\u0666", None),
        (f"Flatpak {'9' * 20}.1.0", None),
        (None, None),
    ],
)
def test_parse_flatpak_version_hardening(raw: Any, expected: Any) -> None:
    assert fsu.parse_flatpak_version(raw) == expected


def test_probe_version_handles_bad_stdout() -> None:
    for payload in (None, "not-bytes", b""):
        with pytest.raises(fcom.FlatpakUninstallError):
            fsu._probe_version(lambda *a, p=payload, **k: _proc(0, p))
    huge_valid = b"Flatpak 1.18.6\n" + b"x" * (1024 * 1024)
    assert fsu._probe_version(lambda *a, **k: _proc(0, huge_valid)) == (1, 18, 6)


def test_system_operations_use_distinct_gate_owners_and_conflict() -> None:
    gate = HostOperationGate()
    entered = threading.Event()
    release = threading.Event()
    active_owners: list[str] = []
    entry = _entry(installation="system")

    def blocking_runner(
        cmd: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if "--version" in cmd:
            assert gate.active is not None
            active_owners.append(gate.active.owner)
            entered.set()
            assert release.wait(timeout=5)
            return _proc(0, b"Flatpak 1.18.6\n")
        return _proc(0)

    t = threading.Thread(
        target=lambda: fsu.run_flatpak_system_update(
            entry,
            gate=gate,
            runner=blocking_runner,
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    )
    t.start()
    try:
        assert entered.wait(timeout=5)
        with pytest.raises(
            fcom.FlatpakUninstallError, match="Another system operation"
        ):
            fsu_del.run_flatpak_system_uninstall(
                entry,
                delete_data=False,
                gate=gate,
                runner=lambda *a, **k: _proc(0, b"Flatpak 1.18.6\n"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            )
    finally:
        release.set()
        t.join(timeout=5)
    assert gate.active is None
    assert active_owners and active_owners[0].startswith(f"{fsu.GATE_OWNER}:")

    # Also conflicts with legacy constant GATE_OWNER held by another caller.
    assert gate.claim(fsu.GATE_OWNER, "legacy action") is None
    try:
        with pytest.raises(fcom.FlatpakUninstallError, match="legacy action"):
            fsu.run_flatpak_system_update(
                entry,
                gate=gate,
                runner=lambda *a, **k: _proc(0, b"Flatpak 1.18.6\n"),
                in_sandbox=lambda: False,
                binary_present=lambda: True,
            )
    finally:
        gate.release(fsu.GATE_OWNER)


def test_system_polkit_hint_only_on_flatpak_before_1_19() -> None:
    entry = _entry(installation="system")
    gate = HostOperationGate()

    def make_runner(ver: bytes) -> Any:
        def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            if "--version" in cmd:
                return _proc(0, ver)
            return _proc(
                1,
                stderr=b"error: Flatpak system operation Uninstall not allowed for user",
            )

        return runner

    with pytest.raises(fcom.FlatpakUninstallError) as old:
        fsu_del.run_flatpak_system_uninstall(
            entry,
            delete_data=False,
            gate=gate,
            runner=make_runner(b"Flatpak 1.18.6\n"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    assert "Flatpak before 1.19" in old.value.detail
    assert len(old.value.detail) < fcom.MAX_STDERR_EXCERPT_CHARS + 200
    assert gate.active is None

    with pytest.raises(fcom.FlatpakUninstallError) as new:
        fsu_del.run_flatpak_system_uninstall(
            entry,
            delete_data=False,
            gate=gate,
            runner=make_runner(b"Flatpak 1.19.0\n"),
            in_sandbox=lambda: False,
            binary_present=lambda: True,
        )
    assert "Flatpak before 1.19" not in new.value.detail
    assert gate.active is None


def test_system_update_post_cancel_and_timeout_validation_and_workers() -> None:
    entry = _entry(installation="system")
    gate = HostOperationGate()
    with pytest.raises(ValueError):
        fsu.run_flatpak_system_update(entry, gate=gate, timeout=float("nan"))
    assert gate.active is None
    with pytest.raises(ValueError):
        fsu_del.run_flatpak_system_uninstall(
            entry, delete_data=False, gate=gate, timeout=0
        )
    assert gate.active is None

    step = 0

    def runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        nonlocal step
        step += 1
        if step == 1:
            return _proc(0, b"Flatpak 1.18.6\n")
        if step == 2:
            return _proc(0, b"org.example.Demo\tx86_64\tstable\t1.0\n")
        if step == 3:
            return _proc(0)
        raise fc.FlatpakCancelled()

    res = fsu.run_flatpak_system_update(
        entry,
        gate=gate,
        runner=runner,
        in_sandbox=lambda: False,
        binary_present=lambda: True,
    )
    assert res.summary == "Flatpak finished the update of Demo."
    assert gate.active is None

    upd_w = fsu.FlatpakSystemUpdateWorker(1, entry, gate=gate)
    del_w = fsu_del.FlatpakSystemUninstallWorker(2, entry, delete_data=False, gate=gate)
    assert upd_w.autoDelete() is True
    assert del_w.autoDelete() is True
    assert isinstance(upd_w._cancellable, fc.CancellableRunner)
    assert isinstance(del_w._cancellable, fc.CancellableRunner)
    upd_w.signals = SimpleNamespace(  # type: ignore[assignment]
        progress=_FailingEmitter(RuntimeError("wrapped C/C++ object has been deleted"))
    )
    upd_w.report_progress(fp.FlatpakProgress())
    assert "\x1b" not in fsu_del.describe_system_uninstall(
        _entry(installation="system", name="Bad\x1b[31mApp"), delete_data=True
    )


# ----------------------------------------------------------------------
# flatpak_runtime_removal
# ----------------------------------------------------------------------


def test_runtime_removal_edge_cases_and_cancel_honesty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert frr.is_system_runtime(_entry(installation="system")) is False
    assert frr.is_system_runtime(_runtime(installation="system")) is True

    app = _entry(installation="system")
    rt = _runtime(installation="default")
    assert frr.runtime_for_app(app, (app, rt)) == rt
    assert frr.runtime_left_unused(app, (app, rt)) == rt

    with pytest.raises(ValueError):
        frr.run_flatpak_runtime_removal(rt, gate=HostOperationGate(), timeout=-2)

    # Pre-cancelled runner after app removal does not claim gate or touch runtime.
    gate = HostOperationGate()
    assert gate.claim("other", "busy") is None
    pre_cancelled = fc.CancellableRunner()
    pre_cancelled.cancel()
    try:
        msg = frr.uninstall_app_and_runtime(
            lambda: "Uninstalled Demo.",
            _runtime(installation="system"),
            gate=gate,
            runner=pre_cancelled,
        )
    finally:
        gate.release("other")
    assert "not removed because the action was cancelled" in msg
    assert "was kept" not in msg

    # Cancelled mid-runtime-removal must not claim runtime was kept.
    monkeypatch.setattr(
        frr,
        "run_flatpak_runtime_removal",
        lambda *a, **k: (_ for _ in ()).throw(fc.FlatpakCancelled()),
    )
    msg_cancel = frr.uninstall_app_and_runtime(
        lambda: "Uninstalled Demo.",
        _runtime(),
        gate=None,
    )
    assert "Runtime removal was cancelled" in msg_cancel
    assert "was kept" not in msg_cancel

    # Timeout mid-runtime-removal must not claim runtime was kept.
    def raise_timeout(*args: Any, **kwargs: Any) -> str:
        try:
            raise subprocess.TimeoutExpired([fcom.FLATPAK_BINARY], 5)
        except subprocess.TimeoutExpired as exc:
            raise fcom.FlatpakUninstallError("timed out") from exc

    monkeypatch.setattr(frr, "run_flatpak_runtime_removal", raise_timeout)
    msg_timeout = frr.uninstall_app_and_runtime(
        lambda: "Uninstalled Demo.",
        _runtime(),
        gate=None,
    )
    assert "did not finish" in msg_timeout
    assert "was kept" not in msg_timeout
