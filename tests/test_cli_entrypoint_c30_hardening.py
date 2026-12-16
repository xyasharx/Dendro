"""Regression tests for Component 30 (CLI, entry point, man page, Bash completion)."""

from __future__ import annotations

import builtins
import io
import json
import os
import re
import signal
import subprocess
import sys
import threading
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro import cli
from dendro import main as main_mod
from dendro.core.dnf5daemon_types import (
    Dnf5DaemonUnavailable,
    DnfPackageRecord,
    DnfRepository,
    SecurityAdvisory,
)
from dendro.core.host_environment import HostEnvironment

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MAN_PAGE = PROJECT_ROOT / "data" / "dendro.1"
COMPLETION = PROJECT_ROOT / "data" / "dendro.bash"


def _make_ctx() -> tuple[cli.CliContext, io.StringIO, io.StringIO]:
    out = io.StringIO()
    err = io.StringIO()
    return (
        cli.CliContext(
            prog="dendro",
            version="2.27.0",
            identity="2.27.0 (test)",
            stdout=out,
            stderr=err,
        ),
        out,
        err,
    )


def _complete(*words: str, cwd: Path = PROJECT_ROOT) -> list[str]:
    script = r"""
set -euo pipefail
source "$1"
shift
COMP_WORDS=("$@")
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
_dendro_completion
if ((${#COMPREPLY[@]})); then
    printf '%s\n' "${COMPREPLY[@]}"
fi
"""
    result = subprocess.run(
        ["bash", "-c", script, "bash", str(COMPLETION), *words],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.splitlines()


# ---------------------------------------------------------------------------
# Real core dataclass serialization (no mock-only field drift)
# ---------------------------------------------------------------------------


def test_repos_serializes_real_dnf_repository_without_splitting_baseurl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_repos = (
        DnfRepository(
            identifier="fedora-updates",
            name="Fedora 44 - x86_64 - Updates",
            enabled=True,
            baseurl="https://example.invalid/updates/44/x86_64/",
            repo_file="/etc/yum.repos.d/fedora-updates.repo",
            baseurls=(
                "https://example.invalid/updates/44/x86_64/",
                "https://mirror.invalid/updates/44/x86_64/",
            ),
            metalink="https://mirrors.example.invalid/metalink?repo=updates-released-f44",
            mirrorlist="",
        ),
        DnfRepository(
            identifier="single-url-repo",
            name="Single URL",
            enabled=False,
            baseurl="https://single.invalid/rpm",
            repo_file="/etc/yum.repos.d/single.repo",
        ),
    )

    class _Client:
        closed = False

        def list_repositories(self) -> tuple[DnfRepository, ...]:
            return real_repos

        def close(self) -> None:
            self.closed = True

    client = _Client()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: client)
    ctx, out, err = _make_ctx()
    rc = cli.cmd_repos(ctx, Namespace(json=True, pretty=False, enabled_only=False))
    assert rc == 0
    assert err.getvalue() == ""
    assert client.closed is True

    payload = json.loads(out.getvalue())
    assert payload[0]["id"] == "fedora-updates"
    assert payload[0]["repofile"] == "/etc/yum.repos.d/fedora-updates.repo"
    assert payload[0]["baseurl"] == [
        "https://example.invalid/updates/44/x86_64/",
        "https://mirror.invalid/updates/44/x86_64/",
    ]
    assert payload[1]["id"] == "single-url-repo"
    # Scalar baseurl string must NOT be split into individual characters.
    assert payload[1]["baseurl"] == ["https://single.invalid/rpm"]
    assert payload[1]["repofile"] == "/etc/yum.repos.d/single.repo"


def test_updates_serializes_real_dnf_package_and_security_advisory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_update = DnfPackageRecord(
        name="openssl",
        version="3.2.4",
        release="1.fc44",
        arch="x86_64",
        repository="updates",
        summary="Utilities from the general purpose cryptography library",
        size_bytes=12345,
        epoch="1",
    )
    real_adv = SecurityAdvisory(
        advisory_id="FEDORA-2026-9999",
        title="openssl security update",
        advisory_type="security",
        severity="Critical",
        affected_packages=("openssl",),
        cve_ids=("CVE-2026-0001",),
    )

    class _Client:
        closed = False

        def list_available_updates_with_security_advisories(
            self, *, refresh: bool = False
        ) -> tuple[tuple[DnfPackageRecord, ...], tuple[SecurityAdvisory, ...]]:
            assert refresh is True
            return (real_update,), (real_adv,)

        def close(self) -> None:
            self.closed = True

    client = _Client()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: client)
    ctx, out, err = _make_ctx()
    rc = cli.cmd_updates(
        ctx, Namespace(json=True, pretty=False, security=True, refresh=True)
    )
    assert rc == 0
    assert err.getvalue() == ""
    assert client.closed is True

    payload = json.loads(out.getvalue())
    assert payload["updates"][0]["epoch"] == "1"
    assert payload["updates"][0]["evr"] == "1:3.2.4-1.fc44"
    adv = payload["advisories"][0]
    assert adv["advisoryid"] == "FEDORA-2026-9999"
    assert adv["name"] == "FEDORA-2026-9999"
    assert adv["type"] == "security"
    assert adv["severity"] == "Critical"


def test_list_requests_is_installed_marks_installed_true_and_deduplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_kwargs: dict[str, Any] = {}

    class _Client:
        closed = False

        def list_packages_fd(self, **kwargs: Any) -> tuple[dict[str, Any], ...]:
            captured_kwargs.update(kwargs)
            return (
                {
                    "name": "bash",
                    "epoch": 0,
                    "version": "5.2",
                    "release": "1.fc44",
                    "arch": "x86_64",
                    "repo_id": "@System",
                    "nevra": "bash-5.2-1.fc44.x86_64",
                    "summary": "GNU shell",
                },
                {
                    "name": "bash",
                    "epoch": 0,
                    "version": "5.2",
                    "release": "1.fc44",
                    "arch": "x86_64",
                    "repo_id": "@System",
                    "nevra": "bash-5.2-1.fc44.x86_64",
                    "summary": "GNU shell",
                },
                {
                    "name": "zlib-ng",
                    "epoch": 0,
                    "version": "2.2",
                    "release": "1.fc44",
                    "arch": "i686",
                    "repo_id": "@System",
                    "nevra": "zlib-ng-2.2-1.fc44.i686",
                    "summary": "Compression",
                    "is_installed": True,
                },
            )

        def close(self) -> None:
            self.closed = True

    client = _Client()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: client)
    ctx, out, _err = _make_ctx()
    rc = cli.cmd_list(ctx, Namespace(patterns=[], limit=0, json=True, pretty=False))
    assert rc == 0
    assert "is_installed" in captured_kwargs["package_attrs"]
    payload = json.loads(out.getvalue())
    assert len(payload["packages"]) == 2
    assert all(pkg["installed"] is True for pkg in payload["packages"])


# ---------------------------------------------------------------------------
# Argument parsing, dispatch, validation, sanitization, and error formatting
# ---------------------------------------------------------------------------


def test_global_json_and_pretty_before_subcommand_and_double_dash_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert cli._looks_like_cli_invocation(["--json", "repos"]) is True
    assert cli._looks_like_cli_invocation(["--", "list"]) is False
    assert cli._looks_like_cli_invocation(["pkg.rpm", "list"]) is False
    assert main_mod._looks_like_cli_argv(["--json", "repos"]) is True
    assert main_mod._looks_like_cli_argv(["--", "list"]) is False
    assert main_mod._looks_like_cli_argv(["pkg.rpm", "list"]) is False
    assert main_mod._looks_like_cli_argv(["-v"]) is False

    monkeypatch.setattr(
        cli, "detect_host_environment", lambda: HostEnvironment.traditional()
    )
    monkeypatch.setattr(
        cli,
        "discover_build_provenance",
        lambda _root: SimpleNamespace(source="git", commit="a", tree="b", dirty=False),
    )

    out = io.StringIO()
    err = io.StringIO()
    rc = cli.run_cli(
        ["--pretty", "diagnostics"],
        prog="dendro",
        version="2.27.0",
        identity="2.27.0",
        stdout=out,
        stderr=err,
    )
    assert rc == 0
    assert err.getvalue() == ""
    text = out.getvalue()
    assert "\n  " in text
    assert json.loads(text)["application"]["version"] == "2.27.0"


def test_cli_rejects_negative_limit_nul_bytes_and_blank_patterns() -> None:
    ctx, _out, err = _make_ctx()
    assert (
        cli.cmd_search(
            ctx,
            Namespace(query="a", installed=False, limit=-1, json=False, pretty=False),
        )
        == 2
    )
    assert "0 or greater" in err.getvalue()

    ctx, _out, err = _make_ctx()
    assert (
        cli.cmd_search(
            ctx,
            Namespace(
                query="a\x00b", installed=False, limit=1, json=False, pretty=False
            ),
        )
        == 2
    )
    assert "NUL" in err.getvalue()

    ctx, _out, err = _make_ctx()
    assert (
        cli.cmd_list(ctx, Namespace(patterns=["  "], limit=0, json=False, pretty=False))
        == 2
    )
    assert "empty" in err.getvalue()

    ctx, _out, err = _make_ctx()
    assert (
        cli.cmd_list(ctx, Namespace(patterns=[], limit=-3, json=False, pretty=False))
        == 2
    )

    parser = cli.build_cli_parser()
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["search", "foo", "--limit", "-5"])
    assert excinfo.value.code == 2

    # allow_abbrev=False prevents ambiguous prefix matching.
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["repos", "--enab"])
    assert excinfo.value.code == 2


def test_manifest_without_subcommand_prints_manifest_help_to_stderr() -> None:
    out = io.StringIO()
    err = io.StringIO()
    rc = cli.run_cli(["manifest"], stdout=out, stderr=err)
    assert rc == 2
    assert out.getvalue() == ""
    assert "manifest export" in err.getvalue() or "export" in err.getvalue()
    assert "diagnostics" not in err.getvalue()


def test_text_output_strips_ansi_and_control_sequences(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evil_repo = DnfRepository(
        identifier="bad\x1b[31mrepo",
        name="Name\x1b]0;title\x07\nInjected",
        enabled=True,
        baseurl="",
        repo_file="",
    )

    class _Client:
        def list_repositories(self) -> tuple[DnfRepository, ...]:
            return (evil_repo,)

        def close(self) -> None:
            return None

    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: _Client())
    ctx, out, _err = _make_ctx()
    assert (
        cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False)) == 0
    )
    rendered = out.getvalue()
    assert "\x1b" not in rendered
    assert "\x07" not in rendered
    assert rendered.count("\n") == 1


def test_daemon_error_includes_title_and_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Client:
        closed = False

        def list_repositories(self) -> tuple[DnfRepository, ...]:
            raise Dnf5DaemonUnavailable("Daemon timeout", "no reply within 30s")

        def close(self) -> None:
            self.closed = True
            raise RuntimeError("close glitch")

    client = _Client()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: client)
    ctx, _out, err = _make_ctx()
    assert (
        cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False)) == 1
    )
    assert client.closed is True
    assert "Daemon timeout: no reply within 30s" in err.getvalue()


def test_broken_submodule_of_installed_package_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli, "detect_host_environment", lambda: HostEnvironment.traditional()
    )

    class _BrokenSubmodule:
        def __init__(self) -> None:
            # `json` is always installed; a missing submodule is a broken import path.
            raise ModuleNotFoundError(
                "No module named 'json.nonexistent_sub'",
                name="json.nonexistent_sub",
            )

    monkeypatch.setattr(cli, "_dnf_client_factory", lambda: _BrokenSubmodule)
    ctx, _out, _err = _make_ctx()
    with pytest.raises(ModuleNotFoundError, match=r"json\.nonexistent_sub"):
        cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False))


def test_manifest_export_atomic_write_and_dash_stdout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        cli,
        "_load_manifest_api",
        lambda: {
            "ManifestExportOptions": lambda **kw: SimpleNamespace(**kw),
            "collect_system_manifest": lambda: object(),
            "manifest_to_dict": lambda _m, _o: {"ok": True},
        },
    )

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    # `-o -` writes JSON directly to stdout without creating a `-` file.
    monkeypatch.chdir(out_dir)
    ctx, out, err = _make_ctx()
    rc = cli.cmd_manifest_export(
        ctx,
        Namespace(
            output="-",
            pretty=False,
            no_user_rpms=False,
            no_third_party_repos=False,
            no_rpm_ostree=False,
            no_flatpaks=False,
        ),
    )
    assert rc == 0
    assert err.getvalue() == ""
    assert json.loads(out.getvalue()) == {"ok": True}
    assert not (out_dir / "-").exists()

    # Failed atomic replace preserves existing file and leaves no temp file.
    target = out_dir / "manifest.json"
    target.write_text('{"previous": true}\n', encoding="utf-8")

    def _fail_replace(_src: str, _dst: Path) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(cli.os, "replace", _fail_replace)
    ctx, _out, err = _make_ctx()
    rc = cli.cmd_manifest_export(
        ctx,
        Namespace(
            output=str(target),
            pretty=False,
            no_user_rpms=False,
            no_third_party_repos=False,
            no_rpm_ostree=False,
            no_flatpaks=False,
        ),
    )
    assert rc == 1
    assert "simulated replace failure" in err.getvalue()
    assert target.read_text(encoding="utf-8") == '{"previous": true}\n'
    assert list(out_dir.iterdir()) == [target]


def test_run_cli_handles_keyboard_interrupt_and_broken_pipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed = {"flag": False}

    class _InterruptClient:
        def list_repositories(self) -> tuple[DnfRepository, ...]:
            raise KeyboardInterrupt

        def close(self) -> None:
            closed["flag"] = True

    monkeypatch.setattr(
        cli, "_require_daemon_queries", lambda _ctx, _action: _InterruptClient()
    )
    out = io.StringIO()
    err = io.StringIO()
    assert cli.run_cli(["repos"], stdout=out, stderr=err) == 130
    assert closed["flag"] is True

    class _BrokenOut:
        def write(self, _s: str) -> int:
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self) -> None:
            raise BrokenPipeError(32, "Broken pipe")

    monkeypatch.setattr(
        cli, "detect_host_environment", lambda: HostEnvironment.traditional()
    )
    monkeypatch.setattr(
        cli,
        "discover_build_provenance",
        lambda _root: SimpleNamespace(source="git", commit="", tree="", dirty=False),
    )
    assert cli.run_cli(["diagnostics"], stdout=_BrokenOut(), stderr=io.StringIO()) == 1


def test_cli_parser_disables_color_on_python_314(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli.sys, "version_info", (3, 13, 5))
    assert "color" not in cli._parser_common_kwargs()
    monkeypatch.setattr(cli.sys, "version_info", (3, 14, 0))
    assert cli._parser_common_kwargs()["color"] is False


# ---------------------------------------------------------------------------
# Entry point (dendro/main.py)
# ---------------------------------------------------------------------------


def test_main_keeps_sigint_handler_intact_for_cli_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_handler: dict[str, Any] = {}

    def _sentinel(_sig: int, _frame: Any) -> None:
        return None

    prev = signal.signal(signal.SIGINT, _sentinel)
    try:

        def _fake_run_cli(*_a: Any, **_kw: Any) -> int:
            seen_handler["handler"] = signal.getsignal(signal.SIGINT)
            return 0

        monkeypatch.setattr(cli, "run_cli", _fake_run_cli)
        assert main_mod.main(["diagnostics"]) == 0
        assert seen_handler["handler"] is _sentinel
    finally:
        signal.signal(signal.SIGINT, prev)


def test_main_rejects_blank_file_uri_and_nul_rpm_arguments() -> None:
    assert main_mod._normalize_rpm_cli_path("FILE://LOCALHOST/tmp/a%20b.rpm") == (
        "/tmp/a b.rpm"
    )
    assert (
        main_mod._normalize_rpm_cli_path("file://remote.example/tmp/a.rpm")
        == "file://remote.example/tmp/a.rpm"
    )

    for bad_arg in ("", "   ", "file://", "file://localhost", "bad\x00.rpm"):
        with pytest.raises(SystemExit) as excinfo:
            main_mod.main([bad_arg])
        assert excinfo.value.code == 2


def test_main_help_mentions_read_only_cli_subcommands(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main_mod.main(["--help"])
    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    for cmd in cli.READ_ONLY_COMMANDS:
        assert cmd in help_text


def test_activate_saved_language_propagates_import_error_but_handles_runtime_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def _fail_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "dendro.ui.i18n":
            raise ModuleNotFoundError("broken i18n", name="dendro.ui.i18n")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _fail_import)
    with pytest.raises(ModuleNotFoundError, match="broken i18n"):
        main_mod._activate_saved_language()
    monkeypatch.undo()

    fake_ui_i18n = SimpleNamespace(install=lambda _loc: None)
    fake_settings = SimpleNamespace(
        get_app_settings=lambda: (_ for _ in ()).throw(OSError("unreadable settings"))
    )
    monkeypatch.setitem(sys.modules, "dendro.ui.i18n", fake_ui_i18n)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "dendro.core.settings", fake_settings)  # type: ignore[arg-type]
    main_mod._activate_saved_language()


def test_qt_logging_prefix_matching_respects_category_boundary() -> None:
    env = {"QT_LOGGING_RULES": "qt.qpa.wayland_custom=false"}
    rules = main_mod._configure_qt_logging_environment(env, debug_flag=True)
    assert rules is not None
    assert "qt.qpa.wayland.debug=true" in rules
    assert "qt.qpa.wayland_custom=false" in rules


def test_handle_uncaught_exception_skips_gui_on_worker_thread_and_reentrancy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    imported = {"qt": False}
    real_import = builtins.__import__

    def _watch_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("PyQt6"):
            imported["qt"] = True
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _watch_import)

    # Worker thread must never attempt to touch QMessageBox / import PyQt6.
    def _worker() -> None:
        main_mod.handle_uncaught_exception(RuntimeError, RuntimeError("bg boom"), None)

    t = threading.Thread(target=_worker)
    t.start()
    t.join(timeout=5)
    assert not imported["qt"]
    assert "bg boom" in capsys.readouterr().err

    # Re-entrant invocation must not touch Qt either.
    monkeypatch.setattr(main_mod, "_IN_EXCEPTHOOK", True)
    main_mod.handle_uncaught_exception(RuntimeError, RuntimeError("reentrant"), None)
    assert not imported["qt"]
    assert "reentrant" in capsys.readouterr().err


def test_diagnostics_runs_under_python_dash_S() -> None:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, "-S", "-m", "dendro", "diagnostics", "--json"],
        cwd=PROJECT_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["application"]["name"] == "dendro"
    assert "executable" in payload["helpers"]["repository_helper"]


# ---------------------------------------------------------------------------
# Bash completion (data/dendro.bash) and man page (data/dendro.1)
# ---------------------------------------------------------------------------


def test_bash_completion_supports_subcommands_flags_and_spaces(tmp_path: Path) -> None:
    (tmp_path / "my pkg.RPM").touch()
    (tmp_path / "report.json").touch()

    top = _complete("dendro", "", cwd=tmp_path)
    for cmd in cli.READ_ONLY_COMMANDS:
        assert cmd in top
    assert "my pkg.RPM" in top

    assert _complete("dendro", "diag", cwd=tmp_path) == ["diagnostics"]
    assert _complete("dendro", "manifest", "", cwd=tmp_path) == [
        "export",
        "-h",
        "--help",
    ]
    export_opts = _complete("dendro", "manifest", "export", "--no-", cwd=tmp_path)
    assert "--no-flatpaks" in export_opts
    assert "--no-user-rpms" in export_opts

    out_files = _complete("dendro", "manifest", "export", "-o", "", cwd=tmp_path)
    assert "report.json" in out_files

    assert "--enabled-only" in _complete("dendro", "repos", "--", cwd=tmp_path)
    assert "--security" in _complete("dendro", "updates", "--", cwd=tmp_path)
    assert "--installed" in _complete("dendro", "search", "--", cwd=tmp_path)
    assert _complete("dendro", "search", "--limit", "", cwd=tmp_path) == []
    assert "--limit" in _complete("dendro", "list", "--", cwd=tmp_path)
    assert _complete("dendro", "foo.rpm", "", cwd=tmp_path) == []


def test_man_page_documents_commands_helpers_exit_status_and_valid_sections() -> None:
    text = MAN_PAGE.read_text(encoding="utf-8")
    assert text.startswith('.TH DENDRO 1 "2026-12-15"')
    for section in (
        "NAME",
        "SYNOPSIS",
        "DESCRIPTION",
        "OPTIONS",
        "COMMANDS",
        "ARGUMENTS",
        "EXIT STATUS",
        "ENVIRONMENT",
        "FILES",
        "SEE ALSO",
    ):
        assert re.search(rf"^\.SH {re.escape(section)}$", text, re.MULTILINE), section
    for cmd in cli.READ_ONLY_COMMANDS:
        assert cmd in text, f"man page missing command {cmd!r}"
    assert "manifest export" in text
    for helper in (
        r"dendro\-repo\-helper",
        r"dendro\-versionlock\-helper",
        r"dendro\-mark\-helper",
    ):
        assert helper in text, f"man page missing helper {helper}"
    for env_var in ("DENDRO_LOCALE_DIR", "DENDRO_DEBUG", "DENDRO_DISABLE_ANIMATIONS"):
        assert env_var in text
