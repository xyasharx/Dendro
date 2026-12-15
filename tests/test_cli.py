"""Tests for Dendro's read-only CLI commands."""

from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from dendro import cli
from dendro.core.dnf5daemon_types import Dnf5DaemonUnavailable
from dendro.core.host_environment import HostEnvironment, HostEnvironmentKind


class _Buf:
    def __init__(self) -> None:
        self.parts: list[str] = []

    def write(self, s: str) -> str:
        self.parts.append(s)
        return s

    def flush(self) -> None:
        return None

    def text(self) -> str:
        return "".join(self.parts)


def _ctx() -> tuple[cli.CliContext, _Buf, _Buf]:
    out = _Buf()
    err = _Buf()
    return (
        cli.CliContext(
            prog="dendro",
            version="9.9.9",
            identity="9.9.9 (abc)",
            stdout=out,
            stderr=err,
        ),
        out,
        err,
    )


def test_cli_module_imports_cleanly() -> None:
    # The CLI module must stay importable without importing the GUI.
    assert callable(cli.run_cli)
    assert "diagnostics" in cli.READ_ONLY_COMMANDS


def test_looks_like_cli_invocation() -> None:
    assert cli._looks_like_cli_invocation(["diagnostics"]) is True
    assert cli._looks_like_cli_invocation(["manifest", "export"]) is True
    assert cli._looks_like_cli_invocation(["--json", "repos"]) is True
    assert cli._looks_like_cli_invocation(["--version"]) is False
    assert cli._looks_like_cli_invocation(["--debug"]) is False
    assert cli._looks_like_cli_invocation(["foo.rpm"]) is False
    assert cli._looks_like_cli_invocation([]) is False


def test_build_cli_parser_has_expected_commands() -> None:
    parser = cli.build_cli_parser(prog="dendro")
    args = parser.parse_args(["diagnostics", "--json"])
    assert args.command == "diagnostics"
    assert args.json is True

    args = parser.parse_args(["manifest", "export", "-o", "/tmp/out.json"])
    assert args.command == "manifest"
    assert args.manifest_command == "export"
    assert args.output == "/tmp/out.json"

    args = parser.parse_args(["search", "kernel", "--installed", "--limit", "5"])
    assert args.command == "search"
    assert args.query == "kernel"
    assert args.installed is True
    assert args.limit == 5

    args = parser.parse_args(["updates", "--security", "--refresh"])
    assert args.command == "updates"
    assert args.security is True
    assert args.refresh is True


def test_diagnostics_command_json(monkeypatch: pytest.MonkeyPatch) -> None:
    env = HostEnvironment.traditional(
        os_pretty_name="Fedora Linux 43 (Workstation Edition)"
    )
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)
    monkeypatch.setattr(
        cli,
        "discover_build_provenance",
        lambda _root: SimpleNamespace(
            source="git",
            commit="abcdef1234567890",
            tree="deadbeef",
            dirty=False,
        ),
    )

    ctx, out, err = _ctx()
    rc = cli.cmd_diagnostics(ctx, Namespace(json=True, pretty=False))
    assert rc == 0
    payload = json.loads(out.text())
    assert payload["application"]["version"] == "9.9.9"
    assert payload["application"]["commit"] == "abcdef1234567890"
    assert payload["application"]["source"] == "git"
    assert payload["host"]["kind"] == "traditional_fedora"
    assert payload["host"]["supports_dnf5_daemon_queries"] is True
    assert "repository_helper" in payload["helpers"]
    assert err.text() == ""


def test_diagnostics_command_text(monkeypatch: pytest.MonkeyPatch) -> None:
    env = HostEnvironment(
        kind=HostEnvironmentKind.ATOMIC_OSTREE,
        os_pretty_name="Fedora Silverblue 43",
        ostree_booted=True,
        usr_read_only=True,
    )
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)
    monkeypatch.setattr(
        cli,
        "discover_build_provenance",
        lambda _root: SimpleNamespace(source="git", commit="", tree="", dirty=False),
    )

    ctx, out, _err = _ctx()
    rc = cli.cmd_diagnostics(ctx, Namespace(json=False, pretty=False))
    assert rc == 0
    text = out.text()
    assert "Dendro 9.9.9 (abc)" in text
    assert "atomic_ostree" in text
    assert "supports_dnf5_daemon_mutations: no" in text
    assert "Native workflow" in text or "Recommended native workflows" in text


def test_manifest_export_writes_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class _Manifest:
        pass

    fake_manifest = _Manifest()
    captured: dict[str, object] = {}

    def fake_collect() -> object:
        return fake_manifest

    def fake_to_dict(manifest: object, options: object) -> dict[str, object]:
        captured["manifest"] = manifest
        captured["options"] = options
        return {"schema_version": 1, "ok": True}

    monkeypatch.setattr(
        cli,
        "_load_manifest_api",
        lambda: {
            "ManifestExportOptions": lambda **kw: SimpleNamespace(**kw),
            "collect_system_manifest": fake_collect,
            "manifest_to_dict": fake_to_dict,
        },
    )

    out_file = tmp_path / "manifest.json"
    ctx, out, err = _ctx()
    rc = cli.cmd_manifest_export(
        ctx,
        Namespace(
            no_user_rpms=False,
            no_third_party_repos=False,
            no_flatpaks=True,
            no_rpm_ostree=False,
            output=str(out_file),
            pretty=True,
        ),
    )
    assert rc == 0
    assert captured["manifest"] is fake_manifest
    assert out_file.exists()
    payload = json.loads(out_file.read_text())
    assert payload["schema_version"] == 1
    assert out.text().strip() == str(out_file)
    assert err.text() == ""


class _FakeRepo:
    def __init__(self, rid: str, name: str, enabled: bool) -> None:
        self.id = rid
        self.name = name
        self.enabled = enabled
        self.type = "remote"
        self.baseurl = ("https://example.invalid/$basearch",)
        self.metalink = ""
        self.mirrorlist = ""
        self.repofile = "/etc/yum.repos.d/example.repo"
        self.gpgcheck = True


class _FakeClient:
    def __init__(self) -> None:
        self.closed = False

    def list_repositories(self):
        return [
            _FakeRepo("fedora", "Fedora 43", True),
            _FakeRepo("rpmfusion", "RPM Fusion", False),
        ]

    def list_available_updates(self, *, refresh: bool = False):
        return [
            SimpleNamespace(
                name="bash",
                arch="x86_64",
                evr="5.3-1.fc43",
                version="5.3",
                release="1.fc43",
                epoch="0",
                repository="updates",
                summary="The GNU Bourne Again shell",
            )
        ]

    def list_available_updates_with_security_advisories(self, *, refresh: bool = False):
        return self.list_available_updates(refresh=refresh), [
            SimpleNamespace(
                advisoryid="FEDORA-2026-1",
                name="FEDORA-2026-1",
                title="bash fix",
                type="security",
                severity="Important",
            )
        ]

    def list_packages_fd(self, **kwargs):
        self.last_list_kwargs = kwargs
        if kwargs.get("scope") == "installed":
            return (
                {
                    "name": "bash",
                    "epoch": "0",
                    "version": "5.2",
                    "release": "1.fc43",
                    "arch": "x86_64",
                    "nevra": "bash-5.2-1.fc43.x86_64",
                    "repo_id": "@System",
                    "summary": "The GNU Bourne Again shell",
                },
            )
        return (
            {
                "name": "ripgrep",
                "epoch": "0",
                "version": "14.1.0",
                "release": "1.fc43",
                "arch": "x86_64",
                "nevra": "ripgrep-14.1.0-1.fc43.x86_64",
                "repo_id": "fedora",
                "summary": "Fast grep",
            },
        )

    def close(self) -> None:
        self.closed = True


def test_repos_command_json(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: fake)
    ctx, out, err = _ctx()
    rc = cli.cmd_repos(ctx, Namespace(json=True, pretty=False, enabled_only=False))
    assert rc == 0
    payload = json.loads(out.text())
    assert payload[0]["id"] == "fedora"
    assert payload[0]["enabled"] is True
    assert payload[1]["enabled"] is False
    assert fake.closed is True
    assert err.text() == ""


def test_updates_command_text(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: fake)
    ctx, out, err = _ctx()
    rc = cli.cmd_updates(
        ctx, Namespace(json=False, pretty=False, security=False, refresh=False)
    )
    assert rc == 0
    text = out.text()
    assert "Available updates: 1" in text
    assert "bash.x86_64" in text
    assert "5.3-1.fc43" in text
    assert fake.closed is True
    assert err.text() == ""


def test_updates_command_json_security(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: fake)
    ctx, out, _err = _ctx()
    rc = cli.cmd_updates(
        ctx, Namespace(json=True, pretty=False, security=True, refresh=True)
    )
    assert rc == 0
    payload = json.loads(out.text())
    assert len(payload["updates"]) == 1
    assert payload["advisories"][0]["advisoryid"] == "FEDORA-2026-1"


def test_search_command_available(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setattr(
        cli, "detect_host_environment", lambda: HostEnvironment.traditional()
    )
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: fake)
    ctx, out, err = _ctx()
    rc = cli.cmd_search(
        ctx,
        Namespace(query="ripgrep", installed=False, limit=50, json=False, pretty=False),
    )
    assert rc == 0
    text = out.text()
    assert "ripgrep-14.1.0-1.fc43.x86_64" in text
    assert "Fast grep" in text
    assert fake.last_list_kwargs["scope"] == "available"
    assert fake.last_list_kwargs["patterns"] == ("*ripgrep*",)
    assert err.text() == ""


def test_search_command_rejects_empty_query(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli, "detect_host_environment", lambda: HostEnvironment.traditional()
    )
    ctx, _out, err = _ctx()
    rc = cli.cmd_search(
        ctx, Namespace(query="  ", installed=False, limit=50, json=False, pretty=False)
    )
    assert rc == 2
    assert "must not be empty" in err.text()


def test_list_command_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeClient()
    monkeypatch.setattr(
        cli, "detect_host_environment", lambda: HostEnvironment.traditional()
    )
    monkeypatch.setattr(cli, "_require_daemon_queries", lambda _ctx, _action: fake)
    ctx, out, err = _ctx()
    rc = cli.cmd_list(
        ctx, Namespace(patterns=["bash"], limit=0, json=False, pretty=False)
    )
    assert rc == 0
    assert "bash-5.2-1.fc43.x86_64" in out.text()
    assert fake.last_list_kwargs["scope"] == "installed"
    assert fake.last_list_kwargs["patterns"] == ("bash",)
    assert err.text() == ""


def test_run_cli_version() -> None:
    rc = cli.run_cli(
        ["--version"], prog="dendro", version="1.2.3", identity="1.2.3 (deadbeef)"
    )
    assert rc == 0


def test_run_cli_manifest_without_subcommand_shows_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli.run_cli(["manifest"], prog="dendro", version="1.2.3", identity="1.2.3")
    captured = capsys.readouterr()
    assert rc == 2
    assert "manifest" in captured.out.lower() or "manifest" in captured.err.lower()


def test_run_cli_diagnostics_end_to_end(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env = HostEnvironment.traditional(os_pretty_name="Fedora Linux 43")
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)
    monkeypatch.setattr(
        cli,
        "discover_build_provenance",
        lambda _root: SimpleNamespace(
            source="git", commit="abc", tree="def", dirty=False
        ),
    )
    rc = cli.run_cli(
        ["diagnostics", "--json"],
        prog="dendro",
        version="1.2.3",
        identity="1.2.3 (abc)",
    )
    captured = capsys.readouterr()
    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["host"]["kind"] == "traditional_fedora"
    assert payload["application"]["version"] == "1.2.3"


def test_run_cli_version_prints_identity(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.run_cli(
        ["--version"], prog="dendro", version="1.2.3", identity="1.2.3 (deadbeef)"
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "dendro 1.2.3 (deadbeef)" in captured.out


def test_repos_command_unavailable_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    env = HostEnvironment(
        kind=HostEnvironmentKind.ATOMIC_OSTREE,
        os_pretty_name="Fedora Silverblue 43",
        ostree_booted=True,
        usr_read_only=True,
    )
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)
    ctx, _out, err = _ctx()
    rc = cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False))
    assert rc == 1
    assert "disabled" in err.text().lower() or "dnf5" in err.text().lower()


def test_parser_has_read_only_subcommands_only() -> None:
    parser = cli.build_cli_parser(prog="dendro")
    # argparse stores subparsers in _actions
    subparsers = [
        a
        for a in parser._actions
        if getattr(a, "choices", None) and isinstance(a.choices, dict)
    ]
    assert subparsers, "expected a subcommand parser"
    commands = set(subparsers[0].choices.keys())
    assert commands == {"diagnostics", "manifest", "repos", "search", "updates", "list"}
    # No mutation/transaction commands.
    forbidden = {
        "install",
        "remove",
        "update",
        "upgrade",
        "downgrade",
        "apply",
        "transaction",
    }
    assert commands.isdisjoint(forbidden)


def test_run_cli_rejects_unknown_command() -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.run_cli(["install", "foo"], prog="dendro", version="1", identity="1")
    assert excinfo.value.code == 2


def test_manifest_subcommand_requires_export() -> None:
    rc = cli.run_cli(["manifest"], prog="dendro", version="1", identity="1")
    assert rc == 2


def test_repos_command_reports_dnf5daemon_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = HostEnvironment.traditional(os_pretty_name="Fedora Linux 43")
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)

    class _UnavailableClient:
        def __init__(self) -> None:
            raise Dnf5DaemonUnavailable("DNF5 daemon is unavailable", "service missing")

    monkeypatch.setattr(cli, "_dnf_client_factory", lambda: _UnavailableClient)

    ctx, _out, err = _ctx()
    rc = cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False))
    assert rc == 1
    text = err.text()
    assert "DNF5 daemon is unavailable" in text
    assert "service missing" in text


def test_repos_command_does_not_swallow_internal_module_import_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = HostEnvironment.traditional(os_pretty_name="Fedora Linux 43")
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)

    class _BrokenClient:
        def __init__(self) -> None:
            raise ModuleNotFoundError(
                "No module named 'dendro.core.broken'", name="dendro.core.broken"
            )

    monkeypatch.setattr(cli, "_dnf_client_factory", lambda: _BrokenClient)

    ctx, _out, _err = _ctx()
    with pytest.raises(ModuleNotFoundError) as excinfo:
        cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False))
    assert excinfo.value.name == "dendro.core.broken"


def test_repos_command_reports_missing_external_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = HostEnvironment.traditional(os_pretty_name="Fedora Linux 43")
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)

    class _MissingDepClient:
        def __init__(self) -> None:
            raise ModuleNotFoundError("No module named 'jeepney'", name="jeepney")

    monkeypatch.setattr(cli, "_dnf_client_factory", lambda: _MissingDepClient)

    ctx, _out, err = _ctx()
    rc = cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False))
    assert rc == 1
    text = err.text()
    assert "unavailable" in text.lower()
    assert "jeepney" in text


def test_repos_command_propagates_programming_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = HostEnvironment.traditional(os_pretty_name="Fedora Linux 43")
    monkeypatch.setattr(cli, "detect_host_environment", lambda: env)

    class _BuggyClient:
        def list_repositories(self):
            raise TypeError("bad call")

        def close(self):
            return None

    monkeypatch.setattr(cli, "_dnf_client_factory", lambda: _BuggyClient)

    ctx, _out, _err = _ctx()
    with pytest.raises(TypeError, match="bad call"):
        cli.cmd_repos(ctx, Namespace(json=False, pretty=False, enabled_only=False))


def test_manifest_export_reports_missing_external_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _broken_load() -> dict[str, object]:
        raise ModuleNotFoundError("No module named 'jeepney'", name="jeepney")

    monkeypatch.setattr(cli, "_load_manifest_api", _broken_load)
    ctx, _out, err = _ctx()
    rc = cli.cmd_manifest_export(
        ctx,
        Namespace(
            output=None,
            json=True,
            pretty=False,
            no_user_rpms=False,
            no_third_party_repos=False,
            no_flatpaks=False,
            no_rpm_ostree=False,
        ),
    )
    assert rc == 1
    assert "jeepney" in err.text()


def test_manifest_export_propagates_internal_import_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _broken_load() -> dict[str, object]:
        raise ModuleNotFoundError(
            "No module named 'dendro.core.system_manifest'",
            name="dendro.core.system_manifest",
        )

    monkeypatch.setattr(cli, "_load_manifest_api", _broken_load)
    ctx, _out, _err = _ctx()
    with pytest.raises(ModuleNotFoundError):
        cli.cmd_manifest_export(
            ctx,
            Namespace(
                output=None,
                json=True,
                pretty=False,
                no_user_rpms=False,
                no_third_party_repos=False,
                no_flatpaks=False,
                no_rpm_ostree=False,
            ),
        )


def test_main_cli_dispatch_does_not_import_gui_for_diagnostics(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import dendro.main as main_mod

    monkeypatch.setattr(main_mod, "APPLICATION_VERSION", "1.2.3")
    monkeypatch.setattr(main_mod, "APPLICATION_IDENTITY", "1.2.3 (abc)")
    monkeypatch.setattr(
        cli,
        "detect_host_environment",
        lambda: HostEnvironment.traditional(os_pretty_name="Fedora Linux 43"),
    )
    monkeypatch.setattr(
        cli,
        "discover_build_provenance",
        lambda _root: SimpleNamespace(
            source="git", commit="abc", tree="def", dirty=False
        ),
    )
    monkeypatch.setattr(main_mod.sys, "argv", ["dendro", "diagnostics", "--json"])

    rc = main_mod.main()
    captured = capsys.readouterr()
    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["application"]["identity"] == "1.2.3 (abc)"
    assert "PyQt6" not in captured.err


def test_main_non_cli_version_still_works_without_cli_import(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import builtins

    import dendro.main as main_mod

    monkeypatch.setattr(main_mod, "APPLICATION_VERSION", "1.2.3")
    monkeypatch.setattr(main_mod, "APPLICATION_IDENTITY", "1.2.3 (abc)")
    monkeypatch.setattr(main_mod.sys, "argv", ["dendro", "--version"])

    real_import = builtins.__import__

    def _guard(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "dendro.cli" or (name == "dendro" and "cli" in (fromlist or ())):
            raise AssertionError("cli module must not be imported for --version")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _guard)

    rc = main_mod.main()
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out.strip() == "dendro 1.2.3 (abc)"


def test_dnf5_daemon_client_exposes_cli_used_methods() -> None:
    # Real interface check (no mocked whole module): CLI relies on these names.
    from dendro.core.dnf5daemon import Dnf5DaemonClient

    for name in (
        "list_repositories",
        "list_available_updates",
        "list_available_updates_with_security_advisories",
        "list_packages_fd",
        "close",
    ):
        assert callable(getattr(Dnf5DaemonClient, name, None))


def test_real_manifest_api_can_render_manifest_dict() -> None:
    # Real interface test (no module-level mocking): the manifest API used by the
    # CLI must accept the options object and return a JSON-serializable dict.
    from dendro.core.system_manifest import (
        ManifestExportOptions,
        SystemManifest,
        manifest_to_dict,
    )

    payload = manifest_to_dict(
        SystemManifest(
            schema_version=1,
            generated_at="2026-01-01T00:00:00+00:00",
            dendro_version="2.27.0",
            host_os="Fedora Linux 43",
            releasever="43",
            architecture="x86_64",
            environment_kind="traditional_fedora",
        ),
        ManifestExportOptions(include_flatpaks=False),
    )
    assert payload["schema_version"] == 1
    assert payload["host"]["os"] == "Fedora Linux 43"
    assert payload["host"]["environment"] == "traditional_fedora"
    assert isinstance(payload["rpm"]["user_installed"], list)
    assert "flatpak" not in payload  # omitted when include_flatpaks=False


def test_main_cli_dispatch_missing_cli_module_returns_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import builtins

    import dendro.main as main_mod

    monkeypatch.setattr(main_mod, "APPLICATION_VERSION", "1.2.3")
    monkeypatch.setattr(main_mod, "APPLICATION_IDENTITY", "1.2.3 (abc)")
    monkeypatch.setattr(main_mod.sys, "argv", ["dendro", "diagnostics"])

    real_import = builtins.__import__

    def _missing_cli(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "dendro.cli":
            raise ModuleNotFoundError("No module named 'dendro.cli'", name="dendro.cli")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _missing_cli)

    rc = main_mod.main()
    captured = capsys.readouterr()
    assert rc == 2
    assert "CLI module is not available" in captured.err


def test_main_dispatch_command_names_cover_cli_read_only_commands() -> None:
    # main.py keeps a small local allowlist to avoid importing cli on non-CLI
    # invocations (so --version works in minimal bundles). Keep them in sync.
    main_src = Path("dendro/main.py").read_text(encoding="utf-8")
    for cmd in cli.READ_ONLY_COMMANDS:
        assert f'"{cmd}"' in main_src, f"main.py dispatch is missing {cmd!r}"
