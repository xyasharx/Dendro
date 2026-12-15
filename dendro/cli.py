"""Noninteractive read-only CLI commands for Dendro.

These commands expose carefully scoped inspection/diagnostics surfaces without
starting the GUI. They intentionally do NOT provide package mutation commands.
If a transaction interface is ever added, it must reuse the same DNF5-daemon
plan/confirm boundary as the UI and require explicit noninteractive
confirmation before applying changes.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dendro.core.build_provenance import (
    discover_build_provenance,
)
from dendro.core.dnf5daemon_types import Dnf5DaemonError
from dendro.core.host_environment import detect_host_environment

READ_ONLY_COMMANDS: tuple[str, ...] = (
    "diagnostics",
    "manifest",
    "repos",
    "search",
    "updates",
    "list",
)


@dataclass(frozen=True, slots=True)
class CliContext:
    prog: str
    version: str
    identity: str
    stdout: Any = None
    stderr: Any = None

    def out(self) -> Any:
        return self.stdout if self.stdout is not None else sys.stdout

    def err(self) -> Any:
        return self.stderr if self.stderr is not None else sys.stderr


def _emit(ctx: CliContext, text: str = "") -> None:
    print(text, file=ctx.out())


def _emit_err(ctx: CliContext, text: str) -> None:
    print(text, file=ctx.err())


def _json_dump(data: Any, *, pretty: bool = False) -> str:
    return json.dumps(
        data,
        indent=2 if pretty else None,
        sort_keys=False,
        ensure_ascii=False,
    )


def _load_manifest_api() -> dict[str, Any]:
    # Local import: keeps basic CLI startup light and avoids circular surprises.
    from dendro.core.system_manifest import (
        ManifestExportOptions,
        collect_system_manifest,
        manifest_to_dict,
    )

    return {
        "ManifestExportOptions": ManifestExportOptions,
        "collect_system_manifest": collect_system_manifest,
        "manifest_to_dict": manifest_to_dict,
    }


def _dnf_client_factory() -> Any:
    from dendro.core.dnf5daemon import Dnf5DaemonClient

    return Dnf5DaemonClient


def _safe_close(client: Any) -> None:
    close = getattr(client, "close", None)
    if not callable(close):
        return
    try:
        close()
    except (Dnf5DaemonError, OSError, RuntimeError):
        # Best-effort cleanup: command result/diagnostic was already produced.
        return


def _is_internal_dendro_module(name: str | None) -> bool:
    return bool(name == "dendro" or (name or "").startswith("dendro."))


def _format_missing_dependency(exc: ModuleNotFoundError) -> str:
    missing = exc.name or str(exc)
    return f"Required dependency is not available: {missing}"


def _require_daemon_queries(ctx: CliContext, action: str) -> Any | None:
    env = detect_host_environment()
    if not env.supports_dnf5_daemon_queries:
        title, detail = env.dnf5_daemon_unavailable(action)
        _emit_err(ctx, f"{title}: {detail}")
        handoff = env.native_workflow_handoff()
        if handoff:
            _emit_err(ctx, "")
            _emit_err(ctx, handoff)
        return None
    try:
        return _dnf_client_factory()()
    except ModuleNotFoundError as exc:
        # A missing external runtime dependency (e.g. jeepney) is an
        # environment/installation issue. A missing/broken Dendro module is a
        # packaging/code bug and must propagate.
        if _is_internal_dendro_module(exc.name):
            raise
        _emit_err(ctx, f"DNF5 daemon is unavailable: {_format_missing_dependency(exc)}")
        return None
    except Dnf5DaemonError as exc:
        title = str(getattr(exc, "title", "") or "")
        detail = str(getattr(exc, "detail", "") or "")
        if title and detail and detail != title:
            _emit_err(ctx, f"{title}: {detail}")
        else:
            _emit_err(ctx, detail or title or str(exc))
        return None
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"DNF5 daemon is unavailable: {exc}")
        return None


def _host_payload(env: Any) -> dict[str, Any]:
    return {
        "kind": env.kind.value,
        "os_pretty_name": env.os_pretty_name,
        "os_variant_id": env.os_variant_id,
        "is_immutable_host": env.is_immutable_host,
        "bootc_composefs": env.bootc_composefs,
        "in_container": env.in_container,
        "container_booted_systemd": env.container_booted_systemd,
        "supports_dnf5_daemon_queries": env.supports_dnf5_daemon_queries,
        "supports_dnf5_daemon_mutations": env.supports_dnf5_daemon_mutations,
        "supports_dnf_cli_queries": env.supports_dnf_cli_queries,
        "supports_repository_helper": env.supports_repository_helper,
        "supports_versionlock_helper": env.supports_versionlock_helper,
        "supports_mark_helper": env.supports_mark_helper,
        "supports_flatpak_management": env.supports_flatpak_management,
        "supports_appimage_management": env.supports_appimage_management,
        "supports_rpmostree_readonly": env.supports_rpmostree_readonly,
        "supports_local_rpm_inspection": env.supports_local_rpm_inspection,
    }


def _helper_paths() -> dict[str, dict[str, Any]]:
    # Keep in sync with DEFAULT_HELPER_PATH in the runner modules.
    paths = {
        "repository_helper": "/usr/libexec/dendro-repo-helper",
        "versionlock_helper": "/usr/libexec/dendro-versionlock-helper",
        "mark_helper": "/usr/libexec/dendro-mark-helper",
    }
    payload: dict[str, dict[str, Any]] = {}
    for name, path in paths.items():
        p = Path(path)
        payload[name] = {"path": path, "exists": p.exists()}
    return payload


def cmd_diagnostics(ctx: CliContext, args: argparse.Namespace) -> int:
    env = detect_host_environment()
    provenance = discover_build_provenance(Path(__file__).resolve().parents[1])
    payload: dict[str, Any] = {
        "application": {
            "name": "dendro",
            "version": ctx.version,
            "identity": ctx.identity,
            "source": provenance.source,
            "commit": provenance.commit,
            "tree": provenance.tree,
            "dirty": provenance.dirty,
        },
        "host": _host_payload(env),
        "helpers": _helper_paths(),
    }
    handoff = env.native_workflow_handoff()
    if handoff:
        payload["native_workflow_handoff"] = handoff

    if args.json:
        _emit(ctx, _json_dump(payload, pretty=args.pretty))
        return 0

    app = payload["application"]
    _emit(ctx, f"Dendro {app['identity']}")
    _emit(ctx, f"Source: {app['source']}")
    if app["commit"]:
        _emit(ctx, f"Commit: {app['commit']}")
    if app["tree"]:
        _emit(ctx, f"Tree: {app['tree']}")
    if app["dirty"]:
        _emit(ctx, "Worktree: dirty")
    _emit(ctx, "")
    host = payload["host"]
    _emit(ctx, "Host:")
    _emit(ctx, f"  OS: {host['os_pretty_name'] or 'unknown'}")
    _emit(ctx, f"  Kind: {host['kind']}")
    _emit(ctx, f"  Immutable: {'yes' if host['is_immutable_host'] else 'no'}")
    _emit(ctx, f"  Container: {'yes' if host['in_container'] else 'no'}")
    _emit(ctx, "")
    _emit(ctx, "Capabilities:")
    for key in (
        "supports_dnf5_daemon_queries",
        "supports_dnf5_daemon_mutations",
        "supports_dnf_cli_queries",
        "supports_repository_helper",
        "supports_versionlock_helper",
        "supports_mark_helper",
        "supports_flatpak_management",
        "supports_appimage_management",
        "supports_rpmostree_readonly",
        "supports_local_rpm_inspection",
    ):
        _emit(ctx, f"  {key}: {'yes' if host[key] else 'no'}")
    _emit(ctx, "")
    _emit(ctx, "Helpers:")
    for name, info in payload["helpers"].items():
        state = "present" if info["exists"] else "missing"
        _emit(ctx, f"  {name}: {state} ({info['path']})")
    if handoff:
        _emit(ctx, "")
        _emit(ctx, handoff)
    return 0


def cmd_manifest_export(ctx: CliContext, args: argparse.Namespace) -> int:
    try:
        api = _load_manifest_api()
    except ModuleNotFoundError as exc:
        if _is_internal_dendro_module(exc.name):
            raise
        _emit_err(
            ctx, f"Manifest export is unavailable: {_format_missing_dependency(exc)}"
        )
        return 1

    manifest_export_options = api["ManifestExportOptions"]
    collect_system_manifest = api["collect_system_manifest"]
    manifest_to_dict = api["manifest_to_dict"]

    options = manifest_export_options(
        include_user_rpms=not args.no_user_rpms,
        include_third_party_repos=not args.no_third_party_repos,
        include_rpm_ostree=not args.no_rpm_ostree,
        include_flatpaks=not args.no_flatpaks,
    )

    try:
        manifest = collect_system_manifest()
    except ModuleNotFoundError as exc:
        if _is_internal_dendro_module(exc.name):
            raise
        _emit_err(
            ctx, f"Failed to collect system manifest: {_format_missing_dependency(exc)}"
        )
        return 1
    except Dnf5DaemonError as exc:
        _emit_err(ctx, f"Failed to collect system manifest: {exc}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to collect system manifest: {exc}")
        return 1

    payload = manifest_to_dict(manifest, options)

    output = getattr(args, "output", None)
    text = _json_dump(payload, pretty=args.pretty)
    if output:
        out_path = Path(output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            _emit_err(ctx, f"Failed to write manifest to {out_path}: {exc}")
            return 1
        _emit(ctx, str(out_path))
        return 0

    _emit(ctx, text)
    return 0


def _repo_to_dict(repo: Any) -> dict[str, Any]:
    return {
        "id": getattr(repo, "id", ""),
        "name": getattr(repo, "name", ""),
        "enabled": bool(getattr(repo, "enabled", False)),
        "type": getattr(repo, "type", ""),
        "baseurl": list(getattr(repo, "baseurl", ()) or ()),
        "metalink": getattr(repo, "metalink", "") or "",
        "mirrorlist": getattr(repo, "mirrorlist", "") or "",
        "repofile": getattr(repo, "repofile", "") or "",
        "gpgcheck": bool(getattr(repo, "gpgcheck", False)),
    }


def cmd_repos(ctx: CliContext, args: argparse.Namespace) -> int:
    client = _require_daemon_queries(ctx, "list DNF5 repositories")
    if client is None:
        return 1
    try:
        repos = client.list_repositories()
    except Dnf5DaemonError as exc:
        _emit_err(ctx, f"Failed to list repositories: {exc}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to list repositories: {exc}")
        return 1
    finally:
        _safe_close(client)

    items = [_repo_to_dict(repo) for repo in repos]
    if args.enabled_only:
        items = [r for r in items if r["enabled"]]

    if args.json:
        _emit(ctx, _json_dump(items, pretty=args.pretty))
        return 0

    if not items:
        _emit(ctx, "No repositories found.")
        return 0

    id_width = max(len("ID"), max(len(r["id"]) for r in items))
    state_width = len("disabled")
    for repo in items:
        state = "enabled" if repo["enabled"] else "disabled"
        name = repo["name"] or repo["id"]
        _emit(ctx, f"{repo['id']:<{id_width}}  {state:<{state_width}}  {name}")
    return 0


def _update_to_dict(record: Any) -> dict[str, Any]:
    return {
        "name": getattr(record, "name", ""),
        "arch": getattr(record, "arch", ""),
        "evr": getattr(record, "evr", ""),
        "version": getattr(record, "version", ""),
        "release": getattr(record, "release", ""),
        "epoch": getattr(record, "epoch", "0"),
        "repository": getattr(record, "repository", ""),
        "summary": getattr(record, "summary", ""),
    }


def cmd_updates(ctx: CliContext, args: argparse.Namespace) -> int:
    client = _require_daemon_queries(ctx, "check for DNF5 package updates")
    if client is None:
        return 1
    try:
        if args.security:
            updates, advisories = (
                client.list_available_updates_with_security_advisories(
                    refresh=args.refresh
                )
            )
        else:
            updates = client.list_available_updates(refresh=args.refresh)
            advisories = ()
    except Dnf5DaemonError as exc:
        _emit_err(ctx, f"Failed to check for updates: {exc}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to check for updates: {exc}")
        return 1
    finally:
        _safe_close(client)

    items = [_update_to_dict(u) for u in updates]
    advisory_items = [
        {
            "advisoryid": getattr(a, "advisoryid", ""),
            "name": getattr(a, "name", ""),
            "title": getattr(a, "title", ""),
            "type": getattr(a, "type", ""),
            "severity": getattr(a, "severity", ""),
        }
        for a in advisories
    ]

    if args.json:
        payload = {"updates": items, "advisories": advisory_items}
        _emit(ctx, _json_dump(payload, pretty=args.pretty))
        return 0

    if not items:
        _emit(ctx, "No updates available.")
        return 0

    _emit(ctx, f"Available updates: {len(items)}")
    for item in items:
        repo = f" [{item['repository']}]" if item["repository"] else ""
        _emit(ctx, f"  {item['name']}.{item['arch']}  {item['evr']}{repo}")
    if advisory_items:
        _emit(ctx, "")
        _emit(ctx, f"Security advisories: {len(advisory_items)}")
        for adv in advisory_items:
            label = adv["advisoryid"] or adv["name"]
            sev = f" ({adv['severity']})" if adv["severity"] else ""
            _emit(ctx, f"  {label}{sev} {adv['title']}".rstrip())
    return 0


def _search_pattern(query: str) -> str:
    text = (query or "").strip()
    if not text:
        return ""
    if any(ch in text for ch in ("*", "?", "[", "]")):
        return text
    return f"*{text}*"


def _package_record_to_dict(record: Any) -> dict[str, Any]:
    # list_packages_fd() returns raw dict records.
    if isinstance(record, dict):
        name = str(record.get("name") or "")
        epoch = str(record.get("epoch") or "0")
        version = str(record.get("version") or "")
        release = str(record.get("release") or "")
        arch = str(record.get("arch") or "")
        evr = f"{version}-{release}" if release else version
        if epoch and epoch != "0" and evr:
            evr = f"{epoch}:{evr}"
        nevra = str(record.get("nevra") or "")
        if not nevra and name and evr and arch:
            nevra = f"{name}-{evr}.{arch}"
        return {
            "name": name,
            "arch": arch,
            "evr": evr,
            "nevra": nevra,
            "repo": str(record.get("repo_id") or record.get("repo") or ""),
            "summary": str(record.get("summary") or ""),
            "installed": bool(record.get("is_installed", False)),
        }

    # Defensive fallback for unexpected record types.
    return {
        "name": str(getattr(record, "name", "")),
        "arch": str(getattr(record, "arch", "")),
        "evr": str(getattr(record, "evr", "")),
        "nevra": str(getattr(record, "full_nevra", "")),
        "repo": str(getattr(record, "repository", "")),
        "summary": str(getattr(record, "summary", "")),
        "installed": bool(getattr(record, "is_installed", False)),
    }


def cmd_search(ctx: CliContext, args: argparse.Namespace) -> int:
    query = (args.query or "").strip()
    if not query:
        _emit_err(ctx, "Search query must not be empty.")
        return 2

    pattern = _search_pattern(query)
    scope = "installed" if args.installed else "available"

    client = _require_daemon_queries(ctx, "search packages")
    if client is None:
        return 1

    try:
        raw_records = client.list_packages_fd(
            scope=scope,
            patterns=(pattern,),
            package_attrs=(
                "name",
                "epoch",
                "version",
                "release",
                "arch",
                "repo_id",
                "nevra",
                "summary",
                "is_installed",
            ),
            latest_limit=5,
            with_src=False,
            with_nevra=True,
            with_provides=False,
            with_filenames=False,
            with_binaries=False,
            icase=True,
            load_system_repo=(scope != "available"),
            load_available_repos=(scope != "installed"),
        )
    except Dnf5DaemonError as exc:
        _emit_err(ctx, f"Search failed: {exc}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Search failed: {exc}")
        return 1
    finally:
        _safe_close(client)

    items = [_package_record_to_dict(r) for r in raw_records]
    # Deduplicate by nevra/name-arch-evr-repo for stable output.
    seen: set[tuple[str, str, str, str]] = set()
    deduped: list[dict[str, Any]] = []
    for item in items:
        key = (item["name"], item["arch"], item["evr"], item["repo"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    deduped.sort(
        key=lambda it: (it["name"].casefold(), it["arch"], it["evr"], it["repo"])
    )
    if args.limit and args.limit > 0:
        deduped = deduped[: args.limit]

    if args.json:
        _emit(
            ctx,
            _json_dump(
                {"query": query, "scope": scope, "results": deduped}, pretty=args.pretty
            ),
        )
        return 0

    if not deduped:
        _emit(ctx, f"No {scope} packages matched '{query}'.")
        return 0

    for item in deduped:
        nevra = item["nevra"] or f"{item['name']}-{item['evr']}.{item['arch']}".strip(
            "-."
        )
        repo = f" [{item['repo']}]" if item["repo"] else ""
        summary = f"  {item['summary']}" if item["summary"] else ""
        _emit(ctx, f"{nevra}{repo}{summary}")
    return 0


def cmd_list(ctx: CliContext, args: argparse.Namespace) -> int:
    client = _require_daemon_queries(ctx, "list installed packages")
    if client is None:
        return 1

    try:
        raw_records = client.list_packages_fd(
            scope="installed",
            patterns=tuple(args.patterns) if args.patterns else (),
            package_attrs=(
                "name",
                "epoch",
                "version",
                "release",
                "arch",
                "repo_id",
                "nevra",
                "summary",
            ),
            latest_limit=1,
            with_src=False,
            with_nevra=True,
            with_provides=False,
            with_filenames=False,
            with_binaries=False,
            icase=True,
            load_system_repo=True,
            load_available_repos=False,
        )
    except Dnf5DaemonError as exc:
        _emit_err(ctx, f"Failed to list packages: {exc}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to list packages: {exc}")
        return 1
    finally:
        _safe_close(client)

    items = [_package_record_to_dict(r) for r in raw_records]
    items.sort(key=lambda it: (it["name"].casefold(), it["arch"], it["evr"]))
    if args.limit and args.limit > 0:
        items = items[: args.limit]

    if args.json:
        _emit(
            ctx,
            _json_dump({"scope": "installed", "packages": items}, pretty=args.pretty),
        )
        return 0

    if not items:
        _emit(ctx, "No installed packages matched.")
        return 0

    for item in items:
        nevra = item["nevra"] or f"{item['name']}-{item['evr']}.{item['arch']}".strip(
            "-."
        )
        summary = f"  {item['summary']}" if item["summary"] else ""
        _emit(ctx, f"{nevra}{summary}")
    return 0


def build_cli_parser(*, prog: str = "dendro") -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    common.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output.",
    )

    parser = argparse.ArgumentParser(
        prog=prog,
        description=(
            "Dendro read-only CLI. Use without a subcommand to launch the GUI."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the release version and exact source provenance.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose diagnostic logs (GUI mode).",
    )

    sub = parser.add_subparsers(dest="command")

    diag = sub.add_parser(
        "diagnostics",
        parents=[common],
        help="Show read-only host/capability diagnostics.",
        description="Show local Dendro version, host environment, and capability diagnostics.",
    )
    diag.set_defaults(_handler=cmd_diagnostics)

    manifest = sub.add_parser(
        "manifest",
        help="System manifest operations (read-only export).",
        description="Export or inspect Dendro system manifests.",
    )
    manifest_sub = manifest.add_subparsers(dest="manifest_command")
    manifest_export = manifest_sub.add_parser(
        "export",
        parents=[common],
        help="Export the current system manifest as JSON.",
        description="Collect a read-only system manifest and export it as JSON.",
    )
    manifest_export.add_argument(
        "-o",
        "--output",
        help="Write JSON to this file instead of stdout.",
    )
    manifest_export.add_argument(
        "--no-flatpaks",
        action="store_true",
        help="Omit Flatpak remotes/apps from the export.",
    )
    manifest_export.add_argument(
        "--no-rpm-ostree",
        action="store_true",
        help="Omit rpm-ostree host metadata from the export.",
    )
    manifest_export.add_argument(
        "--no-third-party-repos",
        action="store_true",
        help="Omit third-party DNF repository details from the export.",
    )
    manifest_export.add_argument(
        "--no-user-rpms",
        action="store_true",
        help="Omit user-installed RPM package list from the export.",
    )
    manifest_export.set_defaults(_handler=cmd_manifest_export)

    repos = sub.add_parser(
        "repos",
        parents=[common],
        help="List configured DNF repositories (read-only).",
        description="List configured DNF5 repositories from the host.",
    )
    repos.add_argument(
        "--enabled-only",
        action="store_true",
        help="Show only enabled repositories.",
    )
    repos.set_defaults(_handler=cmd_repos)

    search = sub.add_parser(
        "search",
        parents=[common],
        help="Search packages (read-only).",
        description="Search installed or available packages via the DNF5 daemon.",
    )
    search.add_argument("query", help="Package name/pattern to search for.")
    search.add_argument(
        "--installed",
        action="store_true",
        help="Search installed packages (default: available packages).",
    )
    search.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum number of results to show (default: 50, 0 = no limit).",
    )
    search.set_defaults(_handler=cmd_search)

    updates = sub.add_parser(
        "updates",
        parents=[common],
        help="Check available package updates (read-only).",
        description="List available DNF5 package updates.",
    )
    updates.add_argument(
        "--refresh",
        action="store_true",
        help="Refresh metadata before checking for updates.",
    )
    updates.add_argument(
        "--security",
        action="store_true",
        help="Include matching security advisory information when available.",
    )
    updates.set_defaults(_handler=cmd_updates)

    list_cmd = sub.add_parser(
        "list",
        parents=[common],
        help="List installed packages (read-only inventory).",
        description="List installed RPM packages via the DNF5 daemon.",
    )
    list_cmd.add_argument(
        "patterns",
        nargs="*",
        help="Optional package name patterns (DNF glob syntax).",
    )
    list_cmd.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Maximum number of results to show (0 = no limit).",
    )
    list_cmd.set_defaults(_handler=cmd_list)

    return parser


def _looks_like_cli_invocation(argv: Sequence[str]) -> bool:
    if not argv:
        return False
    first = argv[0]
    if first in READ_ONLY_COMMANDS:
        return True
    # `dendro --json diagnostics` style: treat as CLI if a known command exists.
    return any(arg in READ_ONLY_COMMANDS for arg in argv)


def run_cli(
    argv: Sequence[str], *, prog: str = "dendro", version: str = "", identity: str = ""
) -> int:
    parser = build_cli_parser(prog=prog)
    args = parser.parse_args(list(argv))

    if args.version:
        print(f"{prog} {identity or version}")
        return 0

    handler = getattr(args, "_handler", None)
    if handler is None:
        # e.g. `dendro manifest` without `export`
        parser.print_help()
        return 2

    ctx = CliContext(prog=prog, version=version, identity=identity or version)
    if args.pretty:
        args.json = True
    return int(handler(ctx, args))
