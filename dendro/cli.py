"""Noninteractive read-only CLI commands for Dendro.

These commands expose carefully scoped inspection/diagnostics surfaces without
starting the GUI. They intentionally do NOT provide package mutation commands.
If a transaction interface is ever added, it must reuse the same DNF5-daemon
plan/confirm boundary as the UI and require explicit noninteractive
confirmation before applying changes.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import re
import sys
import tempfile
from collections.abc import Sequence
from contextlib import nullcontext, redirect_stderr, redirect_stdout, suppress
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path
from typing import Any, Final

from dendro.core.build_provenance import (
    discover_build_provenance,
)
from dendro.core.dnf5daemon_types import Dnf5DaemonError
from dendro.core.host_environment import detect_host_environment, sanitize_display_text

_LOGGER = logging.getLogger(__name__)
_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])"
)

READ_ONLY_COMMANDS: Final[tuple[str, ...]] = (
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


def _safe_cli_text(value: str, *, max_length: int = 4096) -> str:
    """Strip ANSI escape sequences and control/bidi/surrogate chars for text output."""
    if not value:
        return ""
    return sanitize_display_text(_ANSI_ESCAPE_RE.sub("", value), max_length=max_length)


def _format_daemon_error(exc: Dnf5DaemonError) -> str:
    title = str(getattr(exc, "title", "") or "").strip()
    detail = str(getattr(exc, "detail", "") or "").strip()
    if title and detail and detail != title:
        return f"{title}: {detail}"
    return detail or title or str(exc)


def _write_text_atomically(path: Path, content: str) -> None:
    """Write UTF-8 text via a sibling temporary file (0600) and atomic replace."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(parent) or ".",
    )
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        with suppress(OSError):
            os.close(fd)
        with suppress(OSError):
            os.unlink(tmp_name)
        raise
    try:
        with handle:
            handle.write(content)
            handle.flush()
            # Persist the bytes before the atomic rename so a crash cannot
            # leave a truncated manifest behind (same contract as the token
            # file writer in dendro.core.github_api).
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name)
        raise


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
        _LOGGER.debug(
            "Ignoring client close failure during CLI teardown", exc_info=True
        )
        return


def _is_internal_dendro_module(name: str | None) -> bool:
    return bool(name == "dendro" or (name or "").startswith("dendro."))


def _is_broken_submodule_import(name: str | None) -> bool:
    """Return True when ``name`` names a submodule of an installed top-level package."""
    if not name or "." not in name:
        return False
    root = name.split(".", 1)[0]
    try:
        return find_spec(root) is not None
    except (ImportError, ValueError):
        return False


def _should_propagate_missing_module(name: str | None) -> bool:
    return _is_internal_dendro_module(name) or _is_broken_submodule_import(name)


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
        # environment/installation issue. A missing/broken Dendro module or a
        # missing submodule of an installed package is a packaging/code bug.
        if _should_propagate_missing_module(exc.name):
            raise
        _emit_err(ctx, f"DNF5 daemon is unavailable: {_format_missing_dependency(exc)}")
        return None
    except Dnf5DaemonError as exc:
        _emit_err(ctx, _format_daemon_error(exc))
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
        try:
            exists = p.exists()
            executable = p.is_file() and os.access(p, os.X_OK)
        except OSError:
            exists = False
            executable = False
        payload[name] = {"path": path, "exists": exists, "executable": executable}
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
    _emit(
        ctx, f"  OS: {_safe_cli_text(str(host['os_pretty_name'] or '')) or 'unknown'}"
    )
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
        if _should_propagate_missing_module(exc.name):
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
        if _should_propagate_missing_module(exc.name):
            raise
        _emit_err(
            ctx, f"Failed to collect system manifest: {_format_missing_dependency(exc)}"
        )
        return 1
    except Dnf5DaemonError as exc:
        _emit_err(
            ctx, f"Failed to collect system manifest: {_format_daemon_error(exc)}"
        )
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to collect system manifest: {exc}")
        return 1

    payload = manifest_to_dict(manifest, options)

    output = getattr(args, "output", None)
    text = _json_dump(payload, pretty=args.pretty)
    if output and output != "-":
        if "\x00" in str(output):
            _emit_err(ctx, "Output path must not contain NUL bytes.")
            return 2
        out_path = Path(output)
        try:
            _write_text_atomically(out_path, text + "\n")
        except OSError as exc:
            _emit_err(ctx, f"Failed to write manifest to {out_path}: {exc}")
            return 1
        _emit(ctx, str(out_path))
        return 0

    _emit(ctx, text)
    return 0


def _repo_baseurls(repo: Any) -> list[str]:
    """Return repository base URLs without splitting scalar strings into characters."""
    raw_baseurls = getattr(repo, "baseurls", None)
    if (
        isinstance(raw_baseurls, Sequence)
        and not isinstance(raw_baseurls, (str, bytes, bytearray))
        and raw_baseurls
    ):
        return [str(url) for url in raw_baseurls if url]
    raw_baseurl = getattr(repo, "baseurl", None)
    if isinstance(raw_baseurl, str):
        return [raw_baseurl] if raw_baseurl else []
    if isinstance(raw_baseurl, Sequence) and not isinstance(
        raw_baseurl, (bytes, bytearray)
    ):
        return [str(url) for url in raw_baseurl if url]
    return []


def _repo_to_dict(repo: Any) -> dict[str, Any]:
    # DnfRepository exposes ``identifier``, ``baseurls``/``baseurl`` (str), and
    # ``repo_file``; accept legacy ``id``/``repofile`` attributes for test doubles.
    repo_id = getattr(repo, "identifier", None)
    if not repo_id:
        repo_id = getattr(repo, "id", "")
    repo_file = getattr(repo, "repo_file", None)
    if not repo_file:
        repo_file = getattr(repo, "repofile", "")
    return {
        "id": str(repo_id or ""),
        "name": str(getattr(repo, "name", "") or ""),
        "enabled": bool(getattr(repo, "enabled", False)),
        "type": str(getattr(repo, "type", "") or ""),
        "baseurl": _repo_baseurls(repo),
        "metalink": str(getattr(repo, "metalink", "") or ""),
        "mirrorlist": str(getattr(repo, "mirrorlist", "") or ""),
        "repofile": str(repo_file or ""),
        "gpgcheck": bool(getattr(repo, "gpgcheck", False)),
    }


def cmd_repos(ctx: CliContext, args: argparse.Namespace) -> int:
    client = _require_daemon_queries(ctx, "list DNF5 repositories")
    if client is None:
        return 1
    try:
        repos = client.list_repositories()
    except Dnf5DaemonError as exc:
        _emit_err(ctx, f"Failed to list repositories: {_format_daemon_error(exc)}")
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

    display_rows = [
        (
            _safe_cli_text(repo["id"]),
            "enabled" if repo["enabled"] else "disabled",
            _safe_cli_text(repo["name"] or repo["id"]),
        )
        for repo in items
    ]
    id_width = max(len("ID"), max(len(rid) for rid, _, _ in display_rows))
    state_width = len("disabled")
    for rid, state, name in display_rows:
        _emit(ctx, f"{rid:<{id_width}}  {state:<{state_width}}  {name}")
    return 0


def _update_to_dict(record: Any) -> dict[str, Any]:
    return {
        "name": str(getattr(record, "name", "") or ""),
        "arch": str(getattr(record, "arch", "") or ""),
        "evr": str(getattr(record, "evr", "") or ""),
        "version": str(getattr(record, "version", "") or ""),
        "release": str(getattr(record, "release", "") or ""),
        "epoch": str(
            getattr(record, "epoch", "0")
            if getattr(record, "epoch", None) is not None
            else "0"
        ),
        "repository": str(getattr(record, "repository", "") or ""),
        "summary": str(getattr(record, "summary", "") or ""),
    }


def _advisory_to_dict(advisory: Any) -> dict[str, Any]:
    # SecurityAdvisory exposes ``advisory_id`` and ``advisory_type``; accept
    # legacy ``advisoryid``/``type``/``name`` attributes for test doubles.
    advisory_id = getattr(advisory, "advisory_id", None)
    if not advisory_id:
        advisory_id = getattr(advisory, "advisoryid", "")
    advisory_type = getattr(advisory, "advisory_type", None)
    if not advisory_type:
        advisory_type = getattr(advisory, "type", "")
    name = getattr(advisory, "name", None) or advisory_id
    return {
        "advisoryid": str(advisory_id or ""),
        "name": str(name or ""),
        "title": str(getattr(advisory, "title", "") or ""),
        "type": str(advisory_type or ""),
        "severity": str(getattr(advisory, "severity", "") or ""),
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
        _emit_err(ctx, f"Failed to check for updates: {_format_daemon_error(exc)}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to check for updates: {exc}")
        return 1
    finally:
        _safe_close(client)

    items = [_update_to_dict(u) for u in updates]
    advisory_items = [_advisory_to_dict(a) for a in advisories]

    if args.json:
        payload = {"updates": items, "advisories": advisory_items}
        _emit(ctx, _json_dump(payload, pretty=args.pretty))
        return 0

    if not items:
        _emit(ctx, "No updates available.")
        return 0

    _emit(ctx, f"Available updates: {len(items)}")
    for item in items:
        repo_text = _safe_cli_text(item["repository"])
        repo = f" [{repo_text}]" if repo_text else ""
        name = _safe_cli_text(item["name"])
        arch = _safe_cli_text(item["arch"])
        evr = _safe_cli_text(item["evr"])
        _emit(ctx, f"  {name}.{arch}  {evr}{repo}")
    if advisory_items:
        _emit(ctx, "")
        _emit(ctx, f"Security advisories: {len(advisory_items)}")
        for adv in advisory_items:
            label = _safe_cli_text(adv["advisoryid"] or adv["name"])
            sev_text = _safe_cli_text(adv["severity"])
            sev = f" ({sev_text})" if sev_text else ""
            title = _safe_cli_text(adv["title"])
            _emit(ctx, f"  {label}{sev} {title}".rstrip())
    return 0


def _search_pattern(query: str) -> str:
    text = (query or "").strip()
    if not text:
        return ""
    if any(ch in text for ch in ("*", "?", "[", "]")):
        return text
    return f"*{text}*"


def _package_record_to_dict(
    record: Any, *, default_installed: bool = False
) -> dict[str, Any]:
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
        raw_installed = record.get("is_installed", default_installed)
        return {
            "name": name,
            "arch": arch,
            "evr": evr,
            "nevra": nevra,
            "repo": str(
                record.get("repo_id")
                or record.get("repo")
                or record.get("repository")
                or ""
            ),
            "summary": str(record.get("summary") or ""),
            "installed": bool(
                default_installed if raw_installed is None else raw_installed
            ),
        }

    # Defensive fallback for unexpected record types.
    raw_installed = getattr(record, "is_installed", default_installed)
    return {
        "name": str(getattr(record, "name", "") or ""),
        "arch": str(getattr(record, "arch", "") or ""),
        "evr": str(getattr(record, "evr", "") or ""),
        "nevra": str(getattr(record, "full_nevra", "") or ""),
        "repo": str(getattr(record, "repository", "") or ""),
        "summary": str(getattr(record, "summary", "") or ""),
        "installed": bool(
            default_installed if raw_installed is None else raw_installed
        ),
    }


def _dedupe_and_sort_packages(
    items: list[dict[str, Any]], *, limit: int
) -> list[dict[str, Any]]:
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
    if limit > 0:
        return deduped[:limit]
    return deduped


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be 0 or greater")
    return parsed


def cmd_search(ctx: CliContext, args: argparse.Namespace) -> int:
    raw_query = args.query or ""
    if "\x00" in raw_query:
        _emit_err(ctx, "Search query must not contain NUL bytes.")
        return 2
    query = raw_query.strip()
    if not query:
        _emit_err(ctx, "Search query must not be empty.")
        return 2
    limit = int(getattr(args, "limit", 0) or 0)
    if limit < 0:
        _emit_err(ctx, "--limit must be 0 or greater.")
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
        _emit_err(ctx, f"Search failed: {_format_daemon_error(exc)}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Search failed: {exc}")
        return 1
    finally:
        _safe_close(client)

    deduped = _dedupe_and_sort_packages(
        [
            _package_record_to_dict(r, default_installed=(scope == "installed"))
            for r in raw_records
        ],
        limit=limit,
    )

    if args.json:
        _emit(
            ctx,
            _json_dump(
                {"query": query, "scope": scope, "results": deduped}, pretty=args.pretty
            ),
        )
        return 0

    if not deduped:
        _emit(ctx, f"No {scope} packages matched '{_safe_cli_text(query)}'.")
        return 0

    for item in deduped:
        raw_nevra = item[
            "nevra"
        ] or f"{item['name']}-{item['evr']}.{item['arch']}".strip("-.")
        nevra = _safe_cli_text(raw_nevra)
        repo_text = _safe_cli_text(item["repo"])
        summary_text = _safe_cli_text(item["summary"])
        repo = f" [{repo_text}]" if repo_text else ""
        summary = f"  {summary_text}" if summary_text else ""
        _emit(ctx, f"{nevra}{repo}{summary}")
    return 0


def cmd_list(ctx: CliContext, args: argparse.Namespace) -> int:
    limit = int(getattr(args, "limit", 0) or 0)
    if limit < 0:
        _emit_err(ctx, "--limit must be 0 or greater.")
        return 2
    raw_patterns = list(args.patterns) if args.patterns else []
    cleaned_patterns: list[str] = []
    for raw_pat in raw_patterns:
        if "\x00" in raw_pat:
            _emit_err(ctx, "Package pattern must not contain NUL bytes.")
            return 2
        stripped = raw_pat.strip()
        if not stripped:
            _emit_err(ctx, "Package pattern must not be empty.")
            return 2
        cleaned_patterns.append(stripped)

    client = _require_daemon_queries(ctx, "list installed packages")
    if client is None:
        return 1

    try:
        raw_records = client.list_packages_fd(
            scope="installed",
            patterns=tuple(cleaned_patterns),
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
        _emit_err(ctx, f"Failed to list packages: {_format_daemon_error(exc)}")
        return 1
    except (OSError, RuntimeError, ValueError) as exc:
        _emit_err(ctx, f"Failed to list packages: {exc}")
        return 1
    finally:
        _safe_close(client)

    items = _dedupe_and_sort_packages(
        [_package_record_to_dict(r, default_installed=True) for r in raw_records],
        limit=limit,
    )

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
        raw_nevra = item[
            "nevra"
        ] or f"{item['name']}-{item['evr']}.{item['arch']}".strip("-.")
        nevra = _safe_cli_text(raw_nevra)
        summary_text = _safe_cli_text(item["summary"])
        summary = f"  {summary_text}" if summary_text else ""
        _emit(ctx, f"{nevra}{summary}")
    return 0


def _parser_common_kwargs() -> dict[str, Any]:
    kwargs: dict[str, Any] = {"allow_abbrev": False}
    if sys.version_info >= (3, 14):
        kwargs["color"] = False
    return kwargs


def build_cli_parser(*, prog: str = "dendro") -> argparse.ArgumentParser:
    parser_kwargs = _parser_common_kwargs()
    common = argparse.ArgumentParser(add_help=False, **parser_kwargs)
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
        **parser_kwargs,
    )
    parser.add_argument(
        "-v",
        "--version",
        action="store_true",
        help="Print the release version and exact source provenance.",
    )
    parser.add_argument(
        "-d",
        "--debug",
        action="store_true",
        help="Enable verbose diagnostic logs (GUI mode).",
    )
    # Accept --json/--pretty before the subcommand (e.g. `dendro --json repos`)
    # without letting subparser defaults overwrite them.
    parser.add_argument(
        "--json",
        dest="_global_json",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--pretty",
        dest="_global_pretty",
        action="store_true",
        help=argparse.SUPPRESS,
    )

    sub = parser.add_subparsers(dest="command")

    diag = sub.add_parser(
        "diagnostics",
        parents=[common],
        help="Show read-only host/capability diagnostics.",
        description="Show local Dendro version, host environment, and capability diagnostics.",
        **parser_kwargs,
    )
    diag.set_defaults(_handler=cmd_diagnostics)

    manifest = sub.add_parser(
        "manifest",
        help="System manifest operations (read-only export).",
        description="Export or inspect Dendro system manifests.",
        **parser_kwargs,
    )
    manifest_sub = manifest.add_subparsers(dest="manifest_command")
    manifest_export = manifest_sub.add_parser(
        "export",
        parents=[common],
        help="Export the current system manifest as JSON.",
        description="Collect a read-only system manifest and export it as JSON.",
        **parser_kwargs,
    )
    manifest_export.add_argument(
        "-o",
        "--output",
        help="Write JSON to this file instead of stdout (use '-' for stdout).",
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
    manifest.set_defaults(_help_parser=manifest)

    repos = sub.add_parser(
        "repos",
        parents=[common],
        help="List configured DNF repositories (read-only).",
        description="List configured DNF5 repositories from the host.",
        **parser_kwargs,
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
        **parser_kwargs,
    )
    search.add_argument("query", help="Package name/pattern to search for.")
    search.add_argument(
        "--installed",
        action="store_true",
        help="Search installed packages (default: available packages).",
    )
    search.add_argument(
        "--limit",
        type=_non_negative_int,
        default=50,
        help="Maximum number of results to show (default: 50, 0 = no limit).",
    )
    search.set_defaults(_handler=cmd_search)

    updates = sub.add_parser(
        "updates",
        parents=[common],
        help="Check available package updates (read-only).",
        description="List available DNF5 package updates.",
        **parser_kwargs,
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
        **parser_kwargs,
    )
    list_cmd.add_argument(
        "patterns",
        nargs="*",
        help="Optional package name patterns (DNF glob syntax).",
    )
    list_cmd.add_argument(
        "--limit",
        type=_non_negative_int,
        default=0,
        help="Maximum number of results to show (0 = no limit).",
    )
    list_cmd.set_defaults(_handler=cmd_list)

    return parser


def _looks_like_cli_invocation(argv: Sequence[str]) -> bool:
    for arg in argv:
        if arg == "--":
            return False
        if arg.startswith("-"):
            continue
        return arg in READ_ONLY_COMMANDS
    return False


def _silence_broken_stdout() -> None:
    """Redirect stdout fd to /dev/null per Python signal docs to avoid exit EPIPE noise."""
    try:
        stdout_fd = sys.stdout.fileno()
    except (AttributeError, io.UnsupportedOperation, OSError, ValueError):
        return
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, stdout_fd)
    except OSError:
        return
    finally:
        with suppress(OSError):
            os.close(devnull)


def run_cli(
    argv: Sequence[str],
    *,
    prog: str = "dendro",
    version: str = "",
    identity: str = "",
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    parser = build_cli_parser(prog=prog)
    out_cm = redirect_stdout(stdout) if stdout is not None else nullcontext()
    err_cm = redirect_stderr(stderr) if stderr is not None else nullcontext()
    with out_cm, err_cm:
        args = parser.parse_args(list(argv))

    ctx = CliContext(
        prog=prog,
        version=version,
        identity=identity or version,
        stdout=stdout,
        stderr=stderr,
    )

    if args.version:
        _emit(ctx, f"{prog} {identity or version}")
        return 0

    handler = getattr(args, "_handler", None)
    if handler is None:
        # e.g. `dendro manifest` without `export`
        help_parser = getattr(args, "_help_parser", parser)
        help_parser.print_help(ctx.err())
        return 2

    if getattr(args, "_global_json", False):
        args.json = True
    if getattr(args, "_global_pretty", False):
        args.pretty = True
    if getattr(args, "pretty", False):
        args.json = True

    try:
        rc = int(handler(ctx, args))
        flush = getattr(ctx.out(), "flush", None)
        if callable(flush):
            flush()
        return rc
    except BrokenPipeError:
        if stdout is None:
            _silence_broken_stdout()
        return 1
    except KeyboardInterrupt:
        return 130


__all__ = (
    "READ_ONLY_COMMANDS",
    "CliContext",
    "build_cli_parser",
    "cmd_diagnostics",
    "cmd_list",
    "cmd_manifest_export",
    "cmd_repos",
    "cmd_search",
    "cmd_updates",
    "run_cli",
)
