"""Workflow contracts: action pins, least privilege, and the pin-refresh loop.

Dependabot proposes the action bumps and nothing in the repository checks that
the result is coherent, so these tests hold the parts a human cannot keep in
their head: every ``uses:`` is a full commit SHA next to a SemVer comment, no
SHA is shared between two different actions, no workflow reaches for a
privileged trigger, the write scopes stay on the three jobs that need them, and
the pin-refresh workflow keeps the toolchain Python version the AppImage
actually bundles.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = PROJECT_ROOT / ".github" / "workflows"
DEPENDABOT = PROJECT_ROOT / ".github" / "dependabot.yml"
APPIMAGE_BUILDER = PROJECT_ROOT / "build_appimage.sh"

_SHA_PIN_RE = re.compile(
    r"uses:\s*(?P<action>[\w.-]+/[\w.-]+)@(?P<sha>[0-9a-f]{40})\s*#\s*(?P<version>v\S+)"
)
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<ref>\S+)(?P<rest>.*)$", re.MULTILINE)
_SEMVER_COMMENT_RE = re.compile(r"v\d+\.\d+\.\d+")
_PYTHON_VERSION_RE = re.compile(r"python-version:\s*'(?P<version>\d+\.\d+\.\d+)'")
_CPYTHON_PIN_RE = re.compile(r"cpython-(?P<version>\d+\.\d+\.\d+)(?:%2B|\+)")


def _workflow_texts() -> dict[str, str]:
    texts = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(WORKFLOWS.glob("*.yml"))
    }
    assert texts, "no workflows found"
    return texts


def _load_yaml(path: Path) -> dict[str, Any]:
    if importlib.util.find_spec("yaml") is None:  # pragma: no cover - environment
        pytest.skip("PyYAML is not installed")
    import yaml

    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_every_action_reference_is_sha_pinned_with_a_semver_comment() -> None:
    seen: dict[str, tuple[str, str]] = {}
    shas: dict[str, str] = {}

    for name, text in _workflow_texts().items():
        references = _USES_RE.findall(text)
        assert references, name
        for ref, rest in references:
            if ref.startswith("./"):
                continue
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), (
                f"{name}: unpinned action reference {ref!r}"
            )
            match = _SHA_PIN_RE.search(f"uses: {ref} {rest}")
            assert match is not None, f"{name}: missing version comment for {ref!r}"
            assert _SEMVER_COMMENT_RE.fullmatch(match.group("version").strip()), (
                f"{name}: version comment for {ref!r} is not SemVer"
            )
            action = match.group("action")
            sha = match.group("sha")
            version = match.group("version").strip()

            # One pin per (action, version): a manual bump that changes only the
            # SHA or only the comment leaves an unauditable mapping behind.
            previous = seen.setdefault(f"{action}@{version}", (sha, name))
            assert previous[0] == sha, (
                f"{action} {version} is pinned to two different commits "
                f"({previous[0][:12]} in {previous[1]}, {sha[:12]} in {name})"
            )
            # A copied SHA from another action would silently run the wrong code.
            owner = shas.setdefault(sha, action)
            assert owner == action, (
                f"commit {sha} is pinned for both {owner} and {action}"
            )

    assert "softprops/action-gh-release" in {key.split("@")[0] for key in seen}


def test_workflows_avoid_privileged_triggers_and_keep_write_scopes_narrow() -> None:
    write_scopes: set[tuple[str, str, str]] = set()

    for name, text in _workflow_texts().items():
        for trigger in ("pull_request_target", "workflow_run"):
            assert trigger not in text, f"{name} uses the privileged {trigger} trigger"

        data = _load_yaml(WORKFLOWS / name)
        assert data.get("permissions") == {"contents": "read"}, (
            f"{name} must default to read-only contents, found {data.get('permissions')!r}"
        )
        for job_name, job in data["jobs"].items():
            scopes = job.get("permissions", {})
            assert isinstance(scopes, dict)
            for scope, level in scopes.items():
                assert level in {"read", "write"}, (
                    f"{name}:{job_name} {scope}={level!r}"
                )
                if level == "write":
                    write_scopes.add((name, str(job_name), str(scope)))

    assert write_scopes == {
        ("pages.yml", "deploy", "pages"),
        ("pages.yml", "deploy", "id-token"),
        ("release.yml", "publish-release", "contents"),
        ("update-release-pins.yml", "update-pins", "contents"),
        ("update-release-pins.yml", "update-pins", "pull-requests"),
    }


def test_dependabot_keeps_the_action_pin_refresh_configured() -> None:
    config = _load_yaml(DEPENDABOT)
    assert config["version"] == 2
    updates = config["updates"]
    assert isinstance(updates, list)
    action_updates = [
        entry
        for entry in updates
        if isinstance(entry, dict)
        and entry.get("package-ecosystem") == "github-actions"
    ]
    assert len(action_updates) == 1, "exactly one github-actions update entry expected"
    entry = action_updates[0]
    assert entry["directory"] == "/"
    assert entry["schedule"]["interval"] == "weekly"
    assert entry["commit-message"]["prefix"] == "ci"
    assert entry["cooldown"]["default-days"] >= 1
    assert any("*" in group.get("patterns", []) for group in entry["groups"].values())


def test_setup_python_tracks_the_cpython_pin_the_appimage_bundles() -> None:
    bundled = _CPYTHON_PIN_RE.search(APPIMAGE_BUILDER.read_text(encoding="utf-8"))
    assert bundled is not None, "build_appimage.sh no longer pins a CPython archive"
    expected = bundled.group("version")

    pinned = {
        name: _PYTHON_VERSION_RE.findall(text)
        for name, text in _workflow_texts().items()
    }
    declared = {name: versions for name, versions in pinned.items() if versions}
    assert set(declared) == {"release.yml", "update-release-pins.yml"}
    for name, versions in declared.items():
        assert set(versions) == {expected}, (
            f"{name} sets up Python {sorted(set(versions))} while the AppImage "
            f"bundles CPython {expected}"
        )


def test_workflows_use_output_files_instead_of_deprecated_commands() -> None:
    for name, text in _workflow_texts().items():
        assert "::set-output" not in text, f"{name} still uses ::set-output"
        assert "::save-state" not in text, f"{name} still uses ::save-state"
