"""Tests for source commit/tree identity in development and release builds."""

from __future__ import annotations

import ast
from pathlib import Path

from dendro.core import build_provenance
from dendro.core.build_provenance import BuildProvenance

_COMMIT = "a" * 40
_TREE = "b" * 40


def _write_build_info(root: Path, commit: object, tree: object) -> None:
    destination = root / "dendro" / "core" / "_build_info.py"
    destination.parent.mkdir(parents=True)
    destination.write_text(
        f"COMMIT = {commit!r}\nTREE = {tree!r}\nDIRTY = False\nSOURCE = 'archive'\n",
        encoding="utf-8",
    )


def _clear_build_environment(monkeypatch) -> None:
    for name in ("DENDRO_BUILD_COMMIT", "DENDRO_BUILD_TREE", "DENDRO_BUILD_DIRTY"):
        monkeypatch.delenv(name, raising=False)


def test_archive_embedded_identity_works_without_a_git_checkout(
    tmp_path, monkeypatch
) -> None:
    _clear_build_environment(monkeypatch)
    _write_build_info(tmp_path, _COMMIT, _TREE)

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert provenance == BuildProvenance(
        commit=_COMMIT,
        tree=_TREE,
        dirty=False,
        source="archive",
    )


def test_explicit_build_environment_takes_priority(tmp_path, monkeypatch) -> None:
    _write_build_info(tmp_path, "c" * 40, "d" * 40)
    monkeypatch.setenv("DENDRO_BUILD_COMMIT", _COMMIT)
    monkeypatch.setenv("DENDRO_BUILD_TREE", _TREE)
    monkeypatch.setenv("DENDRO_BUILD_DIRTY", "true")

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert provenance == BuildProvenance(
        commit=_COMMIT,
        tree=_TREE,
        dirty=True,
        source="environment",
    )


def test_unexpanded_archive_template_is_not_reported_as_a_real_identity(
    tmp_path,
    monkeypatch,
) -> None:
    _clear_build_environment(monkeypatch)
    _write_build_info(tmp_path, "$Format:%H$", "$Format:%T$")

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert not provenance.is_available
    assert provenance.source == "unavailable"


def test_git_identity_marks_tracked_source_changes(monkeypatch, tmp_path) -> None:
    _clear_build_environment(monkeypatch)
    (tmp_path / ".git").mkdir()

    def fake_git(_root: Path, *arguments: str) -> str | None:
        values = {
            ("show", "-s", "--format=%H%n%T", "HEAD"): f"{_COMMIT}\n{_TREE}",
            ("status", "--porcelain", "--untracked-files=no"): " M main.py",
        }
        return values.get(arguments)

    monkeypatch.setattr(build_provenance, "_run_git", fake_git)

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert provenance == BuildProvenance(
        commit=_COMMIT,
        tree=_TREE,
        dirty=True,
        source="git",
    )


def test_stamping_writes_a_self_contained_python_module(tmp_path) -> None:
    destination = tmp_path / "staged" / "dendro" / "core" / "_build_info.py"
    provenance = BuildProvenance(commit=_COMMIT, tree=_TREE, source="git")

    build_provenance.stamp_build_info(destination, provenance)

    module = ast.parse(destination.read_text(encoding="utf-8"))
    assignments = {
        target.id: ast.literal_eval(node.value)
        for node in module.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    assert assignments == {
        "COMMIT": _COMMIT,
        "TREE": _TREE,
        "DIRTY": False,
        "SOURCE": "git",
    }
    assert (destination.stat().st_mode & 0o777) == 0o644


def test_export_subst_template_source_normalizes_to_archive_and_rejects_bad_types(
    tmp_path,
) -> None:
    info = tmp_path / "dendro" / "core" / "_build_info.py"
    info.parent.mkdir(parents=True)
    info.write_text(
        f'COMMIT = "{_COMMIT.upper()}"\n'
        f'TREE = "{_TREE}"\n'
        'DIRTY = "false"\n'
        'SOURCE = "template"\n',
        encoding="utf-8",
    )

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert provenance == BuildProvenance(
        commit=_COMMIT,
        tree=_TREE,
        dirty=False,
        source="archive",
    )


def test_embedded_non_string_source_and_non_constant_expressions(tmp_path) -> None:
    info = tmp_path / "dendro" / "core" / "_build_info.py"
    info.parent.mkdir(parents=True)
    info.write_text(
        f'COMMIT = "{_COMMIT}"\nTREE = "{_TREE}"\nDIRTY = bool(1)\nSOURCE = 123\n',
        encoding="utf-8",
    )

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert provenance == BuildProvenance(
        commit=_COMMIT,
        tree=_TREE,
        dirty=False,
        source="embedded",
    )

    info.write_text(f'COMMIT = "{"a" * 20}" * 2\nTREE = "{_TREE}"\n', encoding="utf-8")
    assert not build_provenance.discover_build_provenance(tmp_path).is_available


def test_mixed_sha1_and_sha256_object_ids_are_rejected(tmp_path, monkeypatch) -> None:
    sha256_tree = "b" * 64
    monkeypatch.setenv("DENDRO_BUILD_COMMIT", _COMMIT)
    monkeypatch.setenv("DENDRO_BUILD_TREE", sha256_tree)

    assert not build_provenance.discover_build_provenance(tmp_path).is_available


def test_literal_assignments_rejects_oversized_and_nul_byte_files(tmp_path) -> None:
    oversized = tmp_path / "big.py"
    oversized.write_text(
        f'COMMIT = "{_COMMIT}"\nTREE = "{_TREE}"\n' + "#" * (20 * 1024),
        encoding="utf-8",
    )
    assert build_provenance._literal_assignments(oversized) == {}

    with_nul = tmp_path / "nul.py"
    with_nul.write_bytes(f'COMMIT = "{_COMMIT}"\x00\n'.encode())
    assert build_provenance._literal_assignments(with_nul) == {}


def test_git_status_failure_fails_closed_as_dirty(tmp_path, monkeypatch) -> None:
    (tmp_path / ".git").mkdir()

    def fake_git(_root, *arguments: str) -> str | None:
        if arguments == ("show", "-s", "--format=%H%n%T", "HEAD"):
            return f"{_COMMIT}\n{_TREE}"
        return None

    monkeypatch.setattr(build_provenance, "_run_git", fake_git)

    provenance = build_provenance.discover_build_provenance(tmp_path)

    assert provenance == BuildProvenance(
        commit=_COMMIT,
        tree=_TREE,
        dirty=True,
        source="git",
    )


def test_run_git_ignores_caller_git_dir_override_and_preserves_global_config(
    tmp_path, monkeypatch
) -> None:
    import shutil
    import subprocess

    git_bin = shutil.which("git")
    assert git_bin is not None, (
        "git executable is required (declare BuildRequires: git-core in RPM specs)"
    )

    def _init_repo(name: str) -> tuple[object, str]:
        repo = tmp_path / name
        repo.mkdir()
        base_env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
        subprocess.run(
            [git_bin, "init", "-q"], cwd=repo, env=base_env, check=True, timeout=30
        )
        subprocess.run(
            [git_bin, "config", "user.email", "test@example.invalid"],
            cwd=repo,
            env=base_env,
            check=True,
            timeout=30,
        )
        subprocess.run(
            [git_bin, "config", "user.name", "Tester"],
            cwd=repo,
            env=base_env,
            check=True,
            timeout=30,
        )
        (repo / "marker.txt").write_text(name, encoding="utf-8")
        subprocess.run(
            [git_bin, "add", "marker.txt"],
            cwd=repo,
            env=base_env,
            check=True,
            timeout=30,
        )
        subprocess.run(
            [git_bin, "commit", "-q", "-m", name],
            cwd=repo,
            env=base_env,
            check=True,
            timeout=30,
        )
        commit = subprocess.check_output(
            [git_bin, "rev-parse", "HEAD"], cwd=repo, env=base_env, text=True
        ).strip()
        return repo, commit

    target_repo, target_commit = _init_repo("target")
    decoy_repo, decoy_commit = _init_repo("decoy")
    assert target_commit != decoy_commit

    monkeypatch.setenv("GIT_DIR", str(decoy_repo / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(decoy_repo))
    monkeypatch.setenv("GIT_INDEX_FILE", str(decoy_repo / ".git" / "index"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/tmp/preserved-gitconfig")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/should-be-stripped.so")
    monkeypatch.delenv("DENDRO_BUILD_COMMIT", raising=False)
    monkeypatch.delenv("DENDRO_BUILD_TREE", raising=False)

    env = build_provenance._git_query_env()
    assert "GIT_DIR" not in env
    assert "GIT_WORK_TREE" not in env
    assert "GIT_INDEX_FILE" not in env
    assert "LD_PRELOAD" not in env
    assert env["GIT_OPTIONAL_LOCKS"] == "0"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_GLOBAL"] == "/tmp/preserved-gitconfig"

    monkeypatch.delenv("GIT_CONFIG_GLOBAL")
    provenance = build_provenance.discover_build_provenance(target_repo)
    assert provenance.commit == target_commit
    assert provenance.dirty is False
    assert provenance.source == "git"


def test_stamp_build_info_replaces_symlink_atomically_and_cleans_up_on_error(
    tmp_path, monkeypatch
) -> None:
    import os

    import pytest

    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "_build_info.py"
    link.symlink_to(victim)

    assert (
        build_provenance.main(
            [
                "--source-root",
                str(tmp_path),
                "--output",
                str(link),
            ]
        )
        == 0
    )
    assert not link.is_symlink()
    assert victim.read_text(encoding="utf-8") == "keep"

    def _boom(_src: str, _dst: object) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="simulated replace failure"):
        build_provenance.stamp_build_info(
            tmp_path / "failed" / "_build_info.py",
            BuildProvenance(commit=_COMMIT, tree=_TREE, source="test"),
        )
    assert list((tmp_path / "failed").iterdir()) == []
