"""Build-time and runtime source-provenance support for Dendro.

Release artifacts do not normally contain a ``.git`` directory.  This module
therefore records the exact source commit and tree in a small generated module
at build time, while retaining a Git fallback for developers running directly
from a checkout.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import os
import re
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from dendro.core.process_utils import get_clean_env

_OBJECT_ID_PATTERN: Final = re.compile(
    r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$", re.IGNORECASE
)
_BUILD_INFO_RELATIVE_PATH: Final = Path("dendro") / "core" / "_build_info.py"
_MAX_BUILD_INFO_BYTES: Final[int] = 16 * 1024
_GIT_TIMEOUT_SECONDS: Final[int] = 5
_GIT_REPO_OVERRIDE_ENV_VARS: Final[tuple[str, ...]] = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_REPLACE_REF_BASE",
    "GIT_WORK_TREE",
)


@dataclass(frozen=True, slots=True)
class BuildProvenance:
    """The source identity embedded in, or discovered for, one Dendro build."""

    commit: str | None = None
    tree: str | None = None
    dirty: bool = False
    source: str = "unavailable"

    @property
    def is_available(self) -> bool:
        """Return whether both Git object IDs are available and valid."""
        return self.commit is not None and self.tree is not None


def _normalise_object_id(value: object) -> str | None:
    """Return a normalized Git SHA-1/SHA-256 object ID, if valid."""
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not _OBJECT_ID_PATTERN.fullmatch(candidate):
        return None
    return candidate.lower()


def _build_provenance(
    raw_commit: object,
    raw_tree: object,
    *,
    dirty: bool,
    source: str,
) -> BuildProvenance | None:
    """Construct validated provenance, rejecting mixed SHA-1/SHA-256 pairs."""
    commit = _normalise_object_id(raw_commit)
    tree = _normalise_object_id(raw_tree)
    if commit is None or tree is None or len(commit) != len(tree):
        return None
    return BuildProvenance(commit=commit, tree=tree, dirty=dirty, source=source)


def _git_query_env() -> dict[str, str]:
    """Return a clean environment isolated from caller Git repository overrides.

    ``HOME`` and ``GIT_CONFIG_GLOBAL`` are preserved so CI-configured
    ``safe.directory`` entries remain effective.
    """
    env = get_clean_env()
    for variable in _GIT_REPO_OVERRIDE_ENV_VARS:
        env.pop(variable, None)
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_git(source_root: Path, *arguments: str) -> str | None:
    """Run one bounded Git query without letting Git availability affect Dendro."""
    try:
        result = subprocess.run(
            [
                "git",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-C",
                str(source_root),
                *arguments,
            ],
            stdin=subprocess.DEVNULL,
            env=_git_query_env(),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _provenance_from_git(source_root: Path) -> BuildProvenance | None:
    """Read the current checkout identity without invoking a shell."""
    # Installed artifacts and Git archives have no repository metadata. Avoid
    # even starting Git (or walking up to an unrelated enclosing repository).
    if not (source_root / ".git").exists():
        return None

    identity = _run_git(source_root, "show", "-s", "--format=%H%n%T", "HEAD")
    if identity is None:
        return None

    fields = identity.splitlines()
    if len(fields) != 2:
        return None
    base = _build_provenance(fields[0], fields[1], dirty=False, source="git")
    if base is None:
        return None

    status = _run_git(source_root, "status", "--porcelain", "--untracked-files=no")
    # Fail closed if status could not be checked so an unreadable or corrupt
    # index is never stamped as a clean checkout.
    dirty = status is None or bool(status)
    if dirty == base.dirty:
        return base
    return BuildProvenance(
        commit=base.commit,
        tree=base.tree,
        dirty=dirty,
        source="git",
    )


def _literal_assignments(path: Path) -> dict[str, str | bool | None]:
    """Read scalar constant assignments from a build-info file without importing it."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_BUILD_INFO_BYTES + 1)
        if len(raw) > _MAX_BUILD_INFO_BYTES:
            return {}
        text = raw.decode("utf-8")
        module = ast.parse(text, filename=str(path))
    except (
        OSError,
        SyntaxError,
        UnicodeError,
        ValueError,
        MemoryError,
        RecursionError,
        OverflowError,
    ):
        return {}

    values: dict[str, str | bool | None] = {}
    for node in module.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or not isinstance(node.value, ast.Constant):
            continue
        literal = node.value.value
        if literal is None or isinstance(literal, (str, bool)):
            values[target.id] = literal
    return values


def _provenance_from_embedded_file(path: Path) -> BuildProvenance | None:
    """Read archive-substituted or build-stamped identity from ``path``."""
    values = _literal_assignments(path)
    raw_source = values.get("SOURCE")
    if isinstance(raw_source, str):
        cleaned_source = raw_source.strip()
        # ``git archive`` with ``export-subst`` expands COMMIT/TREE while
        # leaving the committed ``SOURCE = "template"`` marker unchanged.
        source = "archive" if cleaned_source in ("", "template") else cleaned_source
    else:
        source = "embedded"
    return _build_provenance(
        values.get("COMMIT"),
        values.get("TREE"),
        dirty=values.get("DIRTY") is True,
        source=source,
    )


def _provenance_from_environment() -> BuildProvenance | None:
    """Use an explicitly supplied release-build identity when present."""
    raw_commit = os.environ.get("DENDRO_BUILD_COMMIT")
    raw_tree = os.environ.get("DENDRO_BUILD_TREE")
    if raw_commit is None and raw_tree is None:
        return None

    dirty = os.environ.get("DENDRO_BUILD_DIRTY", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    return _build_provenance(raw_commit, raw_tree, dirty=dirty, source="environment")


def discover_build_provenance(source_root: Path) -> BuildProvenance:
    """Discover identity from explicit build data, Git, or an embedded module.

    The order is intentional: a release pipeline may supply an authoritative
    environment value; a development checkout should report its current Git
    state; an archive or installed artifact then uses its stamped constants.
    """
    root = source_root.resolve()
    return (
        _provenance_from_environment()
        or _provenance_from_git(root)
        or _provenance_from_embedded_file(root / _BUILD_INFO_RELATIVE_PATH)
        or BuildProvenance()
    )


def format_version_identity(version: str, provenance: BuildProvenance) -> str:
    """Return the user-visible version plus exact source identity."""
    if not provenance.is_available:
        return f"{version} (source revision unavailable)"

    details = [
        f"Git commit {provenance.commit}",
        f"Git tree {provenance.tree}",
    ]
    if provenance.dirty:
        details.append("dirty")
    return f"{version} ({'; '.join(details)})"


def stamp_build_info(output_path: Path, provenance: BuildProvenance) -> None:
    """Atomically write a self-contained build-info module into a staging path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    content = (
        '"""Generated Dendro build provenance. Do not edit manually."""\n\n'
        f"COMMIT = {provenance.commit!r}\n"
        f"TREE = {provenance.tree!r}\n"
        f"DIRTY = {provenance.dirty!r}\n"
        f"SOURCE = {provenance.source!r}\n"
    )
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(content)
        # NamedTemporaryFile uses 0o600; packaged modules must be world-readable.
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, output_path)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stamp Dendro source provenance into a staged build module."
    )
    parser.add_argument(
        "--source-root",
        type=Path,
        default=Path.cwd(),
        help="Dendro source root used to discover provenance.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Staged dendro/core/_build_info.py path to write.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Stamp a staged build-info module for an artifact build."""
    arguments = _argument_parser().parse_args(argv)
    provenance = discover_build_provenance(arguments.source_root)
    stamp_build_info(arguments.output, provenance)
    if provenance.is_available:
        print(
            "Stamped Dendro provenance "
            f"from {provenance.source}: {provenance.commit} / {provenance.tree}"
        )
    else:
        print("Stamped Dendro provenance: source revision unavailable")
    return 0


__all__ = (
    "BuildProvenance",
    "discover_build_provenance",
    "format_version_identity",
    "main",
    "stamp_build_info",
)


if __name__ == "__main__":
    raise SystemExit(main())
