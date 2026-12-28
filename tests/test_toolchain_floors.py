"""Test-tool floors must stay installable on the Fedora releases CI exercises.

CI does not install the test toolchain from PyPI: ``.github/workflows/ci.yml``
uses Fedora packages for ``ruff``, ``mypy``, ``pytest`` and ``pytest-qt`` (only
``bandit``, which Fedora no longer packages, comes from PyPI). A floor above
what Fedora ships would therefore make ``pip install .[test]``-satisfiable
metadata describe an environment the supported releases cannot provide, and the
suite would stop running on exactly the systems the project claims to support.

The ceilings below are what Fedora actually ships. Re-read them from
``packages.fedoraproject.org`` when auditing, and update the table instead of
raising a floor past it.

Audited 2026-12-28 (stable repositories):

    package      Fedora 44         Fedora 45
    pytest       8.4.2-2.fc44      9.1.1-1.fc45
    pytest-qt    4.5.0-4.fc44      4.5.0-6.fc45
    ruff         0.17.7-1.fc44     0.17.7-1.fc45
    mypy         1.18.2-4.fc44     1.18.2-6.fc45

``mypy`` is the widest spread: Fedora ships the 1.x line while PyPI's newest is
2.x, so ``[tool.mypy]`` and the tree have to stay clean under both. Ruff has the
same shape one patch apart (0.17.7 stable, 0.17.8 in updates-testing).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = PROJECT_ROOT / "pyproject.toml"
REQUIREMENTS = PROJECT_ROOT / "requirements.txt"
CI_WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"

# Newest stable build of each tool for the Fedora releases the CI matrix runs.
FEDORA_CEILINGS: dict[str, tuple[int, ...]] = {
    "pytest": (9, 1, 1),
    "pytest-qt": (4, 5, 0),
    "ruff": (0, 17, 7),
    "mypy": (1, 18, 2),
}

# Fedora stopped packaging bandit, so CI installs it from PyPI and no Fedora
# ceiling applies.
PYPI_ONLY_TOOLS = {"bandit"}

_VERSION_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)\s*>=\s*(?P<version>\d+(?:\.\d+)*)$"
)


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _floors(lines: list[str]) -> dict[str, tuple[int, ...]]:
    floors: dict[str, tuple[int, ...]] = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _VERSION_RE.match(line)
        if match is None:
            continue
        floors[match.group("name").lower()] = _version_tuple(match.group("version"))
    return floors


def _pyproject() -> dict:
    with PYPROJECT.open("rb") as stream:
        return tomllib.load(stream)


def test_declared_test_floors_stay_below_what_fedora_ships() -> None:
    test_extra = _pyproject()["project"]["optional-dependencies"]["test"]
    floors = _floors(test_extra)

    assert set(floors) == set(FEDORA_CEILINGS) | PYPI_ONLY_TOOLS
    for package, ceiling in FEDORA_CEILINGS.items():
        floor = floors[package]
        assert floor <= ceiling, (
            f"{package} floor {floor} exceeds the Fedora ceiling {ceiling}; "
            "Fedora is what CI installs, so the floor must not climb past it"
        )


def test_ci_installs_the_fedora_packages_these_ceilings_describe() -> None:
    ci = CI_WORKFLOW.read_text(encoding="utf-8")
    # Sans-`python3-` names are what dnf resolves for these tools.
    for spec in ("ruff", "python3-mypy", "python3-pytest", "python3-pytest-qt"):
        assert re.search(rf"^\s*{re.escape(spec)}\s*\\?$", ci, re.MULTILINE), spec
    # bandit is installed from PyPI with a floor, matching the test extra.
    assert '"bandit>=1.7"' in ci


def test_requirements_txt_mirrors_the_declared_floors() -> None:
    floors = _floors(REQUIREMENTS.read_text(encoding="utf-8").splitlines())
    declared = _floors(_pyproject()["project"]["optional-dependencies"]["test"])
    for package, floor in declared.items():
        assert floors.get(package) == floor, package


def test_bandit_invocation_matches_the_documented_gate() -> None:
    ci = CI_WORKFLOW.read_text(encoding="utf-8")
    bandit = _pyproject()["tool"]["bandit"]
    assert bandit["exclude_dirs"] == ["tests", ".venv", "build", "dist"]
    # High-severity, high-confidence only: the same flags the docs quote.
    assert "python3 -m bandit -q -c pyproject.toml -r dendro tools setup.py -lll" in ci
