# tests/test_flatpak_cli_contract.py
"""Pin the Flatpak CLI contract Dendro relies on to upstream's own releases.

These checks are static on purpose: the sandbox that runs most of the suite has
no ``flatpak`` binary, and the point is not to exercise Flatpak but to keep the
arguments Dendro builds inside what the *oldest* supported release accepts.

Facts verified against the upstream sources (``flatpak/flatpak`` tags):

* ``flatpak list --bytes`` first exists in 1.19.1 — NEWS for 1.19.1 lists
  "`flatpak list --bytes`, `-b` lists sizes in bytes", and the option table in
  ``app/flatpak-builtins-list.c`` has no ``bytes`` entry in 1.18.6 or 1.19.0.
  1.18.x answers ``flatpak list --bytes`` with "Unknown option", so emitting it
  unconditionally breaks every Fedora release Dendro supports.
* ``flatpak remote-ls`` has no ``--bytes`` option in any release from 1.16.4
  through 1.19.4; only ``--cached`` is optional there.
* Fedora 44 ships flatpak 1.18.6 and Fedora 45 ships
  ``flatpak-1.19.0^really1.18.6`` (1.18.6 code under a 1.19.0 EVR), so the
  probed ``flatpak --version`` is 1.18.6 on both and the RPM EVR must never be used
  to decide which options are allowed.
"""

from __future__ import annotations

import ast
import inspect
import pathlib
import re
import textwrap

from dendro.core import flatpak_inventory as fi
from dendro.core import flatpak_remotes as fr
from dendro.core import flatpak_system_update as fsu

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
COLUMNS_ARG = f"--columns={','.join(fi._COLUMNS)}"
REMOTE_COLUMNS_ARG = f"--columns={','.join(fr._REMOTE_LS_COLUMNS)}"


def test_list_command_only_asks_for_bytes_when_the_version_allows_it() -> None:
    """``--bytes`` is 1.19.1+, so it follows the probed version, never a default."""
    assert fi.EXACT_BYTES_MIN_VERSION == (1, 19, 1)

    # Every release Dendro accepts, plus both current Fedora EVRs' real code.
    for version in (None, (1, 16, 4), (1, 18, 4), (1, 18, 6), (1, 19, 0)):
        argv = fi.build_flatpak_list_command(
            "app", exact_bytes=True, flatpak_version=version
        )
        assert "--bytes" not in argv, version
        assert argv == [fi.FLATPAK_BINARY, "list", "--app", COLUMNS_ARG]

    for version in ((1, 19, 1), (1, 19, 2), (1, 19, 4), (1, 20, 0)):
        argv = fi.build_flatpak_list_command(
            "app", exact_bytes=True, flatpak_version=version
        )
        assert argv == [fi.FLATPAK_BINARY, "list", "--app", "--bytes", COLUMNS_ARG]


def test_supports_exact_bytes_matches_the_threshold() -> None:
    assert fi.supports_exact_bytes(None) is False
    assert fi.supports_exact_bytes((1, 18, 6)) is False
    assert fi.supports_exact_bytes((1, 19, 0)) is False
    assert fi.supports_exact_bytes((1, 19, 1)) is True
    # Lists and tuples both arrive from callers, so compare by value.
    assert fi.supports_exact_bytes([1, 19, 1]) is True  # type: ignore[arg-type]


def test_every_list_option_is_emitted_under_a_version_gate() -> None:
    """A future flag must not slip in as an unconditional append."""
    source = inspect.getsource(fi.build_flatpak_list_command)
    function = ast.parse(textwrap.dedent(source)).body[0]
    assert isinstance(function, ast.FunctionDef)

    gated: set[int] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.If):
            gated.update(
                id(inner) for inner in ast.walk(node) if _appends_option(inner)
            )
    unconditional = [
        ast.unparse(node)
        for node in ast.walk(function)
        if _appends_option(node) and id(node) not in gated
    ]

    # ``--columns`` is version-independent; ``--bytes`` is the only gated flag.
    assert len(unconditional) == 1
    assert "--columns" in unconditional[0]
    assert "supports_exact_bytes" in source
    gated_calls = [
        ast.unparse(node)
        for node in ast.walk(function)
        if _appends_option(node) and id(node) in gated
    ]
    assert len(gated_calls) == 1
    assert "--bytes" in gated_calls[0]


def _appends_option(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "append"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "cmd"
    )


def test_remote_ls_never_offers_bytes_on_any_upstream_release() -> None:
    params = inspect.signature(fr.build_remote_ls_command).parameters
    assert "exact_bytes" not in params
    assert "cached" in params
    argv = fr.build_remote_ls_command("flathub", scope="system", cached=True)
    assert argv == [
        fr.FLATPAK_BINARY,
        "--system",
        "remote-ls",
        "--app",
        "--cached",
        REMOTE_COLUMNS_ARG,
        "flathub",
    ]


def test_version_floors_and_the_security_reason_are_pinned() -> None:
    assert fsu.SYSTEM_MIN_VERSION == (1, 16, 4)
    assert fsu.SYSTEM_RECOMMENDED_VERSION == (1, 18, 6)
    assert fsu.SYSTEM_POLKIT_INTERACTIVE_MIN_VERSION == (1, 19, 0)
    assert fsu.SYSTEM_MIN_VERSION < fsu.SYSTEM_RECOMMENDED_VERSION
    # The recommendation is a security floor: the CVEs fixed by 1.18.4/1.18.6
    # must stay named next to the constant so nobody lowers it to a feature gate.
    module_source = inspect.getsource(fsu)
    for cve in (
        "CVE-2026-97023",
        "CVE-2026-97029",
        "CVE-2026-133842",
        "CVE-2026-133845",
    ):
        assert cve in module_source


def test_docs_state_the_same_floors_and_cves() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Flatpak 1.16.4 or newer is required" in readme
    assert "1.18.6 is recommended" in readme
    assert "CVE-2026-133842" in readme
    assert "CVE-2026-133845" in readme
    # The version Dendro parses is flatpak's own output, not the RPM EVR.
    assert "flatpak-1.19.0^really1.18.6" in readme

    spec = (REPO_ROOT / "dendro.spec").read_text(encoding="utf-8")
    assert "flatpak-1.19.0^really1.18.6" in spec
    assert not re.search(r"^Requires:\s+flatpak", spec, re.MULTILINE)
    assert not re.search(r"^Recommends:\s+flatpak", spec, re.MULTILINE)

    agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
    assert "EXACT_BYTES_MIN_VERSION" in agents
    assert "flatpak-1.19.0^really1.18.6" in agents


# Every option literal Dendro can put in a Flatpak argv. Each one was checked
# against the GOptionEntry tables of the 1.16.4 tarball (``app/*.c`` plus
# ``common/flatpak-context.c``, which owns the override/context options), because
# 1.16.4 is the oldest release Dendro accepts: an option that only exists in a
# newer Flatpak must be version gated instead of listed here. Subcommands were
# checked the same way against ``flatpak-main.c``.
_PRESENT_IN_1_16_4: frozenset[str] = frozenset(
    {
        "--a11y-own-name",
        "--allow",
        "--app",
        "--cached",
        "--columns",
        "--delete-data",
        "--device",
        "--disable",
        "--disallow",
        "--dry-run",
        "--enable",
        "--env",
        "--filesystem",
        "--force",
        "--if-not-exists",
        "--no-related",
        "--nodevice",
        "--nofilesystem",
        "--noninteractive",
        "--nosocket",
        "--nousb",
        "--persist",
        "--reinstall-all",
        "--remove",
        "--reset",
        "--reverse",
        "--share",
        "--show",
        "--show-disabled",
        "--show-permissions",
        "--since",
        "--socket",
        "--system",
        "--unset-env",
        "--unshare",
        "--unused",
        "--usb",
        "--user",
        "--version",
    }
)
# Options newer than the floor, with the release that introduced them. They may
# only be emitted by a version-gated builder.
_NEWER_THAN_FLOOR: dict[str, tuple[int, int, int]] = {"--bytes": (1, 19, 1)}


def _flatpak_option_literals() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for path in sorted((REPO_ROOT / "dendro" / "core").glob("flatpak_*.py")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r'f?"(--[a-z][a-z0-9-]*)(?:=|")', text):
            found.setdefault(match.group(1), set()).add(path.name)
    return found


def test_every_option_dendro_emits_exists_on_the_supported_floor() -> None:
    literals = _flatpak_option_literals()
    undocumented = {
        flag: sorted(where)
        for flag, where in literals.items()
        if flag not in _PRESENT_IN_1_16_4 and flag not in _NEWER_THAN_FLOOR
    }
    assert undocumented == {}, (
        "New Flatpak options need their introducing release recorded in "
        "_NEWER_THAN_FLOOR and a version gate, or a note that 1.16.4 has them"
    )
    # Exact match in both directions: a literal that disappears must leave the
    # list too, so the inventory cannot rot into a wish list.
    assert _PRESENT_IN_1_16_4 | set(_NEWER_THAN_FLOOR) == set(literals)
    # Only the listing builder may ask for bytes, and only under its gate.
    assert literals["--bytes"] == {"flatpak_inventory.py"}
