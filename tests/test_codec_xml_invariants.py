"""Static invariants for text decoding and XML parsing.

Two standards-library behaviours make this worth a test rather than a review
rule:

* **PEP 686 makes UTF-8 the default encoding in Python 3.15 only.** Dendro runs
  on three Python configurations - Fedora 44 packages Python 3.14, Fedora 45
  packages Python 3.15, and the AppImage bundles CPython 3.15.3 - so anything
  that inherits the locale for text decoding behaves one way on F44 and another
  way on F45/AppImage. Package names, `rpm -V` paths and `journalctl` fields are
  not guaranteed to be valid in whatever encoding the caller's locale names;
  decoding them explicitly keeps every surface identical and turns an
  undecodable byte into U+FFFD instead of a `UnicodeDecodeError` dialog.
* **`defusedxml` only protects what it is asked to protect.** Entity expansion
  and external-entity resolution are forbidden by default, and the catalogs rely
  on those defaults for files that come from repositories, AppStream metadata
  directories and the user's own XDG config. A single `forbid_entities=False`
  would silently restore the billion-laughs and XXE surface.

The checks are deliberately structural (they read the AST, not the behaviour) so
a new subprocess call or a new XML entry point cannot slip in without the
decision being explicit.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parents[1]
PRODUCTION_ROOTS = (
    PROJECT_ROOT / "dendro",
    PROJECT_ROOT / "tools",
    PROJECT_ROOT / "setup.py",
)

# Sites allowed to decode text without an explicit encoding, with the reason.
# Keep this empty unless a call genuinely cannot pass `encoding=`; an entry here
# is a claim that the locale-dependent behaviour is intentional and safe.
_TEXT_DECODE_EXCEPTIONS: frozenset[tuple[str, int]] = frozenset()

SUBPROCESS_RUNNERS = frozenset({"run", "Popen", "check_output", "call", "check_call"})
XML_ENTRY_POINTS = frozenset({"parse", "iterparse", "fromstring", "XML"})
XML_FORBID_FLAGS = ("forbid_entities", "forbid_external")


def _python_files() -> list[Path]:
    files: list[Path] = []
    for root in PRODUCTION_ROOTS:
        if root.is_file():
            files.append(root)
            continue
        files.extend(
            path
            for path in sorted(root.rglob("*.py"))
            if "__pycache__" not in path.parts
        )
    return files


def _keyword(call: ast.Call, name: str) -> ast.keyword | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword
    return None


def _literal_str(keyword: ast.keyword | None) -> str | None:
    if keyword is None or not isinstance(keyword.value, ast.Constant):
        return None
    value = keyword.value.value
    return value if isinstance(value, str) else None


def _is_literal_true(keyword: ast.keyword | None) -> bool:
    return (
        keyword is not None
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
    )


def _text_mode(call: ast.Call) -> bool | None:
    """Classify an ``open``/``fdopen`` call: text, binary, or unknown.

    ``None`` means the mode is not a literal, which this test treats as text
    because that is the risky default; production call sites all use literals.
    """
    mode_kw = _keyword(call, "mode")
    mode = _literal_str(mode_kw)
    if mode is None and len(call.args) > 1:
        arg = call.args[1]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            mode = arg.value
    if mode is None:
        return True
    return "b" not in mode


def _display_path(path: Path) -> str:
    """Project-relative label, tolerating sample files created under tmp_path."""
    try:
        return path.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def _collect_text_decoding_violations() -> list[str]:
    violations: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        relative = _display_path(path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "attr", None) or getattr(func, "id", None)
            if (relative, node.lineno) in _TEXT_DECODE_EXCEPTIONS:
                continue

            if name in SUBPROCESS_RUNNERS and isinstance(func, ast.Attribute):
                wants_text = (
                    _is_literal_true(_keyword(node, "text"))
                    or _keyword(node, "universal_newlines") is not None
                )
                if wants_text and _keyword(node, "encoding") is None:
                    violations.append(
                        f"{relative}:{node.lineno}: subprocess.{name}(...) decodes "
                        "with the locale encoding; pass encoding= explicitly"
                    )

            if (
                name == "open"
                and isinstance(func, ast.Name)
                and _text_mode(node)
                and _keyword(node, "encoding") is None
            ):
                violations.append(
                    f"{relative}:{node.lineno}: open() in text mode without encoding="
                )

            if (
                name == "fdopen"
                and isinstance(func, ast.Attribute)
                and _text_mode(node)
                and _keyword(node, "encoding") is None
            ):
                violations.append(
                    f"{relative}:{node.lineno}: os.fdopen() in text mode without encoding="
                )

            if (
                name in {"read_text", "write_text"}
                and isinstance(func, ast.Attribute)
                and _keyword(node, "encoding") is None
            ):
                violations.append(
                    f"{relative}:{node.lineno}: Path.{name}() without encoding="
                )
    return violations


def _collect_xml_weakening() -> list[str]:
    violations: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        relative = _display_path(path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if getattr(func, "attr", None) not in XML_ENTRY_POINTS:
                continue
            for flag in XML_FORBID_FLAGS:
                keyword = _keyword(node, flag)
                if keyword is None:
                    continue
                if not (
                    isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is False
                ):
                    continue
                violations.append(
                    f"{relative}:{node.lineno}: {flag}=False re-enables an XML "
                    "attack surface that defusedxml blocks by default"
                )
    return violations


def test_text_decoding_is_locale_independent() -> None:
    """Every text read decodes the same way on Python 3.14 and 3.15.

    Python 3.15's PEP 686 default (UTF-8) vs Python 3.14's locale default is the
    only difference between the Fedora 44 build and the Fedora 45 / AppImage
    builds of the same commit. Anything that inherits the locale hides that
    difference until a package name is not representable in one of them.
    """
    violations = _collect_text_decoding_violations()
    assert not violations, (
        "Production code must decode text explicitly:\n  " + "\n  ".join(violations)
    )


def test_xml_parsing_keeps_defusedxml_protections_enabled() -> None:
    """No call site may opt out of entity or external-entity protection."""
    violations = _collect_xml_weakening()
    assert not violations, (
        "XML parsing weakened defusedxml defaults:\n  " + "\n  ".join(violations)
    )


@pytest.mark.parametrize(
    ("source", "expected_fragment"),
    [
        (
            "import subprocess\n"
            "subprocess.run(['rpm', '-qa'], capture_output=True, text=True)\n",
            "locale encoding",
        ),
        ("open('notes.txt')\n", "open() in text mode"),
        ("open('notes.bin', 'rb')\n", None),
        ("open('notes.txt', encoding='utf-8')\n", None),
        (
            "from pathlib import Path\nPath('a').read_text()\n",
            "read_text() without encoding",
        ),
        (
            "from pathlib import Path\nPath('a').read_text(encoding='utf-8')\n",
            None,
        ),
        (
            "import os\nos.fdopen(3, 'w')\n",
            "os.fdopen() in text mode",
        ),
        (
            "import defusedxml.ElementTree as ET\n"
            "from io import BytesIO\n"
            "ET.fromstring(b'<a/>', forbid_entities=False)\n",
            "forbid_entities=False",
        ),
        (
            "import defusedxml.ElementTree as ET\nET.fromstring(b'<a/>')\n",
            None,
        ),
    ],
)
def test_detector_rules(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    expected_fragment: str | None,
) -> None:
    """The detectors must actually fire, and must not fire on binary/safe reads."""
    sample = tmp_path / "sample_module.py"
    sample.write_text(source, encoding="utf-8")
    monkeypatch.setattr("tests.test_codec_xml_invariants.PRODUCTION_ROOTS", (tmp_path,))

    text_violations = _collect_text_decoding_violations()
    xml_violations = _collect_xml_weakening()
    found = text_violations + xml_violations

    if expected_fragment is None:
        assert found == [], f"unexpected violation for {source!r}: {found}"
        return
    assert any(expected_fragment in violation for violation in found), (
        f"expected {expected_fragment!r} for {source!r}, got {found}"
    )
