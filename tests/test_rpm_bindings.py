"""RPM 6 binding contracts: 64-bit header tags, vsflags, and the declared floor.

RPM 6 builds v6 packages with 64-bit sizes only and stores every OpenPGP
signature in ``RPMTAG_OPENPGP`` (see ``build/files.cc`` and
``headerMergeLegacySigs()`` in ``lib/package.cc``). These tests keep the native
header readers honest for that shape everywhere, and - when the ``rpm`` Python
bindings are installed, as they are in Fedora CI - prove that the bindings
Fedora actually ships still export every identifier this tree references.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dendro.core.package_types import RpmSignatureState
from dendro.core.rpm_inspection import (
    _create_read_only_rpm_transaction_set_unlocked,
    read_rpm_file_sizes,
    read_rpm_size_bytes,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_TREES = (PROJECT_ROOT / "dendro", PROJECT_ROOT / "tools")
# The bindings live outside PyPI (Fedora's python3-rpm), so the conformance
# tests below run wherever Fedora CI installs them and skip elsewhere. They are
# gated on find_spec rather than importorskip so a broken install still fails.
requires_native_rpm = pytest.mark.skipif(
    importlib.util.find_spec("rpm") is None,
    reason="the rpm Python bindings are not installed (Fedora CI installs python3-rpm)",
)
RPM_IDENTIFIER = re.compile(r"\b(?:RPMTAG|RPMSENSE)_[A-Z0-9_]+\b")
# v6 headers never carry the 32-bit size tags, so a queryformat that asks for
# them prints "(none)" instead of a size. Sources are scanned as text, so an
# f-string spells the queryformat with doubled braces ("%{{SIZE}}"); accept
# either spelling.
LEGACY_SIZE_QUERYFORMAT = re.compile(r"%\{\{?(?:SIZE|FILESIZES)\}\}?")

RPM_STUB = SimpleNamespace(
    RPMTAG_SIZE="size",
    RPMTAG_LONGSIZE="longsize",
    RPMTAG_FILESIZES="filesizes",
    RPMTAG_LONGFILESIZES="longfilesizes",
)


def test_read_rpm_size_bytes_reads_v6_headers_that_omit_the_32bit_tag() -> None:
    """A v6 header carries RPMTAG_LONGSIZE only; SIZE must never be required."""
    v6_header = {"longsize": 5_368_709_120}
    assert read_rpm_size_bytes(v6_header, RPM_STUB) == 5_368_709_120
    assert read_rpm_size_bytes({}, RPM_STUB) == 0
    assert read_rpm_size_bytes({"size": None}, RPM_STUB) == 0


def test_read_rpm_size_bytes_still_serves_v4_headers() -> None:
    v4_header = {"size": 4096}
    assert read_rpm_size_bytes(v4_header, RPM_STUB) == 4096
    assert (
        read_rpm_size_bytes({"longsize": 8_589_934_592, "size": 4096}, RPM_STUB)
        == 8_589_934_592
    )


def test_read_rpm_file_sizes_reads_v6_headers_without_the_32bit_tag() -> None:
    v6_header = {"longfilesizes": [5_368_709_120, 64]}
    assert list(read_rpm_file_sizes(v6_header, RPM_STUB)) == [5_368_709_120, 64]
    assert list(read_rpm_file_sizes({}, RPM_STUB)) == []
    assert list(read_rpm_file_sizes({"filesizes": [1024]}, RPM_STUB)) == [1024]


def test_production_queryformats_never_ask_for_32bit_size_tags() -> None:
    offenders = [
        str(path.relative_to(PROJECT_ROOT))
        for tree in PRODUCTION_TREES
        for path in sorted(tree.rglob("*.py"))
        if LEGACY_SIZE_QUERYFORMAT.search(path.read_text(encoding="utf-8"))
    ]
    assert not offenders, (
        "RPM 6 v6 packages omit RPMTAG_SIZE/RPMTAG_FILESIZES, so these "
        f"queryformats would render '(none)': {offenders}"
    )


def _referenced_rpm_identifiers() -> set[str]:
    """Collect RPM tag/sense constants used as attributes or as tag-name strings."""
    identifiers: set[str] = set()
    for tree in PRODUCTION_TREES:
        for path in sorted(tree.rglob("*.py")):
            module = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(module):
                if isinstance(node, ast.Attribute) and RPM_IDENTIFIER.fullmatch(
                    node.attr
                ):
                    identifiers.add(node.attr)
                elif (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and RPM_IDENTIFIER.fullmatch(node.value)
                ):
                    identifiers.add(node.value)
    return identifiers


def test_referenced_identifier_inventory_is_not_empty() -> None:
    """Guard the live conformance test against silently matching nothing."""
    identifiers = _referenced_rpm_identifiers()
    assert {"RPMTAG_LONGSIZE", "RPMTAG_LONGFILESIZES", "RPMTAG_OPENPGP"} <= identifiers
    assert "RPMSENSE_EQUAL" in identifiers


@pytest.mark.parametrize(
    ("code", "violates"),
    [
        ("rpm -qp --queryformat '%{SIZE}' pkg", True),
        ("rpm -qp --queryformat '%{FILESIZES}\\n' pkg", True),
        ('f"[%{{FILENAMES}}%{{FILESIZES}}]"', True),
        ("rpm -qp --queryformat '%{LONGSIZE}' pkg", False),
        ("rpm -qp --queryformat '[%{LONGFILESIZES}\\n]' pkg", False),
        ('f"[%{{FILENAMES}}%{{LONGFILESIZES}}]"', False),
        ("rpm -qp --queryformat '%{SIZE}' --define '%{?x}' pkg", True),
    ],
)
def test_legacy_size_queryformat_detector(code: str, violates: bool) -> None:
    """Prove the 32-bit size detector fires and stays quiet on 64-bit tags."""
    assert bool(LEGACY_SIZE_QUERYFORMAT.search(code)) is violates


def test_declared_python3_rpm_floor_is_consistent() -> None:
    """The packaging floor and the user-facing docs must state the same version."""
    spec_text = (PROJECT_ROOT / "dendro.spec").read_text(encoding="utf-8")
    # The spec names the dist alias: python3-rpm publishes python3dist(rpm) at
    # the binding version (python3dist(rpm) = 6.0.1 on Fedora 44), and Fedora's
    # Python dependency guideline prefers it. The docs keep naming the package a
    # user installs, so both spellings stay checked here.
    requires = re.search(
        r"^Requires:\s+python3dist\(rpm\)\s+>=\s+(\d+(?:\.\d+)+)\s*$",
        spec_text,
        re.MULTILINE,
    )
    build_requires = re.search(
        r"^BuildRequires:\s+python3dist\(rpm\)\s+>=\s+(\d+(?:\.\d+)+)\s*$",
        spec_text,
        re.MULTILINE,
    )
    assert requires is not None, (
        "dendro.spec must declare Requires: python3dist(rpm) >="
    )
    assert build_requires is not None, (
        "dendro.spec must declare BuildRequires: python3dist(rpm) >="
    )
    assert not re.search(
        r"^(?:Requires|BuildRequires):\s+python3-(?:rpm)\s", spec_text, re.MULTILINE
    ), "a manual python3-rpm require trips rpmlint's python-leftover-require check"
    declared = requires.group(1)
    assert build_requires.group(1) == declared
    floor = tuple(int(part) for part in declared.split("."))
    assert floor >= (6, 0), (
        "RPMTAG_OPENPGP, the only signature tag of a v6 package, exists from "
        "rpm 6.0; an older binding reports signed v6 packages as unsigned"
    )

    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"`python3-rpm` {declared} or newer" in readme
    for document in ("SECURITY.md", "docs/index.html", "AGENTS.md"):
        text = (PROJECT_ROOT / document).read_text(encoding="utf-8")
        assert f"python3-rpm >= {declared}" in text, document


@requires_native_rpm
def test_installed_bindings_satisfy_the_declared_floor() -> None:
    rpm = _native_rpm_bindings()
    declared = re.search(
        r"^Requires:\s+python3dist\(rpm\)\s+>=\s+(\d+(?:\.\d+)+)\s*$",
        (PROJECT_ROOT / "dendro.spec").read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert declared is not None
    floor = tuple(int(part) for part in declared.group(1).split("."))
    installed = tuple(int(part) for part in str(rpm.__version__).split(".")[:3])
    assert installed >= floor, (
        f"installed rpm {rpm.__version__} < declared {declared.group(1)}"
    )


def _native_rpm_bindings() -> Any:
    """Import the real bindings; every caller is gated by ``requires_native_rpm``."""
    import rpm

    return rpm


def _missing_identifiers(rpm_module: object) -> list[str]:
    return sorted(
        name for name in _referenced_rpm_identifiers() if not hasattr(rpm_module, name)
    )


def test_missing_identifier_detector_reports_dropped_tags() -> None:
    """Prove the conformance check fails when a binding stops exporting a tag."""
    stub = SimpleNamespace(**dict.fromkeys(_referenced_rpm_identifiers(), 1))
    assert _missing_identifiers(stub) == []
    del stub.RPMTAG_OPENPGP
    assert _missing_identifiers(stub) == ["RPMTAG_OPENPGP"]


@requires_native_rpm
def test_installed_bindings_export_every_referenced_identifier() -> None:
    """A future rpm that drops or renames a tag we read must fail here, not in the UI."""
    rpm = _native_rpm_bindings()
    missing = _missing_identifiers(rpm)
    assert not missing, (
        "the installed rpm bindings do not export these identifiers: "
        f"{missing} (rpm {rpm.__version__})"
    )


@requires_native_rpm
def test_nosignature_mask_still_disables_openpgp_verification() -> None:
    """Header reads of unsigned local packages rely on this mask in rpm 6."""
    rpm = _native_rpm_bindings()
    mask = rpm.RPMVSF_MASK_NOSIGNATURES
    for bit_name in (
        "RPMVSF_NODSAHEADER",
        "RPMVSF_NORSAHEADER",
        "RPMVSF_NODSA",
        "RPMVSF_NORSA",
    ):
        assert mask & getattr(rpm, bit_name), bit_name
    # rpm 6 folds RPMVSF_NOOPENPGP (1 << 12) into the mask; the Python bindings
    # do not export that name, so assert the documented bit when it is absent.
    assert mask & getattr(rpm, "RPMVSF_NOOPENPGP", 1 << 12)


@requires_native_rpm
def test_native_transaction_set_applies_the_nosignature_mask() -> None:
    rpm = _native_rpm_bindings()
    transaction_set = _create_read_only_rpm_transaction_set_unlocked()
    applied = transaction_set.getVSFlags()  # type: ignore[attr-defined]
    assert applied & rpm.RPMVSF_MASK_NOSIGNATURES == rpm.RPMVSF_MASK_NOSIGNATURES


@requires_native_rpm
def test_signature_fallback_degrades_on_an_unreadable_package(tmp_path: Path) -> None:
    from dendro.core import rpm_inspection

    broken = tmp_path / "broken.rpm"
    broken.write_bytes(b"not an rpm package\n" * 8)
    report = rpm_inspection._fallback_header_signature_presence(str(broken))
    assert report.state is RpmSignatureState.UNAVAILABLE
