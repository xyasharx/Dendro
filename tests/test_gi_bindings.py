"""PyGObject, Gio, and AppStream binding contracts.

Dendro treats the GObject-Introspection stack as an optional accelerator:
``AppStream.Pool`` replaces the pure-Python AppStream parser and
``Gio.AppInfo.launch_default_for_uri()`` replaces ``QDesktopServices`` only when
PyGObject and the typelib are installed. These tests pin the API surface those
two call sites use against upstream libappstream (the ``AppStream``/``1.0``
typelib namespace is unchanged through the whole 1.x line) and, on Fedora CI,
resolve the same inventory against the typelib the distribution ships.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
APPSTREAM_CATALOG = PROJECT_ROOT / "dendro" / "core" / "appstream_catalog.py"
EXTERNAL_LINKS = PROJECT_ROOT / "dendro" / "ui" / "external_links.py"
SPEC = PROJECT_ROOT / "dendro.spec"
CI_WORKFLOW = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"

# The typelib namespace version is the AppStream *API* level, not the library
# version: libappstream 1.2.4 still builds ``nsversion: '1.0'``. Requiring a
# different version would silently disable the native pool on every host.
APPSTREAM_TYPELIB_VERSION = "1.0"
GIO_TYPELIB_VERSION = "2.0"

# Module-level names resolved through ``AppStream`` / ``getattr(appstream_mod, ...)``.
APPSTREAM_MODULE_NAMES = (
    "Pool",
    "PoolFlags",
    "FormatStyle",
    "BundleKind",
    "LaunchableKind",
    "ProvidedKind",
    "IconKind",
    "component_kind_to_string",
    "icon_kind_to_string",
)

# Enum members the catalog reader compares against.
APPSTREAM_ENUM_MEMBERS = {
    "PoolFlags": ("LOAD_OS_CATALOG", "LOAD_OS_METAINFO"),
    "FormatStyle": ("CATALOG", "METAINFO"),
    "BundleKind": ("PACKAGE",),
    "LaunchableKind": ("DESKTOP_ID", "SERVICE"),
    "ProvidedKind": (
        "DBUS_SYSTEM",
        "DBUS_USER",
        "FIRMWARE_RUNTIME",
        "FIRMWARE_FLASHED",
        "MODALIAS",
        "MEDIATYPE",
        "FONT",
        "BINARY",
        "LIBRARY",
        "PYTHON",
        "ID",
    ),
    "IconKind": ("STOCK", "CACHED", "LOCAL"),
}

# Methods called on the pool and on the objects it hands back.
APPSTREAM_CLASS_METHODS = {
    "Pool": (
        "set_flags",
        "get_flags",
        "add_extra_data_location",
        "load",
        "get_components",
    ),
    "ComponentBox": ("get_size", "index_safe"),
    "Component": (
        "get_kind",
        "get_id",
        "get_pkgnames",
        "get_source_pkgname",
        "get_categories",
        "get_compulsory_for_desktops",
        "get_launchables",
        "get_provided",
        "get_icons",
        "get_origin",
        "get_context",
        "get_bundles",
    ),
    "Context": ("get_style",),
    "Bundle": ("get_kind", "get_id"),
    "Launchable": ("get_kind", "get_entries"),
    "Provided": ("get_kind", "get_items"),
    "Icon": (
        "get_kind",
        "get_name",
        "get_filename",
        "get_width",
        "get_height",
        "get_scale",
    ),
}

# Gio entry points used by the link opener.
GIO_CALLS = (
    ("AppInfo", "launch_default_for_uri"),
    ("AppLaunchContext", "new"),
    ("AppLaunchContext", "setenv"),
    ("AppLaunchContext", "unsetenv"),
)

requires_gi = pytest.mark.skipif(
    importlib.util.find_spec("gi") is None,
    reason="PyGObject is not installed (Fedora CI installs python3-gobject)",
)


def _missing_names(target: object, names: tuple[str, ...]) -> list[str]:
    return sorted(name for name in names if not hasattr(target, name))


def _source() -> str:
    return APPSTREAM_CATALOG.read_text(encoding="utf-8") + EXTERNAL_LINKS.read_text(
        encoding="utf-8"
    )


def _import_gi() -> Any:
    """Import PyGObject; every caller is gated by ``requires_gi``."""
    import gi

    return gi


def test_missing_name_detector_reports_dropped_symbols() -> None:
    """Prove the conformance check fails when a binding stops exporting a name."""
    stub = SimpleNamespace(get_style=None, get_id=None)
    assert _missing_names(stub, ("get_style", "get_id")) == []
    assert _missing_names(stub, ("get_style", "get_bundles")) == ["get_bundles"]


def test_typelib_versions_are_pinned_to_the_api_level() -> None:
    """The require_version() pins must be API levels, never library versions."""
    source = _source()
    assert f'gi.require_version("AppStream", "{APPSTREAM_TYPELIB_VERSION}")' in source
    assert f'gi.require_version("Gio", "{GIO_TYPELIB_VERSION}")' in source


def test_inventory_still_matches_the_code() -> None:
    """Keep the inventory from rotting: every pinned name must still be used."""
    source = _source()
    # ``get_flags`` is only exercised by the live pool round-trip test, and the
    # class names are only resolved against the typelib; everything else must
    # still be named by the production modules.
    methods = {
        method
        for class_methods in APPSTREAM_CLASS_METHODS.values()
        for method in class_methods
    } - {"get_flags"}
    names = {
        *APPSTREAM_MODULE_NAMES,
        *methods,
        *(member for members in APPSTREAM_ENUM_MEMBERS.values() for member in members),
        *(method for _cls, method in GIO_CALLS),
    }
    stale = sorted(name for name in names if not re.search(rf"\b{name}\b", source))
    assert not stale, f"binding inventory entries no longer used: {stale}"


def test_appstream_typelib_package_stays_a_weak_dependency() -> None:
    """The typelib ships in `appstream`; the Python parser must remain the fallback."""
    spec_text = SPEC.read_text(encoding="utf-8")
    assert re.search(r"^Recommends:\s+appstream\s*$", spec_text, re.MULTILINE)
    # %check needs appstreamcli, but the runtime dependency must stay weak.
    assert re.search(r"^BuildRequires:\s+appstream\s*$", spec_text, re.MULTILINE)
    assert not re.search(r"^Requires:\s+appstream(\s|$)", spec_text, re.MULTILINE)


def test_ci_installs_the_bindings_this_module_verifies() -> None:
    """The live checks only mean something where CI installs the typelibs."""
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    for package in ("appstream", "python3-gobject"):
        assert re.search(rf"^\s+{re.escape(package)}\s*\\?$", workflow, re.MULTILINE), (
            f"{package} is not installed by ci.yml, so the GI conformance "
            "checks would silently skip on Fedora"
        )


@requires_gi
def test_appstream_typelib_exports_the_api_surface_dendro_uses() -> None:
    gi = _import_gi()
    try:
        gi.require_version("AppStream", APPSTREAM_TYPELIB_VERSION)
    except ValueError:  # pragma: no cover - Fedora CI installs the appstream RPM
        pytest.skip(
            "the AppStream-1.0 typelib is not installed (dnf install appstream)"
        )
    from gi.repository import AppStream

    missing = _missing_names(AppStream, APPSTREAM_MODULE_NAMES)
    assert not missing, f"AppStream module is missing {missing}"

    for enum_name, members in APPSTREAM_ENUM_MEMBERS.items():
        enum_type = getattr(AppStream, enum_name)
        absent = _missing_names(enum_type, members)
        assert not absent, f"AppStream.{enum_name} is missing {absent}"

    for class_name, methods in APPSTREAM_CLASS_METHODS.items():
        klass = getattr(AppStream, class_name)
        absent = _missing_names(klass, methods)
        assert not absent, f"AppStream.{class_name} is missing {absent}"


@requires_gi
def test_appstream_pool_accepts_the_os_flags_dendro_sets() -> None:
    gi = _import_gi()
    try:
        gi.require_version("AppStream", APPSTREAM_TYPELIB_VERSION)
    except ValueError:  # pragma: no cover - Fedora CI installs the appstream RPM
        pytest.skip(
            "the AppStream-1.0 typelib is not installed (dnf install appstream)"
        )
    from gi.repository import AppStream

    flags = AppStream.PoolFlags.LOAD_OS_CATALOG | AppStream.PoolFlags.LOAD_OS_METAINFO
    pool = AppStream.Pool()
    pool.set_flags(flags)
    assert pool.get_flags() & flags == flags


@requires_gi
def test_gio_exports_the_launch_entry_points() -> None:
    gi = _import_gi()
    try:
        gi.require_version("Gio", GIO_TYPELIB_VERSION)
    except ValueError:  # pragma: no cover - python3-gobject always ships Gio-2.0
        pytest.skip("the Gio-2.0 typelib is not installed")
    from gi.repository import Gio, GLib

    for class_name, method in GIO_CALLS:
        target = getattr(Gio, class_name)
        assert hasattr(target, method), f"Gio.{class_name}.{method} is missing"
    assert isinstance(GLib.Error, type) and issubclass(GLib.Error, BaseException)
