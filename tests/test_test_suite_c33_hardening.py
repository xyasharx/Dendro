"""Meta-suite, shared-fixture, and D-Bus wire harness tests (Component 33/33)."""

from __future__ import annotations

import ast
import importlib
import os
import socket
import subprocess
import sys
import textwrap
import threading
import time
import tomllib
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET
import jeepney
import pytest
from jeepney import DBusAddress, MessageType, new_method_call
from jeepney.bus_messages import message_bus
from jeepney.io.blocking import open_dbus_connection

from tests._dbus_wire_harness import FakeDBusDaemon
from tests._qt_helpers import (
    MISSING_QT_DBUS_LIBS,
    MISSING_QT_GUI_LIBS,
    is_missing_qt_native_lib,
    skip_if_missing_qt_native_lib,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"
_ALLOWED_MARKERS = frozenset(
    {"parametrize", "skip", "skipif", "xfail", "filterwarnings", "usefixtures"}
)
_DEPRECATED_NAMES = frozenset(
    {
        "yield_fixture",
        "waitForWindowShown",
        "assertEquals",
        "assertRegexpMatches",
        "assertRaisesRegexp",
        "getfuncargvalue",
        "utcnow",
        "utcfromtimestamp",
    }
)


def _iter_test_files() -> list[Path]:
    return sorted(TESTS_DIR.rglob("*.py"))


# ---------------------------------------------------------------------------
# _qt_helpers: narrow native-library detection never swallows broken imports
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "markers", "expected"),
    [
        (
            "libxkbcommon.so.0: cannot open shared object file: No such file or directory",
            MISSING_QT_GUI_LIBS,
            True,
        ),
        (
            "libGL.so.1: cannot open shared object file: No such file or directory",
            MISSING_QT_GUI_LIBS,
            True,
        ),
        (
            "libEGL.so.1: cannot open shared object file: No such file or directory",
            MISSING_QT_GUI_LIBS,
            True,
        ),
        (
            "libdbus-1.so.3: cannot open shared object file: No such file or directory",
            MISSING_QT_DBUS_LIBS,
            True,
        ),
        (
            "libdbus-1.so.3: cannot open shared object file: No such file or directory",
            MISSING_QT_GUI_LIBS,
            False,
        ),
        ("cannot import name 'QColor' from 'PyQt6.QtGui'", MISSING_QT_GUI_LIBS, False),
        ("cannot import name 'libxkbcommon' from 'fake'", MISSING_QT_GUI_LIBS, False),
        ("No module named 'PyQt6.QtWidgets'", MISSING_QT_GUI_LIBS, False),
    ],
)
def test_qt_native_lib_guard_distinguishes_missing_so_from_broken_import(
    message: str, markers: tuple[str, ...], expected: bool
) -> None:
    exc = ImportError(message)
    assert is_missing_qt_native_lib(exc, markers=markers) is expected
    if expected:
        with pytest.raises(pytest.skip.Exception):
            skip_if_missing_qt_native_lib(exc, markers=markers)
    else:
        with pytest.raises(ImportError) as exc_info:
            skip_if_missing_qt_native_lib(exc, markers=markers)
        assert exc_info.value is exc


def test_qt_native_lib_guard_rejects_module_not_found_error() -> None:
    spoofed = ModuleNotFoundError(
        "libxkbcommon.so.0: cannot open shared object file", name="libxkbcommon"
    )
    assert is_missing_qt_native_lib(spoofed) is False
    with pytest.raises(ModuleNotFoundError) as exc_info:
        skip_if_missing_qt_native_lib(spoofed)
    assert exc_info.value is spoofed


# ---------------------------------------------------------------------------
# conftest.py: XDG isolation, locale restoration, and PyQt6 import handling
# ---------------------------------------------------------------------------


def test_conftest_isolates_xdg_config_and_cache(tmp_path: Path) -> None:
    assert Path(os.environ["XDG_CONFIG_HOME"]) == tmp_path / "xdg-config"
    assert Path(os.environ["XDG_CACHE_HOME"]) == tmp_path / "xdg-cache"
    assert Path(os.environ["XDG_CONFIG_HOME"]).is_dir()
    assert Path(os.environ["XDG_CACHE_HOME"]).is_dir()


def test_conftest_restore_active_locale_recovers_after_normal_and_failed_test(
    tmp_path: Path,
) -> None:
    (tmp_path / "conftest.py").write_text(
        "from tests.conftest import (\n"
        "    _isolate_qt_settings,\n"
        "    _restore_active_locale,\n"
        "    flatpak_binary_installed,\n"
        ")\n",
        encoding="utf-8",
    )
    (tmp_path / "test_iso.py").write_text(
        textwrap.dedent(
            """\
            import pytest
            from dendro.core import i18n

            def test_1_mutate_and_pass():
                assert i18n.active_locale() == "en"
                i18n.set_active_locale("de")

            def test_2_restored_after_pass():
                assert i18n.active_locale() == "en"

            def test_3_mutate_and_fail():
                i18n.set_active_locale("fr")
                pytest.fail("intentional")

            def test_4_restored_after_fail():
                assert i18n.active_locale() == "en"
            """
        ),
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--no-header",
            "-o",
            "addopts=",
            str(tmp_path / "test_iso.py"),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert "1 failed, 3 passed" in proc.stdout, proc.stdout + proc.stderr


def test_conftest_pyqt6_missing_vs_broken_submodule(tmp_path: Path) -> None:
    work = tmp_path / "run"
    work.mkdir()
    (work / "conftest.py").write_text(
        "from tests.conftest import (\n"
        "    _isolate_qt_settings,\n"
        "    _restore_active_locale,\n"
        "    flatpak_binary_installed,\n"
        ")\n",
        encoding="utf-8",
    )
    (work / "test_probe.py").write_text(
        textwrap.dedent(
            """\
            import os
            from pathlib import Path

            def test_ok(tmp_path: Path) -> None:
                assert Path(os.environ["XDG_CONFIG_HOME"]) == tmp_path / "xdg-config"
                assert Path(os.environ["XDG_CACHE_HOME"]) == tmp_path / "xdg-cache"
            """
        ),
        encoding="utf-8",
    )
    script = textwrap.dedent(
        """\
        import importlib.machinery
        import importlib.util
        import sys
        import types
        import pytest

        mode = sys.argv[1]
        test_file = sys.argv[2]

        for key in list(sys.modules):
            if key == "PyQt6" or key.startswith("PyQt6."):
                del sys.modules[key]

        if mode == "missing":
            orig_find_spec = importlib.util.find_spec
            importlib.util.find_spec = (
                lambda name, *a, **k: None if name == "PyQt6" else orig_find_spec(name, *a, **k)
            )
        elif mode == "broken":
            pkg = types.ModuleType("PyQt6")
            pkg.__path__ = []
            pkg.__spec__ = importlib.machinery.ModuleSpec(
                "PyQt6", loader=None, is_package=True
            )
            sys.modules["PyQt6"] = pkg
            sys.modules["PyQt6.QtCore"] = None

        sys.exit(pytest.main(["-q", "--no-header", "-o", "addopts=", test_file]))
        """
    )
    env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
    }
    missing = subprocess.run(
        [sys.executable, "-c", script, "missing", str(work / "test_probe.py")],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert missing.returncode == 0, missing.stdout + missing.stderr

    broken = subprocess.run(
        [sys.executable, "-c", script, "broken", str(work / "test_probe.py")],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert broken.returncode != 0
    assert "PyQt6.QtCore" in (broken.stdout + broken.stderr)


def test_flatpak_binary_installed_fixture_is_scoped(
    flatpak_binary_installed: None, tmp_path: Path
) -> None:
    from dendro.core.flatpak_common import FLATPAK_BINARY

    assert os.path.isfile(FLATPAK_BINARY) is True
    assert os.access(FLATPAK_BINARY, os.X_OK) is True
    missing = tmp_path / "does-not-exist"
    assert os.path.isfile(missing) is False
    assert os.access(missing, os.X_OK) is False


# ---------------------------------------------------------------------------
# FakeDBusDaemon wire protocol, error paths, SASL bounds, and cleanup
# ---------------------------------------------------------------------------


def test_fake_dbus_daemon_multi_step_protocol_and_error_recovery(
    tmp_path: Path,
) -> None:
    sock_path = tmp_path / "bus.sock"
    svc = DBusAddress(
        "/org/rpm/dnf/v0", bus_name="org.rpm.dnf.v0", interface="org.test.Svc"
    )
    bus_addr = DBusAddress(
        "/org/freedesktop/DBus",
        bus_name="org.freedesktop.DBus",
        interface="org.freedesktop.DBus",
    )

    with FakeDBusDaemon(sock_path) as daemon:
        daemon.register(
            "org.test.Svc", "Echo", lambda m, _d: ("s", (f"hi:{m.body[0]}",))
        )
        daemon.register_error(
            "org.test.Svc", "Deny", "org.test.Error.Denied", "polkit refused"
        )
        daemon.register(
            "org.test.Svc",
            "Boom",
            lambda _m, _d: (_ for _ in ()).throw(ValueError("bad")),
        )

        conn = open_dbus_connection(daemon.address, enable_fds=True)
        try:
            owner_reply = conn.send_and_get_reply(
                new_method_call(bus_addr, "GetNameOwner", "s", ("org.rpm.dnf.v0",)),
                timeout=2.0,
            )
            assert owner_reply.body == (":1.42",)

            missing_reply = conn.send_and_get_reply(
                new_method_call(bus_addr, "GetNameOwner", "s", ("org.missing.Svc",)),
                timeout=2.0,
            )
            assert missing_reply.header.message_type == MessageType.error

            rule = "type='signal',interface='org.test.Svc',member='Tick'"
            conn.send_and_get_reply(message_bus.AddMatch(rule), timeout=2.0)
            assert rule in daemon.match_rules

            daemon.send_signal(
                sender=":1.42",
                path="/org/rpm/dnf/v0",
                interface="org.test.Svc",
                signal="Tick",
                signature="u",
                body=(7,),
            )
            sig_msg = conn.receive(timeout=2.0)
            assert sig_msg.header.message_type == MessageType.signal
            assert sig_msg.body == (7,)

            conn.send_and_get_reply(message_bus.RemoveMatch(rule), timeout=2.0)
            assert rule in daemon.removed_rules

            echo = conn.send_and_get_reply(
                new_method_call(svc, "Echo", "s", ("world",)), timeout=2.0
            )
            assert echo.body == ("hi:world",)

            denied = conn.send_and_get_reply(new_method_call(svc, "Deny"), timeout=2.0)
            assert denied.header.message_type == MessageType.error
            assert denied.body == ("polkit refused",)

            boom = conn.send_and_get_reply(new_method_call(svc, "Boom"), timeout=2.0)
            assert boom.header.message_type == MessageType.error
            assert "ValueError: bad" in boom.body[0]

            unknown = conn.send_and_get_reply(new_method_call(svc, "Nope"), timeout=2.0)
            assert unknown.header.message_type == MessageType.error

            # Daemon remains healthy after handler exception and unknown method.
            echo2 = conn.send_and_get_reply(
                new_method_call(svc, "Echo", "s", ("again",)), timeout=2.0
            )
            assert echo2.body == ("hi:again",)
        finally:
            conn.close()

    assert not sock_path.exists()
    # Second close is a safe no-op.
    daemon.close()


def test_fake_dbus_daemon_tracks_dispatch_threads_and_bounds_sasl(
    tmp_path: Path,
) -> None:
    sock_path = tmp_path / "bus.sock"
    started = threading.Event()
    finished = threading.Event()
    svc = DBusAddress(
        "/org/rpm/dnf/v0", bus_name="org.rpm.dnf.v0", interface="org.test.Svc"
    )

    stalled: socket.socket | None = None
    conn: Any = None
    daemon = FakeDBusDaemon(sock_path)
    daemon.__enter__()
    try:
        # 1. Unsupported SASL command receives ERROR, oversized line disconnects promptly.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(2.0)
            raw.connect(str(sock_path))
            raw.sendall(b"\x00BOGUS\r\n")
            assert raw.recv(128).startswith(b"ERROR Unsupported")
            raw.sendall(b"A" * 5000)
            resp = raw.recv(128)
            assert b"too long" in resp

        # 2. Abrupt EOF mid-SASL disconnects cleanly.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.connect(str(sock_path))
            raw.sendall(b"\x00AUTH")

        # 3. Stalled SASL client does not stall close() for the full 2s timeout.
        stalled = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stalled.connect(str(sock_path))
        stalled.sendall(b"\x00A")

        # 4. In-flight dispatch thread is tracked and joined by close().
        def _slow(_msg: Any, _d: FakeDBusDaemon) -> tuple[str, tuple[str]]:
            started.set()
            time.sleep(0.15)
            finished.set()
            return ("s", ("done",))

        daemon.register("org.test.Svc", "Slow", _slow)
        conn = open_dbus_connection(daemon.address, enable_fds=True)
        conn.send(new_method_call(svc, "Slow"))
        assert started.wait(timeout=2.0)
    finally:
        t0 = time.monotonic()
        daemon.close()
        elapsed = time.monotonic() - t0
        if stalled is not None:
            stalled.close()
        if conn is not None:
            conn.close()

    assert finished.is_set(), (
        "close() returned before in-flight dispatch thread finished"
    )
    assert elapsed < 1.5, f"close() stalled on idle SASL peer ({elapsed:.2f}s)"
    assert daemon._worker_threads == []
    assert not sock_path.exists()


def test_fake_dbus_daemon_closes_socket_on_bind_failure(tmp_path: Path) -> None:
    occupied = tmp_path / "occupied.sock"
    occupied.write_text("taken", encoding="utf-8")
    before = (
        len(os.listdir("/proc/self/fd")) if Path("/proc/self/fd").is_dir() else None
    )
    with pytest.raises(OSError):
        FakeDBusDaemon(occupied)
    if before is not None:
        assert len(os.listdir("/proc/self/fd")) == before


# ---------------------------------------------------------------------------
# Primary dependency real-import verification & project_docs fix
# ---------------------------------------------------------------------------


def test_primary_runtime_dependencies_import_with_real_interfaces() -> None:
    assert hasattr(jeepney, "new_method_call")
    assert hasattr(ET, "fromstring")
    assert callable(open_dbus_connection)

    if importlib.util.find_spec("PyQt6") is not None:
        from PyQt6.QtCore import QObject, QSettings

        assert callable(getattr(QSettings, "setPath", None))
        assert hasattr(QObject, "deleteLater")

    for mod_name in (
        "dendro.core.dbus_transport",
        "dendro.core.host_environment",
        "dendro.core.http_utils",
        "dendro.core.i18n",
        "dendro.core.process_utils",
        "dendro.core.settings",
        "dendro.core.versionlock",
    ):
        mod = importlib.import_module(mod_name)
        assert getattr(mod, "__file__", None), f"{mod_name} missing __file__"


def test_project_docs_documented_paths_ignores_absolute_host_paths(
    tmp_path: Path,
) -> None:
    from tests.test_project_docs import _documented_paths

    sample = tmp_path / "doc.md"
    sample.write_text(
        "Edit `/etc/dnf/versionlock.toml` and `/usr/share/foo.desktop`, "
        "and keep `pyproject.toml` and `dendro/core/i18n.py` aligned.\n",
        encoding="utf-8",
    )
    assert _documented_paths(sample) == ["dendro/core/i18n.py", "pyproject.toml"]


# ---------------------------------------------------------------------------
# Suite-wide AST and pytest-config hygiene invariants
# ---------------------------------------------------------------------------


def test_pyproject_pytest_strict_options_enabled() -> None:
    with (REPO_ROOT / "pyproject.toml").open("rb") as stream:
        data = tomllib.load(stream)
    opts = data["tool"]["pytest"]["ini_options"]
    assert opts.get("xfail_strict") is True
    addopts = opts.get("addopts", [])
    assert "--strict-markers" in addopts
    assert "--strict-config" in addopts


def test_suite_wide_static_hygiene_invariants() -> None:
    violations: list[str] = []

    for path in _iter_test_files():
        rel = str(path.relative_to(REPO_ROOT))
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)

        top_seen: dict[str, int] = {}
        for item in tree.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if item.name in top_seen:
                    violations.append(
                        f"{rel}:{item.lineno}: duplicate definition {item.name!r}"
                    )
                top_seen[item.name] = item.lineno
            if isinstance(item, ast.ClassDef):
                cls_seen: dict[str, int] = {}
                for sub in item.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name.startswith("Test") and sub.name == "__init__":
                            violations.append(
                                f"{rel}:{sub.lineno}: Test class {item.name} defines __init__"
                            )
                        if sub.name in cls_seen:
                            violations.append(
                                f"{rel}:{sub.lineno}: duplicate {item.name}.{sub.name}"
                            )
                        cls_seen[sub.name] = sub.lineno

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                violations.extend(
                    f"{rel}:{node.lineno}: legacy fixture {arg.arg!r}"
                    for arg in all_args
                    if arg.arg in {"tmpdir", "tmpdir_factory"}
                )
                if node.name.startswith("test_"):
                    meaningful = [
                        stmt
                        for stmt in node.body
                        if not (
                            isinstance(stmt, ast.Pass)
                            or (
                                isinstance(stmt, ast.Expr)
                                and isinstance(stmt.value, ast.Constant)
                            )
                        )
                    ]
                    if not meaningful:
                        violations.append(f"{rel}:{node.lineno}: empty {node.name}")
                    stack: list[ast.AST] = list(node.body)
                    while stack:
                        cur = stack.pop()
                        if isinstance(
                            cur,
                            (
                                ast.FunctionDef,
                                ast.AsyncFunctionDef,
                                ast.ClassDef,
                                ast.Lambda,
                            ),
                        ):
                            continue
                        if (
                            isinstance(cur, ast.Return)
                            and cur.value is not None
                            and not (
                                isinstance(cur.value, ast.Constant)
                                and cur.value.value is None
                            )
                        ):
                            violations.append(
                                f"{rel}:{cur.lineno}: {node.name} returns non-None"
                            )
                        stack.extend(ast.iter_child_nodes(cur))

            elif isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Constant) and node.test.value is True:
                    violations.append(f"{rel}:{node.lineno}: bare assert True")

            elif isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    violations.append(f"{rel}:{node.lineno}: bare except:")
                else:
                    tname = ast.unparse(node.type)
                    body_src = ast.unparse(ast.Module(body=node.body, type_ignores=[]))
                    if "Exception" in tname and (
                        "pytest.skip" in body_src
                        or (len(node.body) == 1 and isinstance(node.body[0], ast.Pass))
                    ):
                        violations.append(
                            f"{rel}:{node.lineno}: broad except {tname} skips or passes"
                        )
                    if "ImportError" in tname and not any(
                        guard in body_src
                        for guard in (
                            "skip_if_missing_qt_native_lib",
                            "is_missing_qt_native_lib",
                        )
                    ):
                        violations.append(
                            f"{rel}:{node.lineno}: unguarded except {tname}"
                        )

            elif isinstance(node, ast.Call):
                fs = ast.unparse(node.func)
                if fs in {
                    "pytest.importorskip",
                    "importorskip",
                    "os.chdir",
                    "sys.path.insert",
                    "sys.path.append",
                } or fs.endswith(
                    (
                        ".mkdtemp",
                        "QApplication.exit",
                        "QApplication.quit",
                        "QCoreApplication.exit",
                        "QCoreApplication.quit",
                    )
                ):
                    violations.append(f"{rel}:{node.lineno}: disallowed call {fs}")
                elif "NamedTemporaryFile" in fs and any(
                    kw.arg == "delete"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: NamedTemporaryFile(delete=False)"
                    )
                elif fs == "subprocess.run" and not any(
                    kw.arg == "timeout" for kw in node.keywords
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: subprocess.run missing timeout="
                    )
                elif fs == "pytest.mark.xfail" and not any(
                    kw.arg == "strict"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                ):
                    violations.append(f"{rel}:{node.lineno}: xfail without strict=True")
                if any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                ):
                    violations.append(f"{rel}:{node.lineno}: shell=True")

            elif isinstance(node, ast.Attribute):
                if (
                    ast.unparse(node.value) == "pytest.mark"
                    and node.attr not in _ALLOWED_MARKERS
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: unknown marker {node.attr!r}"
                    )
                if node.attr in _DEPRECATED_NAMES:
                    violations.append(
                        f"{rel}:{node.lineno}: deprecated API {node.attr!r}"
                    )

    assert violations == [], "\n".join(violations)
