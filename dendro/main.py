# dendro/main.py
"""
Application entry point for Dendro.
Configures exception handling, high-DPI scaling, clean font families,
FreeDesktop icon theme search paths, window icon resolution, and fallback theming.
Zero emoji glyphs and zero color emoji font chains to prevent Fontconfig crashes.
"""

from __future__ import annotations

import argparse
import faulthandler
import io
import logging
import os
import signal
import sys
import threading
import tomllib
import traceback
from collections.abc import MutableMapping, Sequence
from contextlib import suppress
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as distribution_version
from importlib.util import find_spec
from pathlib import Path
from types import TracebackType
from typing import Any, Final
from urllib.parse import unquote, urlsplit

if __package__ in (None, ""):
    _PACKAGE_PARENT = str(Path(__file__).resolve().parents[1])
    if _PACKAGE_PARENT not in sys.path:
        sys.path.insert(0, _PACKAGE_PARENT)

from dendro.core.i18n import tr

_LOGGER = logging.getLogger(__name__)
_IN_EXCEPTHOOK = False
# Kept in sync with dendro.cli.READ_ONLY_COMMANDS without importing dendro.cli
# on non-CLI invocations (so --version works in minimal bundles).
_CLI_COMMANDS: Final[tuple[str, ...]] = (
    "diagnostics",
    "manifest",
    "repos",
    "search",
    "updates",
    "list",
)


def _application_version() -> str:
    """Read the source version when present, otherwise installed wheel metadata."""
    here = Path(__file__).resolve()
    for source_metadata in (
        here.parents[1] / "pyproject.toml",
        here.with_name("pyproject.toml"),
    ):
        try:
            with source_metadata.open("rb") as stream:
                version = tomllib.load(stream)["project"]["version"]
            if isinstance(version, str) and version:
                return version
        except (
            FileNotFoundError,
            KeyError,
            OSError,
            TypeError,
            tomllib.TOMLDecodeError,
        ):
            continue

    try:
        return distribution_version("dendro")
    except PackageNotFoundError:
        # Both source metadata and installed distribution metadata being absent
        # means the launcher has been copied outside a supported build form.
        return "unknown"


APPLICATION_VERSION = _application_version()


def _application_identity() -> str:
    """Return the release version plus its exact source identity when known."""
    # A deliberately minimal copied launcher may not include the Dendro package.
    # Distinguish "package not present" from a broken in-project import, which
    # must fail loudly instead of silently reporting an unknown revision.
    try:
        spec = find_spec("dendro.core.build_provenance")
    except ModuleNotFoundError as exc:
        if exc.name in ("dendro", "dendro.core"):
            spec = None
        else:
            raise
    if spec is None:
        return f"{APPLICATION_VERSION} (source revision unavailable)"

    from dendro.core.build_provenance import (
        discover_build_provenance,
        format_version_identity,
    )

    provenance = discover_build_provenance(Path(__file__).resolve().parents[1])
    return format_version_identity(APPLICATION_VERSION, provenance)


APPLICATION_IDENTITY = _application_identity()

# Enable C-level signal crash handler immediately when stderr has a real fd
with suppress(AttributeError, io.UnsupportedOperation, OSError):
    faulthandler.enable()


def handle_uncaught_exception(
    exc_type: type[BaseException],
    exc_value: BaseException,
    exc_traceback: TracebackType | None,
) -> None:
    global _IN_EXCEPTHOOK
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return

    error_msg = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))
    with suppress(OSError):
        print(f"[FATAL UNCAUGHT EXCEPTION]\n{error_msg}", file=sys.stderr)

    if _IN_EXCEPTHOOK or threading.current_thread() is not threading.main_thread():
        return

    # ``--version`` and argument validation intentionally work without the GUI
    # dependency installed. A failure while importing Qt must therefore retain
    # the textual diagnostic rather than replacing it with a second exception.
    try:
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QApplication, QMessageBox
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        return

    if isinstance(QApplication.instance(), QApplication):
        _IN_EXCEPTHOOK = True
        msg_box = QMessageBox()
        try:
            msg_box.setIcon(QMessageBox.Icon.Critical)
            msg_box.setTextFormat(Qt.TextFormat.PlainText)
            msg_box.setWindowTitle(tr("Dendro - System Error"))
            msg_box.setText(tr("An unexpected internal error occurred."))
            msg_box.setDetailedText(error_msg)
            msg_box.exec()
        finally:
            msg_box.deleteLater()
            _IN_EXCEPTHOOK = False


def _application_dependency_error_message(exc: ImportError) -> str:
    """Describe a missing application dependency without mislabelling it as Qt."""
    if isinstance(exc, ModuleNotFoundError) and exc.name == "defusedxml":
        return (
            "Dendro cannot start because its required XML safety dependency "
            "'defusedxml' is unavailable. Install the project's dependencies or "
            "Fedora's python3-defusedxml package."
        )
    return f"Dendro cannot start because a required Python dependency is unavailable: {exc}"


def _argument_parser_options() -> dict[str, object]:
    """Return argparse options compatible with every supported Python version."""
    options: dict[str, object] = {
        "prog": "dendro",
        "description": "Visual package manager and dependency hierarchy explorer for Fedora Linux.",
    }

    # Python 3.14 enables ANSI help coloring by default. Earlier supported
    # Python versions reject the ``color`` argument, so add it only where it
    # is supported.
    if sys.version_info >= (3, 14):
        options["color"] = False

    return options


def _normalize_rpm_cli_path(raw_path: str | None) -> str | None:
    """Resolve optional ``file://`` URIs passed by desktop handlers to local paths."""
    if not raw_path:
        return raw_path
    clean = raw_path.strip()
    if clean.lower().startswith("file://"):
        parsed = urlsplit(clean)
        if parsed.scheme.lower() == "file" and parsed.netloc.lower() in (
            "",
            "localhost",
        ):
            return unquote(parsed.path)
    return clean


def _activate_saved_language() -> None:
    """Install the language chosen in Preferences for this process.

    Reading the stored preference is deliberately resilient to runtime store or
    catalog errors (falling back to English), while keeping in-project imports
    outside the handler so broken import paths fail loudly.
    """
    from dendro.core.i18n import SYSTEM_LOCALE, resolve_locale
    from dendro.core.settings import get_app_settings
    from dendro.ui.i18n import install

    try:
        saved = get_app_settings().value("language", SYSTEM_LOCALE, type=str)
        resolved = resolve_locale(saved or SYSTEM_LOCALE, os.environ.get("LANG", ""))
        install(resolved.locale)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        # A broken catalog or settings store must not prevent Dendro starting;
        # English remains the active locale.
        _LOGGER.debug(
            "Failed to activate saved UI language; keeping English", exc_info=True
        )
        return


def _is_truthy_env(value: str | None) -> bool:
    """Return whether an environment toggle has a truthy non-zero value."""
    return bool(value and value.strip().lower() not in {"0", "false", "no", "off"})


def _configure_qt_logging_environment(
    env: MutableMapping[str, str], *, debug_flag: bool
) -> str | None:
    """Ensure Qt plugin and Wayland decoration logs are not silenced by qtlogging.ini.

    Fedora's system-wide ``qtlogging.ini`` disables ``*.debug=false`` by
    default, which suppresses ``QT_DEBUG_PLUGINS=1`` (``qt.core.plugin.*``)
    and Wayland decoration selection logs. Must run before ``PyQt6`` is
    imported.
    """
    if debug_flag:
        env["DENDRO_DEBUG"] = "1"

    debug_active = debug_flag or _is_truthy_env(env.get("DENDRO_DEBUG"))
    plugin_debug_active = _is_truthy_env(env.get("QT_DEBUG_PLUGINS"))

    needed_rules: list[tuple[str, str]] = []
    if plugin_debug_active or debug_active:
        needed_rules.append(("qt.core.plugin", "qt.core.plugin.*=true"))
    if debug_active:
        needed_rules.extend(
            [
                ("qt.qpa.wayland", "qt.qpa.wayland.debug=true"),
                (
                    "qt.qpa.qwaylandadwaitadecoration",
                    "qt.qpa.qwaylandadwaitadecoration.debug=true",
                ),
            ]
        )

    if not needed_rules:
        return env.get("QT_LOGGING_RULES")

    existing = (env.get("QT_LOGGING_RULES") or "").strip()
    existing_parts = [part.strip() for part in existing.split(";") if part.strip()]
    for prefix, rule in needed_rules:
        if not any(
            part == prefix or part.startswith((f"{prefix}.", f"{prefix}="))
            for part in existing_parts
        ):
            existing_parts.append(rule)

    merged = ";".join(existing_parts)
    env["QT_LOGGING_RULES"] = merged
    return merged


def _log_startup_diagnostics(app: object, window: Any) -> None:
    """Emit platform, Wayland decoration, screen, and window-constraint diagnostics."""
    ts = datetime.now(UTC).isoformat(sep=" ", timespec="milliseconds")
    platform = getattr(app, "platformName", lambda: "unknown")()
    session_type = os.environ.get("XDG_SESSION_TYPE", "")
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "")
    decoration_env = os.environ.get("QT_WAYLAND_DECORATION", "<auto>")
    logging_rules = os.environ.get("QT_LOGGING_RULES", "<unset>")
    min_size = window.minimumSize()
    win_size = window.size()
    header = getattr(window, "header", None)
    header_height = header.height() if header is not None else -1
    print(
        f"[{ts}] [Dendro:debug] Qt platform={platform!r} session={session_type!r} "
        f"desktop={desktop!r} QT_WAYLAND_DECORATION={decoration_env!r} "
        f"QT_LOGGING_RULES={logging_rules!r}",
        file=sys.stderr,
    )
    win_state = window.windowState()
    state_label = getattr(win_state, "name", None) or str(win_state)
    print(
        f"[{ts}] [Dendro:debug] Window size={win_size.width()}x{win_size.height()} "
        f"minimumSize={min_size.width()}x{min_size.height()} headerHeight={header_height} "
        f"state={state_label}",
        file=sys.stderr,
    )
    screens: list[Any] = getattr(app, "screens", list)()
    for idx, screen in enumerate(screens):
        geom = screen.geometry()
        avail = screen.availableGeometry()
        print(
            f"[{ts}] [Dendro:debug] Screen[{idx}] name={screen.name()!r} "
            f"geom={geom.width()}x{geom.height()} avail={avail.width()}x{avail.height()} "
            f"dpr={screen.devicePixelRatio():.2f}",
            file=sys.stderr,
        )


def _looks_like_cli_argv(argv: Sequence[str]) -> bool:
    """Return True when the first non-option token (before ``--``) is a CLI command."""
    for arg in argv:
        if arg == "--":
            return False
        if arg.startswith("-"):
            continue
        return arg in _CLI_COMMANDS
    return False


def _is_broken_submodule_import(name: str) -> bool:
    if "." not in name:
        return False
    root = name.split(".", 1)[0]
    try:
        return find_spec(root) is not None
    except (ImportError, ValueError):
        return False


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Dispatch read-only CLI commands before overriding SIGINT so Ctrl+C raises
    # KeyboardInterrupt and allows DNF5 daemon clients to close cleanly.
    if _looks_like_cli_argv(raw_argv):
        try:
            from dendro.cli import run_cli
        except ModuleNotFoundError as exc:
            if exc.name == "dendro.cli":
                print(
                    "Dendro CLI module is not available in this installation.",
                    file=sys.stderr,
                )
                return 2
            raise
        return run_cli(
            raw_argv,
            prog="dendro",
            version=APPLICATION_VERSION,
            identity=APPLICATION_IDENTITY,
        )

    parser_opts: dict[str, Any] = _argument_parser_options()
    parser_opts["allow_abbrev"] = False
    parser_opts["epilog"] = (
        "Read-only CLI subcommands: diagnostics, manifest export, repos, search, "
        "updates, list. Run 'dendro <command> --help' for details."
    )
    parser = argparse.ArgumentParser(**parser_opts)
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
        help="Enable verbose diagnostic logs for troubleshooting.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Path to a local .rpm package file to inspect and install.",
    )
    args, unknown = parser.parse_known_args(raw_argv)

    # ``argparse`` wraps long ``action='version'`` output. Print explicitly so
    # the full commit and tree IDs remain one machine-copyable line.
    if args.version:
        try:
            print(f"{parser.prog} {APPLICATION_IDENTITY}")
        except BrokenPipeError:
            return 1
        return 0

    if unknown:
        parser.error(f"unrecognized arguments: {' '.join(unknown)}")

    # Reject non-RPM, blank, NUL-containing, or nonexistent files before launching GUI.
    rpm_file = _normalize_rpm_cli_path(args.file)
    if args.file is not None and (
        not rpm_file
        or "\x00" in rpm_file
        or not rpm_file.lower().endswith(".rpm")
        or not os.path.isfile(rpm_file)
    ):
        parser.error(f"'{args.file}' is not a valid or existing .rpm package file.")

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, signal.SIG_DFL)

    _configure_qt_logging_environment(os.environ, debug_flag=args.debug)
    if args.debug:
        ts = datetime.now(UTC).isoformat(sep=" ", timespec="milliseconds")
        print(
            f"[{ts}] [Dendro {APPLICATION_IDENTITY}] Debug logging enabled on {sys.platform}",
            file=sys.stderr,
        )

    # Keep non-GUI CLI actions such as ``dendro --version`` usable in minimal
    # packaging environments. Import the Qt runtime separately from Dendro's
    # application modules so a missing non-Qt dependency is reported honestly.
    try:
        from PyQt6.QtCore import Qt, QTimer
        from PyQt6.QtGui import QIcon
        from PyQt6.QtWidgets import QApplication
    except ModuleNotFoundError as exc:
        # Only treat a missing top-level PyQt6 package as unavailable.
        # A broken/partial PyQt6 install must fail loudly.
        if exc.name != "PyQt6":
            raise
        print(
            f"Dendro cannot start because its PyQt6 GUI runtime is unavailable: {exc}",
            file=sys.stderr,
        )
        return 1

    try:
        from dendro.core.worker_lifecycle import WeakBoundSlot
        from dendro.ui.icons import (
            notify_desktop_icon_cache_if_upgraded,
            resolve_application_icon,
        )
        from dendro.ui.main_window import MainWindow
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        # Only treat a missing top-level dependency package as a friendly
        # "not installed" error. A broken/partial install must fail loudly.
        if missing in {"defusedxml", "PyQt6"}:
            print(_application_dependency_error_message(exc), file=sys.stderr)
            return 1
        if missing == "dendro" or missing.startswith("dendro."):
            # In-project package missing or broken import path: fail loudly.
            raise
        if missing.startswith("PyQt6.") or _is_broken_submodule_import(missing):
            # Broken/partial package install: fail loudly with the real traceback.
            raise
        print(_application_dependency_error_message(exc), file=sys.stderr)
        return 1

    if "QT_SCALE_FACTOR_ROUNDING_POLICY" not in os.environ and hasattr(
        Qt.HighDpiScaleFactorRoundingPolicy, "PassThrough"
    ):
        QApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )

    sys.excepthook = handle_uncaught_exception

    from dendro.core.settings import SETTINGS_APPLICATION, SETTINGS_ORGANIZATION

    # Configure application identity prior to instantiation to prevent duplicate portal registration
    QApplication.setDesktopFileName("io.github.xyasharx.Dendro")
    QApplication.setApplicationName(SETTINGS_APPLICATION)
    QApplication.setOrganizationName(SETTINGS_ORGANIZATION)

    qt_argv = sys.argv if argv is None else [sys.argv[0], *raw_argv]
    app = QApplication(qt_argv)
    app.setApplicationVersion(APPLICATION_VERSION)

    # Activate the saved language before any widget reads a translated string.
    # This must run after QApplication exists and before MainWindow is built, so
    # the first paint already uses the chosen locale.
    _activate_saved_language()

    app.setApplicationDisplayName(tr("Dendro Package Tree"))

    # Preserve the desktop environment's UI font family and accessibility scaling.
    app_font = app.font()
    if app_font.pointSizeF() <= 0 and app_font.pixelSize() <= 0:
        app_font.setPointSize(10)
        app.setFont(app_font)

    # Register standard FreeDesktop icon search paths across FHS, Flatpak, and local profiles
    icon_paths = QIcon.themeSearchPaths()
    bundled_appdir = os.environ.get("DENDRO_APPDIR", "").strip()
    if bundled_appdir:
        appimage_icons = os.path.join(bundled_appdir, "usr", "share", "icons")
        if os.path.isdir(appimage_icons) and appimage_icons not in icon_paths:
            icon_paths.insert(0, appimage_icons)
    for search_dir in [
        "/usr/share/icons",
        "/usr/local/share/icons",
        os.path.expanduser("~/.local/share/icons"),
        os.path.expanduser("~/.icons"),
        "/var/lib/flatpak/exports/share/icons",
    ]:
        if os.path.isdir(search_dir) and search_dir not in icon_paths:
            icon_paths.append(search_dir)
    QIcon.setThemeSearchPaths(icon_paths)

    # Set fallback theme name without overriding the active desktop environment theme
    QIcon.setFallbackThemeName("Adwaita")

    # Best-effort once-per-version desktop icon cache refresh for running KDE sessions
    notify_desktop_icon_cache_if_upgraded(APPLICATION_VERSION)

    # Resolve and set global Dendro window/taskbar icon (preferring checkout/bundle/system assets)
    app_icon = resolve_application_icon()
    app.setWindowIcon(app_icon)

    window = MainWindow()
    # Apply the resolved icon to the top-level window as well as QApplication.
    # Some Wayland/desktop combinations do not inherit the application default
    # reliably when they construct client-side decorations.
    window.setWindowIcon(app_icon)
    window.show()
    if args.debug:
        _log_startup_diagnostics(app, window)

    # Post local RPM opener to the event queue immediately after initial window map (0ms)
    if rpm_file:
        rpm_timer = QTimer(window)
        rpm_timer.setSingleShot(True)
        rpm_timer.setInterval(0)
        rpm_timer.timeout.connect(
            WeakBoundSlot(window, window.open_local_rpm, rpm_file)
        )
        window._startup_rpm_timer = rpm_timer
        rpm_timer.start()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())


__all__ = (
    "APPLICATION_IDENTITY",
    "APPLICATION_VERSION",
    "handle_uncaught_exception",
    "main",
)
