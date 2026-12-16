"""Reliable, user-visible opening of external HTTP(S) links.

Every Dendro UI path that asks the desktop to open a web page goes through this
module.  Qt can report whether the desktop accepted the request, but it cannot
report whether a browser later loads the remote page successfully.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any, Final

from PyQt6.QtCore import QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import QMessageBox, QWidget

from dendro.core.i18n import tr
from dendro.core.process_utils import (
    has_bundled_desktop_env,
    host_desktop_env_delta,
    restored_host_desktop_env,
)

LOGGER = logging.getLogger(__name__)
_WEB_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})
_GIO_MISSING_NAMES: Final[frozenset[str]] = frozenset(
    {"gi", "gi.repository", "gi.repository.Gio"}
)


def _load_gio_backend() -> tuple[Any, tuple[type[BaseException], ...]] | None:
    """Import ``gi.repository.Gio`` and its recoverable launch error types.

    Returns ``None`` only when PyGObject or the ``Gio-2.0`` introspection
    typelib is absent. Broken transitive imports or setup errors propagate
    rather than being disguised as an unavailable optional backend.
    """
    try:
        import gi
    except ModuleNotFoundError as exc:
        if exc.name == "gi":
            return None
        raise

    try:
        gi.require_version("Gio", "2.0")
    except ValueError:
        return None

    try:
        from gi.repository import Gio
    except ModuleNotFoundError as exc:
        if exc.name in _GIO_MISSING_NAMES:
            return None
        raise
    except ImportError as exc:
        if (
            getattr(exc, "name", None) in _GIO_MISSING_NAMES | {"Gio"}
            and "typelib" in str(exc).lower()
        ):
            return None
        raise

    error_types: list[type[BaseException]] = [RuntimeError, OSError]
    try:
        from gi.repository import GLib
    except (ImportError, ValueError):
        GLib = None
    glib_error = getattr(GLib, "Error", None)
    if isinstance(glib_error, type) and issubclass(glib_error, BaseException):
        error_types.append(glib_error)
    return Gio, tuple(error_types)


def _launch_uri_through_gio(url: QUrl) -> bool | None:
    """Use GLib's default-application API when it is available on Linux.

    ``QDesktopServices`` can report success after it merely starts a desktop
    helper; that helper can then fail because no browser is registered.  GIO
    asks the desktop's registered default-application service directly and
    reports a missing or unusable handler synchronously.  ``None`` means this
    optional Linux integration is not available, so the caller should retain
    Qt's cross-platform handoff.
    """
    if sys.platform != "linux":
        return None

    backend = _load_gio_backend()
    if backend is None:
        return None
    gio, launch_errors = backend

    bundled_env = has_bundled_desktop_env()
    context = None
    if bundled_env:
        launch_context_cls = getattr(gio, "AppLaunchContext", None)
        if launch_context_cls is not None:
            context = launch_context_cls.new()
            unset_keys, set_items = host_desktop_env_delta()
            for key in unset_keys:
                context.unsetenv(key)
            for key, value in set_items:
                context.setenv(key, value)

    # Pass a fully percent-encoded RFC 3986 URI so paths containing spaces or
    # reserved characters are parsed cleanly by ``g_file_new_for_uri``.
    encoded_uri = url.toString(QUrl.ComponentFormattingOption.FullyEncoded)
    try:
        if bundled_env:
            # ``g_app_info_launch_default_for_uri`` resolves MIME handlers and
            # helper binaries from the process environment (e.g. XDG_DATA_DIRS,
            # GIO_MODULE_DIR) in addition to passing ``context`` to the child.
            with restored_host_desktop_env():
                return bool(gio.AppInfo.launch_default_for_uri(encoded_uri, context))
        return bool(gio.AppInfo.launch_default_for_uri(encoded_uri, context))
    except launch_errors:
        # PyGObject exposes GLib launch errors as ``GLib.Error``.  The optional
        # integration must never turn a failed desktop handoff into a crash or
        # an unreported false success.
        LOGGER.debug("GIO URI launch failed for %s", encoded_uri, exc_info=True)
        return False


def _open_uri(url: QUrl) -> bool:
    """Dispatch ``url`` via GIO on Linux, falling back to ``QDesktopServices``."""
    gio_opened = _launch_uri_through_gio(url)
    if gio_opened is not None:
        return gio_opened
    try:
        with restored_host_desktop_env():
            return bool(QDesktopServices.openUrl(url))
    except RuntimeError:
        LOGGER.debug(
            "QDesktopServices.openUrl failed for %s",
            url.toDisplayString(),
            exc_info=True,
        )
        return False


def normalized_web_url(raw_url: str | QUrl) -> QUrl | None:
    """Return one valid HTTP(S) URL, accepting a scheme-less web address.

    Package metadata commonly supplies a hostname without ``https://``.  Keep
    that established convenience while rejecting empty, malformed, and
    non-web schemes before handing anything to the desktop service.
    """
    if isinstance(raw_url, QUrl):
        text = raw_url.toString().strip()
    elif isinstance(raw_url, str):
        text = raw_url.strip()
    else:
        return None
    if not text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None

    # ``fromUserInput`` recognizes a hostname with a port (for example,
    # ``docs.example.org:8443``) without mistaking the hostname for a custom
    # URL scheme.  It is only used to classify the input; Dendro deliberately
    # uses HTTPS for scheme-less web addresses.
    if text.startswith("//"):
        url = QUrl(f"https:{text}", QUrl.ParsingMode.TolerantMode)
    else:
        candidate: QUrl = QUrl.fromUserInput(text)
        if candidate.scheme().lower() not in _WEB_SCHEMES:
            return None
        if text.lower().startswith(("http://", "https://")):
            url = QUrl(text, QUrl.ParsingMode.TolerantMode)
        else:
            url = QUrl(f"https://{text}", QUrl.ParsingMode.TolerantMode)

    authority = url.authority(QUrl.ComponentFormattingOption.FullyEncoded)
    if (
        not url.isValid()
        or url.scheme().lower() not in _WEB_SCHEMES
        or not url.host()
        or bool(url.userInfo())
        or "@" in authority
    ):
        return None
    return url


def open_external_web_url(
    parent: QWidget | None,
    raw_url: str | QUrl,
    *,
    link_label: str = "",
) -> bool:
    """Ask the desktop to open an HTTP(S) URL and explain a failed handoff.

    ``True`` means the operating system accepted Dendro's open request.  It
    does not promise that the selected browser subsequently launches or that
    the remote server responds successfully; those outcomes are outside Qt's
    desktop-service contract.
    """
    resolved_label = link_label or tr("web page")
    url = normalized_web_url(raw_url)
    if url is None:
        QMessageBox.warning(
            parent,
            tr("Cannot Open Link"),
            tr(
                "Dendro cannot open this {link_label} because its address is not a "
                "valid HTTP or HTTPS link."
            ).format(link_label=resolved_label),
        )
        return False

    if _open_uri(url):
        return True

    detail_lines = (
        tr("Dendro could not ask your desktop to open this {link_label}.").format(
            link_label=resolved_label
        ),
        tr(
            "Check that a default web browser is installed and configured for HTTP "
            "and HTTPS links, then try again."
        ),
        f"{tr('Address:')}\n{url.toDisplayString()}",
    )
    QMessageBox.warning(
        parent,
        tr("Cannot Open Link"),
        f"{detail_lines[0]}\n\n{detail_lines[1]}\n\n{detail_lines[2]}",
    )
    return False


def open_local_folder(
    parent: QWidget | None,
    folder_path: str | Path,
) -> bool:
    """Ask the desktop file manager to open an existing local directory."""
    raw_text = str(folder_path)
    if not raw_text.strip() or "\x00" in raw_text:
        QMessageBox.warning(
            parent,
            tr("Cannot Open Folder"),
            f"{tr('The folder no longer exists:')}\n{raw_text}",
        )
        return False

    try:
        expanded = Path(raw_text).expanduser()
        is_directory = expanded.is_dir()
        resolved = expanded.absolute() if is_directory else expanded
    except (OSError, RuntimeError, ValueError):
        expanded = Path(raw_text)
        resolved = expanded
        is_directory = False

    if not is_directory:
        QMessageBox.warning(
            parent,
            tr("Cannot Open Folder"),
            f"{tr('The folder no longer exists:')}\n{expanded}",
        )
        return False

    url: QUrl = QUrl.fromLocalFile(str(resolved))
    if _open_uri(url):
        return True

    QMessageBox.warning(
        parent,
        tr("Cannot Open Folder"),
        f"{tr('Dendro could not ask your desktop file manager to open this folder.')}\n\n{resolved}",
    )
    return False


__all__ = (
    "normalized_web_url",
    "open_external_web_url",
    "open_local_folder",
)
