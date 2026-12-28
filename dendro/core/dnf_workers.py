# dendro/core/dnf_workers.py
"""Qt background workers for DNF5 daemon D-Bus and read-only DNF CLI queries."""

from __future__ import annotations

import contextlib
import fnmatch
import inspect
import logging
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping
from functools import cmp_to_key
from typing import Any, Final

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.backend_parsers import (
    _dnf5_json_option_is_unsupported,
    _history_entry_from_daemon_transaction,
    _is_dnf5_binary,
    _parse_dnf5_history_info_json,
    _parse_dnf5_history_json,
    _parse_dnf_package_identity_output,
    _parse_install_reasons_fd_records,
    _parse_remote_fd_records,
    _parse_remote_package_records,
    classification_package_fields,
)
from dendro.core.dnf5daemon import (
    Dnf5DaemonCallError,
    Dnf5DaemonClient,
    Dnf5DaemonError,
    Dnf5DaemonUnavailable,
    Dnf5DaemonUnsupportedError,
    DnfCompsGroup,
    OfflineTransactionPhase,
    OfflineTransactionStatus,
    RecentChangesSummary,
    build_available_updates_map,
)
from dendro.core.host_environment import HostEnvironment, detect_host_environment
from dendro.core.i18n import tr
from dendro.core.offline_diagnostics import (
    OfflineBootListResult,
    OfflineLogResult,
    list_offline_boot_entries,
    offline_log_unavailable_hint,
    probe_invalidated_offline_state,
    read_offline_boot_log,
)
from dendro.core.package_classifier import ProductionTaxonomyEngine
from dendro.core.package_metadata import (
    AppStreamCatalog,
    FedoraCompsCatalog,
    PackagePhysicalAnatomy,
)
from dendro.core.package_types import (
    HistoryEntry,
    HistoryPackageChange,
    PackageInfo,
    PackageState,
    _normalise_rpm_epoch,
    compare_rpm_evr,
)
from dendro.core.process_utils import (
    describe_subprocess_failure,
    flatpak_read_only_unavailable,
    get_clean_env,
    is_running_in_flatpak,
)
from dendro.core.rpm_workers import BackendSignals
from dendro.core.system_reboot import (
    RebootCapability,
    SystemRebootClient,
    SystemRebootError,
)
from dendro.core.taxonomy import TaxonomyInputScope
from dendro.core.versionlock import (
    DEFAULT_VERSIONLOCK_PATH,
    VersionlockSnapshot,
    load_versionlock_snapshot,
)
from dendro.core.worker_lifecycle import ShutdownSafeRunnable

LOGGER = logging.getLogger(__name__)
_DEFAULT_DNF5_DAEMON_CLIENT: Final = Dnf5DaemonClient


def _backend_hook(name: str, default: Any) -> Any:
    """Resolve optional monkeypatches applied to ``core.backend`` in tests."""
    facade = sys.modules.get("dendro.core.backend")
    return getattr(facade, name, default) if facade is not None else default


def get_host_environment() -> HostEnvironment:
    """Return the classified runtime environment, honoring sandbox overrides."""
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    if in_flatpak():
        return HostEnvironment.flatpak()
    environment = detect_host_environment()
    if environment.is_flatpak:
        return HostEnvironment.traditional()
    return environment


def _is_executable_file(path: str) -> bool:
    """Return True when ``path`` refers to an executable regular file."""
    return os.path.isfile(path) and os.access(path, os.X_OK)


def _c_locale_clean_env() -> dict[str, str]:
    """Return a sanitized subprocess environment pinned to the C locale."""
    env = get_clean_env()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def _require_non_bool_int(value: Any, name: str) -> int:
    """Convert ``value`` to ``int`` while rejecting ``bool`` mistakes."""
    if isinstance(value, bool):
        raise TypeError(f"{name} must be an integer, got bool.")
    return int(value)


def _emit_if_active(cancel_event: threading.Event, signal: Any, *args: Any) -> None:
    """Emit ``signal`` only while ``cancel_event`` has not been set."""
    if not cancel_event.is_set():
        signal.emit(*args)


def _accepts_keyword_args(fn: Callable[..., Any], *names: str) -> bool:
    """Return True when ``fn`` accepts all specified keyword arguments."""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    if any(param.kind is inspect.Parameter.VAR_KEYWORD for param in params):
        return True
    accepted = {
        param.name
        for param in params
        if param.kind
        in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return all(name in accepted for name in names)


def get_dnf_binary_path() -> str:
    """Return a local DNF binary only when read-only DNF CLI queries apply."""
    in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
    if in_flatpak():
        return ""
    host_env_fn = _backend_hook("get_host_environment", get_host_environment)
    if not host_env_fn().supports_dnf_cli_queries:
        return ""
    for candidate in ("/usr/bin/dnf5", "/usr/bin/dnf"):
        if _is_executable_file(candidate):
            return candidate
    found = shutil.which("dnf5") or shutil.which("dnf")
    if not found:
        return ""
    resolved = os.path.realpath(found)
    return resolved if _is_executable_file(resolved) else ""


_DEFAULT_GET_DNF_BINARY_PATH: Final = get_dnf_binary_path


def _effective_runtime(
    explicit_client_factory: Callable[[], Dnf5DaemonClient],
) -> tuple[
    bool, HostEnvironment, Callable[[], str], bool, Callable[[], Dnf5DaemonClient]
]:
    in_flatpak = bool(_backend_hook("is_running_in_flatpak", is_running_in_flatpak)())
    host_env_fn = _backend_hook("get_host_environment", get_host_environment)
    raw_env = host_env_fn()
    effective_env = HostEnvironment.flatpak() if in_flatpak else raw_env
    dnf_bin_fn = _backend_hook("get_dnf_binary_path", get_dnf_binary_path)
    default_dnf_fn = _backend_hook(
        "_DEFAULT_GET_DNF_BINARY_PATH", _DEFAULT_GET_DNF_BINARY_PATH
    )
    cli_hooked = dnf_bin_fn is not default_dnf_fn
    if explicit_client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT:
        factory = explicit_client_factory
    else:
        hooked_cls = _backend_hook("Dnf5DaemonClient", Dnf5DaemonClient)
        if hooked_cls is _DEFAULT_DNF5_DAEMON_CLIENT:

            def _create_client() -> Dnf5DaemonClient:
                return hooked_cls(
                    flatpak_detector=lambda: in_flatpak,
                    environment_detector=lambda: effective_env,
                )

            factory = _create_client
        else:
            factory = hooked_cls
    return in_flatpak, effective_env, dnf_bin_fn, cli_hooked, factory


def _close_client_quietly(client: Any) -> None:
    """Close worker-created daemon clients if they expose ``close()``."""
    close_fn = getattr(client, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


class SecurityAdvisoryWorker(ShutdownSafeRunnable):
    """Read pending security advisories through the DNF5 daemon."""

    def __init__(
        self,
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.signals = BackendSignals()
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        _in_flatpak, _effective_env, _dnf_bin_fn, _cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        client: Any = None
        try:
            client = client_factory()
            advisories = client.list_security_advisories()
        except Dnf5DaemonError as error:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                error.title,
                error.detail,
            )
            return
        except Exception as error:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                tr("Could not read security advisories"),
                f"{type(error).__name__}: {error}",
            )
            return
        finally:
            if client is not None:
                _close_client_quietly(client)
        _emit_if_active(
            self._is_cancelled,
            self.signals.security_advisories_loaded,
            list(advisories),
        )


class UserInstalledQueryWorker(ShutdownSafeRunnable):
    """Identify user-installed RPM packages via DNF5 daemon ``Rpm.list_fd`` with CLI fallback."""

    def __init__(
        self,
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.signals = BackendSignals()
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return

        in_flatpak, effective_env, dnf_bin_fn, cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT

        if (
            not custom_client
            and not cli_hooked
            and not effective_env.supports_dnf5_daemon_queries
            and not effective_env.supports_dnf_cli_queries
        ):
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    "",
                    effective_env.feature_unavailable(
                        "User-installed package detection"
                    ),
                )
            return

        if effective_env.supports_dnf5_daemon_queries or custom_client:
            client: Any = None
            try:
                client = client_factory()
                raw_records = client.list_packages_fd(
                    scope="installed",
                    package_attrs=(
                        "name",
                        "epoch",
                        "version",
                        "release",
                        "arch",
                        "reason",
                    ),
                    load_system_repo=True,
                    load_available_repos=False,
                    cancel_event=self._is_cancelled,
                )
                if self._is_cancelled.is_set():
                    return
                user_pkg_nevras, install_reasons = _parse_install_reasons_fd_records(
                    raw_records
                )
            except (Dnf5DaemonUnavailable, Dnf5DaemonUnsupportedError):
                if self._is_cancelled.is_set():
                    return
                if in_flatpak or (
                    not cli_hooked and not effective_env.supports_dnf_cli_queries
                ):
                    detail = (
                        flatpak_read_only_unavailable(
                            "User-installed package detection"
                        )
                        if in_flatpak
                        else effective_env.feature_unavailable(
                            "User-installed package detection"
                        )
                    )
                    _emit_if_active(
                        self._is_cancelled, self.signals.error_occurred, "", detail
                    )
                    return
            except Dnf5DaemonError as exc:
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        "",
                        tr(
                            "Could not identify user-installed packages: {detail}"
                        ).format(detail=exc.detail),
                    )
                return
            except Exception as exc:
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        "",
                        tr(
                            "Could not identify user-installed packages: {detail}"
                        ).format(detail=describe_subprocess_failure(exc)),
                    )
                return
            else:
                if not self._is_cancelled.is_set():
                    self.signals.install_reasons_loaded.emit(install_reasons)
                    self.signals.userinstalled_loaded.emit(user_pkg_nevras)
                return
            finally:
                if client is not None:
                    _close_client_quietly(client)

        if in_flatpak:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    "",
                    flatpak_read_only_unavailable("User-installed package detection"),
                )
            return
        if not cli_hooked and not effective_env.supports_dnf_cli_queries:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    "",
                    effective_env.feature_unavailable(
                        "User-installed package detection"
                    ),
                )
            return

        dnf_bin = dnf_bin_fn()
        if not dnf_bin:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    "",
                    tr(
                        "User-installed package detection requires an installed 'dnf5' or 'dnf' command on this RPM host."
                    ),
                )
            return

        try:
            cmd = [
                dnf_bin,
                "repoquery",
                "--userinstalled",
                "-q",
                "--queryformat",
                "%{name}\x1f%{epoch}\x1f%{version}\x1f%{release}\x1f%{arch}\n",
            ]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_c_locale_clean_env(),
                check=False,
                timeout=35,
            )
            if self._is_cancelled.is_set():
                return
            if res.returncode != 0:
                detail = (
                    res.stderr.strip()
                    or f"{dnf_bin} repoquery exited with status {res.returncode}."
                )
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    tr("Could not identify user-installed packages: {detail}").format(
                        detail=detail
                    ),
                )
                return
            user_pkg_nevras = _parse_dnf_package_identity_output(
                res.stdout, "DNF user-installed package query"
            )
            _emit_if_active(
                self._is_cancelled,
                self.signals.userinstalled_loaded,
                user_pkg_nevras,
            )
        except Exception as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not identify user-installed packages: {detail}").format(
                    detail=describe_subprocess_failure(exc)
                ),
            )


class OrphanQueryWorker(ShutdownSafeRunnable):
    """Identify unneeded leaf packages via ``dnf5 repoquery --unneeded``."""

    def __init__(self):
        super().__init__()
        self.signals = BackendSignals()
        self._is_cancelled = threading.Event()

    def cancel(self):
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self):
        if self._is_cancelled.is_set():
            return
        in_flatpak, environment, dnf_bin_fn, cli_hooked, _client_factory = (
            _effective_runtime(_DEFAULT_DNF5_DAEMON_CLIENT)
        )
        if in_flatpak:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                flatpak_read_only_unavailable("Unneeded-package detection"),
            )
            return
        if not cli_hooked and not environment.supports_orphan_detection:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                environment.feature_unavailable("Unneeded-package detection"),
            )
            return
        dnf_bin = dnf_bin_fn()
        if not dnf_bin:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr(
                    "Unneeded-package detection requires an installed 'dnf5' or 'dnf' command on this RPM host."
                ),
            )
            return
        if self._is_cancelled.is_set():
            return

        try:
            cmd = [
                dnf_bin,
                "repoquery",
                "--unneeded",
                "--installed",
                "-q",
                "--queryformat",
                "%{name}\x1f%{epoch}\x1f%{version}\x1f%{release}\x1f%{arch}\n",
            ]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_c_locale_clean_env(),
                check=False,
                timeout=35,
            )
            if self._is_cancelled.is_set():
                return
            if res.returncode != 0:
                detail = (
                    res.stderr.strip()
                    or f"{dnf_bin} repoquery exited with status {res.returncode}."
                )
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    tr("Could not identify unneeded packages: {detail}").format(
                        detail=detail
                    ),
                )
                return
            orphan_nevras = _parse_dnf_package_identity_output(
                res.stdout, "DNF unneeded-package query"
            )
            _emit_if_active(
                self._is_cancelled, self.signals.orphans_loaded, orphan_nevras
            )
        except Exception as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not identify unneeded packages: {detail}").format(
                    detail=describe_subprocess_failure(exc)
                ),
            )


class DnfHistoryWorker(ShutdownSafeRunnable):
    """Read DNF history via ``org.rpm.dnf.v0.History.list`` with CLI fallback."""

    def __init__(
        self,
        *,
        package_name: str = "",
        limit: int = 200,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.signals = BackendSignals()
        self.package_name = str(package_name or "").strip()
        self.limit = _require_non_bool_int(limit, "limit")
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        if "\x00" in self.package_name:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not read DNF history: {detail}").format(
                    detail="package name contains a NUL byte"
                ),
            )
            return

        in_flatpak, effective_env, dnf_bin_fn, cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT

        if (
            not custom_client
            and not cli_hooked
            and not effective_env.supports_dnf5_daemon_queries
            and not effective_env.supports_dnf_cli_queries
        ):
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                effective_env.feature_unavailable("DNF history"),
            )
            return

        if effective_env.supports_dnf5_daemon_queries or custom_client:
            client: Any = None
            try:
                client = client_factory()
                if self.package_name:
                    transactions = client.list_history(
                        limit=self.limit,
                        contains_pkgs=(self.package_name,),
                    )
                elif self.limit != 200:
                    transactions = client.list_history(limit=self.limit)
                else:
                    transactions = client.list_history()
                if self._is_cancelled.is_set():
                    return
                history_list = [
                    _history_entry_from_daemon_transaction(tx) for tx in transactions
                ]
            except Dnf5DaemonUnsupportedError:
                if self._is_cancelled.is_set():
                    return
                if in_flatpak:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        "",
                        "DNF history requires DNF5 5.4 or newer on the host daemon, "
                        "and host CLI fallback is unavailable in Flatpak.",
                    )
                    return
                if not cli_hooked and not effective_env.supports_dnf_cli_queries:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        "",
                        effective_env.feature_unavailable("DNF history"),
                    )
                    return
            except Dnf5DaemonUnavailable:
                if self._is_cancelled.is_set():
                    return
                if in_flatpak:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        "",
                        flatpak_read_only_unavailable("DNF history"),
                    )
                    return
                if not cli_hooked and not effective_env.supports_dnf_cli_queries:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        "",
                        effective_env.feature_unavailable("DNF history"),
                    )
                    return
            except Dnf5DaemonError as exc:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    tr("Could not read DNF history: {detail}").format(
                        detail=exc.detail
                    ),
                )
                return
            except Exception as exc:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    tr("Could not read DNF history: {detail}").format(detail=exc),
                )
                return
            else:
                _emit_if_active(
                    self._is_cancelled, self.signals.history_loaded, history_list
                )
                return
            finally:
                if client is not None:
                    _close_client_quietly(client)

        if self._is_cancelled.is_set():
            return
        if in_flatpak:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                flatpak_read_only_unavailable("DNF history"),
            )
            return
        if not cli_hooked and not effective_env.supports_dnf_cli_queries:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                effective_env.feature_unavailable("DNF history"),
            )
            return

        dnf_bin = dnf_bin_fn()
        if not dnf_bin:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr(
                    "DNF history requires an installed 'dnf5' or 'dnf' command on this RPM host."
                ),
            )
            return

        is_dnf5_fn = _backend_hook("_is_dnf5_binary", _is_dnf5_binary)
        uses_dnf5_json = is_dnf5_fn(dnf_bin)
        # Pin the C locale on both the --json probe and table fallback so
        # translated stderr cannot hide "Unknown argument '--json'".
        history_env = _c_locale_clean_env()
        command = [dnf_bin, "history", "list"]
        if uses_dnf5_json:
            if self.package_name:
                command.append(f"--contains-pkgs={self.package_name}")
            command.append("--json")
        else:
            if self.package_name:
                command.extend(["--", self.package_name])

        try:
            res = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=history_env,
                check=False,
                timeout=15,
            )
            if self._is_cancelled.is_set():
                return
            if uses_dnf5_json and _dnf5_json_option_is_unsupported(res):
                uses_dnf5_json = False
                fallback_cmd = [dnf_bin, "history", "list"]
                if self.package_name:
                    fallback_cmd.append(f"--contains-pkgs={self.package_name}")
                res = subprocess.run(
                    fallback_cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=history_env,
                    check=False,
                    timeout=15,
                )
        except Exception as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not read DNF history: {detail}").format(
                    detail=describe_subprocess_failure(exc)
                ),
            )
            return

        if self._is_cancelled.is_set():
            return
        if res.returncode != 0:
            detail = (
                res.stderr.strip()
                or f"{dnf_bin} history list exited with status {res.returncode}."
            )
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not read DNF history: {detail}").format(detail=detail),
            )
            return

        if uses_dnf5_json:
            try:
                history_list = _parse_dnf5_history_json(res.stdout)
            except RuntimeError as exc:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    tr("Could not read DNF history: {detail}").format(detail=exc),
                )
                return
            if self.limit > 0:
                history_list = history_list[: self.limit]
            _emit_if_active(
                self._is_cancelled, self.signals.history_loaded, history_list
            )
            return

        history_list = []
        malformed_line = ""
        for raw_line in res.stdout.splitlines():
            if self._is_cancelled.is_set():
                return
            line = raw_line.strip()
            if not line:
                continue
            normalized = line.casefold()
            if (
                "command line" in normalized
                and "date and time" in normalized
                and "action" in normalized
                and "altered" in normalized
            ):
                continue
            if all(character in "-|+ " for character in line):
                continue
            if normalized.startswith("no transactions"):
                continue

            parts = [part.strip() for part in line.split("|")]
            if len(parts) != 5 or not parts[0].isdigit():
                malformed_line = line
                break
            try:
                altered_count = int(parts[4])
            except ValueError:
                malformed_line = line
                break
            if altered_count < 0:
                malformed_line = line
                break
            history_list.append(
                HistoryEntry(
                    id=int(parts[0]),
                    command_line=parts[1],
                    date_time=parts[2],
                    action=parts[3],
                    altered_count=altered_count,
                    return_code=0,
                )
            )

        if malformed_line:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not read DNF history: {detail}").format(
                    detail=(
                        f"dnf history returned an unrecognized record: {malformed_line}"
                    )
                ),
            )
            return
        if self.limit > 0:
            history_list = history_list[: self.limit]
        _emit_if_active(self._is_cancelled, self.signals.history_loaded, history_list)


class DnfHistoryInfoWorker(ShutdownSafeRunnable):
    """Fetch per-package transaction deltas via DNF5 daemon or ``dnf5`` CLI."""

    def __init__(
        self,
        tx_id: int,
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.tx_id = _require_non_bool_int(tx_id, "tx_id")
        self._client_factory = client_factory
        self.signals = BackendSignals()
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        if self.tx_id < 1:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                tr("Invalid transaction ID for package details."),
            )
            return
        in_flatpak, effective_env, dnf_bin_fn, cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT
        no_cli_fallback = in_flatpak or (
            not cli_hooked and not effective_env.supports_dnf_cli_queries
        )

        if effective_env.supports_dnf5_daemon_queries or custom_client:
            client: Any = None
            try:
                client = client_factory()
                transactions = client.list_history()
                if self._is_cancelled.is_set():
                    return
                match = next(
                    (tx for tx in transactions if tx.transaction_id == self.tx_id),
                    None,
                )
                if match is None and no_cli_fallback:
                    all_transactions = client.list_history(limit=0)
                    if self._is_cancelled.is_set():
                        return
                    match = next(
                        (
                            tx
                            for tx in all_transactions
                            if tx.transaction_id == self.tx_id
                        ),
                        None,
                    )
                if match is not None:
                    entry = _history_entry_from_daemon_transaction(match)
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.history_info_loaded,
                        self.tx_id,
                        list(entry.packages),
                    )
                    return
                if no_cli_fallback:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        str(self.tx_id),
                        f"Transaction #{self.tx_id} was not found in DNF5 daemon history.",
                    )
                    return
            except Dnf5DaemonUnsupportedError:
                if self._is_cancelled.is_set():
                    return
                if in_flatpak:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        str(self.tx_id),
                        "Detailed transaction diffs require DNF5 5.4 or newer on the "
                        "host daemon, and host CLI fallback is unavailable in Flatpak.",
                    )
                    return
                if not cli_hooked and not effective_env.supports_dnf_cli_queries:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        str(self.tx_id),
                        effective_env.feature_unavailable("Detailed transaction diffs"),
                    )
                    return
            except Dnf5DaemonUnavailable:
                if self._is_cancelled.is_set():
                    return
                if in_flatpak:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        str(self.tx_id),
                        flatpak_read_only_unavailable("Detailed transaction diffs"),
                    )
                    return
                if not cli_hooked and not effective_env.supports_dnf_cli_queries:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.error_occurred,
                        str(self.tx_id),
                        effective_env.feature_unavailable("Detailed transaction diffs"),
                    )
                    return
            except Dnf5DaemonError as exc:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    str(self.tx_id),
                    exc.detail,
                )
                return
            except Exception as exc:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    str(self.tx_id),
                    str(exc),
                )
                return
            finally:
                if client is not None:
                    _close_client_quietly(client)

        if self._is_cancelled.is_set():
            return
        if in_flatpak:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                flatpak_read_only_unavailable("Detailed transaction diffs"),
            )
            return
        if not cli_hooked and not effective_env.supports_dnf_cli_queries:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                effective_env.feature_unavailable("Detailed transaction diffs"),
            )
            return
        dnf_bin = dnf_bin_fn()
        if not dnf_bin:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                tr("Per-package details require 'dnf5' on this RPM host."),
            )
            return
        is_dnf5_fn = _backend_hook("_is_dnf5_binary", _is_dnf5_binary)
        if not is_dnf5_fn(dnf_bin):
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                tr("Machine-readable transaction diffs require 'dnf5'."),
            )
            return
        try:
            res = subprocess.run(
                [dnf_bin, "history", "info", str(self.tx_id), "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_c_locale_clean_env(),
                check=False,
                timeout=15,
            )
        except Exception as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                describe_subprocess_failure(exc),
            )
            return

        if self._is_cancelled.is_set():
            return
        if res.returncode != 0:
            detail = (
                res.stderr.strip()
                or f"{dnf_bin} history info exited with status {res.returncode}."
            )
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                detail,
            )
            return
        try:
            packages: tuple[HistoryPackageChange, ...] = _parse_dnf5_history_info_json(
                res.stdout
            )
        except RuntimeError as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                str(self.tx_id),
                str(exc),
            )
            return
        # Emit a list on both daemon and CLI paths so callers observe one type.
        _emit_if_active(
            self._is_cancelled,
            self.signals.history_info_loaded,
            self.tx_id,
            list(packages),
        )


class RecentChangesWorker(ShutdownSafeRunnable):
    """Read recently changed packages and applied advisories via ``History.recent_changes``."""

    def __init__(
        self,
        *,
        since: int | None = None,
        include_advisory: bool = True,
        all_advisories: bool = False,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.signals = BackendSignals()
        self.since = None if since is None else _require_non_bool_int(since, "since")
        self.include_advisory = bool(include_advisory)
        self.all_advisories = bool(all_advisories)
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT

        if not custom_client and not effective_env.supports_dnf5_daemon_queries:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                effective_env.feature_unavailable("Recent package changes"),
            )
            return

        client: Any = None
        try:
            client = client_factory()
            summary: RecentChangesSummary = client.list_recent_changes(
                since=self.since,
                include_advisory=self.include_advisory,
                all_advisories=self.all_advisories,
            )
        except Dnf5DaemonUnsupportedError:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr(
                    "Recent package changes require DNF5 daemon 5.2.15 or newer on the host."
                ),
            )
            return
        except Dnf5DaemonUnavailable:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                flatpak_read_only_unavailable("Recent package changes")
                if in_flatpak
                else effective_env.feature_unavailable("Recent package changes"),
            )
            return
        except Dnf5DaemonError as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not load recent package changes: {detail}").format(
                    detail=exc.detail
                ),
            )
            return
        except Exception as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Could not load recent package changes: {detail}").format(
                    detail=exc
                ),
            )
            return
        finally:
            if client is not None:
                _close_client_quietly(client)

        _emit_if_active(self._is_cancelled, self.signals.recent_changes_loaded, summary)


class SystemUpdatesCheckWorker(ShutdownSafeRunnable):
    """Fetch upgrade candidates through the typed DNF5 daemon API."""

    def __init__(
        self,
        force_refresh: bool = False,
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ):
        super().__init__()
        self.signals = BackendSignals()
        self.force_refresh = force_refresh
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self):
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self):
        if self._is_cancelled.is_set():
            return

        client: Any = None
        try:
            _in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, factory = (
                _effective_runtime(self._client_factory)
            )
            custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT
            if not custom_client and not effective_env.supports_dnf5_daemon_queries:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    effective_env.feature_unavailable("System update checks"),
                )
                return

            if self.force_refresh:
                self.signals.status_update.emit(
                    tr("Refreshing DNF metadata through the system daemon…")
                )
            else:
                self.signals.status_update.emit(
                    tr("Checking DNF5 daemon for available updates…")
                )

            client = factory()
            combined_fn = getattr(
                client, "list_available_updates_with_security_advisories", None
            )
            if callable(combined_fn):
                updates, advisories = combined_fn(refresh=self.force_refresh)
            else:
                updates = client.list_available_updates(refresh=self.force_refresh)
                if self._is_cancelled.is_set():
                    return
                advisories = ()
                advisory_fn = getattr(client, "list_security_advisories", None)
                if updates and callable(advisory_fn):
                    try:
                        # Check the callable's signature explicitly instead of
                        # catching TypeError so internal TypeErrors stay loud.
                        if _accepts_keyword_args(advisory_fn, "availability", "types"):
                            advisories = advisory_fn(
                                availability="updates",
                                types=("security",),
                            )
                        else:
                            advisories = advisory_fn()
                    except (Dnf5DaemonUnsupportedError, Dnf5DaemonCallError) as exc:
                        LOGGER.warning(
                            "Could not query security advisories for updates: %s",
                            exc,
                        )
            if self._is_cancelled.is_set():
                return

            updates_map = build_available_updates_map(updates, advisories)
        except Dnf5DaemonError as exc:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit("", f"{exc.title}: {exc.detail}")
            return
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    "",
                    tr("Unexpected update-query error: {error_type}: {error}").format(
                        error_type=type(exc).__name__, error=exc
                    ),
                )
            return
        finally:
            if client is not None:
                _close_client_quietly(client)

        if not self._is_cancelled.is_set():
            self.signals.system_updates_loaded.emit(updates_map)


def parse_remote_search_query(query: str) -> tuple[str, str]:
    """Parse ``query`` into ``(mode, pattern)`` for remote DNF queries.

    Returns ``('whatprovides', value)``, ``('whatrequires', value)``, or
    ``('patterns', glob_spec)``.
    """
    clean = str(query or "").strip()
    if not clean:
        return ("patterns", "")
    lowered = clean.casefold()
    for prefix in ("whatprovides:", "provides:"):
        if lowered.startswith(prefix):
            target = clean[len(prefix) :].strip()
            return ("whatprovides", target) if target else ("patterns", "")
    if lowered.startswith("whatrequires:"):
        target = clean[len("whatrequires:") :].strip()
        return ("whatrequires", target) if target else ("patterns", "")

    for token in clean.split():
        token_l = token.casefold()
        for prefix in ("whatprovides:", "provides:"):
            if token_l.startswith(prefix) and len(token) > len(prefix):
                return "whatprovides", token[len(prefix) :].strip()
        if token_l.startswith("whatrequires:") and len(token) > len("whatrequires:"):
            return "whatrequires", token[len("whatrequires:") :].strip()

    words = clean.split()
    if len(words) > 1 and not any(c in clean for c in ("*", "?")):
        spec = f"*{'*'.join(words)}*"
    elif "*" in clean or "?" in clean:
        spec = clean
    else:
        spec = f"*{clean}*"
    return "patterns", spec


class RemotePackageSearchWorker(ShutdownSafeRunnable):
    """Query remote enabled repositories via ``Rpm.list_fd`` with CLI fallback."""

    def __init__(
        self,
        query: str,
        limit: int = 150,
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ):
        super().__init__()
        self.signals = BackendSignals()
        self.query = str(query or "").strip()
        self.limit = max(0, _require_non_bool_int(limit, "limit"))
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self):
        self._is_cancelled.set()

    def _build_remote_packages(
        self, records, *, include_provides: bool, comps: Any = None
    ) -> list[PackageInfo]:
        appstream_cls = _backend_hook("AppStreamCatalog", AppStreamCatalog)
        comps_cls = _backend_hook("FedoraCompsCatalog", FedoraCompsCatalog)
        engine_cls = _backend_hook("ProductionTaxonomyEngine", ProductionTaxonomyEngine)
        fields_fn = _backend_hook(
            "classification_package_fields", classification_package_fields
        )
        appstream = appstream_cls.get_instance()
        if comps is None:
            comps = comps_cls.get_instance()

        # Keep the newest EVR per (name, arch, repository) so repository
        # selection remains possible without flooding the search tree with every
        # historical build from the same repo. Older versions remain selectable
        # through the explicit version/repository picker.
        best_by_repo: dict[tuple[str, str], Any] = {}

        def _record_evr_tuple(record: Any) -> tuple[str, str, str]:
            return (
                _normalise_rpm_epoch(getattr(record, "epoch", "0")),
                record.version,
                record.release,
            )

        for record in records:
            if self._is_cancelled.is_set():
                break
            repo_key = (record.repository or "").strip().casefold()
            candidate_key = (f"{record.name}.{record.arch}", repo_key)
            existing = best_by_repo.get(candidate_key)
            if existing is None:
                best_by_repo[candidate_key] = record
                continue
            if (
                compare_rpm_evr(_record_evr_tuple(record), _record_evr_tuple(existing))
                > 0
            ):
                best_by_repo[candidate_key] = record

        def _cmp_records(a: Any, b: Any) -> int:
            a_name = a.name.casefold()
            b_name = b.name.casefold()
            if a_name < b_name:
                return -1
            if a_name > b_name:
                return 1
            evr_cmp = compare_rpm_evr(_record_evr_tuple(a), _record_evr_tuple(b))
            if evr_cmp != 0:
                return -evr_cmp
            a_arch = a.arch.casefold()
            b_arch = b.arch.casefold()
            if a_arch < b_arch:
                return -1
            if a_arch > b_arch:
                return 1
            a_repo = (a.repository or "").casefold()
            b_repo = (b.repository or "").casefold()
            if a_repo < b_repo:
                return -1
            if a_repo > b_repo:
                return 1
            return 0

        ordered_records = sorted(best_by_repo.values(), key=cmp_to_key(_cmp_records))

        results: list[PackageInfo] = []
        seen_candidate_ids: set[tuple[str, str]] = set()
        for record in ordered_records:
            if len(results) >= self.limit or self._is_cancelled.is_set():
                break
            repo = (record.repository or "").strip()
            name = record.name.strip()
            version = record.version.strip()
            release = record.release.strip()
            arch = record.arch.strip()
            epoch = (record.epoch or "0").strip()
            if not all((name, version, release, arch)):
                candidate_nevra = f"{name}.{arch}" if name and arch else name
            else:
                evr = (
                    f"{epoch}:{version}"
                    if epoch and epoch not in {"0", "(none)"}
                    else version
                )
                candidate_nevra = f"{name}-{evr}-{release}.{arch}"
            candidate_id = (candidate_nevra, repo.casefold())
            if candidate_id in seen_candidate_ids:
                continue
            seen_candidate_ids.add(candidate_id)

            anatomy = (
                PackagePhysicalAnatomy.from_file_paths(
                    record.files,
                    record.provides,
                    supplements=record.supplements,
                    enhances=record.enhances,
                )
                if record.files
                else PackagePhysicalAnatomy.from_manifest_data(
                    [],
                    record.provides,
                    supplements=record.supplements,
                    enhances=record.enhances,
                )
            )
            owned_desktop_files = (
                sorted(anatomy.provided_desktop_ids) if record.files else []
            )
            decision = engine_cls.classify(
                name=record.name,
                summary=record.summary,
                description=record.description,
                anatomy=anatomy,
                desktop_entry_files=owned_desktop_files,
                provides=list(record.provides),
                appstream=appstream,
                comps=comps,
                vendor=record.vendor,
                source_rpm=record.source_rpm,
                requires=record.requires,
                input_scope=TaxonomyInputScope.REMOTE_METADATA,
                repository=record.repository,
                architecture=record.arch,
                epoch=record.epoch,
                version=record.version,
                release=record.release,
            )

            results.append(
                PackageInfo(
                    name=record.name,
                    version=record.version,
                    release=record.release,
                    arch=record.arch,
                    epoch=record.epoch,
                    summary=record.summary,
                    description=record.description,
                    license=record.license,
                    url=record.url,
                    vendor=record.vendor,
                    group=record.group or "General",
                    size_bytes=record.size_bytes,
                    state=PackageState.AVAILABLE,
                    repository=record.repository or "Repositories",
                    desktop_entry_ids=tuple(owned_desktop_files),
                    metainfo_files=tuple(sorted(anatomy.provided_metainfo_files))
                    if record.files and anatomy.provided_metainfo_files
                    else (),
                    provides=list(record.provides),
                    requires=list(record.requires),
                    requires_pre=record.requires_pre,
                    recommends=record.recommends,
                    suggests=record.suggests,
                    enhances=record.enhances,
                    supplements=record.supplements,
                    conflicts=record.conflicts,
                    obsoletes=record.obsoletes,
                    **fields_fn(decision),
                )
            )
        return results

    @pyqtSlot()
    def run(self):
        if self._is_cancelled.is_set():
            return

        in_flatpak, effective_env, dnf_bin_fn, cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT

        if (
            not custom_client
            and not cli_hooked
            and not effective_env.supports_dnf5_daemon_queries
            and not effective_env.supports_dnf_cli_queries
        ):
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                effective_env.feature_unavailable("Remote repository search"),
            )
            return

        search_mode, spec = parse_remote_search_query(self.query)
        if not spec or self.limit == 0:
            _emit_if_active(
                self._is_cancelled,
                self.signals.remote_search_finished,
                self.query,
                [],
            )
            return
        if "\x00" in spec:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Remote repository search failed: {detail}").format(
                    detail="search query contains a NUL byte"
                ),
            )
            return

        if effective_env.supports_dnf5_daemon_queries or custom_client:
            client: Any = None
            try:
                self.signals.status_update.emit(
                    tr("Searching remote repositories for '{query}'...").format(
                        query=self.query
                    )
                )
                client = client_factory()
                list_kwargs: dict[str, Any] = {
                    "scope": "available",
                    "package_attrs": (
                        "name",
                        "epoch",
                        "version",
                        "release",
                        "arch",
                        "repo_id",
                        "install_size",
                        "summary",
                        "description",
                        "group",
                        "sourcerpm",
                        "vendor",
                        "license",
                        "url",
                        "provides",
                        "requires",
                        "enhances",
                        "supplements",
                        *(
                            (
                                "requires_pre",
                                "recommends",
                                "suggests",
                                "conflicts",
                                "obsoletes",
                            )
                            if search_mode != "patterns"
                            else ()
                        ),
                        "files",
                    ),
                    # Fetch several latest versions so the same package can be
                    # surfaced from multiple repositories (repo/version selection).
                    # _build_remote_packages collapses to the newest EVR per
                    # (name, arch, repository) to keep results bounded.
                    "latest_limit": 10,
                    "with_src": True,
                    "with_nevra": True,
                    "with_provides": False,
                    "with_filenames": False,
                    "with_binaries": False,
                    "icase": True,
                    "load_system_repo": False,
                    "load_available_repos": True,
                    "optional_metadata_types": ("filelists",),
                    "cancel_event": self._is_cancelled,
                }
                if search_mode == "whatprovides":
                    list_kwargs["whatprovides"] = (spec,)
                elif search_mode == "whatrequires":
                    list_kwargs["whatrequires"] = (spec,)
                else:
                    list_kwargs["patterns"] = (spec,)
                raw_records = client.list_packages_fd(**list_kwargs)
                if self._is_cancelled.is_set():
                    return
                records = _parse_remote_fd_records(raw_records)
                comps = _backend_hook(
                    "FedoraCompsCatalog", FedoraCompsCatalog
                ).get_instance()
                if records:
                    ensure_daemon_groups = getattr(comps, "ensure_daemon_groups", None)
                    if callable(ensure_daemon_groups) and callable(
                        getattr(client, "list_groups", None)
                    ):
                        ensure_daemon_groups(client)
                results = self._build_remote_packages(
                    records, include_provides=True, comps=comps
                )
            except (Dnf5DaemonUnavailable, Dnf5DaemonUnsupportedError):
                if self._is_cancelled.is_set():
                    return
                if in_flatpak or (
                    not cli_hooked and not effective_env.supports_dnf_cli_queries
                ):
                    detail = (
                        flatpak_read_only_unavailable("Remote repository search")
                        if in_flatpak
                        else effective_env.feature_unavailable(
                            "Remote repository search"
                        )
                    )
                    _emit_if_active(
                        self._is_cancelled, self.signals.error_occurred, "", detail
                    )
                    return
            except Dnf5DaemonError as exc:
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        "",
                        tr("Remote repository search failed: {detail}").format(
                            detail=exc.detail
                        ),
                    )
                return
            except Exception as exc:
                if not self._is_cancelled.is_set():
                    self.signals.error_occurred.emit(
                        "",
                        tr("Remote repository search failed: {detail}").format(
                            detail=f"{type(exc).__name__}: {exc}"
                        ),
                    )
                return
            else:
                if not self._is_cancelled.is_set():
                    self.signals.remote_search_finished.emit(self.query, results)
                return
            finally:
                if client is not None:
                    _close_client_quietly(client)

        if self._is_cancelled.is_set():
            return
        if in_flatpak:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                flatpak_read_only_unavailable("Remote repository search"),
            )
            return
        if not cli_hooked and not effective_env.supports_dnf_cli_queries:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                effective_env.feature_unavailable("Remote repository search"),
            )
            return

        dnf_bin = dnf_bin_fn()
        if not dnf_bin:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr(
                    "Remote repository search requires an installed 'dnf5' or 'dnf' command on this RPM host."
                ),
            )
            return

        is_dnf5_fn = _backend_hook("_is_dnf5_binary", _is_dnf5_binary)
        use_dnf5_capabilities = is_dnf5_fn(dnf_bin)
        if use_dnf5_capabilities:
            qf = (
                "%{name}\x1f%{epoch}\x1f%{version}\x1f%{release}\x1f%{arch}\x1f"
                "%{repoid}\x1f%{installsize}\x1f%{summary}\x1f%{description}\x1f"
                "%{group}\x1f%{sourcerpm}\x1f%{vendor}\x1f%{license}\x1f%{url}\x1f"
                "%{provides}\x1f%{requires}\x1f%{files}\x1e"
            )
        else:
            qf = (
                "%{name}\x1f%{version}\x1f%{release}\x1f%{arch}\x1f"
                "%{repo}\x1f%{size}\x1f%{summary}\n"
            )
        cmd = [
            dnf_bin,
            "repoquery",
            "--available",
            # Same rationale as the daemon path: allow repo/version selection
            # without returning every historical build.
            *(("--latest-limit=10",) if use_dnf5_capabilities else ()),
            "-q",
            f"--queryformat={qf}",
        ]
        # DNF repoquery's --whatprovides / --whatrequires take a capability
        # argument; using '=' prevents '--' from being consumed as the value
        # while still blocking option injection when ``spec`` starts with '-'.
        if search_mode == "whatprovides":
            cmd.append(f"--whatprovides={spec}")
        elif search_mode == "whatrequires":
            cmd.append(f"--whatrequires={spec}")
        else:
            cmd.extend(("--", spec))

        try:
            self.signals.status_update.emit(
                tr("Searching remote repositories for '{query}'...").format(
                    query=self.query
                )
            )
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_c_locale_clean_env(),
                check=False,
                timeout=20,
            )
            if self._is_cancelled.is_set():
                return

            results = []
            if res.returncode != 0:
                detail = (
                    res.stderr.strip()
                    or f"{dnf_bin} repoquery exited with status {res.returncode}."
                )
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.error_occurred,
                    "",
                    tr("Remote repository search failed: {detail}").format(
                        detail=detail
                    ),
                )
                return

            if res.stdout.strip():
                records = _parse_remote_package_records(
                    res.stdout,
                    includes_provides=use_dnf5_capabilities,
                    includes_extended=use_dnf5_capabilities,
                )
                results = self._build_remote_packages(
                    records, include_provides=use_dnf5_capabilities
                )

            _emit_if_active(
                self._is_cancelled,
                self.signals.remote_search_finished,
                self.query,
                results,
            )

        except Exception as exc:
            _emit_if_active(
                self._is_cancelled,
                self.signals.error_occurred,
                "",
                tr("Remote repository search failed: {detail}").format(
                    detail=f"{type(exc).__name__}: {exc}"
                ),
            )


class OfflineStatusSignals(QObject):
    """Typed signals for background ``org.rpm.dnf.v0.Offline`` status checks."""

    loaded = pyqtSignal(object, object)
    failed = pyqtSignal(str, str)


class OfflineStatusQueryWorker(ShutdownSafeRunnable):
    """Read ``Offline.get_status()`` and (on traditional hosts) ``CanReboot()``."""

    def __init__(
        self,
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = _DEFAULT_DNF5_DAEMON_CLIENT,
        reboot_client_factory: Callable[[], SystemRebootClient] | None = None,
        state_probe: Callable[[OfflineTransactionStatus], OfflineTransactionStatus]
        | None = None,
    ) -> None:
        super().__init__()
        self.signals = OfflineStatusSignals()
        self._client_factory = client_factory
        self._reboot_client_factory = reboot_client_factory
        self._state_probe = state_probe or probe_invalidated_offline_state
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, factory = (
            _effective_runtime(self._client_factory)
        )
        client: Any = None
        try:
            client = factory()
            status = client.get_offline_status()
            if (
                not status.has_state
                and not in_flatpak
                and effective_env.supports_dnf5_daemon_queries
            ):
                try:
                    status = self._state_probe(status)
                except Exception:
                    LOGGER.warning(
                        "Offline state-file probe failed; keeping D-Bus status",
                        exc_info=True,
                    )
            if self._is_cancelled.is_set():
                return
            if (
                effective_env.supports_host_reboot_control
                and status.is_scheduled_for_boot
            ):
                reboot_client: Any = None
                try:
                    if self._reboot_client_factory is not None:
                        reboot_client = self._reboot_client_factory()
                    else:
                        reboot_client = SystemRebootClient(
                            environment_detector=lambda: effective_env,
                            flatpak_detector=lambda: in_flatpak,
                        )
                    reboot_capability = reboot_client.query_reboot_capability()
                finally:
                    if reboot_client is not None:
                        _close_client_quietly(reboot_client)
            else:
                reboot_capability = RebootCapability.UNAVAILABLE
        except Dnf5DaemonError as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(error.title, error.detail)
            return
        except Exception as error:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    tr("Could not read offline update status"),
                    f"{type(error).__name__}: {error}",
                )
            return
        finally:
            if client is not None:
                _close_client_quietly(client)

        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(status, reboot_capability)


class OfflineBootListSignals(QObject):
    """Typed signals for background offline journal boot-list queries."""

    loaded = pyqtSignal(object)


class OfflineBootListWorker(ShutdownSafeRunnable):
    """List prior DNF5 offline-transaction boots from the systemd journal."""

    def __init__(self, *, is_flatpak: bool = False) -> None:
        super().__init__()
        self.signals = OfflineBootListSignals()
        self._is_flatpak = bool(is_flatpak)
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        if self._is_flatpak:
            result = OfflineBootListResult(
                error=offline_log_unavailable_hint(is_flatpak=True)
            )
        else:
            try:
                result = list_offline_boot_entries()
            except Exception as error:
                result = OfflineBootListResult(error=f"{type(error).__name__}: {error}")
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(result)


class OfflineBootLogSignals(QObject):
    """Typed signals for background offline journal log reads."""

    loaded = pyqtSignal(object)


class OfflineBootLogWorker(ShutdownSafeRunnable):
    """Read one DNF5 offline-transaction boot log from the systemd journal."""

    def __init__(self, boot_id: str, *, is_flatpak: bool = False) -> None:
        super().__init__()
        self.signals = OfflineBootLogSignals()
        self.boot_id = str(boot_id)
        self._is_flatpak = bool(is_flatpak)
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        if self._is_flatpak:
            result = OfflineLogResult(
                boot_id=self.boot_id,
                text="",
                command=(),
                error=offline_log_unavailable_hint(is_flatpak=True),
            )
        else:
            try:
                result = read_offline_boot_log(self.boot_id)
            except Exception as error:
                result = OfflineLogResult(
                    boot_id=self.boot_id,
                    text="",
                    command=(),
                    error=f"{type(error).__name__}: {error}",
                )
        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(result)


class PackageVersionsSignals(QObject):
    """Typed signals for asynchronous repository package-version queries."""

    loaded = pyqtSignal(str, object)
    failed = pyqtSignal(str, str)


class PackageVersionsQueryWorker(ShutdownSafeRunnable):
    """Fetch installed and repository versions for one package via DNF5 daemon."""

    def __init__(
        self,
        package_name: str,
        *,
        arch: str = "",
        installed_evr: tuple[str, str, str] | None = None,
        client_factory: Callable[[], Dnf5DaemonClient] = _DEFAULT_DNF5_DAEMON_CLIENT,
    ) -> None:
        super().__init__()
        self.signals = PackageVersionsSignals()
        self.package_name = package_name
        self.arch = arch
        self.installed_evr = installed_evr
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return

        client: Any = None
        try:
            _in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, factory = (
                _effective_runtime(self._client_factory)
            )
            custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT
            if not custom_client and not effective_env.supports_dnf5_daemon_queries:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.failed,
                    self.package_name,
                    effective_env.feature_unavailable("Repository version inspection"),
                )
                return

            client = factory()
            versions = client.list_package_versions(
                self.package_name,
                arch=self.arch,
                installed_evr=self.installed_evr,
                cancel_event=self._is_cancelled,
            )
        except Dnf5DaemonError as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.package_name, f"{exc.title}: {exc.detail}"
                )
            return
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    self.package_name,
                    tr(
                        "Could not query repository versions: {error_type}: {error}"
                    ).format(error_type=type(exc).__name__, error=exc),
                )
            return
        finally:
            if client is not None:
                _close_client_quietly(client)

        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(self.package_name, versions)


class CompsGroupsSignals(QObject):
    """Typed signals for ``org.rpm.dnf.v0.comps.Group.list`` background queries."""

    groups_loaded = pyqtSignal(tuple, str)
    failed = pyqtSignal(str, str)


class CompsGroupsQueryWorker(ShutdownSafeRunnable):
    """Load Fedora Comps groups via ``org.rpm.dnf.v0.comps.Group.list``."""

    def __init__(
        self,
        *,
        scope: str = "all",
        with_hidden: bool = True,
        patterns: tuple[str, ...] = (),
        contains_pkgs: tuple[str, ...] = (),
        lang: str = "",
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.signals = CompsGroupsSignals()
        self.scope = str(scope or "all").strip().lower()
        self.with_hidden = bool(with_hidden)
        self.patterns = tuple(p for p in patterns if str(p).strip())
        self.contains_pkgs = tuple(p for p in contains_pkgs if str(p).strip())
        self.lang = str(lang or "").strip()
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @staticmethod
    def _sort_groups(groups: tuple[DnfCompsGroup, ...]) -> tuple[DnfCompsGroup, ...]:
        return tuple(
            sorted(
                groups,
                key=lambda g: (
                    g.order_int,
                    g.display_name.casefold(),
                    g.groupid.casefold(),
                ),
            )
        )

    def _load_local_fallback(self) -> tuple[DnfCompsGroup, ...]:
        catalog = FedoraCompsCatalog(load_comps=False)
        groups = catalog.load_local_comps_groups(lang=self.lang)
        if self.scope == "installed":
            groups = tuple(group for group in groups if group.installed)
        elif self.scope == "available":
            groups = tuple(group for group in groups if not group.installed)
        if not self.with_hidden:
            groups = tuple(group for group in groups if group.uservisible)
        if self.patterns:
            lowered_patterns = tuple(str(p).strip().casefold() for p in self.patterns)
            groups = tuple(
                group
                for group in groups
                if any(
                    fnmatch.fnmatchcase(group.groupid.casefold(), pattern)
                    or fnmatch.fnmatchcase(group.display_name.casefold(), pattern)
                    for pattern in lowered_patterns
                )
            )
        if self.contains_pkgs:
            required_pkgs = frozenset(
                str(pkg).strip().casefold() for pkg in self.contains_pkgs
            )
            groups = tuple(
                group
                for group in groups
                if any(
                    member.name.casefold() in required_pkgs for member in group.packages
                )
            )
        return self._sort_groups(groups)

    def _load_local_fallback_safe(self) -> tuple[DnfCompsGroup, ...] | None:
        """Load local cached Comps XML, emitting ``failed`` on unexpected errors."""
        try:
            return self._load_local_fallback()
        except Exception as exc:
            LOGGER.warning("Local Comps metadata fallback failed", exc_info=True)
            _emit_if_active(
                self._is_cancelled,
                self.signals.failed,
                tr("Could not load Fedora Comps groups"),
                f"{type(exc).__name__}: {exc}",
            )
            return None

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return

        _in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT

        if not effective_env.supports_dnf5_daemon_queries and not custom_client:
            local_groups = self._load_local_fallback_safe()
            if local_groups is None or self._is_cancelled.is_set():
                return
            if local_groups:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.groups_loaded,
                    local_groups,
                    tr("Showing local cached Comps metadata in read-only mode."),
                )
            else:
                _emit_if_active(
                    self._is_cancelled,
                    self.signals.failed,
                    tr("Fedora Comps groups unavailable"),
                    effective_env.feature_unavailable("Fedora Comps groups"),
                )
            return

        client: Any = None
        try:
            client = client_factory()
            groups = tuple(
                client.list_groups(
                    scope=self.scope,
                    with_hidden=self.with_hidden,
                    patterns=self.patterns,
                    contains_pkgs=self.contains_pkgs,
                    lang=self.lang,
                )
            )
            if self._is_cancelled.is_set():
                return
            _emit_if_active(
                self._is_cancelled,
                self.signals.groups_loaded,
                self._sort_groups(groups),
                "",
            )
        except (Dnf5DaemonUnavailable, Dnf5DaemonUnsupportedError) as exc:
            if self._is_cancelled.is_set():
                return
            if not custom_client:
                local_groups = self._load_local_fallback_safe()
                if local_groups is None or self._is_cancelled.is_set():
                    return
                if local_groups:
                    _emit_if_active(
                        self._is_cancelled,
                        self.signals.groups_loaded,
                        local_groups,
                        tr(
                            "Showing local cached Comps metadata in read-only mode "
                            "(DNF5 daemon unavailable)."
                        ),
                    )
                    return
            _emit_if_active(
                self._is_cancelled, self.signals.failed, exc.title, exc.detail
            )
        except Dnf5DaemonError as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(exc.title, exc.detail)
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    tr("Could not load Fedora Comps groups"),
                    f"{type(exc).__name__}: {exc}",
                )
        finally:
            if client is not None:
                _close_client_quietly(client)


class CompsGroupPackageMetadataSignals(QObject):
    """Typed signals for lazy per-group package metadata enrichment."""

    loaded = pyqtSignal(str, dict)
    failed = pyqtSignal(str, str)


class CompsGroupPackageMetadataWorker(ShutdownSafeRunnable):
    """Enrich uninstalled group member packages via ``Rpm.list_fd``."""

    def __init__(
        self,
        groupid: str,
        package_names: tuple[str, ...],
        *,
        client_factory: Callable[[], Dnf5DaemonClient] = Dnf5DaemonClient,
    ) -> None:
        super().__init__()
        self.signals = CompsGroupPackageMetadataSignals()
        self.groupid = str(groupid or "").strip()
        self.package_names = tuple(
            dict.fromkeys(
                str(name).strip() for name in package_names if str(name).strip()
            )
        )
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set() or not self.package_names:
            return

        _in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, client_factory = (
            _effective_runtime(self._client_factory)
        )
        custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT
        if not effective_env.supports_dnf5_daemon_queries and not custom_client:
            return

        try:
            host_arch = os.uname().machine
        except OSError:
            host_arch = ""

        client: Any = None
        try:
            client = client_factory()
            records = client.list_packages_fd(
                scope="available",
                patterns=self.package_names,
                latest_limit=1,
                package_attrs=(
                    "name",
                    "epoch",
                    "version",
                    "release",
                    "arch",
                    "repo_id",
                    "install_size",
                    "summary",
                ),
                with_src=False,
                with_nevra=True,
                with_provides=False,
                with_filenames=False,
                with_binaries=False,
                icase=False,
                load_system_repo=False,
                load_available_repos=True,
                cancel_event=self._is_cancelled,
            )
            if self._is_cancelled.is_set():
                return

            enriched: dict[str, dict[str, Any]] = {}
            for rec in records:
                if self._is_cancelled.is_set():
                    return
                if not isinstance(rec, Mapping):
                    continue
                name = str(rec.get("name", "") or "").strip()
                if not name:
                    continue
                arch = str(rec.get("arch", "") or "").strip()
                epoch = _normalise_rpm_epoch(rec.get("epoch", "0"))
                version = str(rec.get("version", "") or "").strip()
                release = str(rec.get("release", "") or "").strip()
                existing = enriched.get(name)
                if existing is not None:
                    prev_arch = str(existing.get("arch", ""))
                    prev_rank = (
                        2
                        if prev_arch == host_arch
                        else (1 if prev_arch == "noarch" else 0)
                    )
                    new_rank = (
                        2 if arch == host_arch else (1 if arch == "noarch" else 0)
                    )
                    if new_rank < prev_rank:
                        continue
                    if new_rank == prev_rank:
                        prev_evr = (
                            str(existing.get("epoch", "0")),
                            str(existing.get("version", "")),
                            str(existing.get("release", "")),
                        )
                        if compare_rpm_evr((epoch, version, release), prev_evr) <= 0:
                            continue
                raw_size = rec.get("install_size", 0)
                if isinstance(raw_size, bool) or raw_size is None:
                    install_size = 0
                else:
                    try:
                        install_size = max(0, int(raw_size))
                    except (TypeError, ValueError):
                        install_size = 0
                enriched[name] = {
                    "name": name,
                    "epoch": epoch,
                    "version": version,
                    "release": release,
                    "arch": arch,
                    "repo_id": str(rec.get("repo_id", "") or "").strip(),
                    "install_size": install_size,
                    "summary": str(rec.get("summary", "") or "").strip(),
                }
            _emit_if_active(
                self._is_cancelled, self.signals.loaded, self.groupid, enriched
            )
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(self.groupid, f"{type(exc).__name__}: {exc}")
        finally:
            if client is not None:
                _close_client_quietly(client)


class SystemRebootSignals(QObject):
    """Typed signals for asynchronous ``org.freedesktop.login1`` reboot requests."""

    succeeded = pyqtSignal()
    failed = pyqtSignal(str, str)


class SystemRebootWorker(ShutdownSafeRunnable):
    """Invoke ``org.freedesktop.login1.Manager.Reboot(True)`` off the UI thread."""

    def __init__(
        self,
        *,
        reboot_client_factory: Callable[[], SystemRebootClient] | None = None,
    ) -> None:
        super().__init__()
        self.signals = SystemRebootSignals()
        self._reboot_client_factory = reboot_client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, _factory = (
            _effective_runtime(_DEFAULT_DNF5_DAEMON_CLIENT)
        )
        client: Any = None
        try:
            client = (
                self._reboot_client_factory()
                if self._reboot_client_factory is not None
                else SystemRebootClient(
                    environment_detector=lambda: effective_env,
                    flatpak_detector=lambda: in_flatpak,
                )
            )
            client.trigger_reboot(interactive=True)
        except SystemRebootError as error:
            _emit_if_active(
                self._is_cancelled, self.signals.failed, error.title, error.detail
            )
            return
        except Exception as error:
            _emit_if_active(
                self._is_cancelled,
                self.signals.failed,
                tr("System restart failed"),
                f"{type(error).__name__}: {error}",
            )
            return
        finally:
            if client is not None:
                _close_client_quietly(client)
        _emit_if_active(self._is_cancelled, self.signals.succeeded)


class InstalledKernelsSignals(QObject):
    """Typed signals for asynchronous installed-kernel inventory queries."""

    loaded = pyqtSignal(object)
    failed = pyqtSignal(str, str)


class InstalledKernelsQueryWorker(ShutdownSafeRunnable):
    """Fetch installed installonly ``kernel*`` releases via ``dnf5daemon``."""

    def __init__(
        self,
        *,
        client: Dnf5DaemonClient | None = None,
        client_factory: Callable[[], Dnf5DaemonClient] = _DEFAULT_DNF5_DAEMON_CLIENT,
    ) -> None:
        super().__init__()
        self.signals = InstalledKernelsSignals()
        self._client = client
        self._client_factory = client_factory
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return

        owned_client: Any = None
        try:
            if self._client is not None:
                client: Any = self._client
            else:
                _in_flatpak, effective_env, _dnf_bin_fn, _cli_hooked, factory = (
                    _effective_runtime(self._client_factory)
                )
                custom_client = self._client_factory is not _DEFAULT_DNF5_DAEMON_CLIENT
                if not custom_client and not effective_env.supports_dnf5_daemon_queries:
                    title, detail = effective_env.dnf5_daemon_unavailable(
                        tr("inspect installed Linux kernels")
                    )
                    _emit_if_active(
                        self._is_cancelled, self.signals.failed, title, detail
                    )
                    return

                owned_client = factory()
                client = owned_client
            inventory = client.list_installed_kernels(
                cancel_event=self._is_cancelled,
            )
        except Dnf5DaemonError as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(exc.title, exc.detail)
            return
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.failed.emit(
                    tr("Could Not Inspect Installed Kernels"),
                    tr(
                        "Could not query installed kernel releases: {error_type}: {error}"
                    ).format(error_type=type(exc).__name__, error=exc),
                )
            return
        finally:
            if owned_client is not None:
                _close_client_quietly(owned_client)

        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(inventory)


class VersionlockSignals(QObject):
    """Signals emitted by :class:`VersionlockQueryWorker`."""

    loaded = pyqtSignal(object)
    error_occurred = pyqtSignal(str)


class VersionlockQueryWorker(ShutdownSafeRunnable):
    """Read-only background worker reading ``/etc/dnf/versionlock.toml``."""

    def __init__(self, *, path: str = DEFAULT_VERSIONLOCK_PATH) -> None:
        super().__init__()
        self.signals = VersionlockSignals()
        self.path = path
        self._is_cancelled = threading.Event()

    def cancel(self) -> None:
        self._is_cancelled.set()

    @pyqtSlot()
    def run(self) -> None:
        if self._is_cancelled.is_set():
            return
        in_flatpak = _backend_hook("is_running_in_flatpak", is_running_in_flatpak)
        if in_flatpak():
            if not self._is_cancelled.is_set():
                self.signals.loaded.emit(
                    VersionlockSnapshot(
                        path=self.path,
                        exists=False,
                        unreadable=True,
                        unreadable_reason=flatpak_read_only_unavailable(
                            "DNF5 versionlock reading"
                        ),
                    )
                )
            return

        try:
            snapshot = load_versionlock_snapshot(self.path)
        except Exception as exc:
            if not self._is_cancelled.is_set():
                self.signals.error_occurred.emit(
                    tr("Could not read versionlock configuration: {detail}").format(
                        detail=str(exc)
                    )
                )
            return

        if not self._is_cancelled.is_set():
            self.signals.loaded.emit(snapshot)


__all__ = (
    "_DEFAULT_GET_DNF_BINARY_PATH",
    "CompsGroupPackageMetadataSignals",
    "CompsGroupPackageMetadataWorker",
    "CompsGroupsQueryWorker",
    "CompsGroupsSignals",
    "DnfHistoryInfoWorker",
    "DnfHistoryWorker",
    "InstalledKernelsQueryWorker",
    "InstalledKernelsSignals",
    "OfflineBootListSignals",
    "OfflineBootListWorker",
    "OfflineBootLogSignals",
    "OfflineBootLogWorker",
    "OfflineStatusQueryWorker",
    "OfflineStatusSignals",
    "OfflineTransactionPhase",
    "OfflineTransactionStatus",
    "OrphanQueryWorker",
    "PackageVersionsQueryWorker",
    "PackageVersionsSignals",
    "RecentChangesWorker",
    "RemotePackageSearchWorker",
    "SecurityAdvisoryWorker",
    "SystemRebootSignals",
    "SystemRebootWorker",
    "SystemUpdatesCheckWorker",
    "UserInstalledQueryWorker",
    "VersionlockQueryWorker",
    "VersionlockSignals",
    "get_dnf_binary_path",
    "get_host_environment",
    "parse_remote_search_query",
)
