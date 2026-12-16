# dendro/core/appimage_workers.py
"""Background ``ShutdownSafeRunnable`` workers for AppImage update checks and updates."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QObject, pyqtSignal

from dendro.core.appimage_elf import compute_file_digest, sanitize_metadata_text
from dendro.core.appimage_inventory import (
    AppImageEntry,
    ExternalAppImageTools,
    scan_appimage_inventory,
)
from dendro.core.appimage_updater import (
    AppImageError,
    AppImageUpdateCheckResult,
    apply_appimage_update,
    check_appimage_update,
    run_external_companion_update,
)
from dendro.core.github_api import (
    fetch_github_rate_limit,
    format_rate_limit_message,
    get_cached_rate_limit,
)
from dendro.core.worker_lifecycle import (
    ShutdownSafeRunnable,
    is_deleted_qobject_error,
)

_DEFAULT_FETCH_GITHUB_RATE_LIMIT = fetch_github_rate_limit
_DEFAULT_RUN_EXTERNAL_COMPANION_UPDATE = run_external_companion_update


def _safe_emit(signal: Any, *args: Any) -> bool:
    """Emit ``signal`` and return ``False`` if its receiver ``QObject`` was deleted."""
    try:
        signal.emit(*args)
    except RuntimeError as error:
        if is_deleted_qobject_error(error):
            return False
        raise
    return True


def _format_unexpected_error(prefix: str, error: Exception) -> str:
    detail = sanitize_metadata_text(str(error), max_length=240)
    if detail:
        return f"{prefix}: {type(error).__name__}: {detail}"
    return f"{prefix}: {type(error).__name__}"


class AppImageInventorySignals(QObject):
    """Signals emitted by :class:`AppImageInventoryWorker`."""

    loaded = pyqtSignal(object)
    failed = pyqtSignal(str)


class AppImageInventoryWorker(ShutdownSafeRunnable):
    """Background runnable that scans user-space AppImage directories."""

    def __init__(self, scan_dirs: tuple[str, ...] | None = None) -> None:
        super().__init__()
        self.signals = AppImageInventorySignals()
        self._scan_dirs = scan_dirs
        self._cancel_event = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run(self) -> None:
        if self._cancel_event.is_set():
            return
        try:
            inventory = scan_appimage_inventory(
                self._scan_dirs,
                cancel_event=self._cancel_event,
            )
        except InterruptedError:
            return
        except Exception as error:
            if not self.is_cancelled():
                _safe_emit(
                    self.signals.failed,
                    _format_unexpected_error(
                        "Could not scan AppImage directories", error
                    ),
                )
            return
        if not self.is_cancelled():
            _safe_emit(self.signals.loaded, inventory)


class AppImageUpdateCheckSignals(QObject):
    """Signals emitted while checking AppImages for upstream updates."""

    progress = pyqtSignal(int, int, str)
    checked = pyqtSignal(object)
    rate_limited = pyqtSignal(object)
    quota_updated = pyqtSignal(object)
    finished = pyqtSignal(object)
    failed = pyqtSignal(str)


class AppImageUpdateCheckWorker(ShutdownSafeRunnable):
    """Check one or more AppImage entries for upstream updates concurrently-safe."""

    def __init__(
        self,
        entries: tuple[AppImageEntry, ...],
        tools: ExternalAppImageTools,
        *,
        include_prereleases: bool = False,
    ) -> None:
        super().__init__()
        self.signals = AppImageUpdateCheckSignals()
        self._entries = entries
        self._tools = tools
        self._include_prereleases = include_prereleases
        self._cancel_event = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run(self) -> None:
        total = len(self._entries)
        results: list[AppImageUpdateCheckResult] = []
        hit_github_limit: AppImageUpdateCheckResult | None = None
        hit_github_auth: AppImageUpdateCheckResult | None = None
        try:
            for index, entry in enumerate(self._entries, start=1):
                if self.is_cancelled() or self._cancel_event.is_set():
                    return
                if not _safe_emit(self.signals.progress, index - 1, total, entry.name):
                    return
                is_github_entry = entry.update_spec is not None and (
                    entry.update_spec.transport
                    in {"github-releases", "gh-releases-zsync"}
                )
                if hit_github_auth is not None and is_github_entry:
                    result = AppImageUpdateCheckResult(
                        file_path=entry.file_path,
                        status="error",
                        detail=hit_github_auth.detail,
                        auth_error=True,
                    )
                elif hit_github_limit is not None and is_github_entry:
                    rl_info = hit_github_limit.rate_limit
                    detail = (
                        format_rate_limit_message(rl_info)
                        if rl_info is not None
                        else hit_github_limit.detail
                    )
                    result = AppImageUpdateCheckResult(
                        file_path=entry.file_path,
                        status="rate_limited",
                        detail=detail,
                        rate_limit=rl_info,
                    )
                else:
                    result = check_appimage_update(
                        entry,
                        tools=self._tools,
                        include_prereleases=self._include_prereleases,
                        cancel_event=self._cancel_event,
                    )
                    if result.auth_error and hit_github_auth is None:
                        hit_github_auth = result
                    elif result.status == "rate_limited" and hit_github_limit is None:
                        hit_github_limit = result
                        if (
                            result.rate_limit is not None
                            and not self.is_cancelled()
                            and not _safe_emit(
                                self.signals.rate_limited, result.rate_limit
                            )
                        ):
                            return
                results.append(result)
                if not self.is_cancelled() and not _safe_emit(
                    self.signals.checked, result
                ):
                    return
            if not self.is_cancelled():
                latest_rl = get_cached_rate_limit()
                if latest_rl is not None and not _safe_emit(
                    self.signals.quota_updated, latest_rl
                ):
                    return
                if not _safe_emit(self.signals.progress, total, total, ""):
                    return
                _safe_emit(self.signals.finished, tuple(results))
        except InterruptedError:
            return
        except Exception as error:
            if not self.is_cancelled():
                _safe_emit(
                    self.signals.failed,
                    _format_unexpected_error("AppImage update check failed", error),
                )


class AppImageApplyUpdateSignals(QObject):
    """Signals emitted while downloading, verifying, and replacing AppImages."""

    progress = pyqtSignal(int, int, str)
    succeeded = pyqtSignal(str)
    failed = pyqtSignal(str)


class AppImageApplyUpdateWorker(ShutdownSafeRunnable):
    """Apply one or more verified AppImage updates off the UI thread."""

    def __init__(
        self,
        targets: tuple[tuple[AppImageEntry, AppImageUpdateCheckResult | None], ...],
        tools: ExternalAppImageTools,
        *,
        use_external_manager: bool = False,
        include_prereleases: bool = False,
    ) -> None:
        super().__init__()
        self.signals = AppImageApplyUpdateSignals()
        self._targets = targets
        self._tools = tools
        self._use_external_manager = use_external_manager
        self._include_prereleases = include_prereleases
        self._cancel_event = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def _emit_failure(self, summaries: list[str], message: str) -> None:
        if self.is_cancelled():
            return
        full_message = f"{' '.join(summaries)} {message}" if summaries else message
        _safe_emit(self.signals.failed, full_message)

    def run(self) -> None:
        total_items = len(self._targets)
        summaries: list[str] = []
        receiver_gone = False
        try:
            for idx, (entry, check_result) in enumerate(self._targets, start=1):
                if self.is_cancelled() or self._cancel_event.is_set():
                    return
                if self._use_external_manager and entry.manager_source in {
                    "AppManager",
                    "AppMan",
                }:
                    if not _safe_emit(
                        self.signals.progress,
                        idx - 1,
                        total_items,
                        f"Updating {entry.name}…",
                    ):
                        return
                    if (
                        run_external_companion_update
                        is _DEFAULT_RUN_EXTERNAL_COMPANION_UPDATE
                    ):
                        summary = run_external_companion_update(
                            entry, self._tools, cancel_event=self._cancel_event
                        )
                    else:
                        summary = run_external_companion_update(entry, self._tools)
                    summaries.append(summary)
                    continue

                resolved_check = check_result
                if resolved_check is None:
                    if not _safe_emit(
                        self.signals.progress,
                        0,
                        0,
                        f"Checking {entry.name} before update…",
                    ):
                        return
                    resolved_check = check_appimage_update(
                        entry,
                        tools=self._tools,
                        include_prereleases=self._include_prereleases,
                        cancel_event=self._cancel_event,
                    )
                if resolved_check.status == "up_to_date":
                    summaries.append(f"{entry.name} is already up to date.")
                    continue
                if resolved_check.status != "update_available":
                    raise AppImageError(
                        resolved_check.detail
                        or f"Cannot update {entry.name}: {resolved_check.status}"
                    )

                def _on_bytes(
                    done: int, total: int, app_name: str = entry.name
                ) -> None:
                    nonlocal receiver_gone
                    if self.is_cancelled() or receiver_gone:
                        return
                    if total > 0:
                        pct = min(100, max(0, int(done * 100 / total)))
                        ok = _safe_emit(
                            self.signals.progress,
                            pct,
                            100,
                            f"Downloading {app_name} ({pct}%)…",
                        )
                    else:
                        ok = _safe_emit(
                            self.signals.progress, 0, 0, f"Downloading {app_name}…"
                        )
                    if not ok:
                        receiver_gone = True
                        self._cancel_event.set()

                summary = apply_appimage_update(
                    entry,
                    resolved_check,
                    tools=self._tools,
                    progress_cb=_on_bytes,
                    cancel_event=self._cancel_event,
                )
                summaries.append(summary)

            if not self.is_cancelled() and not receiver_gone:
                _safe_emit(self.signals.succeeded, " ".join(summaries))
        except InterruptedError:
            return
        except AppImageError as error:
            self._emit_failure(summaries, error.detail)
        except Exception as error:
            self._emit_failure(
                summaries, _format_unexpected_error("AppImage update failed", error)
            )


class AppImageDigestSignals(QObject):
    """Signals emitted when computing the SHA-256 digest of a selected AppImage."""

    computed = pyqtSignal(str, str)
    failed = pyqtSignal(str)


class AppImageDigestWorker(ShutdownSafeRunnable):
    """Compute SHA-256 digest of an AppImage for the Metadata Inspector modal."""

    def __init__(self, file_path: str) -> None:
        super().__init__()
        self.signals = AppImageDigestSignals()
        self._file_path = file_path
        self._cancel_event = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run(self) -> None:
        if self._cancel_event.is_set():
            return
        try:
            digest = compute_file_digest(
                Path(self._file_path),
                algorithm="sha256",
                cancel_event=self._cancel_event,
            )
        except InterruptedError:
            return
        except Exception as error:
            if not self.is_cancelled():
                _safe_emit(
                    self.signals.failed,
                    f"Could not compute SHA-256: {type(error).__name__}",
                )
            return
        if not self.is_cancelled():
            _safe_emit(self.signals.computed, self._file_path, digest)


class GitHubRateLimitSignals(QObject):
    """Signals emitted by :class:`GitHubRateLimitWorker`."""

    completed = pyqtSignal(object)
    failed = pyqtSignal(str)


class GitHubRateLimitWorker(ShutdownSafeRunnable):
    """Test a GitHub Personal Access Token or inspect current REST API quota."""

    def __init__(self, token: str | None = None) -> None:
        super().__init__()
        self.signals = GitHubRateLimitSignals()
        self._token = token
        self._cancel_event = threading.Event()
        self.setAutoDelete(True)

    def cancel(self) -> None:
        self._cancel_event.set()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run(self) -> None:
        if self._cancel_event.is_set():
            return
        try:
            if fetch_github_rate_limit is _DEFAULT_FETCH_GITHUB_RATE_LIMIT:
                result = fetch_github_rate_limit(
                    self._token, cancel_event=self._cancel_event
                )
            else:
                result = fetch_github_rate_limit(self._token)
        except InterruptedError:
            return
        except Exception as error:
            if not self.is_cancelled():
                _safe_emit(
                    self.signals.failed,
                    _format_unexpected_error(
                        "Could not check GitHub rate limit", error
                    ),
                )
            return
        if not self.is_cancelled():
            _safe_emit(self.signals.completed, result)


__all__ = (
    "AppImageApplyUpdateSignals",
    "AppImageApplyUpdateWorker",
    "AppImageDigestSignals",
    "AppImageDigestWorker",
    "AppImageInventorySignals",
    "AppImageInventoryWorker",
    "AppImageUpdateCheckSignals",
    "AppImageUpdateCheckWorker",
    "GitHubRateLimitSignals",
    "GitHubRateLimitWorker",
)
