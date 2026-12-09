# dendro/core/appimage_workers.py
"""Background ``ShutdownSafeRunnable`` workers for AppImage update checks and updates."""

from __future__ import annotations

import threading
from pathlib import Path

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot

from dendro.core.appimage_elf import compute_file_digest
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
from dendro.core.worker_lifecycle import ShutdownSafeRunnable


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

    @pyqtSlot()
    def run(self) -> None:
        if self._cancel_event.is_set():
            return
        try:
            inventory = scan_appimage_inventory(
                self._scan_dirs,
                cancel_event=self._cancel_event,
            )
        except Exception as error:
            if not self.is_cancelled():
                self.signals.failed.emit(
                    f"Could not scan AppImage directories: {type(error).__name__}: {error}"
                )
            return
        if not self.is_cancelled():
            self.signals.loaded.emit(inventory)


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

    @pyqtSlot()
    def run(self) -> None:
        total = len(self._entries)
        results: list[AppImageUpdateCheckResult] = []
        hit_github_limit: AppImageUpdateCheckResult | None = None
        try:
            for index, entry in enumerate(self._entries, start=1):
                if self.is_cancelled() or self._cancel_event.is_set():
                    return
                self.signals.progress.emit(index - 1, total, entry.name)
                is_github_entry = entry.update_spec is not None and (
                    entry.update_spec.transport
                    in {"github-releases", "gh-releases-zsync"}
                )
                if hit_github_limit is not None and is_github_entry:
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
                    if result.status == "rate_limited" and hit_github_limit is None:
                        hit_github_limit = result
                        if result.rate_limit is not None and not self.is_cancelled():
                            self.signals.rate_limited.emit(result.rate_limit)
                results.append(result)
                if not self.is_cancelled():
                    self.signals.checked.emit(result)
            if not self.is_cancelled():
                latest_rl = get_cached_rate_limit()
                if latest_rl is not None:
                    self.signals.quota_updated.emit(latest_rl)
                self.signals.progress.emit(total, total, "")
                self.signals.finished.emit(tuple(results))
        except InterruptedError:
            return
        except Exception as error:
            if not self.is_cancelled():
                self.signals.failed.emit(
                    f"AppImage update check failed: {type(error).__name__}: {error}"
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

    @pyqtSlot()
    def run(self) -> None:
        total_items = len(self._targets)
        summaries: list[str] = []
        try:
            for idx, (entry, check_result) in enumerate(self._targets, start=1):
                if self.is_cancelled() or self._cancel_event.is_set():
                    return
                if self._use_external_manager and entry.manager_source in {
                    "AppManager",
                    "AppMan",
                }:
                    self.signals.progress.emit(
                        idx - 1, total_items, f"Updating {entry.name}…"
                    )
                    summaries.append(run_external_companion_update(entry, self._tools))
                    continue

                resolved_check = check_result
                if resolved_check is None:
                    self.signals.progress.emit(
                        0, 0, f"Checking {entry.name} before update…"
                    )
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
                    if self.is_cancelled():
                        return
                    if total > 0:
                        pct = int(done * 100 / total)
                        self.signals.progress.emit(
                            pct, 100, f"Downloading {app_name} ({pct}%)…"
                        )
                    else:
                        self.signals.progress.emit(0, 0, f"Downloading {app_name}…")

                summary = apply_appimage_update(
                    entry,
                    resolved_check,
                    tools=self._tools,
                    progress_cb=_on_bytes,
                    cancel_event=self._cancel_event,
                )
                summaries.append(summary)

            if not self.is_cancelled():
                self.signals.succeeded.emit(" ".join(summaries))
        except InterruptedError:
            return
        except AppImageError as error:
            if not self.is_cancelled():
                self.signals.failed.emit(error.detail)
        except Exception as error:
            if not self.is_cancelled():
                self.signals.failed.emit(
                    f"AppImage update failed: {type(error).__name__}: {error}"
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

    @pyqtSlot()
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
                self.signals.failed.emit(
                    f"Could not compute SHA-256: {type(error).__name__}"
                )
            return
        if not self.is_cancelled():
            self.signals.computed.emit(self._file_path, digest)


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

    @pyqtSlot()
    def run(self) -> None:
        if self._cancel_event.is_set():
            return
        try:
            result = fetch_github_rate_limit(self._token)
        except Exception as error:
            if not self.is_cancelled():
                self.signals.failed.emit(
                    f"Could not check GitHub rate limit: {type(error).__name__}: {error}"
                )
            return
        if not self.is_cancelled():
            self.signals.completed.emit(result)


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
