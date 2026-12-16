"""Asynchronous, bounded, HiDPI-aware Qt 6 icon provider for package views.

All filesystem probing, AppImage SquashFS extraction, and ``QImageReader``
decoding run off the GUI thread on a dedicated 2-thread ``QThreadPool`` managed
by :class:`WorkerScope`.  ``QIcon``, ``QPixmap``, and ``QIcon.fromTheme`` are
touched exclusively on the GUI thread.
"""

from __future__ import annotations

import logging
import math
import threading
from collections import OrderedDict
from typing import Any, cast

from PyQt6.QtCore import (
    QBuffer,
    QByteArray,
    QIODevice,
    QObject,
    QSize,
    Qt,
    QThreadPool,
    QTimer,
    pyqtSignal,
    pyqtSlot,
)
from PyQt6.QtGui import QIcon, QImage, QImageReader, QPixmap
from PyQt6.QtWidgets import QLabel

from dendro.core.appstream_catalog import AppStreamCatalog
from dendro.core.desktop_entries import SystemDesktopIndex
from dendro.core.package_icons import (
    PackageIconRequest,
    build_rpm_icon_request,
    find_xdg_icon_file,
    read_bounded_icon_file,
    reset_flatpak_icon_index,
    resolve_deferred_icon_candidates,
)
from dendro.core.worker_lifecycle import (
    ShutdownSafeRunnable,
    WorkerScope,
    connect_scoped_signal,
    is_qobject_alive,
    start_scoped_worker,
)
from dendro.ui.icons import app_icon, theme_icon

_LOGGER = logging.getLogger(__name__)

_MAX_RASTER_DIM = 8192
_MAX_RASTER_PIXELS = 64 * 1024 * 1024
_MAX_RESOLVED_ICONS = 1024
_MAX_FALLBACK_ICONS = 256
_MAX_MISS_KEYS = 2048
_MAX_THEME_CACHE = 1024
_MAX_REQUEST_CACHE = 2048
_MAX_PENDING_JOBS = 256
_COALESCE_INTERVAL_MS = 16
_WORKER_THREADS = 2


def _dpr_bucket(dpr: float) -> int:
    if not math.isfinite(dpr) or dpr <= 1.0:
        return 1
    return max(1, min(4, math.ceil(dpr)))


def _lru_get(cache: OrderedDict[Any, Any], key: Any) -> Any:
    value = cache.get(key)
    if value is not None:
        cache.move_to_end(key)
    return value


def _lru_put(cache: OrderedDict[Any, Any], key: Any, value: Any, max_size: int) -> None:
    cache[key] = value
    cache.move_to_end(key)
    while len(cache) > max_size:
        cache.popitem(last=False)


def decode_icon_file_to_qimage(path: str, target_px: int) -> QImage | None:
    """Safely decode a local icon file into a premultiplied ``QImage``.

    Safe to call from worker threads (uses ``QBuffer`` + ``QImageReader`` only
    and never mutates Qt's global ``QImageReader.setAllocationLimit``).
    """
    loaded = read_bounded_icon_file(path)
    if loaded is None:
        return None
    raw_bytes, fmt = loaded
    clamped_px = max(16, min(256, int(target_px)))

    buf = QBuffer()
    buf.setData(QByteArray(raw_bytes))
    if not buf.open(QIODevice.OpenModeFlag.ReadOnly):
        return None
    try:
        reader = QImageReader(buf, fmt.encode("ascii"))
        reader.setAutoTransform(True)
        reader.setDecideFormatFromContent(False)
        size = reader.size()
        if size.isValid():
            w, h = size.width(), size.height()
            if w <= 0 or h <= 0:
                return None
            if fmt != "SVG" and (
                w > _MAX_RASTER_DIM or h > _MAX_RASTER_DIM or w * h > _MAX_RASTER_PIXELS
            ):
                return None
            if fmt == "SVG" or max(w, h) > clamped_px:
                scaled = size.scaled(
                    clamped_px, clamped_px, Qt.AspectRatioMode.KeepAspectRatio
                )
                if scaled.width() > 0 and scaled.height() > 0:
                    reader.setScaledSize(scaled)
        image = reader.read()
    finally:
        buf.close()

    if image.isNull() or image.width() <= 0 or image.height() <= 0:
        return None
    if max(image.width(), image.height()) > clamped_px:
        image = image.scaled(
            clamped_px,
            clamped_px,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
    if image.format() != QImage.Format.Format_ARGB32_Premultiplied:
        image = image.convertToFormat(QImage.Format.Format_ARGB32_Premultiplied)
    return image


def apply_icon_to_label(label: QLabel, icon: QIcon, size_px: int) -> None:
    """Render ``icon`` crisply into ``label`` at ``size_px``, hiding when null."""
    if icon.isNull():
        label.clear()
        label.setVisible(False)
        return
    dpr = _dpr_bucket(float(label.devicePixelRatioF()))
    phys_px = max(1, int(size_px) * dpr)
    pixmap = icon.pixmap(QSize(phys_px, phys_px))
    if pixmap.isNull():
        label.clear()
        label.setVisible(False)
        return
    if max(pixmap.width(), pixmap.height()) > phys_px:
        pixmap = pixmap.scaled(
            phys_px,
            phys_px,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
    pixmap.setDevicePixelRatio(float(dpr))
    label.setPixmap(pixmap)
    label.setVisible(True)


def synchronous_fallback_icon(request: PackageIconRequest) -> QIcon:
    """Resolve an immediate GUI-thread icon without starting background workers.

    Intended for standalone widgets or tests constructed without a shared
    :class:`PackageIconProvider`.
    """
    for candidate in request.candidates:
        if candidate.kind == "theme":
            icon = theme_icon(candidate.value)
            if not icon.isNull():
                return icon
    return app_icon(request.fallback_icon, *request.theme_fallbacks)


class _IconLoadSignals(QObject):
    """Cross-thread delivery channel for one decoded icon lookup."""

    # (generation, cache_key, target_px, untried_themes_tuple, qimage_or_none)
    finished = pyqtSignal(int, str, int, object, object)


class _IconLoadWorker(ShutdownSafeRunnable):
    """Background worker that resolves deferred candidates and decodes one image."""

    def __init__(
        self,
        generation: int,
        request: PackageIconRequest,
        target_px: int,
        tried_themes: frozenset[str],
    ) -> None:
        super().__init__()
        self.signals = _IconLoadSignals()
        self._generation = generation
        self._request = request
        self._target_px = target_px
        self._tried_themes = tried_themes
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def run(self) -> None:
        if self._cancel_event.is_set():
            return
        candidates = resolve_deferred_icon_candidates(
            self._request,
            preferred_px=self._target_px,
            cancel_event=self._cancel_event,
        )
        untried_themes: list[str] = []
        decoded: QImage | None = None
        for candidate in candidates:
            if self._cancel_event.is_set():
                return
            if candidate.kind == "theme":
                if candidate.value not in self._tried_themes:
                    untried_themes.append(candidate.value)
                xdg_file = find_xdg_icon_file(candidate.value)
                if xdg_file:
                    decoded = decode_icon_file_to_qimage(xdg_file, self._target_px)
                    if decoded is not None:
                        break
            else:
                decoded = decode_icon_file_to_qimage(candidate.value, self._target_px)
                if decoded is not None:
                    break

        if self._cancel_event.is_set():
            return
        if is_qobject_alive(self.signals):
            self.signals.finished.emit(
                self._generation,
                self._request.cache_key,
                self._target_px,
                tuple(untried_themes),
                decoded,
            )


class PackageIconProvider(QObject):
    """Shared GUI-thread icon cache with bounded async decoding and coalescing.

    Emits :attr:`icons_ready` with a ``frozenset[str]`` of ``cache_key`` values
    at most once every 16 ms as newly decoded icons become available.
    """

    icons_ready = pyqtSignal(object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(cast(Any, parent))
        # Keep the pool unparented: Qt's ~QObject() destroys a child QThreadPool
        # via waitForDone() without WorkerScope's cancel/timeout and can deadlock
        # against the PyQt6 GIL if a worker is still active during teardown.
        self._thread_pool = QThreadPool()
        self._thread_pool.setMaxThreadCount(_WORKER_THREADS)
        self._worker_scope = WorkerScope(self, thread_pool=self._thread_pool)
        self._generation = 0
        self._shut_down = False

        self._resolved_icons: OrderedDict[tuple[str, int], QIcon] = OrderedDict()
        self._fallback_icons: OrderedDict[tuple[str, tuple[str, ...]], QIcon] = (
            OrderedDict()
        )
        self._theme_cache: OrderedDict[str, QIcon] = OrderedDict()
        self._miss_keys: OrderedDict[str, None] = OrderedDict()
        self._rpm_requests: OrderedDict[tuple[Any, ...], PackageIconRequest] = (
            OrderedDict()
        )
        self._pending: set[tuple[str, int]] = set()
        self._dirty_keys: set[str] = set()

        self._last_catalog_ids = self._current_catalog_ids()

        self._notify_timer = QTimer(self)
        self._notify_timer.setSingleShot(True)
        self._notify_timer.setInterval(_COALESCE_INTERVAL_MS)
        self._notify_timer.timeout.connect(self._flush_ready_keys)

    @property
    def is_shut_down(self) -> bool:
        return self._shut_down

    @staticmethod
    def _current_catalog_ids() -> tuple[int, int]:
        return (
            id(AppStreamCatalog.peek_instance()),
            id(SystemDesktopIndex.peek_instance()),
        )

    def _sync_catalog_identity(self) -> None:
        current = self._current_catalog_ids()
        if current != self._last_catalog_ids:
            self._last_catalog_ids = current
            self._generation += 1
            self._resolved_icons.clear()
            self._miss_keys.clear()
            self._rpm_requests.clear()
            self._pending.clear()

    def _lookup_theme_icon(self, name: str) -> QIcon:
        cached = self._theme_cache.get(name)
        if cached is not None:
            self._theme_cache.move_to_end(name)
            return cached
        icon = theme_icon(name)
        _lru_put(self._theme_cache, name, icon, _MAX_THEME_CACHE)
        return icon

    def _fallback_icon(
        self, bundled_name: str, theme_fallbacks: tuple[str, ...]
    ) -> QIcon:
        key = (bundled_name, theme_fallbacks)
        cached = self._fallback_icons.get(key)
        if cached is not None:
            self._fallback_icons.move_to_end(key)
            return cached
        icon = app_icon(bundled_name, *theme_fallbacks)
        _lru_put(self._fallback_icons, key, icon, _MAX_FALLBACK_ICONS)
        return icon

    def package_request(
        self, pkg: Any, *, preferred_px: int = 64
    ) -> PackageIconRequest:
        """Build or retrieve a cached :class:`PackageIconRequest` for ``pkg``."""
        self._sync_catalog_identity()
        state = getattr(pkg, "state", None)
        state_name = getattr(state, "name", "")
        sig = (
            getattr(pkg, "name", ""),
            state_name,
            getattr(pkg, "repository", ""),
            tuple(getattr(pkg, "desktop_entry_ids", ()) or ()),
            tuple(getattr(pkg, "metainfo_files", ()) or ()),
            getattr(pkg, "sub_category", ""),
            getattr(pkg, "primary_category", ""),
            getattr(pkg, "parent_pillar", ""),
            preferred_px,
        )
        cached = _lru_get(self._rpm_requests, sig)
        if cached is not None:
            return cached
        req = build_rpm_icon_request(
            pkg,
            appstream=AppStreamCatalog.peek_instance(),
            desktop_index=SystemDesktopIndex.peek_instance(),
            preferred_px=preferred_px,
        )
        _lru_put(self._rpm_requests, sig, req, _MAX_REQUEST_CACHE)
        return req

    def package_icon(
        self, pkg: Any, *, size_px: int = 20, dpr: float = 1.0, enqueue: bool = True
    ) -> QIcon:
        """Return the best immediately available icon for a :class:`PackageInfo`."""
        target_px = max(16, min(256, int(size_px) * _dpr_bucket(dpr)))
        request = self.package_request(pkg, preferred_px=max(48, target_px))
        return self.request_icon(request, size_px=size_px, dpr=dpr, enqueue=enqueue)

    def request_icon(
        self,
        request: PackageIconRequest,
        *,
        size_px: int = 20,
        dpr: float = 1.0,
        enqueue: bool = True,
    ) -> QIcon:
        """Return the best cached/themed icon immediately, optionally loading async."""
        self._sync_catalog_identity()
        bucket = _dpr_bucket(dpr)
        target_px = max(16, min(256, int(size_px) * bucket))
        cache_slot = (request.cache_key, target_px)

        resolved = _lru_get(self._resolved_icons, cache_slot)
        if resolved is not None:
            return resolved

        tried_themes: list[str] = []
        for candidate in request.candidates:
            if candidate.kind == "theme":
                tried_themes.append(candidate.value)
                themed = self._lookup_theme_icon(candidate.value)
                if not themed.isNull():
                    _lru_put(
                        self._resolved_icons, cache_slot, themed, _MAX_RESOLVED_ICONS
                    )
                    return themed

        if (
            enqueue
            and not self._shut_down
            and request.needs_deferred_lookup
            and request.cache_key not in self._miss_keys
            and cache_slot not in self._pending
            and len(self._pending) < _MAX_PENDING_JOBS
        ):
            self._schedule_worker(request, target_px, frozenset(tried_themes))

        return self._fallback_icon(request.fallback_icon, request.theme_fallbacks)

    def _schedule_worker(
        self,
        request: PackageIconRequest,
        target_px: int,
        tried_themes: frozenset[str],
    ) -> None:
        cache_slot = (request.cache_key, target_px)
        self._pending.add(cache_slot)
        worker = _IconLoadWorker(self._generation, request, target_px, tried_themes)
        connect_scoped_signal(
            self._worker_scope,
            worker.signals.finished,
            self._on_worker_finished,
            worker=worker,
        )
        try:
            start_scoped_worker(
                self._worker_scope, self._thread_pool, worker, raise_on_error=True
            )
        except Exception:
            self._pending.discard(cache_slot)
            _LOGGER.debug(
                "Could not schedule icon worker for %s",
                request.cache_key,
                exc_info=True,
            )

    @pyqtSlot(int, str, int, object, object)
    def _on_worker_finished(
        self,
        generation: int,
        cache_key: str,
        target_px: int,
        untried_themes: object,
        decoded_image: object,
    ) -> None:
        if self._shut_down or generation != self._generation:
            return
        cache_slot = (cache_key, target_px)
        self._pending.discard(cache_slot)

        chosen = QIcon()
        if isinstance(untried_themes, tuple):
            for name in untried_themes:
                if isinstance(name, str) and name:
                    themed = self._lookup_theme_icon(name)
                    if not themed.isNull():
                        chosen = themed
                        break

        if (
            chosen.isNull()
            and isinstance(decoded_image, QImage)
            and not decoded_image.isNull()
        ):
            pixmap: QPixmap = QPixmap.fromImage(decoded_image)
            if not pixmap.isNull():
                chosen = QIcon(pixmap)

        if chosen.isNull():
            _lru_put(self._miss_keys, cache_key, None, _MAX_MISS_KEYS)
            return

        _lru_put(self._resolved_icons, cache_slot, chosen, _MAX_RESOLVED_ICONS)
        self._dirty_keys.add(cache_key)
        if not self._notify_timer.isActive():
            self._notify_timer.start()

    @pyqtSlot()
    def _flush_ready_keys(self) -> None:
        if self._shut_down or not self._dirty_keys:
            self._dirty_keys.clear()
            return
        batch = frozenset(self._dirty_keys)
        self._dirty_keys.clear()
        self.icons_ready.emit(batch)

    def invalidate_theme_icons(self) -> None:
        """Drop cached theme and fallback icons after a theme or palette change."""
        if self._shut_down:
            return
        self._generation += 1
        self._theme_cache.clear()
        self._fallback_icons.clear()
        self._resolved_icons.clear()
        self._miss_keys.clear()
        self._pending.clear()
        self._dirty_keys.clear()
        if self._notify_timer.isActive():
            self._notify_timer.stop()

    def invalidate_catalog(self, *, include_flatpak: bool = True) -> None:
        """Drop cached resolutions after AppStream/desktop/Flatpak catalog updates."""
        if include_flatpak:
            reset_flatpak_icon_index()
        if self._shut_down:
            return
        self._generation += 1
        self._last_catalog_ids = self._current_catalog_ids()
        self._resolved_icons.clear()
        self._miss_keys.clear()
        self._rpm_requests.clear()
        self._pending.clear()
        self._dirty_keys.clear()
        if self._notify_timer.isActive():
            self._notify_timer.stop()

    def shutdown(self, *, wait: bool = True, timeout_ms: int = 2000) -> None:
        """Cancel pending icon loads and stop accepting new background jobs."""
        if self._shut_down:
            return
        self._shut_down = True
        self._generation += 1
        if is_qobject_alive(self._notify_timer) and self._notify_timer.isActive():
            self._notify_timer.stop()
        self._pending.clear()
        self._dirty_keys.clear()
        self._worker_scope.shutdown(wait=wait, timeout_ms=timeout_ms)


def provider_for_parent(
    parent: object | None, owner: QObject
) -> tuple[PackageIconProvider, bool]:
    """Reuse a live ``parent.icon_provider`` or create an owned instance."""
    shared = getattr(parent, "icon_provider", None)
    if (
        isinstance(shared, PackageIconProvider)
        and is_qobject_alive(shared)
        and not shared.is_shut_down
    ):
        return shared, False
    return PackageIconProvider(owner), True


__all__ = (
    "PackageIconProvider",
    "apply_icon_to_label",
    "decode_icon_file_to_qimage",
    "provider_for_parent",
    "synchronous_fallback_icon",
)
