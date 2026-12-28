# dendro/core/capability_cache.py
"""Two-tier capability & provider cache (L1 RAM + L2 SQLite WAL)."""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
import weakref
from typing import Final

LOGGER = logging.getLogger(__name__)
_SQLITE_BUSY_TIMEOUT_MS: Final[int] = 5000


def dendro_cache_dir() -> str:
    """Return Dendro's per-user cache directory honoring ``XDG_CACHE_HOME``."""
    xdg_cache = (os.environ.get("XDG_CACHE_HOME") or "").strip()
    cache_root = (
        xdg_cache
        if xdg_cache and os.path.isabs(xdg_cache)
        else os.path.expanduser("~/.cache")
    )
    return os.path.join(cache_root, "dendro")


def _close_tracked_connections(
    connections: dict[int, sqlite3.Connection], lock: threading.Lock
) -> None:
    """Close any remaining SQLite connections when a cache instance is collected."""
    with lock:
        pending = list(connections.values())
        connections.clear()
    for conn in pending:
        try:
            conn.close()
        except sqlite3.Error:
            LOGGER.debug(
                "Could not close capability-cache connection during cleanup.",
                exc_info=True,
            )


class SQLiteCapabilityCache:
    """Thread-safe L1 cache with an optional, failure-contained SQLite L2 cache."""

    _instance: SQLiteCapabilityCache | None = None
    _lock = threading.Lock()

    def __init__(self, db_path: str | os.PathLike[str] | None = None) -> None:
        self._memory_cache: dict[str, tuple[bool, str]] = {}
        self._data_lock = threading.Lock()
        self._io_lock = threading.RLock()
        self._generation = 0
        self._local_storage = threading.local()
        self._connections: dict[int, sqlite3.Connection] = {}
        self._conn_lock = threading.Lock()
        self._finalizer = weakref.finalize(
            self, _close_tracked_connections, self._connections, self._conn_lock
        )
        self._disk_cache_enabled = True
        self.db_path = ""
        try:
            if db_path is not None:
                resolved = os.fspath(db_path)
                os.makedirs(os.path.dirname(resolved) or ".", exist_ok=True)
                self.db_path = resolved
            else:
                cache_dir = dendro_cache_dir()
                os.makedirs(cache_dir, mode=0o700, exist_ok=True)
                # v6 starts a clean generation: v5 could persist a missing provider
                # as satisfied, so carrying that result into a corrected build would
                # still mislabel dependencies until a manual cache deletion.
                self.db_path = os.path.join(cache_dir, "capabilities_v6.db")
            self._init_db()
        except (OSError, sqlite3.Error):
            # Dependency inspection remains correct without persistence. A
            # read-only home, corrupt cache, or unavailable filesystem must not
            # crash the UI while constructing a worker.
            self._disk_cache_enabled = False
            self.close()
            LOGGER.warning(
                "Capability cache persistence is unavailable; using the in-memory cache only.",
                exc_info=True,
            )

    @classmethod
    def get_instance(cls) -> SQLiteCapabilityCache:
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    @classmethod
    def close_instance(cls) -> None:
        """Close the active singleton cache's SQLite connections if initialized."""
        with cls._lock:
            instance = cls._instance
        if instance is not None:
            instance.close()

    def _get_connection(self) -> sqlite3.Connection:
        with self._data_lock:
            disk_cache_enabled = self._disk_cache_enabled
            db_path = self.db_path
        if not disk_cache_enabled or not db_path:
            raise sqlite3.OperationalError("capability cache persistence is disabled")
        thread_id = threading.get_ident()
        conn: sqlite3.Connection | None = getattr(self._local_storage, "conn", None)
        if conn is not None:
            with self._conn_lock:
                if self._connections.get(thread_id) is conn:
                    return conn
            # Connection was closed via invalidate()/close() from another thread.
            self._local_storage.conn = None

        conn = sqlite3.connect(
            db_path,
            timeout=_SQLITE_BUSY_TIMEOUT_MS / 1000.0,
            check_same_thread=False,
        )
        try:
            # Configure busy_timeout before switching journal mode (exclusive lock).
            conn.execute(f"PRAGMA busy_timeout={_SQLITE_BUSY_TIMEOUT_MS};")
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA temp_store=MEMORY;")
            # The cache file lives in user-writable storage, so treat its schema
            # as untrusted (SQLite "Defense Against The Dark Arts" guidance):
            # schema objects (triggers/views/CHECK/DEFAULT/index expressions)
            # must not be able to invoke functions or vtabs indirectly, and
            # defensive mode blocks writes to sqlite_dbpage and friends. Unknown
            # pragmas are silently ignored by older SQLite, so this is a no-op
            # there rather than an error.
            conn.execute("PRAGMA trusted_schema=OFF;")
            conn.execute("PRAGMA defensive=ON;")
        except BaseException:
            conn.close()
            raise
        self._local_storage.conn = conn
        with self._conn_lock:
            previous = self._connections.pop(thread_id, None)
            self._connections[thread_id] = conn
        if previous is not None and previous is not conn:
            try:
                previous.close()
            except sqlite3.Error:
                LOGGER.debug(
                    "Could not close recycled-thread capability-cache connection.",
                    exc_info=True,
                )
        return conn

    def _init_db(self) -> None:
        with self._io_lock:
            conn = self._get_connection()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS capabilities (
                    cap_name TEXT PRIMARY KEY,
                    is_satisfied INTEGER,
                    provider_name TEXT
                )
            """)
            conn.commit()

    def close(self) -> None:
        """Close all open thread-local SQLite connections cleanly."""
        with self._io_lock:
            self._local_storage.conn = None
            with self._conn_lock:
                connections = list(self._connections.values())
                self._connections.clear()
            for connection in connections:
                try:
                    connection.close()
                except sqlite3.Error:
                    LOGGER.warning(
                        "Could not close capability-cache connection.",
                        exc_info=True,
                    )

    def _disable_disk_cache(
        self, operation: str, exc: BaseException | None = None
    ) -> None:
        """Switch permanently to L1 after a disk-cache failure in this process."""
        with self._io_lock:
            with self._data_lock:
                was_enabled = self._disk_cache_enabled
                self._disk_cache_enabled = False
            self.close()
        if was_enabled:
            LOGGER.warning(
                "Capability cache %s failed; disabling persistent caching for this process.",
                operation,
                exc_info=exc,
            )

    def get(self, cap_name: str) -> tuple[bool, str] | None:
        with self._data_lock:
            if cap_name in self._memory_cache:
                return self._memory_cache[cap_name]
            if not self._disk_cache_enabled:
                return None

        with self._io_lock:
            with self._data_lock:
                if cap_name in self._memory_cache:
                    return self._memory_cache[cap_name]
                if not self._disk_cache_enabled:
                    return None
                generation = self._generation
            try:
                conn = self._get_connection()
                cur = conn.cursor()
                cur.execute(
                    "SELECT is_satisfied, provider_name FROM capabilities WHERE cap_name = ?",
                    (cap_name,),
                )
                row = cur.fetchone()
                if row:
                    raw_satisfied, raw_provider = row
                    if (
                        not isinstance(raw_satisfied, int)
                        or isinstance(raw_satisfied, bool)
                        or raw_satisfied not in {0, 1}
                        or not isinstance(raw_provider, str)
                        or not raw_provider
                    ):
                        raise sqlite3.DatabaseError(
                            "capability cache contains an invalid provider record"
                        )
                    result = (bool(raw_satisfied), raw_provider)
                    with self._data_lock:
                        if self._generation == generation:
                            self._memory_cache[cap_name] = result
                    return result
            except (OSError, sqlite3.Error) as exc:
                self._disable_disk_cache("read", exc)
        return None

    def set_batch(self, items: list[tuple[str, bool, str]]) -> None:
        if not items:
            return
        # Match get()'s record invariant so invalid rows are never written and
        # later treated as disk-cache corruption.
        valid_items = [
            (name, bool(satisfied), provider)
            for name, satisfied, provider in items
            if isinstance(name, str) and name and isinstance(provider, str) and provider
        ]
        if not valid_items:
            return
        with self._data_lock:
            for name, satisfied, provider in valid_items:
                self._memory_cache[name] = (satisfied, provider)
            if not self._disk_cache_enabled:
                return
            generation = self._generation

        with self._io_lock:
            with self._data_lock:
                if not self._disk_cache_enabled or self._generation != generation:
                    return
            try:
                conn = self._get_connection()
                conn.executemany(
                    "INSERT OR REPLACE INTO capabilities (cap_name, is_satisfied, provider_name) VALUES (?, ?, ?)",
                    [
                        (name, int(satisfied), provider)
                        for name, satisfied, provider in valid_items
                    ],
                )
                conn.commit()
            except (OSError, sqlite3.Error) as exc:
                self._disable_disk_cache("write", exc)

    def invalidate(self) -> None:
        """Discard provider facts and release SQLite handles after a transaction."""
        with self._io_lock:
            with self._data_lock:
                self._generation += 1
                self._memory_cache.clear()
                disk_cache_enabled = self._disk_cache_enabled
            if not disk_cache_enabled:
                self.close()
                return

            try:
                conn = self._get_connection()
                conn.execute("DELETE FROM capabilities")
                conn.commit()
            except (OSError, sqlite3.Error) as exc:
                self._disable_disk_cache("invalidation", exc)
                return
            self.close()


__all__ = ("SQLiteCapabilityCache", "dendro_cache_dir")
