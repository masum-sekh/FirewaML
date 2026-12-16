from dataclasses import dataclass
import sqlite3
import threading
import time
from typing import Callable
from pathlib import Path

from gateway.middleware.rate_limit import RateLimitDecision


@dataclass(frozen=True)
class SQLiteRateLimitDecision:
    allowed: bool
    remaining: int
    retry_after_seconds: float


class SQLiteRateLimiter:
    """SQLite-backed persistent rate limiter.

    Stores per-client request timestamps in a local SQLite database so rate
    limit state survives process restarts. Falls back to an in-memory limiter
    when the database is unavailable, preserving safe behavior during database
    failures. Storage is bounded per key to prevent unbounded growth.

    Implements the same public interface as ``RateLimiter`` (``check``,
    ``reset``, ``max_requests``, ``window_seconds``) plus ``close``.
    """

    _DEFAULT_MAX_EVENTS_PER_KEY = 10000
    _GLOBAL_MAX_KEYS = 100000

    def __init__(
        self,
        path: str | Path,
        max_requests: int = 120,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_events_per_key: int = _DEFAULT_MAX_EVENTS_PER_KEY,
        timeout_seconds: float = 30.0,
    ):
        if not isinstance(path, (str, Path)) or not str(path).strip():
            raise ValueError("path must be a non-empty string or Path")

        if (
            not isinstance(max_requests, int)
            or isinstance(max_requests, bool)
            or max_requests <= 0
        ):
            raise ValueError("max_requests must be a positive integer")

        if (
            not isinstance(window_seconds, (int, float))
            or isinstance(window_seconds, bool)
            or window_seconds <= 0
        ):
            raise ValueError("window_seconds must be a positive number")

        if not callable(clock):
            raise TypeError("clock must be callable")

        if (
            not isinstance(max_events_per_key, int)
            or isinstance(max_events_per_key, bool)
            or max_events_per_key <= 0
        ):
            raise ValueError("max_events_per_key must be a positive integer")

        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a positive number")

        self._path = Path(path)
        self._max_requests = max_requests
        self._window_seconds = float(window_seconds)
        self._clock = clock
        self._max_events_per_key = max_events_per_key
        self._timeout = float(timeout_seconds)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._fallback_available = False

        try:
            self._initialize()
            self._fallback_available = True
        except sqlite3.Error:
            self._conn = None

    @property
    def path(self) -> Path:
        return self._path

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def window_seconds(self) -> float:
        return self._window_seconds

    @property
    def using_fallback(self) -> bool:
        return self._conn is None

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._path),
            timeout=self._timeout,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _initialize(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = self._connect()
        try:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    client_key TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    PRIMARY KEY (client_key, timestamp)
                );
                CREATE INDEX IF NOT EXISTS idx_rate_limit_key_ts
                    ON rate_limit_events(client_key, timestamp);
                INSERT OR IGNORE INTO schema_version (version) VALUES (1);
                """
            )
        except Exception:
            self._conn.close()
            self._conn = None
            raise

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise sqlite3.Error("rate limit database is unavailable")
        return self._conn

    def _prune_key(self, conn: sqlite3.Connection, key: str, now: float) -> None:
        cutoff = now - self._window_seconds
        conn.execute(
            "DELETE FROM rate_limit_events WHERE client_key = ? AND timestamp <= ?",
            (key, cutoff),
        )

        count = conn.execute(
            "SELECT COUNT(*) AS c FROM rate_limit_events WHERE client_key = ?",
            (key,),
        ).fetchone()[0]

        if count > self._max_events_per_key:
            excess = count - self._max_events_per_key
            conn.execute(
                """
                DELETE FROM rate_limit_events
                WHERE client_key = ? AND timestamp IN (
                    SELECT timestamp FROM rate_limit_events
                    WHERE client_key = ?
                    ORDER BY timestamp ASC
                    LIMIT ?
                )
                """,
                (key, key, excess),
            )

    def _global_prune(self, conn: sqlite3.Connection, now: float) -> None:
        cutoff = now - self._window_seconds
        conn.execute(
            "DELETE FROM rate_limit_events WHERE timestamp <= ?",
            (cutoff,),
        )

        key_count = conn.execute(
            "SELECT COUNT(DISTINCT client_key) AS c FROM rate_limit_events"
        ).fetchone()[0]

        if key_count > self._GLOBAL_MAX_KEYS:
            excess_keys = key_count - self._GLOBAL_MAX_KEYS
            keys_to_remove = [
                row[0]
                for row in conn.execute(
                    """
                    SELECT client_key FROM rate_limit_events
                    GROUP BY client_key
                    ORDER BY MIN(timestamp) ASC
                    LIMIT ?
                    """,
                    (excess_keys,),
                ).fetchall()
            ]
            for key in keys_to_remove:
                conn.execute(
                    "DELETE FROM rate_limit_events WHERE client_key = ?",
                    (key,),
                )

    def check(self, key: str) -> RateLimitDecision:
        if not isinstance(key, str) or not key:
            raise ValueError("rate limit key must be a non-empty string")

        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            if self._conn is not None:
                try:
                    conn = self._ensure_conn()
                    self._prune_key(conn, key, now)

                    count = conn.execute(
                        "SELECT COUNT(*) AS c FROM rate_limit_events "
                        "WHERE client_key = ? AND timestamp > ?",
                        (key, cutoff),
                    ).fetchone()[0]

                    if count >= self._max_requests:
                        row = conn.execute(
                            "SELECT MIN(timestamp) AS first_ts FROM rate_limit_events "
                            "WHERE client_key = ? AND timestamp > ?",
                            (key, cutoff),
                        ).fetchone()
                        first_ts = row[0] if row and row[0] is not None else now
                        retry_after = max(
                            0.0,
                            first_ts + self._window_seconds - now,
                        )
                        self._global_prune(conn, now)
                        return RateLimitDecision(
                            allowed=False,
                            remaining=0,
                            retry_after_seconds=retry_after,
                        )

                    conn.execute(
                        "INSERT OR IGNORE INTO rate_limit_events (client_key, timestamp) VALUES (?, ?)",
                        (key, now),
                    )
                    self._global_prune(conn, now)

                    remaining = self._max_requests - count - 1
                    return RateLimitDecision(
                        allowed=True,
                        remaining=max(0, remaining),
                        retry_after_seconds=0.0,
                    )
                except sqlite3.Error:
                    # Fall back to in-memory limiter on database failure.
                    pass

            # In-memory fallback: bounded per-key deque.
            if not hasattr(self, "_fallback_events"):
                self._fallback_events: dict[str, list[float]] = {}
                self._fallback_lock = threading.Lock()

            with self._fallback_lock:
                bucket = self._fallback_events.setdefault(key, [])
                cutoff_mono = now - self._window_seconds
                while bucket and bucket[0] <= cutoff_mono:
                    bucket.pop(0)

                if len(bucket) >= self._max_requests:
                    retry_after = max(
                        0.0,
                        bucket[0] + self._window_seconds - now,
                    )
                    return RateLimitDecision(
                        allowed=False,
                        remaining=0,
                        retry_after_seconds=retry_after,
                    )

                bucket.append(now)
                return RateLimitDecision(
                    allowed=True,
                    remaining=self._max_requests - len(bucket),
                    retry_after_seconds=0.0,
                )

    def reset(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    conn = self._ensure_conn()
                    conn.execute("DELETE FROM rate_limit_events")
                except sqlite3.Error:
                    pass

            if hasattr(self, "_fallback_events"):
                with self._fallback_lock:
                    self._fallback_events.clear()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

    def __enter__(self) -> "SQLiteRateLimiter":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
