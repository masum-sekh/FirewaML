from collections.abc import Iterable
from datetime import datetime, timezone, timedelta
from pathlib import Path
import hashlib
import json
import sqlite3
import threading
from typing import Any
from uuid import uuid4

SCHEMA_VERSION = 1

_DEFAULT_MAX_EVENTS = 10000
_DEFAULT_RETENTION_DAYS = 90
_MAX_EXPORT_LIMIT = 10000
_MAX_SEARCH_LIMIT = 500
_ORIGIN_MAX_LENGTH = 256


class SQLiteAuditError(Exception):
    pass


class SQLiteAuditLogger:
    """SQLite-backed persistent audit logger.

    Stores privacy-preserving audit events (no raw text, only SHA-256 hashes
    and lengths) in a local SQLite database with schema migrations, bounded
    retention, and safe export. Implements the same public interface as
    ``AuditLogger`` so it can be used as a drop-in replacement.
    """

    _MIGRATIONS = {
        1: """
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            request_id TEXT,
            decision TEXT NOT NULL,
            reason TEXT,
            source_type TEXT,
            origin TEXT,
            requested_effect TEXT,
            risk_score INTEGER,
            detected_categories TEXT,
            enforcement_action TEXT,
            request_forwarding_allowed INTEGER,
            privileged_execution_allowed INTEGER,
            authenticated_developer INTEGER,
            text_sha256 TEXT,
            text_length INTEGER,
            audit_write_error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp
            ON audit_events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_audit_request_id
            ON audit_events(request_id);
        CREATE INDEX IF NOT EXISTS idx_audit_event_type
            ON audit_events(event_type);
        INSERT OR IGNORE INTO schema_version (version) VALUES (1);
        """,
    }

    def __init__(
        self,
        path: str | Path,
        max_events: int = _DEFAULT_MAX_EVENTS,
        retention_days: int | None = _DEFAULT_RETENTION_DAYS,
        timeout_seconds: float = 30.0,
    ):
        if not isinstance(path, (str, Path)) or not str(path).strip():
            raise ValueError("path must be a non-empty string or Path")

        if (
            not isinstance(max_events, int)
            or isinstance(max_events, bool)
            or max_events <= 0
        ):
            raise ValueError("max_events must be a positive integer")

        if retention_days is not None and (
            not isinstance(retention_days, int)
            or isinstance(retention_days, bool)
            or retention_days <= 0
        ):
            raise ValueError("retention_days must be a positive integer or None")

        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a positive number")

        self._path = Path(path)
        self._max_events = max_events
        self._retention_days = retention_days
        self._timeout = float(timeout_seconds)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._initialize()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def max_events(self) -> int:
        return self._max_events

    @property
    def retention_days(self) -> int | None:
        return self._retention_days

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._path),
            timeout=self._timeout,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _initialize(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._conn = self._connect()
            try:
                self._migrate()
                if self._retention_days is not None:
                    self.apply_retention()
            except Exception:
                self.close()
                raise

    def _migrate(self) -> None:
        assert self._conn is not None
        # Ensure the schema_version table exists before reading from it.
        self._conn.executescript(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)"
        )
        current = self._conn.execute(
            "SELECT version FROM schema_version ORDER BY version DESC LIMIT 1"
        ).fetchone()
        current_version = current["version"] if current else 0

        for version in sorted(self._MIGRATIONS):
            if version <= current_version:
                continue
            self._conn.executescript(self._MIGRATIONS[version])

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise SQLiteAuditError("audit database is closed")
        return self._conn

    def _to_bool(self, value: Any) -> bool | None:
        if value is None:
            return None
        return bool(value)

    def record_event(
        self,
        *,
        event_type: str,
        decision: str,
        reason: str | None = None,
        source_type: str | None = None,
        origin: str | None = None,
        requested_effect: str | None = None,
        risk_score: int | None = None,
        detected_categories: list[str] | None = None,
        enforcement_action: str | None = None,
        request_forwarding_allowed: bool | None = None,
        privileged_execution_allowed: bool | None = None,
        authenticated_developer: bool | None = None,
        request_id: str | None = None,
        text: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")

        if not isinstance(decision, str) or not decision.strip():
            raise ValueError("decision must be a non-empty string")

        if text is not None and not isinstance(text, str):
            raise TypeError("text must be a string when provided")

        if detected_categories is not None and (
            not isinstance(detected_categories, list)
            or not all(isinstance(c, str) for c in detected_categories)
        ):
            raise TypeError("detected_categories must be a list of strings")

        if origin is not None and not isinstance(origin, str):
            raise TypeError("origin must be a string when provided")

        if risk_score is not None and (
            not isinstance(risk_score, int)
            or isinstance(risk_score, bool)
            or not 0 <= risk_score <= 100
        ):
            raise ValueError("risk_score must be an integer from 0 to 100")

        event_id = str(uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        categories = sorted(set(detected_categories or []))
        categories_json = json.dumps(categories, ensure_ascii=False)

        text_sha256: str | None = None
        text_length: int | None = None
        if text is not None:
            text_sha256 = hashlib.sha256(
                text.encode("utf-8")
            ).hexdigest()
            text_length = len(text)

        origin_stored: str | None = None
        if origin is not None:
            origin_stored = origin[:_ORIGIN_MAX_LENGTH]

        now = datetime.now(timezone.utc)
        row = {
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "request_id": request_id,
            "decision": decision,
            "reason": reason,
            "source_type": source_type,
            "origin": origin_stored,
            "requested_effect": requested_effect,
            "risk_score": risk_score,
            "detected_categories": categories_json,
            "enforcement_action": enforcement_action,
            "request_forwarding_allowed": (
                1 if request_forwarding_allowed is True else
                0 if request_forwarding_allowed is False else None
            ),
            "privileged_execution_allowed": (
                1 if privileged_execution_allowed is True else
                0 if privileged_execution_allowed is False else None
            ),
            "authenticated_developer": (
                1 if authenticated_developer is True else
                0 if authenticated_developer is False else None
            ),
            "text_sha256": text_sha256,
            "text_length": text_length,
            "audit_write_error": None,
        }

        with self._lock:
            conn = self._ensure_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        event_id, timestamp, event_type, request_id, decision,
                        reason, source_type, origin, requested_effect,
                        risk_score, detected_categories, enforcement_action,
                        request_forwarding_allowed, privileged_execution_allowed,
                        authenticated_developer, text_sha256, text_length,
                        audit_write_error
                    ) VALUES (
                        :event_id, :timestamp, :event_type, :request_id,
                        :decision, :reason, :source_type, :origin,
                        :requested_effect, :risk_score, :detected_categories,
                        :enforcement_action, :request_forwarding_allowed,
                        :privileged_execution_allowed, :authenticated_developer,
                        :text_sha256, :text_length, :audit_write_error
                    )
                    """,
                    row,
                )
            except sqlite3.Error as error:
                row["audit_write_error"] = type(error).__name__
                try:
                    conn.execute(
                        """
                        INSERT INTO audit_events (
                            event_id, timestamp, event_type, request_id, decision,
                            reason, source_type, origin, requested_effect,
                            risk_score, detected_categories, enforcement_action,
                            request_forwarding_allowed, privileged_execution_allowed,
                            authenticated_developer, text_sha256, text_length,
                            audit_write_error
                        ) VALUES (
                            :event_id, :timestamp, :event_type, :request_id,
                            :decision, :reason, :source_type, :origin,
                            :requested_effect, :risk_score, :detected_categories,
                            :enforcement_action, :request_forwarding_allowed,
                            :privileged_execution_allowed, :authenticated_developer,
                            :text_sha256, :text_length, :audit_write_error
                        )
                        """,
                        row,
                    )
                except sqlite3.Error:
                    raise SQLiteAuditError(
                        f"audit write failed: {error}"
                    )

            self._enforce_bounds(conn)

        return self._row_to_event(row)

    def _enforce_bounds(self, conn: sqlite3.Connection) -> None:
        count = conn.execute(
            "SELECT COUNT(*) AS c FROM audit_events"
        ).fetchone()["c"]

        if count <= self._max_events:
            return

        excess = count - self._max_events
        conn.execute(
            """
            DELETE FROM audit_events
            WHERE event_id IN (
                SELECT event_id FROM audit_events
                ORDER BY timestamp ASC, event_id ASC
                LIMIT ?
            )
            """,
            (excess,),
        )

    def _row_to_event(self, row: dict[str, Any]) -> dict[str, Any]:
        categories: list[str] = []
        if row.get("detected_categories"):
            try:
                categories = json.loads(row["detected_categories"])
            except (json.JSONDecodeError, TypeError):
                categories = []

        return {
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "request_id": row["request_id"],
            "decision": row["decision"],
            "reason": row["reason"],
            "source_type": row["source_type"],
            "origin": row["origin"],
            "requested_effect": row["requested_effect"],
            "risk_score": row["risk_score"],
            "detected_categories": categories,
            "enforcement_action": row["enforcement_action"],
            "request_forwarding_allowed": self._to_bool(
                row["request_forwarding_allowed"]
            ),
            "privileged_execution_allowed": self._to_bool(
                row["privileged_execution_allowed"]
            ),
            "authenticated_developer": self._to_bool(
                row["authenticated_developer"]
            ),
            "text_sha256": row["text_sha256"],
            "text_length": row["text_length"],
        }

    def _fetch_event_rows(self, conn: sqlite3.Connection) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT event_id, timestamp, event_type, request_id, decision,
                   reason, source_type, origin, requested_effect, risk_score,
                   detected_categories, enforcement_action,
                   request_forwarding_allowed, privileged_execution_allowed,
                   authenticated_developer, text_sha256, text_length,
                   audit_write_error
            FROM audit_events
            ORDER BY timestamp DESC, event_id DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def recent(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is not None and (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit <= 0
        ):
            raise ValueError("limit must be a positive integer")

        with self._lock:
            conn = self._ensure_conn()
            rows = self._fetch_event_rows(conn)

        if limit is None:
            return [self._row_to_event(row) for row in rows]

        return [self._row_to_event(row) for row in rows[:limit]]

    def search(
        self,
        *,
        limit: int = 50,
        event_type: str | None = None,
        decision: str | None = None,
        category: str | None = None,
        request_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit <= 0
            or limit > _MAX_SEARCH_LIMIT
        ):
            raise ValueError("limit must be an integer from 1 to 500")

        for name, value in (
            ("event_type", event_type),
            ("decision", decision),
            ("category", category),
            ("request_id", request_id),
        ):
            if value is not None and (
                not isinstance(value, str) or not value
            ):
                raise ValueError(f"{name} must be a non-empty string")

        def parse_bound(name: str, value: str | None) -> datetime | None:
            if value is None:
                return None
            if not isinstance(value, str):
                raise ValueError(f"{name} must be an ISO timestamp")
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError as error:
                raise ValueError(f"{name} must be an ISO timestamp") from error
            if parsed.tzinfo is None:
                raise ValueError(
                    f"{name} must be a timezone-aware ISO timestamp"
                )
            return parsed

        since_dt = parse_bound("since", since)
        until_dt = parse_bound("until", until)
        if since_dt is not None and until_dt is not None:
            if since_dt > until_dt:
                raise ValueError("since must not be after until")

        clauses: list[str] = []
        params: dict[str, Any] = {"limit": limit}

        if event_type is not None:
            clauses.append("event_type = :event_type")
            params["event_type"] = event_type
        if decision is not None:
            clauses.append("decision = :decision")
            params["decision"] = decision
        if request_id is not None:
            clauses.append("request_id = :request_id")
            params["request_id"] = request_id
        if since_dt is not None:
            clauses.append("timestamp >= :since")
            params["since"] = since_dt.isoformat()
        if until_dt is not None:
            clauses.append("timestamp <= :until")
            params["until"] = until_dt.isoformat()

        where_clause = ""
        if clauses:
            where_clause = "WHERE " + " AND ".join(clauses)

        query = f"""
            SELECT event_id, timestamp, event_type, request_id, decision,
                   reason, source_type, origin, requested_effect, risk_score,
                   detected_categories, enforcement_action,
                   request_forwarding_allowed, privileged_execution_allowed,
                   authenticated_developer, text_sha256, text_length,
                   audit_write_error
            FROM audit_events
            {where_clause}
            ORDER BY timestamp DESC, event_id DESC
            LIMIT :limit
        """

        with self._lock:
            conn = self._ensure_conn()
            cursor = conn.execute(query, params)
            rows = [dict(row) for row in cursor.fetchall()]

        matches: list[dict[str, Any]] = []
        for row in rows:
            if category is not None:
                try:
                    cats = json.loads(row.get("detected_categories") or "[]")
                except (json.JSONDecodeError, TypeError):
                    cats = []
                if category not in cats:
                    continue
            matches.append(self._row_to_event(row))
            if len(matches) >= limit:
                break

        return matches

    def stats(self) -> dict[str, Any]:
        with self._lock:
            conn = self._ensure_conn()
            total = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_events"
            ).fetchone()["c"]

            by_event_type: dict[str, int] = {}
            for row in conn.execute(
                "SELECT event_type, COUNT(*) AS c FROM audit_events "
                "GROUP BY event_type"
            ):
                by_event_type[row["event_type"]] = row["c"]

            by_decision: dict[str, int] = {}
            for row in conn.execute(
                "SELECT decision, COUNT(*) AS c FROM audit_events "
                "GROUP BY decision"
            ):
                by_decision[row["decision"]] = row["c"]

            by_category: dict[str, int] = {}
            for row in conn.execute(
                "SELECT detected_categories FROM audit_events"
            ):
                try:
                    cats = json.loads(row["detected_categories"] or "[]")
                except (json.JSONDecodeError, TypeError):
                    cats = []
                for cat in cats:
                    by_category[cat] = by_category.get(cat, 0) + 1

        return {
            "total_events": total,
            "by_event_type": by_event_type,
            "by_decision": by_decision,
            "by_category": by_category,
        }

    def clear(self) -> None:
        with self._lock:
            conn = self._ensure_conn()
            conn.execute("DELETE FROM audit_events")

    def apply_retention(
        self,
        max_age_days: int | None = None,
        max_events: int | None = None,
    ) -> int:
        """Prune events older than max_age_days or beyond max_events.

        Returns the number of events pruned. Uses the instance defaults when
        arguments are not provided.
        """
        age_days = self._retention_days if max_age_days is None else max_age_days
        event_limit = self._max_events if max_events is None else max_events

        if age_days is not None and (
            not isinstance(age_days, int)
            or isinstance(age_days, bool)
            or age_days <= 0
        ):
            raise ValueError("max_age_days must be a positive integer or None")

        if event_limit is not None and (
            not isinstance(event_limit, int)
            or isinstance(event_limit, bool)
            or event_limit <= 0
        ):
            raise ValueError("max_events must be a positive integer or None")

        pruned = 0
        with self._lock:
            conn = self._ensure_conn()

            if age_days is not None:
                cutoff = (
                    datetime.now(timezone.utc) - timedelta(days=age_days)
                ).isoformat()
                result = conn.execute(
                    "DELETE FROM audit_events WHERE timestamp < ?",
                    (cutoff,),
                )
                pruned += result.rowcount

            if event_limit is not None:
                count = conn.execute(
                    "SELECT COUNT(*) AS c FROM audit_events"
                ).fetchone()["c"]
                if count > event_limit:
                    excess = count - event_limit
                    result = conn.execute(
                        """
                        DELETE FROM audit_events
                        WHERE event_id IN (
                            SELECT event_id FROM audit_events
                            ORDER BY timestamp ASC, event_id ASC
                            LIMIT ?
                        )
                        """,
                        (excess,),
                    )
                    pruned += result.rowcount

        return pruned

    def export(self, path: str | Path, limit: int | None = None) -> int:
        """Export audit events to a JSONL file at ``path``.

        Returns the number of events exported. Raw text is never exported;
        only privacy-preserving fields are included.
        """
        if not isinstance(path, (str, Path)) or not str(path).strip():
            raise ValueError("path must be a non-empty string or Path")

        if limit is not None and (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit <= 0
        ):
            raise ValueError("limit must be a positive integer or None")

        export_path = Path(path)
        export_path.parent.mkdir(parents=True, exist_ok=True)

        with self._lock:
            conn = self._ensure_conn()
            rows = self._fetch_event_rows(conn)

        if limit is not None:
            rows = rows[:limit]

        count = 0
        with export_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                event = self._row_to_event(row)
                handle.write(
                    json.dumps(event, ensure_ascii=False, sort_keys=True)
                    + "\n"
                )
                count += 1

        return count

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

    def __enter__(self) -> "SQLiteAuditLogger":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
