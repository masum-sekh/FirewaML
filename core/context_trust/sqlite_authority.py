from dataclasses import fields
from datetime import datetime, timedelta, timezone
from hmac import compare_digest
import hashlib
import hmac
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.context_trust.authority_manager import (
    AuthorizationAuthority,
    AuthorizationError,
    AuthorizationGrant,
)

MIN_SECRET_LENGTH = 32
MAX_GRANT_TTL_SECONDS = 3600
CLOCK_SKEW_SECONDS = 60
MAX_TRACKED_GRANTS = 10000


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SQLiteAuthorizationError(AuthorizationError):
    pass


class SQLiteAuthorizationAuthority(AuthorizationAuthority):
    """SQLite-backed persistent authorization authority.

    Issues, verifies, revokes, and tracks HMAC-SHA256 signed, time-bound
    authorization grants with persistent storage. Grants, revocations, and
    one-time-use (consumed) state survive process restarts. Implements the
    same verification semantics as ``AuthorizationAuthority``:

    - Grants are bound to ``content_id`` and ``requested_effect``.
    - Signatures are verified with constant-time comparison.
    - Expiry, issue-time, validity-window, and issuer checks are enforced.
    - Consumed grants cannot be reused (one-time use by default).
    - Revoked grants are permanently rejected.
    - Privileged execution is never enabled by a grant.

    Storage is bounded (MAX_TRACKED_GRANTS) with pruning of expired entries.
    """

    def __init__(
        self,
        path: str | Path,
        secret: str,
        issuer: str = "firewaml-authority",
        max_ttl_seconds: int = MAX_GRANT_TTL_SECONDS,
        timeout_seconds: float = 30.0,
    ):
        if not isinstance(path, (str, Path)) or not str(path).strip():
            raise AuthorizationError("path must be a non-empty string or Path")

        # Parent constructor validates secret, issuer, and max_ttl_seconds.
        super().__init__(secret, issuer, max_ttl_seconds)

        self._path = Path(path)
        self._timeout = float(timeout_seconds)
        self._conn: sqlite3.Connection | None = None
        self._initialize()

    @property
    def path(self) -> Path:
        return self._path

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
                CREATE TABLE IF NOT EXISTS authorization_grants (
                    grant_id TEXT PRIMARY KEY,
                    content_id TEXT NOT NULL,
                    requested_effect TEXT NOT NULL,
                    issued_by TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT
                );
                CREATE TABLE IF NOT EXISTS authorization_consumed (
                    grant_id TEXT PRIMARY KEY,
                    consumed_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_auth_grants_expires
                    ON authorization_grants(expires_at);
                CREATE INDEX IF NOT EXISTS idx_auth_grants_revoked
                    ON authorization_grants(revoked);
                CREATE INDEX IF NOT EXISTS idx_auth_consumed_expires
                    ON authorization_consumed(expires_at);
                INSERT OR IGNORE INTO schema_version (version) VALUES (1);
                """
            )
            self._prune(_utc_now())
        except Exception:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None
            raise

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise SQLiteAuthorizationError(
                "authorization database is unavailable"
            )
        return self._conn

    def issue_grant(
        self,
        content_id: str,
        requested_effect: str,
        ttl_seconds: int = 60,
    ) -> AuthorizationGrant:
        # Validation is inherited from AuthorizationAuthority.
        grant = super().issue_grant(
            content_id=content_id,
            requested_effect=requested_effect,
            ttl_seconds=ttl_seconds,
        )

        with self._lock:
            conn = self._ensure_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO authorization_grants (
                        grant_id, content_id, requested_effect, issued_by,
                        issued_at, expires_at, signature, revoked, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL)
                    """,
                    (
                        grant.grant_id,
                        grant.content_id,
                        grant.requested_effect,
                        grant.issued_by,
                        grant.issued_at,
                        grant.expires_at,
                        grant.signature,
                    ),
                )
            except sqlite3.Error:
                self._prune(_utc_now())
                try:
                    conn.execute(
                        """
                        INSERT INTO authorization_grants (
                            grant_id, content_id, requested_effect, issued_by,
                            issued_at, expires_at, signature, revoked, revoked_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL)
                        """,
                        (
                            grant.grant_id,
                            grant.content_id,
                            grant.requested_effect,
                            grant.issued_by,
                            grant.issued_at,
                            grant.expires_at,
                            grant.signature,
                        ),
                    )
                except sqlite3.Error as error:
                    raise SQLiteAuthorizationError(
                        f"failed to persist grant: {error}"
                    ) from error

        return grant

    def verify_grant(
        self,
        grant: Any,
        content_id: str,
        requested_effect: str,
        now: datetime | None = None,
        *,
        consume: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(grant, AuthorizationGrant):
            return {
                "valid": False,
                "reason": "Missing or invalid authorization grant",
            }

        if not isinstance(content_id, str) or not isinstance(
            requested_effect, str
        ):
            return {
                "valid": False,
                "reason": "Invalid authorization binding",
            }

        if not isinstance(consume, bool):
            raise TypeError("consume must be a boolean")

        requested_effect = requested_effect.strip().lower()

        if grant.issued_by != self._issuer:
            return {
                "valid": False,
                "reason": "Authorization issuer mismatch",
            }

        expected_signature = self._sign(
            self._payload(
                grant_id=grant.grant_id,
                content_id=grant.content_id,
                requested_effect=grant.requested_effect,
                issued_by=grant.issued_by,
                issued_at=grant.issued_at,
                expires_at=grant.expires_at,
            )
        )

        if not isinstance(grant.signature, str) or not compare_digest(
            grant.signature,
            expected_signature,
        ):
            return {
                "valid": False,
                "reason": "Authorization signature mismatch",
            }

        if not isinstance(grant.grant_id, str) or not grant.grant_id:
            return {
                "valid": False,
                "reason": "Invalid authorization grant id",
            }

        try:
            expires_at = datetime.fromisoformat(grant.expires_at)
        except (TypeError, ValueError):
            return {
                "valid": False,
                "reason": "Invalid authorization expiry",
            }

        if expires_at.tzinfo is None:
            return {
                "valid": False,
                "reason": "Authorization expiry must be timezone-aware",
            }

        try:
            issued_at = datetime.fromisoformat(grant.issued_at)
        except (TypeError, ValueError):
            return {
                "valid": False,
                "reason": "Invalid authorization issue time",
            }

        if issued_at.tzinfo is None:
            return {
                "valid": False,
                "reason": "Authorization issue time must be timezone-aware",
            }

        if expires_at <= issued_at:
            return {
                "valid": False,
                "reason": "Invalid authorization validity window",
            }

        if (expires_at - issued_at).total_seconds() > (
            self._max_ttl_seconds + 1
        ):
            return {
                "valid": False,
                "reason": "Authorization validity window exceeds maximum",
            }

        current_time = now if now is not None else _utc_now()

        if not isinstance(current_time, datetime) or current_time.tzinfo is None:
            raise ValueError("now must be a timezone-aware datetime")

        with self._lock:
            conn = self._ensure_conn()

            revoked = conn.execute(
                "SELECT revoked FROM authorization_grants WHERE grant_id = ?",
                (grant.grant_id,),
            ).fetchone()
            if revoked is not None and revoked[0] == 1:
                return {
                    "valid": False,
                    "reason": "Authorization grant revoked",
                }

            if current_time >= expires_at:
                return {
                    "valid": False,
                    "reason": "Authorization grant expired",
                }

            if current_time < issued_at - timedelta(
                seconds=CLOCK_SKEW_SECONDS
            ):
                return {
                    "valid": False,
                    "reason": "Authorization grant issued in the future",
                }

            if grant.content_id != content_id:
                return {
                    "valid": False,
                    "reason": "Authorization content mismatch",
                }

            if grant.requested_effect != requested_effect:
                return {
                    "valid": False,
                    "reason": "Authorization effect mismatch",
                }

            if consume:
                self._prune(current_time)
                already_consumed = conn.execute(
                    "SELECT 1 FROM authorization_consumed WHERE grant_id = ?",
                    (grant.grant_id,),
                ).fetchone()
                if already_consumed is not None:
                    return {
                        "valid": False,
                        "reason": "Authorization grant already used",
                    }

                consumed_count = conn.execute(
                    "SELECT COUNT(*) AS c FROM authorization_consumed"
                ).fetchone()[0]
                if consumed_count >= MAX_TRACKED_GRANTS:
                    return {
                        "valid": False,
                        "reason": "Authorization replay cache full",
                    }

                try:
                    conn.execute(
                        """
                        INSERT INTO authorization_consumed (
                            grant_id, consumed_at, expires_at
                        ) VALUES (?, ?, ?)
                        """,
                        (
                            grant.grant_id,
                            current_time.isoformat(),
                            expires_at.isoformat(),
                        ),
                    )
                except sqlite3.Error as error:
                    raise SQLiteAuthorizationError(
                        f"failed to record grant consumption: {error}"
                    ) from error

        return {
            "valid": True,
            "reason": "Authorization grant verified",
            "grant_id": grant.grant_id,
        }

    def _prune(self, now: datetime) -> None:
        conn = self._ensure_conn()

        conn.execute(
            "DELETE FROM authorization_consumed WHERE expires_at <= ?",
            (now.isoformat(),),
        )

        revoked_count = conn.execute(
            "SELECT COUNT(*) AS c FROM authorization_grants WHERE revoked = 1"
        ).fetchone()[0]
        if revoked_count > MAX_TRACKED_GRANTS:
            excess = revoked_count - MAX_TRACKED_GRANTS
            rows = conn.execute(
                """
                SELECT grant_id FROM authorization_grants
                WHERE revoked = 1
                ORDER BY revoked_at ASC
                LIMIT ?
                """,
                (excess,),
            ).fetchall()
            for (grant_id,) in rows:
                conn.execute(
                    "DELETE FROM authorization_grants WHERE grant_id = ?",
                    (grant_id,),
                )

    def revoke_grant(
        self,
        grant_or_id: AuthorizationGrant | str,
    ) -> None:
        if isinstance(grant_or_id, AuthorizationGrant):
            grant_id = grant_or_id.grant_id
        elif isinstance(grant_or_id, str):
            grant_id = grant_or_id
        else:
            raise TypeError(
                "grant_or_id must be an AuthorizationGrant or grant_id string"
            )

        if not grant_id:
            raise ValueError("grant_id must be a non-empty string")

        with self._lock:
            conn = self._ensure_conn()
            conn.execute(
                """
                UPDATE authorization_grants
                SET revoked = 1, revoked_at = ?
                WHERE grant_id = ?
                """,
                (_utc_now().isoformat(), grant_id),
            )
            self._prune(_utc_now())

    def is_revoked(self, grant_id: str) -> bool:
        if not isinstance(grant_id, str) or not grant_id:
            raise ValueError("grant_id must be a non-empty string")

        with self._lock:
            conn = self._ensure_conn()
            row = conn.execute(
                "SELECT revoked FROM authorization_grants WHERE grant_id = ?",
                (grant_id,),
            ).fetchone()
            return row is not None and row[0] == 1

    def consumed_count(self) -> int:
        with self._lock:
            conn = self._ensure_conn()
            self._prune(_utc_now())
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM authorization_consumed"
            ).fetchone()
            return row[0]

    def revoked_count(self) -> int:
        with self._lock:
            conn = self._ensure_conn()
            self._prune(_utc_now())
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM authorization_grants WHERE revoked = 1"
            ).fetchone()
            return row[0]

    def grant_count(self) -> int:
        with self._lock:
            conn = self._ensure_conn()
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM authorization_grants"
            ).fetchone()
            return row[0]

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

    def __enter__(self) -> "SQLiteAuthorizationAuthority":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
