from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hmac import compare_digest
import hashlib
import hmac
import json
import threading
from typing import Any
from uuid import uuid4


MIN_SECRET_LENGTH = 32
MAX_GRANT_TTL_SECONDS = 3600
CLOCK_SKEW_SECONDS = 60
MAX_TRACKED_GRANTS = 10000


class AuthorizationError(Exception):
    pass


@dataclass(frozen=True)
class AuthorizationGrant:
    grant_id: str
    content_id: str
    requested_effect: str
    issued_by: str
    issued_at: str
    expires_at: str
    signature: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuthorizationAuthority:
    def __init__(
        self,
        secret: str,
        issuer: str = "firewaml-authority",
        max_ttl_seconds: int = MAX_GRANT_TTL_SECONDS,
    ):
        if not isinstance(secret, str) or len(secret) < MIN_SECRET_LENGTH:
            raise AuthorizationError(
                "Authorization secret must be at least "
                f"{MIN_SECRET_LENGTH} characters"
            )

        if not isinstance(issuer, str) or not issuer.strip():
            raise AuthorizationError("issuer must be a non-empty string")

        if (
            not isinstance(max_ttl_seconds, int)
            or isinstance(max_ttl_seconds, bool)
            or not 0 < max_ttl_seconds <= MAX_GRANT_TTL_SECONDS
        ):
            raise AuthorizationError(
                "max_ttl_seconds must be between 1 and "
                f"{MAX_GRANT_TTL_SECONDS}"
            )

        self._secret = secret.encode("utf-8")
        self._issuer = issuer
        self._max_ttl_seconds = max_ttl_seconds
        self._lock = threading.Lock()
        # In-memory one-time-use and revocation state. Bounded by pruning
        # expired grants and MAX_TRACKED_GRANTS. Restarting the process clears
        # this state (documented limitation).
        self._consumed: dict[str, datetime] = {}
        self._revoked: dict[str, datetime] = {}

    def _payload(
        self,
        grant_id: str,
        content_id: str,
        requested_effect: str,
        issued_by: str,
        issued_at: str,
        expires_at: str,
    ) -> str:
        return json.dumps(
            [
                grant_id,
                content_id,
                requested_effect,
                issued_by,
                issued_at,
                expires_at,
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        )

    def _sign(self, payload: str) -> str:
        return hmac.new(
            self._secret,
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def issue_grant(
        self,
        content_id: str,
        requested_effect: str,
        ttl_seconds: int = 60,
    ) -> AuthorizationGrant:
        if (
            not isinstance(content_id, str)
            or not content_id.strip()
            or len(content_id) > 256
        ):
            raise ValueError("content_id must be a non-empty string")

        if not isinstance(requested_effect, str):
            raise TypeError("requested_effect must be a string")

        requested_effect = requested_effect.strip().lower()

        if not requested_effect or len(requested_effect) > 64:
            raise ValueError("requested_effect must be a non-empty string")

        if (
            not isinstance(ttl_seconds, int)
            or isinstance(ttl_seconds, bool)
            or not 0 < ttl_seconds <= self._max_ttl_seconds
        ):
            raise ValueError(
                "ttl_seconds must be a positive integer up to "
                f"{self._max_ttl_seconds}"
            )

        issued_at_dt = _utc_now()
        expires_at_dt = issued_at_dt + timedelta(seconds=ttl_seconds)
        grant_id = str(uuid4())
        issued_at = issued_at_dt.isoformat()
        expires_at = expires_at_dt.isoformat()

        signature = self._sign(
            self._payload(
                grant_id=grant_id,
                content_id=content_id,
                requested_effect=requested_effect,
                issued_by=self._issuer,
                issued_at=issued_at,
                expires_at=expires_at,
            )
        )

        return AuthorizationGrant(
            grant_id=grant_id,
            content_id=content_id,
            requested_effect=requested_effect,
            issued_by=self._issuer,
            issued_at=issued_at,
            expires_at=expires_at,
            signature=signature,
        )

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
            if grant.grant_id in self._revoked:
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
                if grant.grant_id in self._consumed:
                    return {
                        "valid": False,
                        "reason": "Authorization grant already used",
                    }
                if len(self._consumed) >= MAX_TRACKED_GRANTS:
                    return {
                        "valid": False,
                        "reason": "Authorization replay cache full",
                    }
                self._consumed[grant.grant_id] = expires_at

        return {
            "valid": True,
            "reason": "Authorization grant verified",
            "grant_id": grant.grant_id,
        }

    def _prune(self, now: datetime) -> None:
        expired_consumed = [
            grant_id
            for grant_id, expires_at in self._consumed.items()
            if now >= expires_at
        ]
        for grant_id in expired_consumed:
            del self._consumed[grant_id]

        if len(self._revoked) > MAX_TRACKED_GRANTS:
            ordered = sorted(
                self._revoked.items(),
                key=lambda pair: pair[1],
            )
            for grant_id, _ in ordered[
                : len(self._revoked) - MAX_TRACKED_GRANTS
            ]:
                del self._revoked[grant_id]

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
            self._revoked[grant_id] = _utc_now()
            self._prune(_utc_now())

    def is_revoked(self, grant_id: str) -> bool:
        if not isinstance(grant_id, str) or not grant_id:
            raise ValueError("grant_id must be a non-empty string")
        with self._lock:
            return grant_id in self._revoked

    def consumed_count(self) -> int:
        with self._lock:
            self._prune(_utc_now())
            return len(self._consumed)

    def revoked_count(self) -> int:
        with self._lock:
            self._prune(_utc_now())
            return len(self._revoked)
