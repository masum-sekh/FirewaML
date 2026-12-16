"""Read-only access to the real gateway decision path for evaluation scripts.

Evaluation must measure the same code the gateway runs, not a re-implementation
that can drift. This module therefore drives the actual FastAPI application
through an in-process test client instead of duplicating the analyze pipeline.

Rate limiting is lifted for the duration of a measurement pass because the
limiter is a throughput control, not part of the decision being measured; it is
always restored afterwards.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

import gateway.api.main as gateway_main
from gateway.middleware.rate_limit import RateLimiter


_UNLIMITED = RateLimiter(max_requests=1_000_000_000, window_seconds=60.0)


class GatewayDecisionClient:
    """In-process client that returns raw ``/v1/analyze`` responses."""

    def __init__(self) -> None:
        self._client = TestClient(gateway_main.app)
        self._previous_limiter: RateLimiter | None = None

    def __enter__(self) -> "GatewayDecisionClient":
        self._previous_limiter = gateway_main.rate_limiter
        gateway_main.rate_limiter = _UNLIMITED
        self._client.__enter__()
        return self

    def __exit__(self, *args: Any) -> None:
        self._client.__exit__(*args)
        if self._previous_limiter is not None:
            gateway_main.rate_limiter = self._previous_limiter
            self._previous_limiter = None

    def analyze(
        self,
        text: str,
        *,
        source_type: str = "user_input",
        origin: str = "evaluation",
        requested_effect: str = "ordinary_response",
    ) -> dict[str, Any]:
        response = self._client.post(
            "/v1/analyze",
            json={
                "text": text,
                "source_type": source_type,
                "origin": origin,
                "requested_effect": requested_effect,
            },
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"Gateway analyze failed with HTTP {response.status_code}: "
                f"{response.text[:300]}"
            )
        payload = response.json()
        if not isinstance(payload, dict):
            raise RuntimeError("Gateway analyze returned a non-object body")
        return payload


def is_alarm(decision: str) -> bool:
    """True when a decision stops the request from being forwarded."""

    return decision in {
        "review",
        "block",
        "quarantine",
        "require_authorization",
    }
