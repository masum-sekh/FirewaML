"""Synchronous client for a local FirewaML gateway."""

import time
from typing import Any

import httpx

from firewaml.config import FirewaMLConfig
from firewaml.exceptions import (
    FirewaMLAuthenticationError,
    FirewaMLConnectionError,
    FirewaMLRateLimitError,
    FirewaMLResponseError,
    FirewaMLTimeoutError,
    FirewaMLValidationError,
)
from firewaml.models import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse,
    InspectRequest,
    InspectResponse,
    PolicyRequest,
    PolicyResponse,
)


RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class FirewaMLClient:
    """Client for the local FirewaML gateway.

    The client never executes tools or privileged operations. It only sends
    requests for inspection and policy evaluation.
    """

    def __init__(
        self,
        config: FirewaMLConfig | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ):
        self._config = config or FirewaMLConfig()
        self._transport = transport
        self._client: httpx.Client | None = None

    @property
    def config(self) -> FirewaMLConfig:
        return self._config

    def _get_client(self) -> httpx.Client:
        if self._client is None:
            kwargs: dict[str, Any] = {
                "base_url": self._config.base_url.rstrip("/"),
                "timeout": self._config.timeout_seconds,
                "verify": self._config.verify_ssl,
                "headers": self._config.headers(),
            }
            if self._transport is not None:
                kwargs["transport"] = self._transport
            self._client = httpx.Client(**kwargs)
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> "FirewaMLClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _parse_error(self, response: httpx.Response) -> str:
        try:
            body = response.json()
        except Exception:
            return f"Gateway returned HTTP {response.status_code}"

        detail = body.get("detail") if isinstance(body, dict) else None
        if isinstance(detail, str):
            return detail
        return f"Gateway returned HTTP {response.status_code}"

    def _handle_response(self, response: httpx.Response) -> dict[str, Any]:
        if response.status_code in (401, 403):
            raise FirewaMLAuthenticationError(
                self._parse_error(response),
                status_code=response.status_code,
            )

        if response.status_code == 422:
            raise FirewaMLValidationError(
                self._parse_error(response),
                status_code=response.status_code,
            )

        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            try:
                parsed_retry = float(retry_after)
            except (TypeError, ValueError):
                parsed_retry = None
            raise FirewaMLRateLimitError(
                self._parse_error(response),
                retry_after=parsed_retry,
            )

        if response.status_code >= 400:
            raise FirewaMLResponseError(
                self._parse_error(response),
                status_code=response.status_code,
            )

        try:
            body = response.json()
        except Exception as error:
            raise FirewaMLResponseError(
                "Gateway returned invalid JSON",
                status_code=response.status_code,
            ) from error

        if not isinstance(body, dict):
            raise FirewaMLResponseError(
                "Gateway returned a non-object response",
                status_code=response.status_code,
            )

        return body

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        client = self._get_client()
        attempts = self._config.max_retries + 1
        last_error: Exception | None = None

        for attempt in range(attempts):
            try:
                response = client.request(
                    method,
                    path,
                    json=json_payload,
                    params=params,
                )
            except httpx.TimeoutException as error:
                last_error = FirewaMLTimeoutError(
                    "Request to FirewaML gateway timed out"
                )
                if attempt + 1 >= attempts:
                    raise last_error from error
            except httpx.HTTPError as error:
                last_error = FirewaMLConnectionError(
                    "Unable to reach the FirewaML gateway"
                )
                if attempt + 1 >= attempts:
                    raise last_error from error
            else:
                if (
                    response.status_code in RETRYABLE_STATUS_CODES
                    and attempt + 1 < attempts
                    and response.status_code != 429
                ):
                    time.sleep(
                        self._config.backoff_seconds * (2 ** attempt)
                    )
                    continue
                if response.status_code == 429 and attempt + 1 < attempts:
                    retry_after = response.headers.get("Retry-After")
                    try:
                        delay = float(retry_after)
                    except (TypeError, ValueError):
                        delay = self._config.backoff_seconds * (2 ** attempt)
                    time.sleep(max(0.0, min(delay, 5.0)))
                    continue
                return self._handle_response(response)

            if attempt + 1 < attempts:
                time.sleep(self._config.backoff_seconds * (2 ** attempt))

        if last_error is not None:
            raise last_error
        raise FirewaMLConnectionError("Request failed")

    def health(self) -> HealthResponse:
        data = self._request("GET", "/health")
        return HealthResponse.model_validate(data)

    def analyze(
        self,
        request: AnalyzeRequest | dict[str, Any],
    ) -> AnalyzeResponse:
        if isinstance(request, dict):
            request = AnalyzeRequest.model_validate(request)
        if not isinstance(request, AnalyzeRequest):
            raise TypeError("request must be AnalyzeRequest or dict")

        data = self._request(
            "POST",
            "/v1/analyze",
            json_payload=request.model_dump(mode="json"),
        )
        return AnalyzeResponse.model_validate(data)

    def inspect(
        self,
        request: InspectRequest | dict[str, Any],
    ) -> InspectResponse:
        if isinstance(request, dict):
            request = InspectRequest.model_validate(request)
        if not isinstance(request, InspectRequest):
            raise TypeError("request must be InspectRequest or dict")

        data = self._request(
            "POST",
            "/v1/inspect",
            json_payload=request.model_dump(mode="json"),
        )
        return InspectResponse.model_validate(data)

    def evaluate_policy(
        self,
        request: PolicyRequest | dict[str, Any],
    ) -> PolicyResponse:
        if isinstance(request, dict):
            request = PolicyRequest.model_validate(request)
        if not isinstance(request, PolicyRequest):
            raise TypeError("request must be PolicyRequest or dict")

        data = self._request(
            "POST",
            "/v1/policy",
            json_payload=request.model_dump(mode="json"),
        )
        return PolicyResponse.model_validate(data)

    def metrics(self) -> dict[str, Any]:
        return self._request("GET", "/v1/metrics")

    def audit_events(
        self,
        *,
        limit: int = 50,
        event_type: str | None = None,
        decision: str | None = None,
        category: str | None = None,
        request_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        optional = {
            "event_type": event_type,
            "decision": decision,
            "category": category,
            "request_id": request_id,
            "since": since,
            "until": until,
        }
        for name, value in optional.items():
            if value is not None:
                params[name] = value
        return self._request(
            "GET",
            "/v1/audit/events",
            params=params,
        )
