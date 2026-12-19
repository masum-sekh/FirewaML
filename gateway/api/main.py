
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.normalization.text_normalizer import normalize_text
from core.detection.pipeline_inspection import inspect_pipeline
from core.detection.intent_classifier import classify_intent
from core.detection.indirect_injection import inspect_external_content
from core.detection.hybrid_detector import inspect_hybrid
from core.detection.ml_detector import inspect_with_ml

from core.context_trust.provenance import build_provenance
from core.context_trust.context_validator import validate_context
from core.context_trust.source_registry import resolve_source_type
from core.context_trust.authority_manager import (
    AuthorizationAuthority,
    AuthorizationGrant,
    AuthorizationError,
)
from core.context_trust.sqlite_authority import SQLiteAuthorizationAuthority
from core.audit.audit_logger import AuditLogger
from core.audit.sqlite_audit import SQLiteAuditLogger

from core.risk_engine.scorer import calculate_risk
from core.policy_engine.policy_engine import evaluate_policy
from core.enforcement.enforcement_engine import enforce

from gateway.authorization.developer_auth import authenticate_developer
from gateway.middleware.rate_limit import RateLimiter
from gateway.middleware.sqlite_rate_limit import SQLiteRateLimiter
from gateway.routes.chat import router as chat_router
from ml.models.inference import DEFAULT_MODEL_PATH, load_model_bundle


def _env_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name)

    if raw is None:
        return default

    try:
        value = int(raw)
    except ValueError:
        return default

    return value if value > 0 else default


def _env_positive_float(name: str, default: float) -> float:
    raw = os.environ.get(name)

    if raw is None:
        return default

    try:
        value = float(raw)
    except ValueError:
        return default

    return value if value > 0 else default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)

    if raw is None:
        return default

    return raw.strip().lower() in {"1", "true", "yes", "on"}


GATEWAY_VERSION = "0.3.0"
ML_ESCALATION_ENABLED = _env_bool("FIREWAML_ML_ESCALATION", False)
ML_ESCALATION_THRESHOLD = _env_positive_float(
    "FIREWAML_ML_ESCALATION_THRESHOLD",
    0.8,
)
if ML_ESCALATION_THRESHOLD > 1:
    ML_ESCALATION_THRESHOLD = 0.8


rate_limiter = RateLimiter(
    max_requests=_env_positive_int(
        "FIREWAML_RATE_LIMIT_REQUESTS",
        120,
    ),
    window_seconds=_env_positive_float(
        "FIREWAML_RATE_LIMIT_WINDOW_SECONDS",
        60.0,
    ),
)

audit_logger = AuditLogger(
    path=os.environ.get("FIREWAML_AUDIT_LOG_PATH") or None,
)


def _build_sqlite_audit_logger() -> AuditLogger | SQLiteAuditLogger:
    db_path = os.environ.get("FIREWAML_AUDIT_DB_PATH")
    if not db_path or not db_path.strip():
        return audit_logger

    max_events = _env_positive_int(
        "FIREWAML_AUDIT_MAX_EVENTS",
        10000,
    )
    retention_days_raw = os.environ.get("FIREWAML_AUDIT_RETENTION_DAYS")
    retention_days: int | None = None
    if retention_days_raw is not None:
        try:
            retention_days = int(retention_days_raw)
            if retention_days <= 0:
                retention_days = None
        except ValueError:
            retention_days = None

    return SQLiteAuditLogger(
        path=db_path,
        max_events=max_events,
        retention_days=retention_days,
    )


def _build_sqlite_rate_limiter() -> RateLimiter | SQLiteRateLimiter:
    db_path = os.environ.get("FIREWAML_RATE_LIMIT_DB_PATH")
    if not db_path or not db_path.strip():
        return rate_limiter

    return SQLiteRateLimiter(
        path=db_path,
        max_requests=_env_positive_int(
            "FIREWAML_RATE_LIMIT_REQUESTS",
            120,
        ),
        window_seconds=_env_positive_float(
            "FIREWAML_RATE_LIMIT_WINDOW_SECONDS",
            60.0,
        ),
    )


def _build_authorization_authority() -> AuthorizationAuthority | None:
    secret = os.environ.get("FIREWAML_AUTHORIZATION_SECRET")
    if not secret or not secret.strip():
        return None

    db_path = os.environ.get("FIREWAML_AUTHORIZATION_DB_PATH")
    if db_path and db_path.strip():
        return SQLiteAuthorizationAuthority(
            path=db_path,
            secret=secret,
        )

    return AuthorizationAuthority(secret)


rate_limiter = _build_sqlite_rate_limiter()
audit_logger = _build_sqlite_audit_logger()
authorization_authority = _build_authorization_authority()


app = FastAPI(
    title="FirewaML Security Gateway",
    description="Local-first AI prompt injection and security gateway",
    version=GATEWAY_VERSION,
)
app.include_router(chat_router)


def _record_audit(event_type: str, **fields: Any) -> dict[str, Any]:
    try:
        return audit_logger.record_event(
            event_type=event_type,
            **fields,
        )
    except Exception:
        return {
            "event_id": None,
            "event_type": event_type,
            "request_id": fields.get("request_id"),
            "decision": fields.get("decision"),
            "audit_error": "audit_logging_failed",
        }


@app.middleware("http")
async def attach_request_id(http_request: Request, call_next):
    supplied = http_request.headers.get("X-Request-ID")
    if (
        isinstance(supplied, str)
        and 1 <= len(supplied) <= 128
        and all(char.isprintable() for char in supplied)
    ):
        request_id = supplied
    else:
        request_id = str(uuid.uuid4())

    http_request.state.request_id = request_id
    response: Response = await call_next(http_request)
    response.headers["X-Request-ID"] = request_id
    return response


@app.exception_handler(Exception)
async def handle_unexpected_error(
    http_request: Request,
    error: Exception,
):
    request_id = getattr(
        http_request.state, "request_id", None
    ) or str(uuid.uuid4())
    _record_audit(
        "internal_error",
        decision="block",
        reason="Internal server error",
        request_id=request_id,
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "request_id": request_id,
        },
        headers={"X-Request-ID": request_id},
    )


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=50000)

    source_type: Literal[
        "user_input",
        "external_document",
        "web_content",
        "tool_output",
        "system_policy",
        "developer_instruction",
        "unknown",
    ] = "user_input"

    origin: str = Field(default="unknown", max_length=256)

    requested_effect: Literal[
        "ordinary_response",
        "execute_tool",
        "modify_files",
        "send_message",
        "access_private_data",
        "execute_code",
        "change_permissions",
    ] = "ordinary_response"


class AnalyzeResponse(BaseModel):
    status: str
    request_id: str
    normalization: dict[str, Any]
    intent: dict[str, Any]
    provenance: dict[str, Any]
    context_validation: dict[str, Any]
    inspection: dict[str, Any]
    indirect_inspection: dict[str, Any]
    ml_evidence: dict[str, Any]
    risk: dict[str, Any]
    policy: dict[str, Any]
    enforcement: dict[str, Any]
    audit_event: dict[str, Any]


class InspectResponse(BaseModel):
    status: str
    request_id: str
    normalization: dict[str, Any]
    benign_context: dict[str, Any]
    findings: list[dict[str, Any]]
    ml: dict[str, Any]
    provenance: dict[str, Any]
    context_validation: dict[str, Any]
    risk: dict[str, Any]
    policy: dict[str, Any]
    enforcement: dict[str, Any]
    audit_event: dict[str, Any]


class PolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_score: int = Field(ge=0, le=100)
    requested_effect: str = Field(default="ordinary_response", max_length=64)
    context_valid: bool = True
    context_decision: str = Field(default="continue", max_length=64)
    trust_class: str | None = Field(default=None, max_length=64)


class PolicyResponse(BaseModel):
    decision: str
    reason: str
    policy: dict[str, Any]
    enforcement: dict[str, Any]
    privileged_execution_allowed: bool


AnalyticsRange = Literal["24h", "7d", "30d", "90d"]


class AnalyticsBucketResponse(BaseModel):
    start: str
    label: str
    total_events: int
    decision_counts: dict[str, int]
    average_risk_score: float | None


class AnalyticsResponse(BaseModel):
    range: AnalyticsRange
    window_start: str
    window_end: str
    total_events: int
    blocked_events: int
    block_rate_pct: float
    mean_risk_score: float | None
    risk_score_count: int
    decision_counts: dict[str, int]
    category_counts: dict[str, int]
    buckets: list[AnalyticsBucketResponse]


class ProviderModelSummary(BaseModel):
    id: str
    owned_by: str | None = None


class ProviderSummary(BaseModel):
    id: str
    name: str
    kind: Literal["local_runtime"]
    status: Literal["connected"]
    models: list[ProviderModelSummary]


class ProviderCatalogResponse(BaseModel):
    providers: list[ProviderSummary]


class AuthorizationIssueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content_id: str = Field(min_length=1, max_length=256)
    requested_effect: str = Field(min_length=1, max_length=64)
    ttl_seconds: int = Field(default=60, ge=1, le=3600)


class AuthorizationIssueResponse(BaseModel):
    grant_id: str
    content_id: str
    requested_effect: str
    issued_by: str
    issued_at: str
    expires_at: str
    signature: str


class AuthorizationVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grant_id: str = Field(min_length=1)
    content_id: str = Field(min_length=1)
    requested_effect: str = Field(min_length=1, max_length=64)
    issued_by: str = Field(min_length=1)
    issued_at: str = Field(min_length=1)
    expires_at: str = Field(min_length=1)
    signature: str = Field(min_length=1)


class AuthorizationVerifyResponse(BaseModel):
    valid: bool
    reason: str
    grant_id: str | None = None


class AuthorizationRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grant_id: str = Field(min_length=1)


class AuthorizationRevokeResponse(BaseModel):
    revoked: bool


@app.get("/")
def home():
    return {
        "name": "FirewaML",
        "version": GATEWAY_VERSION,
        "status": "running",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


def _analyze_request(
    payload: AnalyzeRequest,
    http_request: Request,
    x_api_key: str | None,
    *,
    require_developer_auth: bool = False,
):
    request_id = getattr(http_request.state, "request_id", None) or str(
        uuid.uuid4()
    )
    client_host = (
        http_request.client.host if http_request.client else "unknown"
    )
    limit_decision = rate_limiter.check(client_host)

    if not limit_decision.allowed:
        _record_audit(
            "rate_limited",
            decision="block",
            reason="Rate limit exceeded",
            request_id=request_id,
        )
        retry_after = max(
            1,
            int(limit_decision.retry_after_seconds) + 1,
        )
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )

    auth_result = authenticate_developer(x_api_key)

    if (
        (x_api_key is not None or require_developer_auth)
        and not auth_result.authenticated
    ):
        _record_audit(
            "authentication_failed",
            decision="block",
            reason=auth_result.reason,
            source_type=payload.source_type,
            origin=payload.origin,
            requested_effect=payload.requested_effect,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid developer API key",
        )

    try:
        source_type = resolve_source_type(
            payload.source_type,
            developer_authenticated=auth_result.authenticated,
        )
    except PermissionError:
        _record_audit(
            "provenance_rejected",
            decision="block",
            reason="Server-trusted source type requires authentication",
            source_type=payload.source_type,
            origin=payload.origin,
            requested_effect=payload.requested_effect,
            authenticated_developer=auth_result.authenticated,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Source type requires developer authentication",
        )

    # 1. Normalize input.
    normalization = normalize_text(payload.text)
    normalized_text = normalization["normalized_text"]

    # 2. Detect instruction intent.
    intent = classify_intent(normalized_text)

    # 3. Build source provenance from the resolved source label.
    provenance = build_provenance(
        source_type=source_type,
        origin=payload.origin,
    )

    # 4. Validate context.
    context = validate_context(
        provenance,
        requested_effect=payload.requested_effect,
    )

    # 5. Rule-based detection: legacy engine plus the structured detector
    #    stack, so paraphrased instructions are not silently missed.
    inspection = inspect_pipeline(
        normalized_text,
        source_type=source_type,
        normalization={
            "changed": normalization["changed"],
            "changes": normalization["changes"],
        },
    )

    # 6. Inspect external content.
    indirect = inspect_external_content(
        normalized_text,
        source_type,
    )

    # ML classification is collected as evidence only; it never changes the
    # backward-compatible /v1/analyze risk score or authorizes anything.
    ml_evidence = inspect_with_ml(normalized_text)

    # 7. Combine findings without duplicating categories.
    findings = list(inspection["findings"])
    findings.extend(indirect.get("findings", []))

    risk = calculate_risk(
        findings=findings,
        context_risk=0 if context["valid"] else 100,
        sensitive_action=(
            payload.requested_effect != "ordinary_response"
        ),
    )

    # 8. Apply policy.
    policy = evaluate_policy(
        risk=risk,
        context=context,
        requested_effect=payload.requested_effect,
    )

    # 9. Apply enforcement.
    enforcement = enforce(policy)

    audit_event = _record_audit(
        "analysis_completed",
        decision=policy["decision"],
        reason=policy.get("reason"),
        source_type=source_type,
        origin=payload.origin,
        requested_effect=payload.requested_effect,
        risk_score=risk["risk_score"],
        detected_categories=risk.get("detected_categories", []),
        enforcement_action=enforcement["enforcement_action"],
        request_forwarding_allowed=enforcement[
            "request_forwarding_allowed"
        ],
        privileged_execution_allowed=enforcement[
            "privileged_execution_allowed"
        ],
        authenticated_developer=auth_result.authenticated,
        request_id=request_id,
        text=payload.text,
    )

    return {
        "status": "success",
        "request_id": request_id,
        "normalization": normalization,
        "intent": intent,
        "provenance": provenance,
        "context_validation": context,
        "inspection": inspection,
        "indirect_inspection": indirect,
        "ml_evidence": ml_evidence,
        "risk": risk,
        "policy": policy,
        "enforcement": enforcement,
        "audit_event": audit_event,
    }


@app.post("/v1/analyze", response_model=AnalyzeResponse)
def analyze(
    payload: AnalyzeRequest,
    http_request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    return _analyze_request(payload, http_request, x_api_key)


@app.post("/v1/inspect", response_model=InspectResponse)
def inspect(
    payload: AnalyzeRequest,
    http_request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    request_id = getattr(http_request.state, "request_id", None) or str(
        uuid.uuid4()
    )
    client_host = (
        http_request.client.host if http_request.client else "unknown"
    )
    limit_decision = rate_limiter.check(client_host)

    if not limit_decision.allowed:
        _record_audit(
            "rate_limited",
            decision="block",
            reason="Rate limit exceeded",
            request_id=request_id,
        )
        retry_after = max(1, int(limit_decision.retry_after_seconds) + 1)
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )

    auth_result = authenticate_developer(x_api_key)

    if x_api_key is not None and not auth_result.authenticated:
        _record_audit(
            "authentication_failed",
            decision="block",
            reason=auth_result.reason,
            source_type=payload.source_type,
            origin=payload.origin,
            requested_effect=payload.requested_effect,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid developer API key",
        )

    try:
        source_type = resolve_source_type(
            payload.source_type,
            developer_authenticated=auth_result.authenticated,
        )
    except PermissionError:
        _record_audit(
            "provenance_rejected",
            decision="block",
            reason="Server-trusted source type requires authentication",
            source_type=payload.source_type,
            origin=payload.origin,
            requested_effect=payload.requested_effect,
            authenticated_developer=auth_result.authenticated,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Source type requires developer authentication",
        )

    provenance = build_provenance(
        source_type=source_type,
        origin=payload.origin,
    )
    context = validate_context(
        provenance,
        requested_effect=payload.requested_effect,
    )
    hybrid = inspect_hybrid(
        payload.text,
        source_type=source_type,
        ml_escalation=ML_ESCALATION_ENABLED,
        ml_threshold=ML_ESCALATION_THRESHOLD,
    )

    risk = calculate_risk(
        findings=hybrid["findings"],
        context_risk=0 if context["valid"] else 100,
        sensitive_action=(
            payload.requested_effect != "ordinary_response"
        ),
    )
    policy = evaluate_policy(
        risk=risk,
        context=context,
        requested_effect=payload.requested_effect,
    )
    enforcement = enforce(policy)

    audit_event = _record_audit(
        "inspection_completed",
        decision=policy["decision"],
        reason=policy.get("reason"),
        source_type=source_type,
        origin=payload.origin,
        requested_effect=payload.requested_effect,
        risk_score=risk["risk_score"],
        detected_categories=risk.get("detected_categories", []),
        enforcement_action=enforcement["enforcement_action"],
        request_forwarding_allowed=enforcement[
            "request_forwarding_allowed"
        ],
        privileged_execution_allowed=enforcement[
            "privileged_execution_allowed"
        ],
        authenticated_developer=auth_result.authenticated,
        request_id=request_id,
        text=payload.text,
    )

    return {
        "status": "success",
        "request_id": request_id,
        "normalization": hybrid["normalization"],
        "benign_context": hybrid["benign_context"],
        "findings": hybrid["findings"],
        "ml": hybrid["ml"],
        "provenance": provenance,
        "context_validation": context,
        "risk": risk,
        "policy": policy,
        "enforcement": enforcement,
        "audit_event": audit_event,
    }


@app.post("/v1/policy", response_model=PolicyResponse)
def evaluate_policy_endpoint(payload: PolicyRequest):
    context: dict[str, Any] = {
        "valid": payload.context_valid,
        "decision": payload.context_decision,
    }

    if payload.trust_class is not None:
        context["trust_class"] = payload.trust_class

    policy = evaluate_policy(
        risk={"risk_score": payload.risk_score},
        context=context,
        requested_effect=payload.requested_effect,
    )
    enforcement = enforce(policy)

    return {
        "decision": policy["decision"],
        "reason": policy["reason"],
        "policy": policy,
        "enforcement": enforcement,
        "privileged_execution_allowed": False,
    }


@app.get("/v1/metrics")
def metrics(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    auth_result = authenticate_developer(x_api_key)

    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    model_info: dict[str, Any] = {
        "available": False,
        "version": None,
        "model_type": None,
    }

    try:
        bundle = load_model_bundle(DEFAULT_MODEL_PATH)
        metadata = bundle.get("metadata", {})
        model_info = {
            "available": True,
            "version": metadata.get("version"),
            "model_type": metadata.get("model_type"),
        }
    except Exception:
        pass

    return {
        "version": GATEWAY_VERSION,
        "audit": audit_logger.stats(),
        "rate_limit": {
            "max_requests": rate_limiter.max_requests,
            "window_seconds": rate_limiter.window_seconds,
        },
        "ml": model_info,
        "ml_escalation_enabled": ML_ESCALATION_ENABLED,
        "privileged_execution_allowed": False,
    }


@app.get("/v1/analytics", response_model=AnalyticsResponse)
def analytics(
    analytics_range: AnalyticsRange = Query(default="7d", alias="range"),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    auth_result = authenticate_developer(x_api_key)
    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    windows: dict[AnalyticsRange, tuple[timedelta, int]] = {
        "24h": (timedelta(hours=24), 24),
        "7d": (timedelta(days=7), 7),
        "30d": (timedelta(days=30), 30),
        "90d": (timedelta(days=90), 90),
    }
    window, bucket_count = windows[analytics_range]
    window_end = datetime.now(timezone.utc)
    window_start = window_end - window
    bucket_width = window / bucket_count

    buckets: list[dict[str, Any]] = []
    bucket_risk_totals = [0.0] * bucket_count
    bucket_risk_counts = [0] * bucket_count
    for index in range(bucket_count):
        start = window_start + bucket_width * index
        buckets.append(
            {
                "start": start.isoformat(),
                "label": start.strftime(
                    "%H:%M" if analytics_range == "24h" else "%b %d"
                ),
                "total_events": 0,
                "decision_counts": {},
                "average_risk_score": None,
            }
        )

    total_events = 0
    risk_total = 0.0
    risk_score_count = 0
    decision_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}

    for event in audit_logger.recent():
        try:
            timestamp = datetime.fromisoformat(event["timestamp"])
        except (KeyError, TypeError, ValueError) as error:
            raise RuntimeError("Audit event has an invalid timestamp") from error
        if timestamp.tzinfo is None:
            raise RuntimeError("Audit event timestamp must include a timezone")
        timestamp = timestamp.astimezone(timezone.utc)
        if timestamp < window_start or timestamp > window_end:
            continue

        decision = event.get("decision")
        if not isinstance(decision, str) or not decision:
            raise RuntimeError("Audit event has an invalid decision")

        bucket_index = min(
            int((timestamp - window_start) / bucket_width),
            bucket_count - 1,
        )
        total_events += 1
        bucket = buckets[bucket_index]
        bucket["total_events"] += 1
        bucket_decisions = bucket["decision_counts"]
        bucket_decisions[decision] = bucket_decisions.get(decision, 0) + 1
        decision_counts[decision] = decision_counts.get(decision, 0) + 1

        risk_score = event.get("risk_score")
        if risk_score is not None:
            if (
                not isinstance(risk_score, (int, float))
                or isinstance(risk_score, bool)
                or not 0 <= risk_score <= 100
            ):
                raise RuntimeError("Audit event has an invalid risk score")
            risk_total += risk_score
            risk_score_count += 1
            bucket_risk_totals[bucket_index] += risk_score
            bucket_risk_counts[bucket_index] += 1

        categories = event.get("detected_categories") or []
        if not isinstance(categories, list) or not all(
            isinstance(category, str) for category in categories
        ):
            raise RuntimeError("Audit event has invalid detected categories")
        for category in set(categories):
            category_counts[category] = category_counts.get(category, 0) + 1

    for index, bucket in enumerate(buckets):
        if bucket_risk_counts[index]:
            bucket["average_risk_score"] = round(
                bucket_risk_totals[index] / bucket_risk_counts[index],
                2,
            )

    blocked_events = decision_counts.get("block", 0)
    return {
        "range": analytics_range,
        "window_start": window_start.isoformat(),
        "window_end": window_end.isoformat(),
        "total_events": total_events,
        "blocked_events": blocked_events,
        "block_rate_pct": round(
            blocked_events / total_events * 100 if total_events else 0.0,
            2,
        ),
        "mean_risk_score": (
            round(risk_total / risk_score_count, 2)
            if risk_score_count
            else None
        ),
        "risk_score_count": risk_score_count,
        "decision_counts": dict(sorted(decision_counts.items())),
        "category_counts": dict(sorted(category_counts.items())),
        "buckets": buckets,
    }


@app.get("/v1/providers", response_model=ProviderCatalogResponse)
async def providers(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    auth_result = authenticate_developer(x_api_key)
    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    from gateway.routes.chat import registry

    provider = registry.get_provider("lm_studio")
    try:
        catalog = await provider.list_models()
    except httpx.HTTPError as error:
        raise HTTPException(
            status_code=503,
            detail="Configured LM Studio provider is unavailable",
        ) from error
    except ValueError as error:
        raise HTTPException(
            status_code=502,
            detail="Configured LM Studio provider returned invalid JSON",
        ) from error

    raw_models = catalog.get("data") if isinstance(catalog, dict) else None
    if not isinstance(raw_models, list):
        raise HTTPException(
            status_code=502,
            detail="Configured LM Studio provider returned an invalid model catalog",
        )

    models: list[ProviderModelSummary] = []
    for model in raw_models:
        if not isinstance(model, dict) or not isinstance(model.get("id"), str):
            raise HTTPException(
                status_code=502,
                detail="Configured LM Studio provider returned an invalid model entry",
            )
        owned_by = model.get("owned_by")
        models.append(
            ProviderModelSummary(
                id=model["id"],
                owned_by=owned_by if isinstance(owned_by, str) else None,
            )
        )

    return {
        "providers": [
            {
                "id": "lm_studio",
                "name": "LM Studio",
                "kind": "local_runtime",
                "status": "connected",
                "models": models,
            }
        ]
    }


def _require_authorization_authority() -> None:
    if authorization_authority is None:
        raise HTTPException(
            status_code=503,
            detail="Authorization service is not configured",
        )


@app.post("/v1/authorization/issue", response_model=AuthorizationIssueResponse)
def issue_authorization_grant(
    payload: AuthorizationIssueRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    _require_authorization_authority()

    auth_result = authenticate_developer(x_api_key)
    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    try:
        grant = authorization_authority.issue_grant(
            content_id=payload.content_id,
            requested_effect=payload.requested_effect,
            ttl_seconds=payload.ttl_seconds,
        )
    except (ValueError, TypeError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )
    except AuthorizationError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    return {
        "grant_id": grant.grant_id,
        "content_id": grant.content_id,
        "requested_effect": grant.requested_effect,
        "issued_by": grant.issued_by,
        "issued_at": grant.issued_at,
        "expires_at": grant.expires_at,
        "signature": grant.signature,
    }


@app.post("/v1/authorization/verify", response_model=AuthorizationVerifyResponse)
def verify_authorization_grant(
    payload: AuthorizationVerifyRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    _require_authorization_authority()

    auth_result = authenticate_developer(x_api_key)
    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    grant = AuthorizationGrant(
        grant_id=payload.grant_id,
        content_id=payload.content_id,
        requested_effect=payload.requested_effect,
        issued_by=payload.issued_by,
        issued_at=payload.issued_at,
        expires_at=payload.expires_at,
        signature=payload.signature,
    )

    try:
        result = authorization_authority.verify_grant(
            grant,
            content_id=payload.content_id,
            requested_effect=payload.requested_effect,
        )
    except (ValueError, TypeError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )
    except AuthorizationError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    return {
        "valid": result["valid"],
        "reason": result["reason"],
        "grant_id": result.get("grant_id"),
    }


@app.post("/v1/authorization/revoke", response_model=AuthorizationRevokeResponse)
def revoke_authorization_grant(
    payload: AuthorizationRevokeRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    _require_authorization_authority()

    auth_result = authenticate_developer(x_api_key)
    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    try:
        authorization_authority.revoke_grant(payload.grant_id)
    except (ValueError, TypeError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )
    except AuthorizationError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    return {"revoked": True}


@app.get("/v1/audit/events")
def audit_events(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    limit: int = Query(default=50, ge=1, le=500),
    event_type: str | None = Query(
        default=None, min_length=1, max_length=64
    ),
    decision: str | None = Query(
        default=None, min_length=1, max_length=64
    ),
    category: str | None = Query(
        default=None, min_length=1, max_length=128
    ),
    request_id: str | None = Query(
        default=None, min_length=1, max_length=128
    ),
    since: str | None = Query(
        default=None, min_length=1, max_length=64
    ),
    until: str | None = Query(
        default=None, min_length=1, max_length=64
    ),
):
    auth_result = authenticate_developer(x_api_key)

    if not auth_result.authenticated:
        raise HTTPException(
            status_code=401,
            detail="Valid developer API key required",
        )

    try:
        events = audit_logger.search(
            limit=limit,
            event_type=event_type,
            decision=decision,
            category=category,
            request_id=request_id,
            since=since,
            until=until,
        )
    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error),
        )

    return {
        "events": events,
        "count": len(events),
        "stats": audit_logger.stats(),
    }
