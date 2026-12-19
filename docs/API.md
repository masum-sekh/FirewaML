# API

Base URL (local): `http://127.0.0.1:8000`. Interactive docs are served at
`/docs` by FastAPI.

## Endpoints

### `GET /health`
Returns `{"status": "healthy"}`.

### `GET /`
Returns name, version, and running status.

### `POST /v1/analyze`
Backward-compatible analysis pipeline (legacy rule engine + indirect
inspection + intent + provenance + context + risk + policy + enforcement).
ML evidence is returned in `ml_evidence` but does not affect risk.

Request body (`extra` fields forbidden):
- `text` (1..50000 chars, required)
- `source_type` (default `user_input`)
- `origin` (default `unknown`, max 256)
- `requested_effect` (default `ordinary_response`)

Response includes `request_id`, `normalization`, `intent`, `provenance`,
`context_validation`, `inspection`, `indirect_inspection`, `ml_evidence`,
`risk`, `policy`, `enforcement`, `audit_event`.

### `POST /v1/inspect`
Hybrid structured inspection. Same request schema as `/v1/analyze`.

Returns structured `findings` with `category`, `rule_id`, `severity`,
`confidence`, `evidence`, `source_type`, `method`, and `normalization`, plus
`benign_context`, `ml`, `risk`, `policy`, `enforcement`, and `audit_event`.

### `POST /v1/policy`
Evaluates policy without executing anything.

Request: `risk_score` (0..100), `requested_effect`, `context_valid`,
`context_decision`, optional `trust_class`.

Response: `decision`, `reason`, `policy`, `enforcement`,
`privileged_execution_allowed` (always false).

### `POST /v1/authorization/issue`
Requires `X-API-Key` and a configured `FIREWAML_AUTHORIZATION_SECRET`.
Issues a signed grant for `content_id`, `requested_effect`, and
`ttl_seconds` (1..3600). Issuing a grant does not execute its requested action.

### `POST /v1/authorization/verify`
Requires `X-API-Key` and the complete signed grant returned by the issue
endpoint. Grants are one-use by default; verification consumes the grant.

### `POST /v1/authorization/revoke`
Requires `X-API-Key` and a `grant_id`. The gateway does not expose a grant-list
endpoint.

### `GET /v1/providers`
Requires `X-API-Key`. Queries the server-configured LM Studio provider and
returns its reported model IDs and optional owners. The endpoint does not
accept upstream URLs from clients or expose provider credentials. It returns
503 when LM Studio is unreachable and 502 for an invalid provider response.

### `POST /v1/chat/completions`
OpenAI-compatible chat request forwarded to the configured LM Studio provider
only after the FirewaML analysis and policy pipeline returns `allow`. Requires
`X-API-Key` matching `FIREWAML_DEVELOPER_API_KEY`; missing or invalid
credentials are rejected. The request messages are analyzed as untrusted
user input, and audit events retain only a content hash and length.

### `GET /v1/metrics`
Requires `X-API-Key` matching the configured developer key. Returns gateway
version, audit aggregate stats, rate-limit config, ML model metadata, and
`privileged_execution_allowed`.

### `GET /v1/analytics`
Requires `X-API-Key` matching the configured developer key. The optional
`range` query parameter accepts `24h`, `7d`, `30d`, or `90d` (default `7d`).
Returns aggregation over retained audit events: event and block counts,
decision/category counts, mean risk for events with a recorded score, and
time buckets. Audit retention and event-count limits bound the available
history. Latency and provider/model metrics are not included because they are
not currently recorded in audit events.

## Headers

- `X-API-Key`: developer key required for chat, metrics, analytics, provider
  catalog, and authorization operations; also used for server-trusted source
  types.
- `X-Request-ID`: optional client request ID (echoed; generated if absent).
- `Retry-After`: present on 429 responses.

## Status codes

- 200 success
- 401 invalid/missing developer key where required
- 403 policy-denied chat request or server-trusted source without authentication
- 422 schema/validation error or oversized input
- 429 rate limit exceeded
- 502 provider request failed

## Audit events

Events include request ID, decision, risk score, detected categories,
enforcement action, source metadata, and `text_sha256`/`text_length`. Raw input
text is never logged.
