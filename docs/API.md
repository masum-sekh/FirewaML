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

### `GET /v1/metrics`
Requires `X-API-Key` matching the configured developer key. Returns gateway
version, audit aggregate stats, rate-limit config, ML model metadata, and
`privileged_execution_allowed`.

## Headers

- `X-API-Key`: developer key for server-trusted source types and `/v1/metrics`.
- `X-Request-ID`: optional client request ID (echoed; generated if absent).
- `Retry-After`: present on 429 responses.

## Status codes

- 200 success
- 401 invalid/missing developer key where required
- 403 server-trusted source without authentication
- 422 schema/validation error or oversized input
- 429 rate limit exceeded

## Audit events

Events include request ID, decision, risk score, detected categories,
enforcement action, source metadata, and `text_sha256`/`text_length`. Raw input
text is never logged.
