# Configuration

All configuration is via environment variables. Secrets must stay outside source
code.

| Variable | Default | Purpose |
|---|---|---|
| `FIREWAML_DEVELOPER_API_KEY` | unset | Min 16 chars. Enables `X-API-Key` auth for server-trusted source labels and `/v1/metrics`. |
| `LM_STUDIO_BASE_URL` | `http://localhost:1234/v1` | Server-controlled OpenAI-compatible LM Studio API base URL. |
| `LM_STUDIO_API_KEY` | unset | Optional bearer credential for LM Studio. |
| `LM_STUDIO_TIMEOUT` | `120` | LM Studio request timeout in seconds. |
| `FIREWAML_RATE_LIMIT_REQUESTS` | `120` | Max requests per client per window. |
| `FIREWAML_RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit window in seconds. |
| `FIREWAML_AUDIT_LOG_PATH` | unset | Optional JSONL audit output path; otherwise in-memory only. |
| `FIREWAML_AUDIT_DB_PATH` | unset | Optional SQLite path for persistent audit storage. When set, audit events are stored in SQLite instead of/in addition to JSONL. |
| `FIREWAML_AUDIT_MAX_EVENTS` | `10000` | Maximum audit events to retain in SQLite (bounded storage). |
| `FIREWAML_AUDIT_RETENTION_DAYS` | `90` | Maximum age (days) of audit events to retain in SQLite. |
| `FIREWAML_RATE_LIMIT_DB_PATH` | unset | Optional SQLite path for persistent rate-limit state. When set, rate-limit counters survive process restarts. Falls back to in-memory on database failure. |
| `FIREWAML_AUTHORIZATION_SECRET` | unset | Min 32 chars. Enables HMAC-signed authorization grant issuance/verification/revocation via `/v1/authorization/*` endpoints. |
| `FIREWAML_AUTHORIZATION_DB_PATH` | unset | Optional SQLite path for persistent authorization grant state. When set, grants, revocations, and consumed state survive process restarts. |
| `FIREWAML_ML_ESCALATION` | `false` | Enable ML review-level escalation in `/v1/inspect` when no rule findings exist. Never authorizes. |
| `FIREWAML_ML_ESCALATION_THRESHOLD` | `0.8` | Confidence threshold (0..1) for optional ML escalation. |

## Decision thresholds

| Risk score | Decision |
|---|---|
| 0-29 | allow |
| 30-69 | review |
| 70-100 | block |

Privileged effects always require independent authorization regardless of
score. Invalid/unknown inputs fail closed to block.

## Authorization grant keys

Authorization secrets are supplied to `AuthorizationAuthority` from outside
source code, minimum 32 characters. Grants are HMAC-SHA256 signed and time
bound (max TTL 3600s). Rotate by replacing the secret; old grants stop verifying.

When `FIREWAML_AUTHORIZATION_DB_PATH` is set, grants, revocations, and
one-time-use consumption state are persisted in SQLite and survive process
restarts.

## Audit storage

When `FIREWAML_AUDIT_DB_PATH` is set, audit events are persisted in SQLite
with schema migrations, bounded retention (max events and max age), and safe
JSONL export. Raw text is never stored; only SHA-256 hashes and lengths are
retained.

## Rate-limit storage

When `FIREWAML_RATE_LIMIT_DB_PATH` is set, rate-limit state is persisted in
SQLite and survives process restarts. Storage is bounded per client key and
globally. On database failure, the limiter falls back to in-memory state.

## ML model artifacts

Loaded from `ml/models/baseline_model.joblib` by default. Bundle metadata must
include `version`, and labels/model interface are validated. Missing or corrupt
artifacts fall back to deterministic rules.
