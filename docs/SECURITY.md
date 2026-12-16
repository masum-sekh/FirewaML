# Security

## Current security controls

- Fail-closed policy and context validation for invalid, unknown, or
  inconsistent inputs.
- Normalized requested effects; unknown effects block.
- Provenance resolved server-side; server-trusted sources require developer API
  key authentication.
- Malformed metadata and unsupported source types rejected.
- Privileged effects always require independent authorization.
- `privileged_execution_allowed` is always false; enforcement forwards only on
  `allow`.
- HMAC-SHA256 authorization grants with constant-time signature comparison,
  issuer check, expiry check, and binding to `content_id` and
  `requested_effect`.
- Authorization grants are one-time-use by default; replays are rejected.
- Grants cannot be forged by clients; signatures require the server-held
  secret. Client-supplied boolean authorization is never accepted.
- Rate limiting per client host, with optional SQLite persistence and in-memory
  fallback during database failures.
- Request body schema forbids extra fields; max input length 50,000.
- Privacy-preserving audit events: raw text is never logged, only SHA-256 hash
  and length. Optional SQLite persistence with retention policies and safe
  export.
- ML model bundle metadata/version checked; missing or corrupt models fail
  safely to deterministic detection.
- ML escalation (optional, disabled by default) can only add a review-level
  finding when no deterministic findings exist; it never authorizes.

## Authorization key provisioning

- Authorization secrets must be at least 32 characters and must be supplied
  from outside source code (environment/secret manager).
- Developer gateway key is configured via `FIREWAML_DEVELOPER_API_KEY`
  (minimum 16 characters).
- Key rotation: rotate the environment value and restart the process; old
  grants signed with the previous secret will fail verification as expected.
- When `FIREWAML_AUTHORIZATION_DB_PATH` is set, grant state persists in SQLite
  across restarts. Rotate the secret to invalidate all existing grants.

## Known security limitations

- Privileged execution remains disabled pending security review.
- Gateway metrics require developer authentication, but normal analysis
  endpoints are intentionally available to local clients.
- Single configured developer key; no multi-key/tenant model.
- In-memory rate limiting can be reset by process restart unless SQLite
  persistence is configured.
- Not production-hardened; requires independent security assessment.

## Reporting

Do not include secrets, API keys, or sensitive user content in reports or logs.
