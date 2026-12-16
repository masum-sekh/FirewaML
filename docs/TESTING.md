# Testing

## Commands

```powershell
.venv\Scripts\python.exe -m pytest tests\unit -v
.venv\Scripts\python.exe -m pytest tests\integration -v
.venv\Scripts\python.exe -m pytest tests -q
```

## Current verified result

**422 passed, 1 warning** (third-party Starlette/httpx deprecation warning).
Initial baseline before changes: **333 passed**.

## Coverage areas

- Unit: detection modules, hybrid detector and ML evidence aggregation,
  normalization, intent classifier, indirect injection, risk engine, policy,
  context validation, provenance, source registry, authority manager, audit
  logger, enforcement, developer auth, rate limit, dataset validation/stats,
  ML pipeline/inference.
- Integration: full gateway pipeline, authentication, rate limiting, audit
  privacy, ML evidence, request IDs, `/v1/inspect`, `/v1/policy`, `/v1/metrics`,
  oversized input, Unicode zero-width handling, Python SDK (mock transport),
  optional integration adapters.

## Test configuration

No special pytest configuration is required; run from the repository root with
the project virtual environment. SDK tests add `sdk/python` to `sys.path`.

## Notes

- Tests use only local in-memory state and mock transports; no destructive or
  external network testing.
- The single warning originates from FastAPI's TestClient/httpx integration.
