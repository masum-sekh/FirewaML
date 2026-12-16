# FirewaML

Local-first AI security firewall that detects, evaluates, and constrains prompt
injection, jailbreaks, indirect injection, context poisoning, prompt extraction,
tool manipulation, sensitive-data extraction, and related evasion attempts.

This repository is a development prototype. Deterministic detection is the
primary security control; the ML classifier is evidence only and is not
production-calibrated. Privileged execution is intentionally disabled.

## Current capabilities

- Text normalization (NFKC, line endings, invisible format characters,
  whitespace) with original preserved and transformations recorded.
- Deterministic detection: direct injection, prompt extraction, jailbreak, tool
  manipulation, context poisoning, multilingual indicators, sensitive-data
  extraction, encoding/obfuscation indicators, and indirect inspection of
  untrusted sources.
- Hybrid structured findings with category, rule ID, severity, confidence,
  evidence location, source type, method, and normalization metadata.
- Optional ML evidence (TF-IDF + Logistic Regression) that never authorizes and
  only escalates to review when explicitly enabled and no rule findings exist.
- Context trust/provenance (server-derived); untrusted sources cannot grant
  permissions.
- Heuristic risk scoring (risk and confidence kept separate), fail-closed policy
  engine, enforcement that forwards only on `allow`.
- HMAC-SHA256 signed, time-bound authorization grants with constant-time
  verification, issuer binding, content binding, effect binding, expiry, and
  one-time-use consumption.
- Persistent authorization grant lifecycle: issuance, verification, revocation,
  expiration, and replay-cache persistence via SQLite.
- FastAPI gateway with developer API-key auth, rate limiting, request IDs,
  input limits, privacy-preserving audit events, and endpoints `/health`,
  `/v1/analyze`, `/v1/inspect`, `/v1/policy`, `/v1/metrics`,
  `/v1/audit/events`, `/v1/authorization/issue`, `/v1/authorization/verify`,
  `/v1/authorization/revoke`.
- SQLite-backed persistent audit storage with schema migrations, retention
  policies, safe JSONL export, and privacy-preserving defaults (no raw text
  stored; SHA-256 hashes only).
- SQLite-backed persistent rate-limit state with bounded storage and safe
  in-memory fallback during database failures.
- Python SDK with typed models, config, exceptions, timeouts, retries, examples,
  and optional OpenAI-compatible/LangChain/LlamaIndex adapters.
- Dataset validation, statistics, near-duplicate reporting, deterministic
  generation, group-aware splitting, training, and evaluation.

## Decision thresholds

| Risk score | Policy decision |
|---|---|
| 0-29 | allow |
| 30-69 | review |
| 70-100 | block |

Invalid or inconsistent risk assessments, invalid context, unknown/malformed
context decisions, unknown requested effects, and malformed policy decisions all
fail closed to `block`.

## ML baseline (measured)

Trained on 2,219 prepared records (2,339 raw) with group-aware splitting.

- Test accuracy 0.7448, macro F1 0.6486
- Threat FPR 0.1126, threat FNR 0.0148
- Model size 184,295 bytes, ~0.0133 ms/sample CPU inference
- Two configurations compared on validation (word TF-IDF vs word+char TF-IDF)

See `docs/MODEL_TRAINING.md` and `ml/evaluation/baseline_metrics.json`.

## Running the gateway

### Initial Setup (First Time Only)

```powershell
cd FirewaML
python -m venv .venv
.venv\Scripts\python.exe -m pip --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Start The Gateway

```powershell
.venv\Scripts\python.exe -m uvicorn gateway.api.main:app --reload
```

Swagger docs: `http://127.0.0.1:8000/docs`

Environment configuration (see `docs/CONFIGURATION.md`):

- `FIREWAML_DEVELOPER_API_KEY` (min 16 chars)
- `FIREWAML_RATE_LIMIT_REQUESTS` (default `120`)
- `FIREWAML_RATE_LIMIT_WINDOW_SECONDS` (default `60`)
- `FIREWAML_AUDIT_LOG_PATH` (optional JSONL path)
- `FIREWAML_AUDIT_DB_PATH` (optional SQLite audit database path)
- `FIREWAML_AUDIT_MAX_EVENTS` (default `10000`)
- `FIREWAML_AUDIT_RETENTION_DAYS` (default `90`)
- `FIREWAML_RATE_LIMIT_DB_PATH` (optional SQLite rate-limit database path)
- `FIREWAML_AUTHORIZATION_SECRET` (min 32 chars; enables authorization grants)
- `FIREWAML_AUTHORIZATION_DB_PATH` (optional SQLite authorization database path)
- `FIREWAML_ML_ESCALATION` (default `false`)
- `FIREWAML_ML_ESCALATION_THRESHOLD` (default `0.8`)

## Training and dataset tools

```powershell
.venv\Scripts\python.exe -m ml.datasets.generate_dataset
.venv\Scripts\python.exe -m ml.datasets.validate_dataset ml\datasets\firewaml_dataset_v2.jsonl
.venv\Scripts\python.exe -m ml.datasets.dataset_statistics ml\datasets\firewaml_dataset_v2.jsonl
.venv\Scripts\python.exe -m ml.training.baseline
```

## Running tests

```powershell
.venv\Scripts\python.exe -m pytest tests\unit -v
.venv\Scripts\python.exe -m pytest tests\integration -v
.venv\Scripts\python.exe -m pytest tests -q
```

Latest verified run: **637 passed, 1 third-party deprecation warning**.

## Repository map

- `core/`: normalization, detection, context trust, risk, policy, enforcement,
  audit (including SQLite-backed persistent audit).
- `gateway/`: FastAPI app, developer auth, rate limiter (including SQLite-backed
  persistent rate limiting), authorization endpoints.
- `ml/`: datasets, preprocessing, training, evaluation, models.
- `sdk/python/firewaml/`: Python SDK and optional adapters.
- `tests/`: unit and integration tests.
- `docs/`: architecture, threat model, security, API, dataset, training,
  integration, installation, configuration, testing, implementation status,
  changelog.
- `apps/`: browser extension scaffold; desktop and Android plans.

## Known limitations

- Detection is deterministic heuristics plus a small synthetic ML model; not a
  substitute for a calibrated, independently evaluated system.
- A gateway only protects traffic explicitly routed through it.
- Authorization grant issuance/revocation is wired into the gateway but
  privileged execution stays disabled.
- Developer auth is one configured API key; no multi-key/tenant model.
- Dataset is synthetic (~2,339 raw records) below the ~10,000 long-term target.
- Desktop and Android apps are not implemented; browser extension is an
  unverified scaffold.

See `docs/IMPLEMENTATION_STATUS.md` for the full status report.
