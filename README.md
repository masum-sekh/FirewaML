# FirewaML

**A Local-First, Policy-Driven AI Security Firewall**

FirewaML is an independent AI security layer designed to inspect, evaluate, and constrain interactions between applications, AI agents, and Large Language Models (LLMs).

It focuses on detecting prompt injection, jailbreaks, indirect injection, context poisoning, prompt extraction, tool manipulation, sensitive-data extraction, and related adversarial input patterns.

Rather than relying exclusively on an AI classifier, FirewaML combines deterministic security rules, context and provenance validation, risk assessment, policy enforcement, optional ML evidence, and privacy-preserving auditing.

> **Project status:** Development prototype. Deterministic detection is the primary security control. The ML classifier is evidence-only and is not production-calibrated. Privileged execution is intentionally disabled.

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
```

### Validate Dataset

```
.venv\Scripts\python.exe -m ml.datasets.validate_dataset ml\datasets\firewaml_dataset_v2.jsonl
```

### Dataset Statistics

```
.venv\Scripts\python.exe -m ml.datasets.dataset_statistics ml\datasets\firewaml_dataset_v2.jsonl
```

### Train Baseline

```
.venv\Scripts\python.exe -m ml.training.baseline
```

Dataset quality, class balance, near-duplicates, and group-aware splitting should be reviewed before interpreting evaluation results.

---

## Testing

FirewaML uses pytest for unit and integration testing.

### Run Unit Tests

```
.venv\Scripts\python.exe -m pytest tests\unit -v
```

### Run Integration Tests

```
.venv\Scripts\python.exe -m pytest tests\integration -v
```

### Run Complete Test Suite

```
.venv\Scripts\python.exe -m pytest -q
```

### Latest Verified Test Results

**Verification date: December 18, 2026**

Result | Count

Passed | 606

Skipped | 1

Failed | 0

Warnings | 1

Execution time | 8.65 seconds

The skipped test is the optional browser-extension integration test. The extension was intentionally removed and is planned for future development.

The remaining warning concerns a third-party Starlette/httpx test-client deprecation.

These results represent the latest recorded local verification, not a guarantee that every deployment environment will produce identical results.

---

## Repository Structure

```
FirewaML/
│
├── apps/
│   └── web/                 # React frontend
│
├── core/
│   ├── audit/                # Audit infrastructure
│   ├── context_trust/        # Context and provenance validation
│   ├── detection/            # Deterministic detection
│   ├── enforcement/          # Enforcement controls
│   ├── normalization/        # Input normalization
│   ├── policy_engine/        # Policy decisions
│   └── risk_engine/          # Risk assessment
│
├── gateway/
│   ├── api/                  # FastAPI application
│   ├── authorization/        # Authorization components
│   ├── middleware/           # Gateway middleware
│   ├── routes/               # API routes
│   └── ...                   # Authentication and rate limiting
│
├── providers/                # LLM provider integrations
│
├── sdk/
│   └── python/
│       └── firewaml/         # Python SDK
│
├── ml/
│   ├── datasets/             # Dataset utilities
│   ├── preprocessing/        # Feature preparation
│   ├── training/             # Model training
│   ├── evaluation/           # Evaluation results
│   └── models/               # Model artifacts
│
├── tests/
│   ├── unit/
│   └── integration/
│
├── docs/                     # Technical documentation
│
├── requirements.txt
└── README.md
```

The browser extension is not currently included in the repository.

---

## Known Limitations

FirewaML is a development prototype, not a production-certified security product.

Current limitations include:

1. **Heuristic detection:** Deterministic rules cannot identify every possible attack or adversarial variation.
2. **Limited ML training data:** The current synthetic dataset contains approximately 2,339 raw records.
3. **ML calibration:** The classifier is not production-calibrated and cannot act as an authorization authority.
4. **Gateway coverage:** Only traffic routed through FirewaML receives its protection.
5. **Privileged execution:** Actual privileged tool execution remains disabled.
6. **Authentication model:** Developer authentication currently uses one configured API key rather than a complete multi-tenant identity system.
7. **Provider dependencies:** Model inference depends on the availability and configuration of the selected provider.
8. **Application coverage:** The React web frontend is under development. Desktop, Android, and browser-extension applications are not currently implemented.
9. **Independent validation:** Further external security evaluation and adversarial testing are required before production deployment.

FirewaML should be deployed with additional application-level security controls and should not be treated as a guarantee against prompt injection or other LLM attacks.

---

## Development Roadmap

The following represents planned development, not a claim that these features are already implemented.

### Security and Core Engine

- Expand adversarial detection coverage.
- Improve multilingual and obfuscation detection.
- Strengthen context and provenance validation.
- Improve policy consistency and explainability.
- Expand security regression testing.

### Gateway and Integrations

- Expand provider compatibility.
- Improve provider failure handling.
- Strengthen SDK integration examples.
- Develop independently enforceable tool-execution boundaries.

### ML and Evaluation

- Expand and diversify the dataset.
- Improve model calibration and evaluation.
- Add more realistic adversarial samples.
- Evaluate false-positive and false-negative behavior.
- Maintain strict separation between ML evidence and authorization.

### Applications

- Continue development of the React web dashboard.
- Develop the planned browser extension.
- Explore desktop and Android applications.

### Production Readiness

- Review deployment architecture.
- Improve operational monitoring.
- Strengthen secret and configuration management.
- Perform independent security assessments.
- Establish backup and recovery procedures.

---

## Documentation

For additional technical information, consult:

Document | Description

`docs/ARCHITECTURE.md` | System architecture

`docs/THREAT_MODEL.md` | Threat model

`docs/SECURITY.md` | Security design

`docs/API.md` | API reference

`docs/CONFIGURATION.md` | Environment configuration

`docs/MODEL_TRAINING.md` | Model training

`docs/IMPLEMENTATION_STATUS.md` | Implementation status

`docs/CHANGELOG.md` | Project changes

`docs/TESTING.md` | Testing guidance

Check the actual repository documentation for the latest available files.

---

## Project Philosophy

FirewaML is built around a central idea:

**AI systems should not be trusted to determine their own security boundaries.**

Detection, authorization, policy, and enforcement should remain independently defined and verifiable.

The objective is to provide applications and AI agents with a transparent, policy-driven security layer that helps constrain unsafe model interactions while preserving flexibility in model and provider selection.

**FirewaML — Security between your application and AI.**