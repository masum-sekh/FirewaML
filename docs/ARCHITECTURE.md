# Architecture

FirewaML is a local-first AI security firewall. Requests flow through a
deterministic pipeline, with an optional ML classifier that contributes
evidence only.

```
Client / SDK
    -> FastAPI gateway (auth, rate limit, request ID, size validation)
        -> Normalization (original preserved, transformations recorded)
        -> Detection
            -> Legacy rule engine (/v1/analyze)
            -> Structured hybrid detector (/v1/inspect)
                -> direct injection, jailbreak, prompt extraction,
                   tool manipulation, context poisoning, multilingual,
                   sensitive data, encoding obfuscation
                -> optional ML evidence (never authorization)
        -> Provenance + context validation
        -> Risk scoring (heuristic, confidence kept separate)
        -> Policy engine (fail-closed)
        -> Enforcement (forward only on allow; privileged execution off)
        -> Privacy-preserving audit event
```

## Modules

- `core/normalization/`: Unicode, encoding, segmentation, whitespace.
- `core/detection/`: structured detectors, legacy `rule_engine`,
  `indirect_injection`, `ml_detector`, `hybrid_detector`.
- `core/context_trust/`: provenance, source registry, trust engine,
  context validator, HMAC authorization authority.
- `core/risk_engine/scorer.py`: deduplicated category severity scoring.
- `core/policy_engine/policy_engine.py`: policy decisions and thresholds.
- `core/enforcement/enforcement_engine.py`: enforcement mapping.
- `core/audit/audit_logger.py`: hashed audit events and aggregate stats.
- `gateway/`: FastAPI app, developer auth, rate limiter.
- `ml/datasets/`: schema, validation, statistics, generation.
- `ml/preprocessing/`: normalization and group-aware splits.
- `ml/training/`: TF-IDF + Logistic Regression baselines.
- `ml/evaluation/`: metrics and error analysis.
- `ml/models/`: bundle loading and inference.
- `sdk/python/firewaml/`: Python client and optional adapters.

## Design principles

- Fail closed on invalid/unknown inputs, effects, context, or policy data.
- Never trust model output or client-supplied authorization metadata.
- Never execute tools or privileged operations from the gateway or enforcement.
- Keep the ML score/confidence separate from deterministic risk scores.
- Preserve raw evidence for investigation while keeping logs privacy-preserving.
