# Changelog

## Unreleased (0.3.0)

### Added
- Structured detection modules in `core/detection/`: direct injection,
  prompt extraction, jailbreak, tool manipulation, context poisoning,
  multilingual, sensitive data, encoding obfuscation, benign-context cues.
- Hybrid detector (`core/detection/hybrid_detector.py`) with documented
  evidence-only ML aggregation and opt-in review-level escalation.
- Extended risk severity map for new categories.
- Dataset statistics, near-duplicate detection, deterministic generator,
  multilingual examples, optional `group_id`/`language` schema fields,
  group-aware splitting, and `schema.json`/`validate_dataset.py` aliases.
- Evaluation error analysis, configuration comparison, latency and model size
  metrics; retrained baseline model (version 0.2.0).
- Gateway `/v1/inspect`, `/v1/policy`, `/v1/metrics`, request IDs, ML evidence
  in `/v1/analyze`, audit stats, request-ID middleware.
- Python SDK with typed models, config, exceptions, timeouts, retries, examples,
  optional OpenAI-compatible/LangChain/LlamaIndex adapters.
- Comprehensive documentation set and implementation status report.
- Minimal MV3 browser extension scaffold and desktop/Android integration plans.

### Changed
- Auditing includes `request_id`; rate limiter exposes read-only properties.
- Baseline training defaults to the expanded v2 dataset and 0.15/0.15 split.
- Model bundle loading validates metadata/version and handles corruption safely.

### Preserved
- Existing 333-test baseline behavior, all existing modules, and
  `privileged_execution_allowed = False`.
