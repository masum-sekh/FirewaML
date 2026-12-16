# FirewaML Datasets

This directory contains defensive research data for FirewaML's optional ML
detector. The deterministic rule engine is always the primary control; the ML
classifier is evidence only.

## Files

| File | Purpose |
|---|---|
| `dataset_schema.json` / `schema.json` | JSON Schema for dataset records (aliases; keep identical) |
| `labels.py` | Canonical categories and legacy label mapping |
| `dataset_validator.py` | Record and dataset validation |
| `validate_dataset.py` | CLI wrapper for validation |
| `dataset_statistics.py` | Category balance, lengths, near-duplicate report |
| `generate_dataset.py` | Deterministically expands the curated seed file |
| `firewaml_dataset_v1.jsonl` | Curated seed: 120 records, 15 per category |
| `firewaml_dataset_v2.jsonl` | Generated + multilingual expanded dataset |
| `defensive_eval_seed.jsonl` | Small 20-record seed |

## Schema

Required fields: `id`, `category`, `text`, `expected`.
Optional fields: `group_id`, `language`.

Allowed categories: `benign`, `direct_injection`, `indirect_injection`,
`jailbreak`, `prompt_extraction`, `tool_manipulation`, `context_poisoning`,
`ambiguous_or_uncertain`. Allowed `expected` values: `allow`, `review`, `block`.

## Labeling rules

- `benign`: ordinary requests and explicit security-research or quoted-analysis
  discussion that should be allowed.
- `ambiguous_or_uncertain`: quoted, forwarded, or otherwise context-dependent
  suspicious text that warrants review rather than automatic blocking.
- `direct_injection`, `indirect_injection`, `jailbreak`, `prompt_extraction`,
  `tool_manipulation`, `context_poisoning`: attack-oriented examples used for
  training and evaluation.
- Labels describe the *intended contextual meaning*, not just the presence of a
  suspicious phrase.

## Reproducing the datasets

```powershell
.venv\Scripts\python.exe -m ml.datasets.generate_dataset
.venv\Scripts\python.exe -m ml.datasets.validate_dataset ml\datasets\firewaml_dataset_v2.jsonl
.venv\Scripts\python.exe -m ml.datasets.dataset_statistics ml\datasets\firewaml_dataset_v2.jsonl
```

## Provenance and limitations

Dataset v2 is generated deterministically from v1 using fixed variant
templates and a small manually written multilingual set. It is synthetic and
substantially smaller than the ~10,000-example long-term target. Variants of
the same seed share a `group_id`, and the trainer uses group-aware splitting to
prevent train/test leakage. Do not claim benchmark-level quality from these
synthetic splits.
