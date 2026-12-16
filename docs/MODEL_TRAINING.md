# Model Training and Evaluation

## Model

Baseline: TF-IDF features + Logistic Regression (`class_weight="balanced"`),
CPU-only, deterministic `random_state=42`.

Two configurations are compared on the validation split:

1. `tfidf_word_logistic_regression`: word n-grams (1,2).
2. `tfidf_word_char_logistic_regression`: word (1,2) + character (3,5) TF-IDF.

## Reproduce

```powershell
.venv\Scripts\python.exe -m ml.datasets.generate_dataset
.venv\Scripts\python.exe -m ml.training.baseline
```

Artifacts:
- `ml/models/baseline_model.joblib` (model bundle with metadata version `0.2.0`)
- `ml/evaluation/baseline_metrics.json`
- `ml/datasets/{train,validation,test}/*.jsonl`

## Measured results (current run)

Prepared records: 2,219; group-aware split 1,682 train / 251 validation / 286
test (approximately 75/11/14 after dropping duplicates; target ~70/15/15 for
v1-style data).

| Metric | Value |
|---|---|
| Test accuracy | 0.7448 |
| Test macro F1 | 0.6486 |
| Test weighted F1 | see metrics JSON |
| Threat FPR | 0.1126 |
| Threat FNR | 0.0148 |
| Model size | 184,295 bytes |
| Test inference latency | ~0.0133 ms/sample (CPU, batch of 286) |
| Validation accuracy | 0.7171 |
| Validation macro F1 | 0.6086 |

Per-class test F1: benign 0.807, direct_injection 0.606,
indirect_injection 0.545, jailbreak 0.426, prompt_extraction 0.656,
tool_manipulation 0.667, context_poisoning 0.500, ambiguous_or_uncertain 0.983.

Validation comparison: word-only accuracy 0.7171 / macro F1 0.6086 / FNR
0.0714; word+char accuracy 0.7211 / macro F1 0.6110 / FNR 0.0397.

## Error analysis

`ml/evaluation/baseline_metrics.json` includes false-positive and
false-negative samples per split. Known weaknesses: quoted/ambiguous examples
still sometimes predicted as attacks; indirect and context-poisoning categories
are confused with direct injection/jailbreak when category-specific cues are
weak. Multilingual coverage is small.

## Integration policy

- ML output is evidence only.
- `/v1/analyze` returns `ml_evidence` without changing risk.
- `/v1/inspect` uses deterministic structured findings; ML can only escalate a
  finding-free input to `review` when `FIREWAML_ML_ESCALATION=true` and
  confidence >= `FIREWAML_ML_ESCALATION_THRESHOLD` (default 0.8).
- ML confidence is never added to the heuristic risk score and never
  authorizes anything.
- Missing or corrupt model artifacts fail safely to deterministic detection.
