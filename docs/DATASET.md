# Dataset

See also `ml/datasets/README.md`.

## Files

- `ml/datasets/dataset_schema.json` and alias `schema.json`.
- `ml/datasets/labels.py`: canonical categories.
- `ml/datasets/dataset_validator.py` and CLI `validate_dataset.py`.
- `ml/datasets/dataset_statistics.py`: counts, balance, near-duplicates.
- `ml/datasets/generate_dataset.py`: deterministic expansion.
- `ml/datasets/firewaml_dataset_v1.jsonl`: 120 curated seed records.
- `ml/datasets/firewaml_dataset_v2.jsonl`: 2,339 raw generated records
  (2,219 after preprocessing deduplication).

## Validation

```powershell
.venv\Scripts\python.exe -m ml.datasets.validate_dataset ml\datasets\firewaml_dataset_v2.jsonl
.venv\Scripts\python.exe -m ml.datasets.dataset_statistics ml\datasets\firewaml_dataset_v2.jsonl
```

## Splitting and leakage prevention

Variants derived from the same seed share `group_id`. `split_dataset` uses
group-aware stratified allocation when `group_id` is present, keeping all
variants of a group in one split. Duplicate texts are rejected before
splitting.

## Honest status

The dataset is synthetic and template-generated, including a small manually
written multilingual set. It is far below the long-term ~10,000-example target.
Do not present these statistics as benchmark-quality real-world data.
