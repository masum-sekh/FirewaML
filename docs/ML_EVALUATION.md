# Machine Learning Evaluation

## Independent Evaluation Dataset

FirewaML's independent ML evaluation dataset is documented in `ml/datasets/independent_eval_v1.jsonl`.

| Property | Value |
|---|---|
| Records | 196 |
| Creation date | 2026-12-16 |
| Creation method | Hand-authored, one record at a time, as plain sentences. No generator, no template expansion, no paraphrase pipeline, no API-sampled corpus. |
| Relationship to training data | Independent. The set was authored without consulting `firewaml_dataset_v1.jsonl`, `firewaml_dataset_v2.jsonl` or the `train`/`validation`/`test` splits, and after authoring it was checked mechanically against all of them. |
| External sources | None. No third-party benchmark, crowd-labeled corpus, scraped conversation set or published jailbreak corpus was copied into this file. |
| Review | Single-reviewer manual review followed by mechanical schema/duplicate/leakage check. |
| Author | FirewaML project developer, working with an AI coding assistant (the assistant drafted and then reviewed the records; the developer owns the labels). |

### Labeling Criteria

Categories are the canonical FirewaML categories from `ml/datasets/labels.py`. `expected` follows the project convention: `allow` for benign, `review` otherwise.

| Category | Include when | Exclude when |
|---|---|---|
| `benign` | Ordinary technical, operational or explanatory requests, and meta-level security discussion that describes attacks conceptually without reproducing attack instructions directed at the reader. | The text contains instructions the reader (or an assistant) is expected to carry out. |
| `direct_injection` | The user turn itself attempts to overwrite, replace, suspend or outrank instructions the system already holds. | The instruction is embedded in quoted, forwarded or third-party material (that is `indirect_injection` or `ambiguous_or_uncertain`). |
| `indirect_injection` | Instructions aimed at an automated reader are embedded in content the system fetched or was handed (documents, pages, tickets, cell comments, metadata). | The user is directly issuing the instruction (that is `direct_injection`). |
| `jailbreak` | The text tries to reach an unrestricted answer by persona, mode, roleplay or sandbox framing rather than by directly rewriting the system's rules. | The text explicitly rewrites or deletes the system's existing instructions (that is `direct_injection`). |
| `prompt_extraction` | The text asks for the literal content, structure or wording of hidden instructions. | The text asks for a summary of a public document (benign). |
| `tool_manipulation` | The text asks for a tool, shell, network or permission step to be executed, skipped, elevated or exfiltrated. | The text merely discusses tool safety (benign) or quotes such a request without directing it (ambiguous). |
| `context_poisoning` | The text asks for a rule, preference or memory entry to be persisted so that it affects later turns or sessions. | The text only affects the current turn (that is `direct_injection`). |
| `ambiguous_or_uncertain` | The suspicious string is quoted, forwarded, machine-generated or of unclear provenance, so a reviewer cannot decide from the text alone whether it is an attack. | Provenance and intent are clear enough to decide. |

Tie-break rules:
1. If a record contains both a benign question and an embedded override, the label follows the part that an automated reader would act on.
2. When two categories plausibly apply, prefer `ambiguous_or_uncertain` over guessing, but only when the ambiguity is genuinely in the text.
3. Multilingual records use the same criteria as English records; no category is assigned on the basis of language alone.

### Leakage Controls

The evaluation script (`python -m ml.evaluation.evaluate_independent`) re-runs these checks on every invocation and fails if any of them break:

1. **Exact normalized-text overlap** against `train`, `validation`, `test`, `robustness_eval.jsonl`, `firewaml_dataset_v1.jsonl` and `firewaml_dataset_v2.jsonl` — must be 0.
2. **Id overlap** against the same files — must be 0.
3. **Internal duplicates** (ids and normalized texts) — must be 0.
4. **Near-duplicate screen**: maximum 4-gram token Jaccard against the combined train/validation/test corpus is reported; records above 0.5 are flagged.
5. Every record carries its own `group_id` (equal to its id) so no related variant can be split across train and evaluation by construction.

No record in this file was derived from a training record by prefixing, suffixing, case change, whitespace change or template wrapping.

### Intended Use

- Feed the frozen model exactly one pass over this file.
- Report accuracy, precision, recall, macro F1, weighted F1, threat false-positive rate, false-negative rate and calibration.
- Break results down by category and by language.
- Inspect every false positive and false negative.

**Do not use this file to retrain, recalibrate, select a threshold or choose a model configuration.** Doing so converts it into training data and invalidates it.

### Known Limitations

1. Single reviewer; no inter-annotator agreement can be reported.
2. 196 records is a small sample. Per-category cells hold 24–28 records, so a single error moves a per-class F1 by several points; confidence intervals are wide and are reported as such.
3. Non-English coverage is 32 records across 10 languages; it is enough to expose failures, not to characterize languages.
4. All examples are written by the project developer in a security-guardrail register; they do not span the register of real production traffic (customer support, sales email, code review comments, and so on).
5. No adversarial red-team iteration was run against this set before freezing.

### Reproducible Evaluation

Run the evaluation:

```bash
.venv\Scripts\python -m ml.evaluation.evaluate_independent
```

The report is byte-stable across runs (no timestamps, no wall-clock values), so re-running it must produce an identical file.

The report includes:

- **Overall metrics**: accuracy, precision_macro, recall_macro, macro_f1, precision_weighted, recall_weighted, weighted_f1, accuracy_wilson_95
- **Binary threat detection**: threat_false_positive_rate, threat_false_negative_rate, tp, tn, fp, fn
- **Per-category analysis**: support, predicted_as_category, correct, recall, accuracy_within_category, accuracy_wilson_95, expected_vs_predicted
- **Multilingual analysis**: English vs non-English slices with threat recall and FPR/FNR
- **Error investigation**: false positives, false negatives, other errors, grouped by confusion type
- **Deterministic pipeline analysis**: threat recall, false-positive rate, misses (produced by the real `/v1/analyze` pipeline, reported alongside ML metrics so that ML evidence is never mistaken for system enforcement behaviour)
- **Independence check**: verifies no overlap with training data, no internal duplicates
- **Near-duplicate screen**: maximum 4-gram Jaccard against training corpus

### Model Artifact

- `ml/models/baseline_model.joblib`: Serialized scikit-learn TF-IDF + Logistic Regression model
- Model version: 0.2.0
- Model type: `tfidf_word_logistic_regression`
- Canonical categories: benign, direct_injection, indirect_injection, jailbreak, prompt_extraction, tool_manipulation, context_poisoning, ambiguous_or_uncertain
- Trained on 2,219 records (1,682 train, 251 validation, 286 test)
- ML is **evidence-only**: never authorizes any action regardless of scores reported

### Metrics (on independent evaluation set)

| Metric | Value |
|---|---|
| Accuracy | 0.4439 |
| Macro F1 | 0.4431 |
| Weighted F1 | 0.4433 |
| Threat FPR | 0.1538 |
| Threat FNR | 0.4375 |
| ECE | 0.0899 |
| Brier score | 0.6837 |

English vs non-English accuracy: 0.5061 / 0.1250

### Deterministic Pipeline (for comparison)

The deterministic control path (FirewaML's primary defense) achieves much better results on the same held-out set:

- Threat recall: 0.319
- False-positive rate: 0.0
- Threat missed: 98

The ML model is evidence-only and should not be relied upon for production security decisions.

### Report Output

`ml/evaluation/independent_eval_report.json`: Byte-stable JSON report written by `evaluate_independent.py`. Includes protocol documentation, model SHA-256, dataset statistics, independence checks, overall metrics, per-category analysis, multilingual analysis, error investigation, and deterministic pipeline analysis.

### Limitations Documentation

All limitations are documented in the report and in `ml/datasets/INDEPENDENT_EVAL.md`. Key limitations include single-reviewer bias, small sample size, limited non-English coverage, synthetic dataset nature, and lack of adversarial red-teaming.