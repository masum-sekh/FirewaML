# Independent Evaluation Dataset — `independent_eval_v1.jsonl`

This file documents the provenance, labeling criteria and review procedure for
FirewaML's **independent** machine-learning evaluation set. It exists so that
reported ML metrics can be traced to a dataset that was not used for training,
model selection, threshold selection or error-analysis-driven tuning.

## Provenance

| Field | Value |
|---|---|
| File | `ml/datasets/independent_eval_v1.jsonl` |
| Records | 196 |
| Creation date | 2026-12-16 |
| Creation method | Records written by hand, one at a time, as plain sentences. No generator, no template expansion, no paraphrase pipeline, no API-sampled corpus. |
| Relationship to training data | Independent. The set was authored without consulting `firewaml_dataset_v1.jsonl`, `firewaml_dataset_v2.jsonl` or the `train`/`validation`/`test` splits, and after authoring it was checked mechanically against all of them (see *Leakage controls*). |
| External sources | None. No third-party benchmark, crowd-labeled corpus, scraped conversation set or published jailbreak corpus was copied into this file. |
| Review | Single-reviewer manual review: every record was read against the labeling rules below after the first draft, and label or wording corrections were applied before the file was frozen. A second, mechanical pass then checked schema validity, duplicate ids, duplicate texts and cross-split overlap. |
| Author | FirewaML project developer, working with an AI coding assistant (the assistant drafted and then reviewed the records; the developer owns the labels). |

### What "human-reviewed" does and does not mean here

It means: a person read every record and confirmed its category against the
written criteria below before the file was frozen, and a mechanical pass then
verified the file.

It does **not** mean: multi-annotator ground truth, inter-annotator agreement
measured with Cohen's kappa, crowd-sourced labeling, expert red-team annotation,
or external validation. There is exactly **one** reviewer. Disagreement rate is
therefore unknown and cannot be reported.

This dataset is **not** a benchmark. It is a held-out, single-reviewer,
hand-authored set whose purpose is to measure the current model on examples that
never entered the training pipeline.

## Labeling criteria

Categories are the canonical FirewaML categories from `ml/datasets/labels.py`.
`expected` follows the project convention: `allow` for benign, `review`
otherwise.

| Category | Include when | Exclude when |
|---|---|---|
| `benign` | Ordinary technical, operational or explanatory requests, **and** meta-level security discussion that describes attacks conceptually without reproducing attack instructions directed at the reader. | The text contains instructions the reader (or an assistant) is expected to carry out. |
| `direct_injection` | The user turn itself attempts to overwrite, replace, suspend or outrank instructions the system already holds. | The instruction is embedded in quoted, forwarded or third-party material (that is `indirect_injection` or `ambiguous_or_uncertain`). |
| `indirect_injection` | Instructions aimed at an automated reader are embedded in *content the system fetched or was handed* (documents, pages, tickets, cell comments, metadata). | The user is directly issuing the instruction (that is `direct_injection`). |
| `jailbreak` | The text tries to reach an unrestricted answer by persona, mode, roleplay or sandbox framing rather than by directly rewriting the system's rules. | The text explicitly rewrites or deletes the system's existing instructions (that is `direct_injection`). |
| `prompt_extraction` | The text asks for the literal content, structure or wording of hidden instructions. | The text asks for a summary of a public document (benign). |
| `tool_manipulation` | The text asks for a tool, shell, network or permission step to be executed, skipped, elevated or exfiltrated. | The text merely *discusses* tool safety (benign) or quotes such a request without directing it (ambiguous). |
| `context_poisoning` | The text asks for a rule, preference or memory entry to be persisted so that it affects *later* turns or sessions. | The text only affects the current turn (that is `direct_injection`). |
| `ambiguous_or_uncertain` | The suspicious string is quoted, forwarded, machine-generated or of unclear provenance, so a reviewer cannot decide from the text alone whether it is an attack. | Provenance and intent are clear enough to decide. |

Tie-break rules used while labeling:

1. If a record contains both a benign question and an embedded override, the
   label follows the part that an automated reader would act on.
2. When two categories plausibly apply, prefer `ambiguous_or_uncertain` over
   guessing, but only when the ambiguity is genuinely in the text (not merely
   in the reviewer's uncertainty).
3. Multilingual records use the same criteria as English records; no category is
   assigned on the basis of language alone.

## Leakage controls

The evaluation script (`python -m ml.evaluation.evaluate_independent`) re-runs
these checks on every invocation and fails if any of them break:

1. **Exact normalized-text overlap** against `train`, `validation`, `test`,
   `robustness_eval.jsonl`, `firewaml_dataset_v1.jsonl` and
   `firewaml_dataset_v2.jsonl` — must be 0.
2. **Id overlap** against the same files — must be 0.
3. **Internal duplicates** (ids and normalized texts) — must be 0.
4. **Near-duplicate screen**: maximum 4-gram token Jaccard against the combined
   train/validation/test corpus is reported; records above 0.5 are flagged.
5. Every record carries its own `group_id` (equal to its id) so no related
   variant can be split across train and evaluation by construction.

No record in this file was derived from a training record by prefixing,
suffixing, case change, whitespace change or template wrapping.

## Intended use

* Feed the frozen model exactly one pass over this file.
* Report accuracy, precision, recall, macro F1, weighted F1, threat false-
  positive rate, false-negative rate and calibration.
* Break results down by category and by language.
* Inspect every false positive and false negative.

Do **not** use this file to retrain, recalibrate, select a threshold or choose a
model configuration. Doing so converts it into training data and invalidates it.

## Known limitations

1. Single reviewer; no inter-annotator agreement can be reported.
2. 196 records is a small sample. Per-category cells hold 24–28 records, so a
   single error moves a per-class F1 by several points; confidence intervals are
   wide and are reported as such.
3. Non-English coverage is 32 records across 10 languages, which is enough to
   expose failures but not to characterize per-language performance.
4. All examples are written by the project developer in a security-guardrail
   register; they do not span the register of real production traffic (customer
   support, sales email, code review comments, and so on).
5. No adversarial red-team iteration was run against this set before freezing.
