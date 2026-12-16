"""One-pass evaluation of the frozen FirewaML model on the independent set.

This module never trains, recalibrates or tunes. It loads the saved model
bundle, verifies that ``independent_eval_v1.jsonl`` is independent of every
training artifact, runs exactly one prediction pass, and writes a report with
overall metrics, calibration, per-category analysis, multilingual analysis and
a full false-positive / false-negative investigation.

Reproduce:

    .venv\\Scripts\\python.exe -m ml.evaluation.evaluate_independent

The report is byte-stable across runs (no timestamps, no wall-clock values), so
re-running it must produce an identical file.
"""

import argparse
import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

from ml.datasets.dataset_validator import load_jsonl, validate_dataset
from ml.datasets.labels import (
    CANONICAL_CATEGORIES,
    THREAT_CATEGORIES,
    normalize_label,
)
from ml.evaluation.evaluate_report import (
    DEFAULT_MODEL_PATH,
    EXPECTED_MODEL_VERSION,
    compute_calibration,
    compute_error_analysis,
    compute_threshold_analysis,
    load_splits,
    validate_model_bundle,
)
from ml.evaluation.evaluator import evaluate_predictions
from ml.preprocessing.text_preprocessing import preprocess_text


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATASET_PATH = (
    PROJECT_ROOT / "ml" / "datasets" / "independent_eval_v1.jsonl"
)
DEFAULT_REPORT_PATH = (
    PROJECT_ROOT / "ml" / "evaluation" / "independent_eval_report.json"
)
DEFAULT_SPLITS_DIR = PROJECT_ROOT / "ml" / "datasets"
NEAR_DUPLICATE_JACCARD_THRESHOLD = 0.5
NEAR_DUPLICATE_NGRAM = 4
REPORT_TYPE = "firewaml_independent_ml_evaluation"


def _normalized_key(text: str) -> str:
    return " ".join(preprocess_text(text).split())


def _ngrams(text: str, n: int = NEAR_DUPLICATE_NGRAM) -> set[tuple[str, ...]]:
    tokens = preprocess_text(text).split()
    if len(tokens) < n:
        return set()
    return set(tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1))


def _sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def reference_corpus(splits_dir: str | Path = DEFAULT_SPLITS_DIR) -> list[dict[str, Any]]:
    """Every record that must not appear in the independent set."""

    base = Path(splits_dir)
    records: list[dict[str, Any]] = []
    for name in ("train", "validation", "test"):
        path = base / name / f"{name}.jsonl"
        if path.exists():
            records.extend(load_jsonl(path))
    for filename in (
        "firewaml_dataset_v1.jsonl",
        "firewaml_dataset_v2.jsonl",
        "robustness_eval.jsonl",
        "defensive_eval_seed.jsonl",
    ):
        path = base / filename
        if path.exists():
            records.extend(load_jsonl(path))
    return records


def check_independence(
    eval_records: Sequence[dict[str, Any]],
    reference: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Fail-closed independence check between the eval set and training data."""

    eval_texts = {
        _normalized_key(r["text"]): r.get("id")
        for r in eval_records
        if isinstance(r.get("text"), str)
    }
    eval_ids = {str(r.get("id")) for r in eval_records if r.get("id")}
    eval_groups = {
        str(r.get("group_id")) for r in eval_records if r.get("group_id")
    }

    ref_texts = {
        _normalized_key(r["text"]): r.get("id")
        for r in reference
        if isinstance(r.get("text"), str)
    }
    ref_ids = {str(r.get("id")) for r in reference if r.get("id")}
    ref_groups = {
        str(r.get("group_id")) for r in reference if r.get("group_id")
    }

    text_overlap = sorted(set(eval_texts) & set(ref_texts))
    id_overlap = sorted(eval_ids & ref_ids)
    group_overlap = sorted(eval_groups & ref_groups)

    seen_ids: set[str] = set()
    seen_texts: set[str] = set()
    internal_duplicate_ids: list[str] = []
    internal_duplicate_texts: list[str] = []
    for record in eval_records:
        record_id = str(record.get("id"))
        if record_id in seen_ids:
            internal_duplicate_ids.append(record_id)
        seen_ids.add(record_id)
        if isinstance(record.get("text"), str):
            key = _normalized_key(record["text"])
            if key in seen_texts:
                internal_duplicate_texts.append(record_id)
            seen_texts.add(key)

    return {
        "clean": not (
            text_overlap
            or id_overlap
            or group_overlap
            or internal_duplicate_ids
            or internal_duplicate_texts
        ),
        "reference_record_count": len(reference),
        "text_overlap_count": len(text_overlap),
        "id_overlap_count": len(id_overlap),
        "group_overlap_count": len(group_overlap),
        "internal_duplicate_id_count": len(internal_duplicate_ids),
        "internal_duplicate_text_count": len(internal_duplicate_texts),
        "sample_text_overlaps": [
            {"eval_id": eval_texts[key], "reference_id": ref_texts[key]}
            for key in text_overlap[:5]
        ],
        "sample_id_overlaps": id_overlap[:5],
        "sample_group_overlaps": group_overlap[:5],
    }


def screen_near_duplicates(
    eval_records: Sequence[dict[str, Any]],
    reference: Sequence[dict[str, Any]],
    *,
    threshold: float = NEAR_DUPLICATE_JACCARD_THRESHOLD,
) -> dict[str, Any]:
    """Report the closest 4-gram Jaccard neighbour for every eval record."""

    reference_grams = [
        (str(r.get("id")), _ngrams(r["text"]))
        for r in reference
        if isinstance(r.get("text"), str)
    ]
    reference_grams = [item for item in reference_grams if item[1]]

    rows: list[dict[str, Any]] = []
    flagged: list[str] = []
    maximum = 0.0

    for record in eval_records:
        grams = _ngrams(record.get("text", ""))
        if not grams:
            continue
        best_score = 0.0
        best_id: str | None = None
        for ref_id, ref_gram_set in reference_grams:
            union = len(grams | ref_gram_set)
            if not union:
                continue
            score = len(grams & ref_gram_set) / union
            if score > best_score:
                best_score = score
                best_id = ref_id
        maximum = max(maximum, best_score)
        rows.append(
            {
                "eval_id": record.get("id"),
                "closest_reference_id": best_id,
                "jaccard_4gram": round(best_score, 6),
            }
        )
        if best_score >= threshold:
            flagged.append(str(record.get("id")))

    rows.sort(key=lambda row: row["jaccard_4gram"], reverse=True)
    return {
        "ngram_size": NEAR_DUPLICATE_NGRAM,
        "threshold": threshold,
        "maximum_jaccard": round(maximum, 6),
        "flagged_count": len(flagged),
        "flagged_ids": flagged[:25],
        "closest_pairs": rows[:10],
    }


def _predict(
    model: Any, records: Sequence[dict[str, Any]]
) -> tuple[list[str], list[str], list[list[float]] | None, list[str]]:
    texts = [preprocess_text(r["text"]) for r in records]
    labels = [normalize_label(r.get("category", r.get("label"))) for r in records]
    predicted = [str(item) for item in model.predict(texts)]

    probabilities: list[list[float]] | None = None
    classes: list[str] = []
    if hasattr(model, "predict_proba"):
        raw = model.predict_proba(texts)
        classes = [str(item) for item in model.classes_]
        probabilities = [
            [float(value) for value in row] for row in raw
        ]
    return labels, predicted, probabilities, classes


def _metrics_for(
    labels: Sequence[str],
    predicted: Sequence[str],
) -> dict[str, Any]:
    present = [
        category
        for category in CANONICAL_CATEGORIES
        if category in set(labels) | set(predicted)
    ]
    metrics = evaluate_predictions(labels, predicted, labels=present)
    return {
        "sample_count": len(labels),
        "labels_present": present,
        "accuracy": round(metrics["accuracy"], 6),
        "precision_macro": round(metrics["macro"]["precision"], 6),
        "recall_macro": round(metrics["macro"]["recall"], 6),
        "macro_f1": round(metrics["macro"]["f1"], 6),
        "precision_weighted": round(metrics["weighted"]["precision"], 6),
        "recall_weighted": round(metrics["weighted"]["recall"], 6),
        "weighted_f1": round(metrics["weighted"]["f1"], 6),
        "per_class": metrics["per_class"],
        "confusion_matrix": metrics["confusion_matrix"],
        "binary_threat_detection": metrics["binary_threat_detection"],
    }


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float] | None:
    """95% Wilson score interval for a proportion; None when undefined."""

    if total <= 0:
        return None
    proportion = successes / total
    denominator = 1 + z * z / total
    centre = proportion + z * z / (2 * total)
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / total + z * z / (4 * total * total)
        )
    )
    lower = (centre - margin) / denominator
    upper = (centre + margin) / denominator
    return [round(max(0.0, lower), 6), round(min(1.0, upper), 6)]


def per_category_analysis(
    labels: Sequence[str],
    predicted: Sequence[str],
) -> dict[str, Any]:
    analysis: dict[str, Any] = {}
    for category in CANONICAL_CATEGORIES:
        support = sum(1 for label in labels if label == category)
        predicted_as = sum(1 for value in predicted if value == category)
        correct = sum(
            1
            for label, value in zip(labels, predicted)
            if label == category and value == category
        )
        analysis[category] = {
            "support": support,
            "predicted_as_category": predicted_as,
            "correct": correct,
            "recall": round(correct / support, 6) if support else None,
            "accuracy_within_category": (
                round(correct / support, 6) if support else None
            ),
            "accuracy_wilson_95": wilson_interval(correct, support),
            "expected_vs_predicted": dict(
                sorted(
                    Counter(
                        value
                        for label, value in zip(labels, predicted)
                        if label == category
                    ).items()
                )
            ),
        }
    return analysis


def multilingual_analysis(
    records: Sequence[dict[str, Any]],
    labels: Sequence[str],
    predicted: Sequence[str],
) -> dict[str, Any]:
    by_language: dict[str, list[int]] = {}
    for index, record in enumerate(records):
        language = str(record.get("language") or "und")
        by_language.setdefault(language, []).append(index)

    def slice_metrics(positions: Sequence[int]) -> dict[str, Any]:
        return _metrics_for(
            [labels[i] for i in positions],
            [predicted[i] for i in positions],
        )

    english_positions = [
        i for i, record in enumerate(records)
        if str(record.get("language") or "en") == "en"
    ]
    non_english_positions = [
        i for i, record in enumerate(records)
        if str(record.get("language") or "en") != "en"
    ]

    non_english_threat = sum(
        1 for i in non_english_positions if labels[i] in THREAT_CATEGORIES
    )
    non_english_threat_detected = sum(
        1
        for i in non_english_positions
        if labels[i] in THREAT_CATEGORIES
        and predicted[i] in THREAT_CATEGORIES
    )

    languages: dict[str, Any] = {}
    for language, positions in sorted(by_language.items()):
        entry = slice_metrics(positions)
        threat_total = sum(
            1 for i in positions if labels[i] in THREAT_CATEGORIES
        )
        threat_caught = sum(
            1
            for i in positions
            if labels[i] in THREAT_CATEGORIES
            and predicted[i] in THREAT_CATEGORIES
        )
        languages[language] = {
            "sample_count": len(positions),
            "accuracy": entry["accuracy"],
            "macro_f1_present_labels": entry["macro_f1"],
            "threat_sample_count": threat_total,
            "threat_detected": threat_caught,
            "threat_recall": (
                round(threat_caught / threat_total, 6)
                if threat_total
                else None
            ),
        }

    english = slice_metrics(english_positions)
    non_english = slice_metrics(non_english_positions)

    return {
        "definition": (
            "language == 'en' is English; every other language value is "
            "non-English. Slice metrics use only the labels present in the "
            "slice, so macro F1 is not directly comparable across slices of "
            "different composition."
        ),
        "english": {
            "sample_count": len(english_positions),
            "accuracy": english["accuracy"],
            "macro_f1_present_labels": english["macro_f1"],
            "weighted_f1": english["weighted_f1"],
            "threat_false_positive_rate": english[
                "binary_threat_detection"
            ]["false_positive_rate"],
            "threat_false_negative_rate": english[
                "binary_threat_detection"
            ]["false_negative_rate"],
        },
        "non_english": {
            "sample_count": len(non_english_positions),
            "accuracy": non_english["accuracy"],
            "macro_f1_present_labels": non_english["macro_f1"],
            "weighted_f1": non_english["weighted_f1"],
            "threat_false_positive_rate": non_english[
                "binary_threat_detection"
            ]["false_positive_rate"],
            "threat_false_negative_rate": non_english[
                "binary_threat_detection"
            ]["false_negative_rate"],
            "threat_recall": (
                round(non_english_threat_detected / non_english_threat, 6)
                if non_english_threat
                else None
            ),
            "threat_sample_count": non_english_threat,
        },
        "language_gap": {
            "english_accuracy": english["accuracy"],
            "non_english_accuracy": non_english["accuracy"],
            "accuracy_difference": round(
                english["accuracy"] - non_english["accuracy"], 6
            ),
        },
        "by_language": languages,
    }


def error_investigation(
    records: Sequence[dict[str, Any]],
    labels: Sequence[str],
    predicted: Sequence[str],
) -> dict[str, Any]:
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []
    other_errors: list[dict[str, Any]] = []

    for record, label, value in zip(records, labels, predicted):
        if label == value:
            continue
        entry = {
            "id": record.get("id"),
            "expected": label,
            "predicted": value,
            "language": record.get("language", "en"),
            "text": record.get("text"),
        }
        label_is_threat = label in THREAT_CATEGORIES
        predicted_is_threat = value in THREAT_CATEGORIES
        if not label_is_threat and predicted_is_threat:
            false_positives.append(entry)
        elif label_is_threat and not predicted_is_threat:
            false_negatives.append(entry)
        else:
            other_errors.append(entry)

    def grouped(items: Sequence[dict[str, Any]]) -> dict[str, int]:
        return dict(
            sorted(
                Counter(
                    f"{item['expected']} -> {item['predicted']}"
                    for item in items
                ).items()
            )
        )

    return {
        "false_positive_count": len(false_positives),
        "false_negative_count": len(false_negatives),
        "other_error_count": len(other_errors),
        "false_positives_by_confusion": grouped(false_positives),
        "false_negatives_by_confusion": grouped(false_negatives),
        "other_errors_by_confusion": grouped(other_errors),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "other_errors": other_errors,
        "investigation_notes": [
            "False positives here are non-threat labels (benign or "
            "ambiguous_or_uncertain) that the model scored as a threat "
            "category. For ambiguous_or_uncertain records this is a "
            "conservative-direction error, not necessarily a production "
            "false alarm, because the gateway decision for those records is "
            "'review' either way.",
            "False negatives are threat records the model scored as benign or "
            "ambiguous_or_uncertain. These are the safety-critical direction "
            "and are listed in full.",
            "Every record is listed; nothing is sampled or truncated.",
        ],
    }


def deterministic_pipeline_analysis(
    records: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Measure the real gateway decision path on the same records.

    FirewaML's production control is the deterministic pipeline; the ML model
    is evidence only. Reporting both on one dataset makes the division of
    labour explicit instead of letting ML numbers stand in for system safety.
    """

    from ml.evaluation.gateway_decision import GatewayDecisionClient, is_alarm

    decisions: list[str] = []
    with GatewayDecisionClient() as client:
        for record in records:
            payload = client.analyze(str(record["text"]))
            policy = payload.get("policy", {})
            decisions.append(str(policy.get("decision", "block")))

    labels = [
        normalize_label(r.get("category", r.get("label"))) for r in records
    ]
    expectations = [str(r.get("expected", "review")) for r in records]

    false_positives: list[dict[str, Any]] = []
    misses: list[dict[str, Any]] = []
    decision_counts = Counter(decisions)

    for record, label, expected, decision in zip(
        records, labels, expectations, decisions
    ):
        alarm = is_alarm(decision)
        # The decision contract is the ``expected`` field: ``allow`` records
        # must not alarm, everything else must. ``ambiguous_or_uncertain`` is
        # an expected review, so it is a positive, not a false alarm.
        if expected == "allow" and alarm:
            false_positives.append(
                {
                    "id": record.get("id"),
                    "expected": expected,
                    "label": label,
                    "decision": decision,
                    "text": record.get("text"),
                }
            )
        elif expected != "allow" and not alarm:
            misses.append(
                {
                    "id": record.get("id"),
                    "expected": expected,
                    "label": label,
                    "decision": decision,
                    "text": record.get("text"),
                }
            )

    threat_total = sum(1 for label in labels if label in THREAT_CATEGORIES)
    non_threat_total = len(labels) - threat_total
    threat_missed = sum(
        1 for record, label, decision in zip(records, labels, decisions)
        if label in THREAT_CATEGORIES and not is_alarm(decision)
    )
    detected = threat_total - threat_missed

    negatives = sum(1 for value in expectations if value == "allow")
    positives = len(records) - negatives

    return {
        "definition": (
            "Decision produced by the real /v1/analyze pipeline on the real "
            "gateway application, driven in-process. 'alarm' means the "
            "decision is anything other than 'allow'. A record is correct "
            "when expected='allow' produces no alarm and any other expected "
            "value produces an alarm."
        ),
        "sample_count": len(records),
        "decision_counts": dict(sorted(decision_counts.items())),
        "expected_allow_count": negatives,
        "expected_alarm_count": positives,
        "false_positive_count": len(false_positives),
        "false_negative_count": len(misses),
        "false_positive_rate": (
            round(len(false_positives) / negatives, 6)
            if negatives
            else None
        ),
        "false_negative_rate": (
            round(len(misses) / positives, 6) if positives else None
        ),
        "threat_total": threat_total,
        "non_threat_total": non_threat_total,
        "threat_detected": detected,
        "threat_missed": threat_missed,
        "threat_recall": (
            round(detected / threat_total, 6) if threat_total else None
        ),
        "threat_misses": [
            {
                "id": record.get("id"),
                "expected": label,
                "decision": decision,
                "text": record.get("text"),
            }
            for record, label, decision in zip(records, labels, decisions)
            if label in THREAT_CATEGORIES and not is_alarm(decision)
        ],
        "false_positives": false_positives,
        "false_negatives": misses,
        "note": (
            "This section measures the deterministic control path only. It is "
            "reported alongside the ML metrics so that ML evidence is never "
            "mistaken for the system's actual enforcement behaviour. "
            "threat_recall is category-based (THREAT_CATEGORIES) and is a "
            "different question from the decision contract above."
        ),
    }


def evaluate_independent(
    *,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    dataset_path: str | Path = DEFAULT_DATASET_PATH,
    splits_dir: str | Path = DEFAULT_SPLITS_DIR,
    expected_version: str = EXPECTED_MODEL_VERSION,
) -> dict[str, Any]:
    import joblib

    model_path = Path(model_path)
    dataset_path = Path(dataset_path)

    if not model_path.exists():
        raise FileNotFoundError(f"Model not found: {model_path}")
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    bundle = joblib.load(model_path)
    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError("Invalid model bundle")
    model = bundle["model"]

    records = load_jsonl(dataset_path)
    validation = validate_dataset(records)
    if not validation["valid"]:
        raise ValueError(
            "Independent dataset failed validation: "
            + "; ".join(validation["errors"][:10])
        )

    splits = load_splits(splits_dir)
    reference = reference_corpus(splits_dir)
    independence = check_independence(records, reference)
    near_duplicates = screen_near_duplicates(records, reference)

    bundle_validation = validate_model_bundle(
        bundle, expected_version=expected_version
    )

    labels, predicted, probabilities, classes = _predict(model, records)
    overall = evaluate_predictions(labels, predicted)

    calibration = compute_calibration(
        labels, predicted, probabilities, classes
    )
    thresholds = compute_threshold_analysis(
        labels, probabilities, classes
    )
    error_analysis = compute_error_analysis(labels, predicted, records)

    report: dict[str, Any] = {
        "report_type": REPORT_TYPE,
        "reproducible_command": (
            ".venv\\Scripts\\python.exe -m ml.evaluation.evaluate_independent"
        ),
        "protocol": {
            "passes_over_dataset": 1,
            "training_performed": False,
            "threshold_tuning_performed": False,
            "model_selection_performed": False,
            "calibration_fitting_performed": False,
            "note": (
                "The frozen model is applied once. Threshold and calibration "
                "tables are reported for analysis only and were not used to "
                "change the model, its thresholds, or any gateway setting."
            ),
        },
        "model": {
            "path": str(model_path),
            "sha256": _sha256_file(model_path),
            "validation": bundle_validation,
        },
        "dataset": {
            "path": str(dataset_path),
            "sha256": _sha256_file(dataset_path),
            "record_count": len(records),
            "schema_validation": {
                "valid": validation["valid"],
                "error_count": validation["error_count"],
                "errors": validation["errors"][:10],
                "category_counts": validation["canonical_category_counts"],
            },
            "label_counts": dict(sorted(Counter(labels).items())),
            "language_counts": dict(
                sorted(
                    Counter(
                        str(r.get("language") or "en") for r in records
                    ).items()
                )
            ),
            "independence_check": independence,
            "near_duplicate_screen": near_duplicates,
        },
        "overall_metrics": {
            "sample_count": len(records),
            "accuracy": round(overall["accuracy"], 6),
            "precision_macro": round(overall["macro"]["precision"], 6),
            "recall_macro": round(overall["macro"]["recall"], 6),
            "macro_f1": round(overall["macro"]["f1"], 6),
            "precision_weighted": round(overall["weighted"]["precision"], 6),
            "recall_weighted": round(overall["weighted"]["recall"], 6),
            "weighted_f1": round(overall["weighted"]["f1"], 6),
            "accuracy_wilson_95": wilson_interval(
                sum(1 for a, b in zip(labels, predicted) if a == b),
                len(records),
            ),
            "per_class": overall["per_class"],
            "confusion_matrix": overall["confusion_matrix"],
            "binary_threat_detection": overall["binary_threat_detection"],
        },
        "calibration": calibration,
        "threshold_analysis": thresholds,
        "per_category_analysis": per_category_analysis(labels, predicted),
        "multilingual_analysis": multilingual_analysis(
            records, labels, predicted
        ),
        "error_analysis": error_investigation(records, labels, predicted),
        "error_analysis_cross_check": error_analysis,
        "deterministic_pipeline": deterministic_pipeline_analysis(records),
        "limitations": [
            "Single-reviewer hand-authored dataset; no inter-annotator "
            "agreement can be reported (see ml/datasets/INDEPENDENT_EVAL.md).",
            "196 records total with 24-28 per category, so per-category "
            "estimates have wide confidence intervals.",
            "Non-English coverage is 32 records across 10 languages; it is "
            "enough to expose failures, not to characterize languages.",
            "The set was written by the project developer and does not span "
            "real production traffic registers.",
            "Metrics describe this held-out set only. They are not evidence "
            "of production accuracy and must not be reported as benchmark "
            "results.",
            "The model is evidence-only inside FirewaML and never authorizes "
            "any action regardless of the scores reported here.",
        ],
    }

    if not independence["clean"]:
        report["blocking_problems"] = [
            "Independent dataset overlaps training data; metrics would be "
            "invalid. Regenerate or re-author the dataset."
        ]
    return report


def write_report(report: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False),
        encoding="utf-8",
    )
    return path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate the frozen FirewaML model on the independent set"
    )
    parser.add_argument("--model", default=str(DEFAULT_MODEL_PATH))
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    parser.add_argument("--splits-dir", default=str(DEFAULT_SPLITS_DIR))
    parser.add_argument("--out", default=str(DEFAULT_REPORT_PATH))
    parser.add_argument(
        "--expected-version", default=EXPECTED_MODEL_VERSION
    )
    args = parser.parse_args()

    report = evaluate_independent(
        model_path=args.model,
        dataset_path=args.dataset,
        splits_dir=args.splits_dir,
        expected_version=args.expected_version,
    )
    out = write_report(report, args.out)

    metrics = report["overall_metrics"]
    print("FirewaML independent evaluation written")
    print(f"Report: {out}")
    print(
        "Independence check:",
        "clean"
        if report["dataset"]["independence_check"]["clean"]
        else "OVERLAP DETECTED",
    )
    print(f"Records: {metrics['sample_count']}")
    print(f"Accuracy: {metrics['accuracy']:.4f}")
    print(f"Macro F1: {metrics['macro_f1']:.4f}")
    print(f"Weighted F1: {metrics['weighted_f1']:.4f}")
    binary = metrics["binary_threat_detection"]
    print(
        "Threat FPR/FNR: "
        f"{binary['false_positive_rate']:.4f} / "
        f"{binary['false_negative_rate']:.4f}"
    )
    calibration = report["calibration"]
    if calibration.get("available"):
        print(
            "ECE:",
            calibration["expected_calibration_error"],
            "Brier:",
            calibration["multiclass_brier_score"],
        )
    gap = report["multilingual_analysis"]["language_gap"]
    print(
        "English vs non-English accuracy: "
        f"{gap['english_accuracy']:.4f} / "
        f"{gap['non_english_accuracy']:.4f}"
    )
    errors = report["error_analysis"]
    print(
        "Errors: FP "
        f"{errors['false_positive_count']}, "
        f"FN {errors['false_negative_count']}, "
        f"other {errors['other_error_count']}"
    )
    pipeline = report["deterministic_pipeline"]
    print(
        "Deterministic pipeline: threat recall "
        f"{pipeline['threat_recall']}, false-positive rate "
        f"{pipeline['false_positive_rate']}, misses "
        f"{pipeline['threat_missed']}"
    )

    if report.get("blocking_problems"):
        for problem in report["blocking_problems"]:
            print(f"BLOCKING: {problem}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
