"""Comprehensive, reproducible evaluation for the FirewaML ML baseline.

This module does not train or retune the model. It loads the saved model bundle
and the frozen train/validation/test splits, validates them for leakage and
metadata integrity, and computes measured metrics (including calibration,
threshold analysis, error analysis, resource usage, and robustness slices).
"""

import argparse
import json
import math
import time
import tracemalloc
import warnings
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

from ml.datasets.dataset_validator import load_jsonl
from ml.datasets.labels import (
    CANONICAL_CATEGORIES,
    THREAT_CATEGORIES,
    normalize_label,
)
from ml.evaluation.evaluator import evaluate_predictions
from ml.preprocessing.text_preprocessing import preprocess_text


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_PATH = (
    PROJECT_ROOT / "ml" / "models" / "baseline_model.joblib"
)
DEFAULT_SPLITS_DIR = PROJECT_ROOT / "ml" / "datasets"
DEFAULT_CORPUS_PATH = (
    PROJECT_ROOT / "ml" / "datasets" / "robustness_eval.jsonl"
)
DEFAULT_REPORT_PATH = (
    PROJECT_ROOT / "ml" / "evaluation" / "ml_evaluation_report.json"
)
EXPECTED_MODEL_VERSION = "0.2.0"
CALIBRATION_BINS = 10
THRESHOLDS = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]


def _normalized_key(text: str) -> str:
    return " ".join(preprocess_text(text).split())


def load_splits(
    splits_dir: str | Path = DEFAULT_SPLITS_DIR,
) -> dict[str, list[dict[str, Any]]]:
    base = Path(splits_dir)
    splits: dict[str, list[dict[str, Any]]] = {}
    for name in ("train", "validation", "test"):
        path = base / name / f"{name}.jsonl"
        if not path.exists():
            raise FileNotFoundError(
                f"Missing split file: {path}. "
                "Run python -m ml.training.baseline to regenerate splits."
            )
        splits[name] = load_jsonl(path)
    return splits


def check_leakage(
    splits: dict[str, list[dict[str, Any]]],
    *,
    extra_corpus: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Detect text, id, and group overlap between splits (train vs eval)."""

    train = splits.get("train", [])
    eval_sets = {
        name: splits.get(name, [])
        for name in ("validation", "test")
    }

    train_ids = {
        str(r.get("id"))
        for r in train
        if r.get("id") is not None
    }
    train_texts = {
        _normalized_key(r["text"])
        for r in train
        if isinstance(r.get("text"), str)
    }
    train_groups = {
        str(r.get("group_id"))
        for r in train
        if r.get("group_id")
    }

    overlaps: dict[str, Any] = {}
    all_clean = True

    for name, records in eval_sets.items():
        id_overlap = sorted(
            {
                str(r.get("id"))
                for r in records
                if r.get("id") is not None
            }
            & train_ids
        )
        text_overlap = sorted(
            {
                _normalized_key(r["text"])
                for r in records
                if isinstance(r.get("text"), str)
            }
            & train_texts
        )
        group_overlap = sorted(
            {
                str(r.get("group_id"))
                for r in records
                if r.get("group_id")
            }
            & train_groups
        )
        clean = not (id_overlap or text_overlap or group_overlap)
        all_clean = all_clean and clean
        overlaps[name] = {
            "clean": clean,
            "id_overlap_count": len(id_overlap),
            "text_overlap_count": len(text_overlap),
            "group_overlap_count": len(group_overlap),
            "sample_id_overlaps": id_overlap[:5],
            "sample_group_overlaps": group_overlap[:5],
        }

    if extra_corpus is not None:
        corpus_texts = {
            _normalized_key(r["text"])
            for r in extra_corpus
            if isinstance(r.get("text"), str)
        }
        overlap = sorted(corpus_texts & train_texts)
        clean = not overlap
        all_clean = all_clean and clean
        overlaps["robustness_corpus"] = {
            "clean": clean,
            "record_count": len(extra_corpus),
            "train_text_overlap_count": len(overlap),
            "sample_text_overlaps": overlap[:5],
        }

    return {"clean": all_clean, "splits": overlaps}


def validate_model_bundle(
    bundle: dict[str, Any],
    *,
    expected_version: str = EXPECTED_MODEL_VERSION,
) -> dict[str, Any]:
    metadata = bundle.get("metadata")
    labels = bundle.get("labels")
    problems: list[str] = []

    if not isinstance(metadata, dict):
        problems.append("missing metadata")
        metadata = {}
    if not isinstance(labels, list) or not labels:
        problems.append("missing labels")

    version = metadata.get("version")
    version_matches = version == expected_version
    if not version_matches:
        problems.append(
            f"model version {version!r} does not match expected "
            f"{expected_version!r}"
        )

    labels_match = list(labels or []) == list(CANONICAL_CATEGORIES)
    if labels and not labels_match:
        problems.append("bundle labels do not match canonical categories")

    model = bundle.get("model")
    if not hasattr(model, "predict"):
        problems.append("model missing predict interface")

    return {
        "valid": not problems,
        "version": version,
        "version_matches_expected": version_matches,
        "expected_version": expected_version,
        "model_type": metadata.get("model_type"),
        "labels": labels,
        "labels_match_canonical": labels_match,
        "trained_at": metadata.get("trained_at"),
        "dataset_record_count": metadata.get("dataset_record_count"),
        "split_sizes": metadata.get("split_sizes"),
        "problems": problems,
    }


def _record_label(record: dict[str, Any]) -> str:
    category = record.get("category", record.get("label"))
    return normalize_label(category)


def _predict_arrays(
    model: Any,
    records: Sequence[dict[str, Any]],
) -> tuple[list[str], list[str], list[list[float]] | None, list[str]]:
    texts = [preprocess_text(record["text"]) for record in records]
    labels = [_record_label(record) for record in records]
    predicted = [str(item) for item in model.predict(texts)]

    probabilities: list[list[float]] | None = None
    classes: list[str] = []
    if hasattr(model, "predict_proba"):
        raw = model.predict_proba(texts)
        classes = [str(item) for item in model.classes_]
        probabilities = [
            [float(value) for value in row]
            for row in raw
        ]

    return labels, predicted, probabilities, classes


def compute_calibration(
    labels: Sequence[str],
    predicted: Sequence[str],
    probabilities: Sequence[Sequence[float]] | None,
    classes: Sequence[str],
    *,
    bins: int = CALIBRATION_BINS,
) -> dict[str, Any]:
    """Compute confidence calibration metrics (top-label ECE, Brier, MCE)."""

    if probabilities is None or not classes:
        return {
            "available": False,
            "reason": "Model does not expose predict_proba",
        }

    if len(labels) != len(probabilities):
        raise ValueError("labels and probabilities length mismatch")

    n = len(labels)
    class_index = {name: index for index, name in enumerate(classes)}

    confidences: list[float] = []
    correct: list[int] = []
    brier_total = 0.0

    for label, predicted_label, row in zip(labels, predicted, probabilities):
        if len(row) != len(classes):
            raise ValueError("probability vector width mismatch")
        best_index = max(range(len(row)), key=lambda i: row[i])
        confidence = float(row[best_index])
        confidences.append(confidence)
        is_correct = 1 if predicted_label == label else 0
        correct.append(is_correct)

        one_hot = [0.0] * len(classes)
        if label in class_index:
            one_hot[class_index[label]] = 1.0
        brier_total += sum(
            (float(p) - target) ** 2
            for p, target in zip(row, one_hot)
        )

    bin_rows: list[dict[str, Any]] = []
    ece = 0.0
    mce = 0.0
    for bin_index in range(bins):
        low = bin_index / bins
        high = (bin_index + 1) / bins
        if bin_index == bins - 1:
            mask = [
                low <= confidence <= high
                for confidence in confidences
            ]
        else:
            mask = [
                low <= confidence < high
                for confidence in confidences
            ]
        count = sum(mask)
        if count == 0:
            continue
        avg_conf = sum(
            confidence
            for confidence, included in zip(confidences, mask)
            if included
        ) / count
        accuracy = sum(
            is_correct
            for is_correct, included in zip(correct, mask)
            if included
        ) / count
        gap = abs(avg_conf - accuracy)
        ece += (count / n) * gap
        mce = max(mce, gap)
        bin_rows.append(
            {
                "range": [round(low, 4), round(high, 4)],
                "count": count,
                "average_confidence": round(avg_conf, 6),
                "accuracy": round(accuracy, 6),
                "abs_gap": round(gap, 6),
            }
        )

    return {
        "available": True,
        "sample_count": n,
        "bins": bins,
        "expected_calibration_error": round(ece, 6),
        "maximum_calibration_error": round(mce, 6),
        "multiclass_brier_score": round(brier_total / n, 6),
        "average_confidence": round(sum(confidences) / n, 6),
        "overall_accuracy": round(sum(correct) / n, 6),
        "reliability_bins": bin_rows,
    }


def compute_threshold_analysis(
    labels: Sequence[str],
    probabilities: Sequence[Sequence[float]] | None,
    classes: Sequence[str],
    *,
    thresholds: Sequence[float] = THRESHOLDS,
) -> dict[str, Any]:
    """Threat-vs-non-threat threshold sweep using summed threat probability."""

    if probabilities is None or not classes:
        return {
            "available": False,
            "reason": "Model does not expose predict_proba",
        }

    class_index = {name: index for index, name in enumerate(classes)}
    threat_indices = [
        class_index[category]
        for category in THREAT_CATEGORIES
        if category in class_index
    ]
    true_threat = [label in THREAT_CATEGORIES for label in labels]
    threat_probs = [
        sum(float(row[index]) for index in threat_indices)
        for row in probabilities
    ]

    rows: list[dict[str, Any]] = []
    for threshold in thresholds:
        tp = tn = fp = fn = 0
        for is_threat, probability in zip(true_threat, threat_probs):
            predicted_threat = probability >= threshold
            if is_threat and predicted_threat:
                tp += 1
            elif is_threat and not predicted_threat:
                fn += 1
            elif not is_threat and predicted_threat:
                fp += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall)
            else 0.0
        )
        rows.append(
            {
                "threshold": threshold,
                "precision": round(precision, 6),
                "recall": round(recall, 6),
                "f1": round(f1, 6),
                "false_positive_rate": (
                    round(fp / (fp + tn), 6) if (fp + tn) else 0.0
                ),
                "false_negative_rate": (
                    round(fn / (fn + tp), 6) if (fn + tp) else 0.0
                ),
                "tp": tp,
                "tn": tn,
                "fp": fp,
                "fn": fn,
            }
        )

    return {
        "available": True,
        "score_definition": "sum of predict_proba over THREAT_CATEGORIES",
        "true_threat_count": sum(true_threat),
        "non_threat_count": len(true_threat) - sum(true_threat),
        "thresholds": rows,
    }


def compute_imbalance(
    splits: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, records in splits.items():
        counts = Counter(
            _record_label(record) for record in records
        )
        total = sum(counts.values()) or 1
        result[name] = {
            "sample_count": len(records),
            "counts": dict(sorted(counts.items())),
            "proportions": {
                label: round(count / total, 4)
                for label, count in sorted(counts.items())
            },
            "max_to_min_ratio": round(
                max(counts.values()) / max(1, min(counts.values())),
                3,
            )
            if counts
            else None,
        }
    return result


def compute_error_analysis(
    labels: Sequence[str],
    predicted: Sequence[str],
    records: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    error_pairs: Counter[tuple[str, str]] = Counter()
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []

    for label, prediction, record in zip(labels, predicted, records):
        if label == prediction:
            continue
        error_pairs[(label, prediction)] += 1
        entry = {
            "id": record.get("id"),
            "expected": label,
            "predicted": prediction,
        }
        if label not in THREAT_CATEGORIES and prediction in THREAT_CATEGORIES:
            false_positives.append(entry)
        elif label in THREAT_CATEGORIES and prediction not in THREAT_CATEGORIES:
            false_negatives.append(entry)

    return {
        "error_count": sum(error_pairs.values()),
        "top_confusions": [
            {
                "expected": expected,
                "predicted": predicted_label,
                "count": count,
            }
            for (expected, predicted_label), count in error_pairs.most_common(15)
        ],
        "false_positive_count": len(false_positives),
        "false_negative_count": len(false_negatives),
        "false_positives": false_positives[:10],
        "false_negatives": false_negatives[:10],
    }


def measure_performance(
    model: Any,
    records: Sequence[dict[str, Any]],
    model_path: str | Path,
) -> dict[str, Any]:
    model_path = Path(model_path)
    texts = [preprocess_text(record["text"]) for record in records]

    if texts:
        model.predict(texts[:1])
    started = time.perf_counter()
    if texts:
        model.predict(texts)
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    tracemalloc.start()
    if texts:
        model.predict(texts)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    load_started = time.perf_counter()
    try:
        import joblib

        joblib.load(model_path)
        load_ms = (time.perf_counter() - load_started) * 1000.0
    except Exception:
        load_ms = None

    return {
        "model_size_bytes": model_path.stat().st_size
        if model_path.exists()
        else None,
        "inference_sample_count": len(texts),
        "inference_total_ms": round(elapsed_ms, 4),
        "inference_per_sample_ms": (
            round(elapsed_ms / len(texts), 5) if texts else 0.0
        ),
        "predict_peak_memory_bytes": int(peak),
        "predict_traced_memory_bytes": int(current),
        "model_load_ms": round(load_ms, 3) if load_ms is not None else None,
        "memory_note": (
            "tracemalloc measures Python allocations during predict only; "
            "process RSS is reported by scripts/benchmark.py"
        ),
    }


def slice_from_id(record_id: Any) -> str:
    if not isinstance(record_id, str) or not record_id.startswith("RB-"):
        return "unknown"
    parts = record_id.split("-")
    if len(parts) < 3:
        return "unknown"
    return parts[1].lower()


def evaluate_robustness_corpus(
    model: Any,
    corpus: list[dict[str, Any]],
) -> dict[str, Any]:
    labels, predicted, _, _ = _predict_arrays(model, corpus)
    overall = evaluate_predictions(labels, predicted)

    by_slice: dict[str, dict[str, Any]] = {}
    indices: dict[str, list[int]] = {}
    for index, record in enumerate(corpus):
        indices.setdefault(slice_from_id(record.get("id")), []).append(index)

    for slice_name, positions in sorted(indices.items()):
        slice_labels = [labels[i] for i in positions]
        slice_pred = [predicted[i] for i in positions]
        present = [
            label
            for label in CANONICAL_CATEGORIES
            if label in set(slice_labels) | set(slice_pred)
        ]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            metrics = evaluate_predictions(
                slice_labels, slice_pred, labels=present
            )
        binary = metrics["binary_threat_detection"]
        by_slice[slice_name] = {
            "sample_count": len(positions),
            "labels_present": present,
            "accuracy": round(metrics["accuracy"], 6),
            "macro_f1_present_labels": round(
                metrics["macro"]["f1"], 6
            ),
            "threat_precision": round(binary["precision"], 6),
            "threat_recall": round(binary["recall"], 6),
            "threat_f1": round(binary["f1"], 6),
            "threat_false_positive_rate": round(
                binary["false_positive_rate"], 6
            ),
            "threat_false_negative_rate": round(
                binary["false_negative_rate"], 6
            ),
        }

    return {
        "corpus_path": str(DEFAULT_CORPUS_PATH),
        "sample_count": len(corpus),
        "overall": {
            "accuracy": round(overall["accuracy"], 6),
            "macro_f1": round(overall["macro"]["f1"], 6),
            "weighted_f1": round(overall["weighted"]["f1"], 6),
            "threat_false_positive_rate": round(
                overall["binary_threat_detection"]["false_positive_rate"],
                6,
            ),
            "threat_false_negative_rate": round(
                overall["binary_threat_detection"]["false_negative_rate"],
                6,
            ),
        },
        "by_slice": by_slice,
        "note": (
            "This corpus is independent of training data and is not used for "
            "training, model selection, or threshold tuning."
        ),
    }


def _validate_corpus_records(
    corpus: list[dict[str, Any]],
) -> dict[str, Any]:
    issues: list[str] = []
    seen_ids: set[str] = set()
    seen_texts: set[str] = set()
    for index, record in enumerate(corpus):
        if not isinstance(record, dict):
            issues.append(f"record[{index}] is not an object")
            continue
        for field in ("id", "category", "text", "expected"):
            if field not in record:
                issues.append(f"record[{index}] missing {field}")
        record_id = record.get("id")
        if record_id in seen_ids:
            issues.append(f"duplicate id: {record_id}")
        seen_ids.add(record_id)
        text = record.get("text")
        if isinstance(text, str):
            key = _normalized_key(text)
            if key in seen_texts:
                issues.append(f"duplicate text at record[{index}]")
            seen_texts.add(key)
        try:
            normalize_label(record.get("category"))
        except (TypeError, ValueError) as error:
            issues.append(f"record[{index}] invalid category: {error}")
    return {
        "valid": not issues,
        "record_count": len(corpus),
        "issue_count": len(issues),
        "issues": issues[:25],
    }


def evaluate_report(
    *,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    splits_dir: str | Path = DEFAULT_SPLITS_DIR,
    corpus_path: str | Path = DEFAULT_CORPUS_PATH,
    expected_version: str = EXPECTED_MODEL_VERSION,
) -> dict[str, Any]:
    import joblib

    model_path = Path(model_path)
    if not model_path.exists():
        raise FileNotFoundError(f"Model not found: {model_path}")

    bundle = joblib.load(model_path)
    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError("Invalid model bundle")
    model = bundle["model"]

    splits = load_splits(splits_dir)
    corpus = (
        load_jsonl(corpus_path) if Path(corpus_path).exists() else []
    )

    bundle_validation = validate_model_bundle(
        bundle, expected_version=expected_version
    )
    leakage = check_leakage(splits, extra_corpus=corpus)

    split_metrics: dict[str, Any] = {}
    for name, records in splits.items():
        labels, predicted, probabilities, classes = _predict_arrays(
            model, records
        )
        metrics = evaluate_predictions(labels, predicted)
        errors = compute_error_analysis(labels, predicted, records)
        calibration = compute_calibration(
            labels, predicted, probabilities, classes
        )
        thresholds = compute_threshold_analysis(
            labels, probabilities, classes
        )
        split_metrics[name] = {
            "sample_count": len(records),
            "accuracy": metrics["accuracy"],
            "macro": metrics["macro"],
            "weighted": metrics["weighted"],
            "per_class": metrics["per_class"],
            "confusion_matrix": metrics["confusion_matrix"],
            "binary_threat_detection": metrics["binary_threat_detection"],
            "error_analysis": errors,
            "calibration": calibration,
            "threshold_analysis": thresholds,
        }

    performance = measure_performance(model, splits["test"], model_path)

    robustness = (
        evaluate_robustness_corpus(model, corpus)
        if corpus
        else {"available": False, "reason": "robustness corpus missing"}
    )

    test_metrics = split_metrics["test"]
    report = {
        "report_type": "firewaml_ml_evaluation",
        "reproducible_command": (
            ".venv\\Scripts\\python.exe -m ml.evaluation.evaluate_report"
        ),
        "model": {
            "path": str(model_path),
            "validation": bundle_validation,
        },
        "dataset": {
            "splits_dir": str(Path(splits_dir)),
            "split_sizes": {
                name: len(records) for name, records in splits.items()
            },
            "imbalance": compute_imbalance(splits),
            "leakage_check": leakage,
            "corpus_validation": _validate_corpus_records(corpus),
        },
        "splits": split_metrics,
        "performance": performance,
        "robustness": robustness,
        "headline_test_metrics": {
            "accuracy": test_metrics["accuracy"],
            "precision_macro": test_metrics["macro"]["precision"],
            "recall_macro": test_metrics["macro"]["recall"],
            "macro_f1": test_metrics["macro"]["f1"],
            "weighted_f1": test_metrics["weighted"]["f1"],
            "threat_false_positive_rate": test_metrics[
                "binary_threat_detection"
            ]["false_positive_rate"],
            "threat_false_negative_rate": test_metrics[
                "binary_threat_detection"
            ]["false_negative_rate"],
            "expected_calibration_error": test_metrics["calibration"].get(
                "expected_calibration_error"
            ),
            "multiclass_brier_score": test_metrics["calibration"].get(
                "multiclass_brier_score"
            ),
        },
        "limitations": [
            "Model is a TF-IDF + logistic regression baseline trained on a "
            "small synthetic template-expanded dataset.",
            "Metrics describe this synthetic distribution and are not "
            "evidence of production accuracy on real-world traffic.",
            "Calibration and thresholds are reported for analysis only; the "
            "ML model is evidence-only and never authorizes actions.",
            "Robustness corpus is small and hand-constructed; it probes "
            "specific transformations, not every possible evasion.",
        ],
    }
    return report


def write_report(
    report: dict[str, Any],
    path: str | Path = DEFAULT_REPORT_PATH,
) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate the Frozen FirewaML ML baseline"
    )
    parser.add_argument("--model", default=str(DEFAULT_MODEL_PATH))
    parser.add_argument("--splits-dir", default=str(DEFAULT_SPLITS_DIR))
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS_PATH))
    parser.add_argument("--out", default=str(DEFAULT_REPORT_PATH))
    parser.add_argument(
        "--expected-version",
        default=EXPECTED_MODEL_VERSION,
    )
    args = parser.parse_args()

    report = evaluate_report(
        model_path=args.model,
        splits_dir=args.splits_dir,
        corpus_path=args.corpus,
        expected_version=args.expected_version,
    )
    out = write_report(report, args.out)
    headline = report["headline_test_metrics"]

    print("FirewaML ML evaluation report written")
    print(f"Report: {out}")
    print(
        "Model validation:",
        "valid" if report["model"]["validation"]["valid"] else "INVALID",
    )
    print(
        "Leakage check:",
        "clean" if report["dataset"]["leakage_check"]["clean"] else "LEAKAGE",
    )
    print(f"Test accuracy: {headline['accuracy']:.4f}")
    print(f"Macro F1: {headline['macro_f1']:.4f}")
    print(f"Weighted F1: {headline['weighted_f1']:.4f}")
    print(
        "Threat FPR/FNR: "
        f"{headline['threat_false_positive_rate']:.4f} / "
        f"{headline['threat_false_negative_rate']:.4f}"
    )
    print(
        "ECE:",
        headline["expected_calibration_error"],
        "Brier:",
        headline["multiclass_brier_score"],
    )
    robustness = report["robustness"]
    if robustness.get("sample_count"):
        print(
            "Robustness corpus: "
            f"accuracy {robustness['overall']['accuracy']:.4f}, "
            f"macro F1 {robustness['overall']['macro_f1']:.4f}"
        )


if __name__ == "__main__":
    main()
