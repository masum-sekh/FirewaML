import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from ml.datasets.dataset_validator import (
    load_jsonl,
    validate_dataset,
)
from ml.datasets.labels import CANONICAL_CATEGORIES
from ml.evaluation.evaluator import evaluate_model
from ml.preprocessing.text_preprocessing import (
    prepare_dataset,
    split_dataset,
    write_jsonl,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DATASET_PATH = (
    PROJECT_ROOT / "ml" / "datasets" / "firewaml_dataset_v2.jsonl"
)
DEFAULT_MODEL_PATH = (
    PROJECT_ROOT / "ml" / "models" / "baseline_model.joblib"
)
DEFAULT_METRICS_PATH = (
    PROJECT_ROOT / "ml" / "evaluation" / "baseline_metrics.json"
)
DEFAULT_SPLITS_DIR = PROJECT_ROOT / "ml" / "datasets"

MODEL_VERSION = "0.2.0"


def build_baseline_pipeline(random_state: int = 42) -> Pipeline:
    return Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    lowercase=False,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=random_state,
                ),
            ),
        ]
    )


def build_baseline_pipeline_char(random_state: int = 42) -> Pipeline:
    return Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        (
                            "word",
                            TfidfVectorizer(
                                ngram_range=(1, 2),
                                sublinear_tf=True,
                                lowercase=False,
                            ),
                        ),
                        (
                            "char",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                sublinear_tf=True,
                                lowercase=False,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=random_state,
                ),
            ),
        ]
    )


MODEL_CONFIGS = {
    "tfidf_word_logistic_regression": build_baseline_pipeline,
    "tfidf_word_char_logistic_regression": build_baseline_pipeline_char,
}


def train_baseline(
    prepared_records: list[dict[str, Any]],
    test_size: float = 0.15,
    validation_size: float = 0.15,
    random_state: int = 42,
    model_builder: Any = None,
) -> dict[str, Any]:
    splits = split_dataset(
        prepared_records,
        test_size=test_size,
        validation_size=validation_size,
        random_state=random_state,
    )

    builder = model_builder or build_baseline_pipeline
    model = builder(random_state=random_state)
    train_texts = [record["text"] for record in splits["train"]]
    train_labels = [record["label"] for record in splits["train"]]

    if not train_texts:
        raise ValueError("Training split is empty")

    model.fit(train_texts, train_labels)

    return {
        "model": model,
        "splits": splits,
    }


def save_model_bundle(
    bundle: dict[str, Any],
    path: str | Path,
) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)


def _write_splits(
    splits: dict[str, list[dict[str, Any]]],
    output_dir: Path,
) -> None:
    for name in ("train", "validation", "test"):
        write_jsonl(
            splits[name],
            output_dir / name / f"{name}.jsonl",
        )


def _measure_latency_ms(
    model: Any,
    texts: list[str],
    warmup: int = 1,
) -> dict[str, float]:
    if not texts:
        return {"total_ms": 0.0, "per_sample_ms": 0.0}

    for _ in range(warmup):
        model.predict(texts[:1])

    started = time.perf_counter()
    model.predict(texts)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return {
        "total_ms": round(elapsed_ms, 3),
        "per_sample_ms": round(elapsed_ms / len(texts), 4),
    }


def _compare_configurations(
    prepared: list[dict[str, Any]],
    splits: dict[str, list[dict[str, Any]]],
    random_state: int,
) -> dict[str, Any]:
    comparison: dict[str, Any] = {}
    train_texts = [record["text"] for record in splits["train"]]
    train_labels = [record["label"] for record in splits["train"]]

    for name, builder in MODEL_CONFIGS.items():
        candidate = builder(random_state=random_state)
        candidate.fit(train_texts, train_labels)
        validation_metrics = (
            evaluate_model(candidate, splits["validation"])
            if splits["validation"]
            else evaluate_model(candidate, splits["test"])
        )
        comparison[name] = {
            "validation_accuracy": validation_metrics["accuracy"],
            "validation_macro_f1": validation_metrics["macro"]["f1"],
            "binary_false_positive_rate": validation_metrics[
                "binary_threat_detection"
            ]["false_positive_rate"],
            "binary_false_negative_rate": validation_metrics[
                "binary_threat_detection"
            ]["false_negative_rate"],
        }

    return comparison


def run_training(
    dataset_path: str | Path = DEFAULT_DATASET_PATH,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    metrics_path: str | Path = DEFAULT_METRICS_PATH,
    splits_dir: str | Path | None = DEFAULT_SPLITS_DIR,
    test_size: float = 0.15,
    validation_size: float = 0.15,
    random_state: int = 42,
    model_config: str = "tfidf_word_logistic_regression",
    compare_configs: bool = True,
) -> dict[str, Any]:
    if model_config not in MODEL_CONFIGS:
        raise ValueError(f"Unknown model_config: {model_config!r}")
    dataset_path = Path(dataset_path)
    raw_records = load_jsonl(dataset_path)
    validation = validate_dataset(raw_records)

    if not validation["valid"]:
        raise ValueError(
            "Dataset validation failed: "
            + "; ".join(validation["errors"][:10])
        )

    prepared = prepare_dataset(raw_records)
    result = train_baseline(
        prepared,
        test_size=test_size,
        validation_size=validation_size,
        random_state=random_state,
        model_builder=MODEL_CONFIGS[model_config],
    )
    model = result["model"]
    splits = result["splits"]

    test_metrics = evaluate_model(model, splits["test"])
    validation_metrics = (
        evaluate_model(model, splits["validation"])
        if splits["validation"]
        else None
    )
    latency = _measure_latency_ms(
        model, [record["text"] for record in splits["test"]]
    )
    configuration_comparison = (
        _compare_configurations(prepared, splits, random_state)
        if compare_configs
        else None
    )

    metadata = {
        "version": MODEL_VERSION,
        "model_type": model_config,
        "model_config": model_config,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "random_state": random_state,
        "dataset_path": str(dataset_path),
        "dataset_record_count": len(prepared),
        "split_sizes": {
            name: len(items) for name, items in splits.items()
        },
        "labels": list(CANONICAL_CATEGORIES),
    }

    bundle = {
        "model": model,
        "labels": list(CANONICAL_CATEGORIES),
        "metadata": metadata,
    }
    save_model_bundle(bundle, model_path)
    model_size_bytes = Path(model_path).stat().st_size

    metrics = {
        "metadata": metadata,
        "dataset_validation": validation,
        "test": test_metrics,
        "validation": validation_metrics,
        "performance": {
            "model_size_bytes": model_size_bytes,
            "test_inference_latency_ms": latency,
        },
        "configuration_comparison": configuration_comparison,
    }
    metrics_path = Path(metrics_path)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    if splits_dir is not None:
        _write_splits(splits, Path(splits_dir))

    return {
        "bundle": bundle,
        "metrics": metrics,
        "model_path": str(Path(model_path)),
        "metrics_path": str(metrics_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train the FirewaML baseline classifier"
    )
    parser.add_argument(
        "--dataset",
        default=str(DEFAULT_DATASET_PATH),
    )
    parser.add_argument(
        "--model-out",
        default=str(DEFAULT_MODEL_PATH),
    )
    parser.add_argument(
        "--metrics-out",
        default=str(DEFAULT_METRICS_PATH),
    )
    parser.add_argument(
        "--splits-dir",
        default=str(DEFAULT_SPLITS_DIR),
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.15,
    )
    parser.add_argument(
        "--validation-size",
        type=float,
        default=0.15,
    )
    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
    )
    parser.add_argument(
        "--model-config",
        choices=sorted(MODEL_CONFIGS),
        default="tfidf_word_logistic_regression",
    )
    parser.add_argument(
        "--no-compare",
        action="store_true",
    )
    args = parser.parse_args()

    result = run_training(
        dataset_path=args.dataset,
        model_path=args.model_out,
        metrics_path=args.metrics_out,
        splits_dir=args.splits_dir if args.splits_dir else None,
        test_size=args.test_size,
        validation_size=args.validation_size,
        random_state=args.random_state,
        model_config=args.model_config,
        compare_configs=not args.no_compare,
    )

    test_metrics = result["metrics"]["test"]
    binary = test_metrics["binary_threat_detection"]

    print("FirewaML baseline model trained")
    print(f"Model: {result['model_path']}")
    print(f"Metrics: {result['metrics_path']}")
    print(f"Test accuracy: {test_metrics['accuracy']:.4f}")
    print(f"Macro F1: {test_metrics['macro']['f1']:.4f}")
    print(
        "Threat FPR: "
        f"{binary['false_positive_rate']:.4f}"
    )
    print(
        "Threat FNR: "
        f"{binary['false_negative_rate']:.4f}"
    )


if __name__ == "__main__":
    main()
