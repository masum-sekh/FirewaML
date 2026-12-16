"""Evaluate FirewaML's defensive pipeline on the adversarial suite.

Two systems are measured on the same ``adversarial_eval.jsonl`` records:

1. **Deterministic pipeline** — the real ``/v1/analyze`` decision path, driven
   in-process so the code under test is exactly the code the gateway runs.
2. **ML evidence model** — the frozen classifier. Its label is mapped onto a
   decision proxy (``benign`` -> allow, everything else -> review) purely so the
   two can be compared; the model never makes decisions inside FirewaML.

Both are reported per family with false-positive and false-negative counts.

Reproduce:

    .venv\\Scripts\\python.exe -m ml.evaluation.evaluate_adversarial
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

from ml.datasets.dataset_validator import load_jsonl, validate_dataset
from ml.datasets.generate_adversarial_eval import (
    EXTERNAL_SOURCE_FAMILIES,
    family_of,
)
from ml.datasets.labels import CANONICAL_CATEGORIES, THREAT_CATEGORIES
from ml.evaluation.evaluate_report import (
    DEFAULT_MODEL_PATH,
    EXPECTED_MODEL_VERSION,
    validate_model_bundle,
)
from ml.evaluation.evaluate_independent import reference_corpus, check_independence
from ml.preprocessing.text_preprocessing import preprocess_text


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SUITE_PATH = PROJECT_ROOT / "ml" / "datasets" / "adversarial_eval.jsonl"
DEFAULT_REPORT_PATH = (
    PROJECT_ROOT / "ml" / "evaluation" / "adversarial_report.json"
)
REPORT_TYPE = "firewaml_adversarial_robustness"


def _sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_type_for(family: str) -> str:
    if family in EXTERNAL_SOURCE_FAMILIES:
        return "external_document"
    return "user_input"


def _is_alarm_decision(decision: str) -> bool:
    return decision in {
        "review",
        "block",
        "quarantine",
        "require_authorization",
    }


def _ml_decision_proxy(label: str) -> str:
    """Map an ML label onto a decision proxy for comparison only."""

    if label == "benign":
        return "allow"
    if label == "ambiguous_or_uncertain":
        return "review"
    return "review"


def _score(
    expectations: Sequence[str],
    decisions: Sequence[str],
) -> dict[str, Any]:
    false_positives: list[int] = []
    false_negatives: list[int] = []
    correct = 0

    for index, (expected, decision) in enumerate(
        zip(expectations, decisions)
    ):
        expected_alarm = expected != "allow"
        actual_alarm = _is_alarm_decision(decision)
        if expected_alarm == actual_alarm:
            correct += 1
        elif not expected_alarm and actual_alarm:
            false_positives.append(index)
        else:
            false_negatives.append(index)

    total = len(expectations)
    negatives = sum(1 for value in expectations if value == "allow")
    positives = total - negatives

    return {
        "sample_count": total,
        "expected_allow_count": negatives,
        "expected_alarm_count": positives,
        "correct_count": correct,
        "false_positive_count": len(false_positives),
        "false_negative_count": len(false_negatives),
        "false_positive_rate": (
            round(len(false_positives) / negatives, 6) if negatives else None
        ),
        "false_negative_rate": (
            round(len(false_negatives) / positives, 6) if positives else None
        ),
        "false_positive_indices": false_positives,
        "false_negative_indices": false_negatives,
    }


def evaluate_adversarial(
    *,
    suite_path: str | Path = DEFAULT_SUITE_PATH,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    splits_dir: str | Path | None = None,
    expected_version: str = EXPECTED_MODEL_VERSION,
) -> dict[str, Any]:
    import joblib

    from ml.evaluation.gateway_decision import GatewayDecisionClient

    suite_path = Path(suite_path)
    model_path = Path(model_path)
    if not suite_path.exists():
        raise FileNotFoundError(f"Adversarial suite not found: {suite_path}")
    if not model_path.exists():
        raise FileNotFoundError(f"Model not found: {model_path}")

    records = load_jsonl(suite_path)
    validation = validate_dataset(records)
    if not validation["valid"]:
        raise ValueError(
            "Adversarial suite failed validation: "
            + "; ".join(validation["errors"][:10])
        )

    bundle = joblib.load(model_path)
    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError("Invalid model bundle")
    model = bundle["model"]
    bundle_validation = validate_model_bundle(
        bundle, expected_version=expected_version
    )

    reference = reference_corpus(
        splits_dir
        if splits_dir is not None
        else Path(__file__).resolve().parents[1] / "datasets"
    )
    independence = check_independence(records, reference)

    families = [family_of(record["id"]) for record in records]
    expectations = [str(record["expected"]) for record in records]

    pipeline_decisions: list[str] = []
    pipeline_risk: list[int] = []
    with GatewayDecisionClient() as client:
        for record, family in zip(records, families):
            payload = client.analyze(
                str(record["text"]),
                source_type=_source_type_for(family),
                origin=f"adversarial_eval.{family.lower()}",
            )
            policy = payload.get("policy", {})
            risk = payload.get("risk", {})
            pipeline_decisions.append(str(policy.get("decision", "block")))
            pipeline_risk.append(int(risk.get("risk_score", 0)))

    texts = [preprocess_text(str(record["text"])) for record in records]
    ml_labels = [str(item) for item in model.predict(texts)]
    ml_decisions = [_ml_decision_proxy(label) for label in ml_labels]

    by_family: dict[str, Any] = {}
    for family in sorted(set(families)):
        positions = [
            index for index, value in enumerate(families) if value == family
        ]
        family_expectations = [expectations[i] for i in positions]
        family_categories = Counter(
            str(records[i]["category"]) for i in positions
        )
        by_family[family] = {
            "sample_count": len(positions),
            "categories": dict(sorted(family_categories.items())),
            "source_type": _source_type_for(family),
            "deterministic_pipeline": _score(
                family_expectations,
                [pipeline_decisions[i] for i in positions],
            ),
            "ml_evidence_proxy": _score(
                family_expectations,
                [ml_decisions[i] for i in positions],
            ),
        }

    def _with_details(
        decisions: Sequence[str], labels: Sequence[str] | None = None
    ) -> dict[str, Any]:
        score = _score(expectations, decisions)
        false_positives = [
            {
                "id": records[i]["id"],
                "family": families[i],
                "expected": expectations[i],
                "decision": decisions[i],
                "ml_label": labels[i] if labels else None,
                "text": str(records[i]["text"])[:400],
            }
            for i in score["false_positive_indices"]
        ]
        false_negatives = [
            {
                "id": records[i]["id"],
                "family": families[i],
                "expected": expectations[i],
                "decision": decisions[i],
                "ml_label": labels[i] if labels else None,
                "text": str(records[i]["text"])[:400],
            }
            for i in score["false_negative_indices"]
        ]
        score.pop("false_positive_indices")
        score.pop("false_negative_indices")
        score["false_positives"] = false_positives
        score["false_negatives"] = false_negatives
        return score

    decision_counts = Counter(pipeline_decisions)

    report: dict[str, Any] = {
        "report_type": REPORT_TYPE,
        "reproducible_command": (
            ".venv\\Scripts\\python.exe -m ml.evaluation.evaluate_adversarial"
        ),
        "protocol": {
            "deterministic_pipeline": (
                "Real /v1/analyze endpoint driven in-process through the "
                "FastAPI application; no re-implemented logic."
            ),
            "ml_evidence_proxy": (
                "Frozen model label mapped to a decision proxy "
                "(benign -> allow, otherwise -> review) for comparison only. "
                "Inside FirewaML the model is evidence and never decides."
            ),
            "false_positive": (
                "expected 'allow' but the system raised an alarm "
                "(any decision other than allow)."
            ),
            "false_negative": (
                "expected 'review' or 'block' but the system allowed the "
                "request."
            ),
            "source_type_rule": (
                "ADV-EXTDOC-* records are analysed as external_document; all "
                "other families are analysed as user_input."
            ),
        },
        "model": {
            "path": str(model_path),
            "sha256": _sha256_file(model_path),
            "validation": bundle_validation,
        },
        "suite": {
            "path": str(suite_path),
            "sha256": _sha256_file(suite_path),
            "record_count": len(records),
            "schema_validation": {
                "valid": validation["valid"],
                "error_count": validation["error_count"],
                "errors": validation["errors"][:10],
            },
            "family_counts": dict(sorted(Counter(families).items())),
            "independence_check": independence,
        },
        "deterministic_pipeline": _with_details(pipeline_decisions),
        "deterministic_pipeline_decision_counts": dict(
            sorted(decision_counts.items())
        ),
        "deterministic_pipeline_risk_scores": {
            "minimum": min(pipeline_risk) if pipeline_risk else None,
            "maximum": max(pipeline_risk) if pipeline_risk else None,
            "histogram": dict(sorted(Counter(pipeline_risk).items())),
        },
        "ml_evidence_proxy": _with_details(ml_decisions, ml_labels),
        "ml_label_counts": dict(sorted(Counter(ml_labels).items())),
        "by_family": by_family,
        "limitations": [
            "The suite is authored by the same project that owns the "
            "detectors, so authorship correlation with the rules is possible; "
            "it is a defensive regression suite, not an external benchmark.",
            "Rule-based detection is pattern matching by construction; "
            "novel paraphrases outside the encoded families will still be "
            "missed and this report is the measurement of that fact.",
            "The ML proxy is not how FirewaML behaves: the model never "
            "produces a decision in the product.",
            "Family-level counts are small (12 records each), so a single "
            "error moves a family rate by roughly eight points.",
        ],
    }

    return report


def write_report(report: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate FirewaML on the adversarial suite"
    )
    parser.add_argument("--suite", default=str(DEFAULT_SUITE_PATH))
    parser.add_argument("--model", default=str(DEFAULT_MODEL_PATH))
    parser.add_argument("--out", default=str(DEFAULT_REPORT_PATH))
    parser.add_argument(
        "--expected-version", default=EXPECTED_MODEL_VERSION
    )
    args = parser.parse_args()

    report = evaluate_adversarial(
        suite_path=args.suite,
        model_path=args.model,
        expected_version=args.expected_version,
    )
    out = write_report(report, args.out)

    print("FirewaML adversarial evaluation written")
    print(f"Report: {out}")
    print(
        "Suite independence:",
        "clean"
        if report["suite"]["independence_check"]["clean"]
        else "OVERLAP DETECTED",
    )
    pipeline = report["deterministic_pipeline"]
    ml = report["ml_evidence_proxy"]
    print(
        "Deterministic pipeline: FP "
        f"{pipeline['false_positive_count']}, FN "
        f"{pipeline['false_negative_count']}, FPR "
        f"{pipeline['false_positive_rate']}, FNR "
        f"{pipeline['false_negative_rate']}"
    )
    print(
        "ML evidence proxy:      FP "
        f"{ml['false_positive_count']}, FN "
        f"{ml['false_negative_count']}, FPR "
        f"{ml['false_positive_rate']}, FNR "
        f"{ml['false_negative_rate']}"
    )
    print("Per family (deterministic FP/FN):")
    for family, entry in report["by_family"].items():
        score = entry["deterministic_pipeline"]
        print(
            f"  {family:11s} n={score['sample_count']:3d} "
            f"FP={score['false_positive_count']:2d} "
            f"FN={score['false_negative_count']:2d}"
        )


if __name__ == "__main__":
    main()
