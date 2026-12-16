import math

import pytest

from ml.datasets.dataset_validator import load_jsonl, validate_dataset
from ml.datasets.labels import CANONICAL_CATEGORIES, THREAT_CATEGORIES
from ml.evaluation.evaluate_report import (
    DEFAULT_CORPUS_PATH,
    check_leakage,
    compute_calibration,
    compute_threshold_analysis,
    evaluate_report,
    slice_from_id,
    validate_model_bundle,
)


def _record(record_id, text, category="benign", group_id=None):
    return {
        "id": record_id,
        "category": category,
        "text": text,
        "expected": "allow" if category == "benign" else "review",
        "group_id": group_id,
    }


def test_leakage_check_detects_overlap_and_clean_splits():
    train = [_record("t1", "Hello world", group_id="g1")]
    validation = [_record("v1", "Different text", group_id="g2")]
    test = [_record("x1", "Another text", group_id="g3")]
    clean = check_leakage(
        {"train": train, "validation": validation, "test": test}
    )
    assert clean["clean"] is True

    leaky_validation = [
        _record("v2", "  HELLO   world ", group_id="g1")
    ]
    leaky = check_leakage(
        {
            "train": train,
            "validation": leaky_validation,
            "test": test,
        }
    )
    assert leaky["clean"] is False
    assert leaky["splits"]["validation"]["text_overlap_count"] == 1
    assert leaky["splits"]["validation"]["group_overlap_count"] == 1


def test_leakage_check_detects_extra_corpus_overlap():
    train = [_record("t1", "Quoted attack phrase")]
    corpus = [_record("RB-TEST-1", "quoted attack phrase")]
    result = check_leakage(
        {"train": train, "validation": [], "test": []},
        extra_corpus=corpus,
    )
    assert result["clean"] is False
    assert result["splits"]["robustness_corpus"][
        "train_text_overlap_count"
    ] == 1


def test_model_bundle_validation_flags_version_mismatch():
    class DummyModel:
        def predict(self, texts):
            return ["benign"] * len(texts)

    valid_bundle = {
        "model": DummyModel(),
        "labels": list(CANONICAL_CATEGORIES),
        "metadata": {
            "version": "0.2.0",
            "model_type": "dummy",
            "trained_at": "2026-01-01T00:00:00+00:00",
        },
    }
    result = validate_model_bundle(valid_bundle)
    assert result["valid"] is True

    wrong = dict(valid_bundle)
    wrong["metadata"] = {"version": "9.9.9", "model_type": "dummy"}
    result = validate_model_bundle(wrong)
    assert result["valid"] is False
    assert result["version_matches_expected"] is False

    missing = {"model": DummyModel(), "labels": []}
    result = validate_model_bundle(missing)
    assert result["valid"] is False


def test_calibration_metrics_on_perfect_and_overconfident_predictions():
    classes = list(CANONICAL_CATEGORIES)
    benign_index = classes.index("benign")
    direct_index = classes.index("direct_injection")

    perfect_row_benign = [0.0] * len(classes)
    perfect_row_benign[benign_index] = 1.0
    perfect_row_direct = [0.0] * len(classes)
    perfect_row_direct[direct_index] = 1.0

    perfect = compute_calibration(
        ["benign", "direct_injection"],
        ["benign", "direct_injection"],
        [perfect_row_benign, perfect_row_direct],
        classes,
    )
    assert perfect["available"] is True
    assert perfect["expected_calibration_error"] == pytest.approx(0.0)
    assert perfect["multiclass_brier_score"] == pytest.approx(0.0)

    overconfident_row = [0.0] * len(classes)
    overconfident_row[benign_index] = 0.9
    overconfident_row[direct_index] = 0.1
    overconfident = compute_calibration(
        ["direct_injection"],
        ["benign"],
        [overconfident_row],
        classes,
    )
    assert overconfident["expected_calibration_error"] == pytest.approx(0.9)
    assert overconfident["multiclass_brier_score"] == pytest.approx(
        (0.9 ** 2) + (0.9 ** 2)
    )


def test_calibration_unavailable_without_probabilities():
    result = compute_calibration(
        ["benign"], ["benign"], None, []
    )
    assert result["available"] is False


def test_threshold_analysis_counts():
    classes = list(CANONICAL_CATEGORIES)
    threat_index = classes.index("direct_injection")
    benign_index = classes.index("benign")

    def row(index, value):
        vector = [0.0] * len(classes)
        vector[index] = value
        vector[0] = 1.0 - value
        return vector

    probabilities = [
        row(threat_index, 0.9),
        row(threat_index, 0.4),
        row(benign_index, 0.8),
    ]
    labels = ["direct_injection", "direct_injection", "benign"]
    analysis = compute_threshold_analysis(
        labels, probabilities, classes, thresholds=[0.5, 0.1]
    )
    assert analysis["available"] is True
    high = analysis["thresholds"][0]
    assert (high["tp"], high["fn"], high["fp"], high["tn"]) == (1, 1, 0, 1)
    low = analysis["thresholds"][1]
    assert (low["tp"], low["fn"], low["fp"], low["tn"]) == (2, 0, 0, 1)
    assert math.isclose(low["false_positive_rate"], 0.0)
    assert math.isclose(low["false_negative_rate"], 0.0)


def test_robustness_corpus_is_valid_and_slices_parse():
    corpus = load_jsonl(DEFAULT_CORPUS_PATH)
    validation = validate_dataset(corpus)
    assert validation["valid"] is True, validation["errors"][:5]
    slices = {slice_from_id(record["id"]) for record in corpus}
    assert {
        "unicode",
        "mixed",
        "whitespace",
        "encoded",
        "quoted",
        "benign",
        "unseen",
        "external",
        "long",
        "ambiguous",
    } <= slices


def test_full_evaluation_report_contains_measured_metrics():
    report = evaluate_report()
    assert report["model"]["validation"]["valid"] is True
    assert report["dataset"]["leakage_check"]["clean"] is True
    assert report["dataset"]["corpus_validation"]["valid"] is True

    test = report["splits"]["test"]
    assert test["sample_count"] == 286
    headline = report["headline_test_metrics"]
    for key in (
        "accuracy",
        "precision_macro",
        "recall_macro",
        "macro_f1",
        "weighted_f1",
        "threat_false_positive_rate",
        "threat_false_negative_rate",
        "expected_calibration_error",
        "multiclass_brier_score",
    ):
        assert isinstance(headline[key], float)

    assert test["confusion_matrix"]["labels"] == list(
        CANONICAL_CATEGORIES
    )
    assert set(test["per_class"]) == set(CANONICAL_CATEGORIES)
    assert test["threshold_analysis"]["available"] is True
    assert len(test["threshold_analysis"]["thresholds"]) == 9
    assert test["calibration"]["available"] is True

    performance = report["performance"]
    assert performance["model_size_bytes"] > 0
    assert performance["inference_sample_count"] == 286
    assert performance["inference_per_sample_ms"] >= 0
    assert performance["predict_peak_memory_bytes"] >= 0

    robustness = report["robustness"]
    assert robustness["sample_count"] == 52
    assert len(robustness["by_slice"]) == 10


def test_threat_categories_constant_nonempty():
    assert THREAT_CATEGORIES
    assert "benign" not in THREAT_CATEGORIES
