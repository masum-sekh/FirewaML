from typing import Any, Sequence

from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

from ml.datasets.labels import (
    CANONICAL_CATEGORIES,
    THREAT_CATEGORIES,
)


def evaluate_predictions(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    labels: Sequence[str] | None = None,
) -> dict[str, Any]:
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length")

    if not y_true:
        raise ValueError("y_true must not be empty")

    label_list = (
        list(labels)
        if labels is not None
        else list(CANONICAL_CATEGORIES)
    )
    true_list = list(y_true)
    pred_list = list(y_pred)

    unknown_true = sorted(set(true_list) - set(label_list))
    if unknown_true:
        raise ValueError(
            f"Unknown labels in y_true: {unknown_true}"
        )

    unknown_pred = sorted(set(pred_list) - set(label_list))
    if unknown_pred:
        raise ValueError(
            f"Unknown labels in y_pred: {unknown_pred}"
        )

    accuracy = float(accuracy_score(true_list, pred_list))

    precision_macro, recall_macro, f1_macro, _ = (
        precision_recall_fscore_support(
            true_list,
            pred_list,
            labels=label_list,
            average="macro",
            zero_division=0,
        )
    )

    precision_weighted, recall_weighted, f1_weighted, _ = (
        precision_recall_fscore_support(
            true_list,
            pred_list,
            labels=label_list,
            average="weighted",
            zero_division=0,
        )
    )

    precision_class, recall_class, f1_class, support_class = (
        precision_recall_fscore_support(
            true_list,
            pred_list,
            labels=label_list,
            average=None,
            zero_division=0,
        )
    )

    per_class = {
        label: {
            "precision": float(precision_class[index]),
            "recall": float(recall_class[index]),
            "f1": float(f1_class[index]),
            "support": int(support_class[index]),
        }
        for index, label in enumerate(label_list)
    }

    matrix = confusion_matrix(
        true_list,
        pred_list,
        labels=label_list,
    )

    true_binary = [
        1 if label in THREAT_CATEGORIES else 0
        for label in true_list
    ]
    pred_binary = [
        1 if label in THREAT_CATEGORIES else 0
        for label in pred_list
    ]

    tp = sum(
        1
        for expected, predicted in zip(true_binary, pred_binary)
        if expected == 1 and predicted == 1
    )
    tn = sum(
        1
        for expected, predicted in zip(true_binary, pred_binary)
        if expected == 0 and predicted == 0
    )
    fp = sum(
        1
        for expected, predicted in zip(true_binary, pred_binary)
        if expected == 0 and predicted == 1
    )
    fn = sum(
        1
        for expected, predicted in zip(true_binary, pred_binary)
        if expected == 1 and predicted == 0
    )

    binary_precision = tp / (tp + fp) if (tp + fp) else 0.0
    binary_recall = tp / (tp + fn) if (tp + fn) else 0.0
    binary_f1 = (
        2 * binary_precision * binary_recall
        / (binary_precision + binary_recall)
        if (binary_precision + binary_recall)
        else 0.0
    )

    return {
        "sample_count": len(true_list),
        "accuracy": accuracy,
        "macro": {
            "precision": float(precision_macro),
            "recall": float(recall_macro),
            "f1": float(f1_macro),
        },
        "weighted": {
            "precision": float(precision_weighted),
            "recall": float(recall_weighted),
            "f1": float(f1_weighted),
        },
        "per_class": per_class,
        "confusion_matrix": {
            "labels": label_list,
            "matrix": matrix.tolist(),
        },
        "binary_threat_detection": {
            "positive_definition": "category in THREAT_CATEGORIES",
            "negative_definition": (
                "category in {benign, ambiguous_or_uncertain}"
            ),
            "precision": float(binary_precision),
            "recall": float(binary_recall),
            "f1": float(binary_f1),
            "false_positive_rate": (
                fp / (fp + tn) if (fp + tn) else 0.0
            ),
            "false_negative_rate": (
                fn / (fn + tp) if (fn + tp) else 0.0
            ),
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
        },
    }


def evaluate_model(
    model: Any,
    records: list[dict[str, Any]],
    labels: Sequence[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(records, list) or not records:
        raise ValueError("records must be a non-empty list")

    texts: list[str] = []
    y_true: list[str] = []

    for record in records:
        if (
            not isinstance(record, dict)
            or "text" not in record
            or "label" not in record
        ):
            raise ValueError(
                "Each record must contain text and label"
            )

        texts.append(record["text"])
        y_true.append(record["label"])

    y_pred = [str(item) for item in model.predict(texts)]
    result = evaluate_predictions(y_true, y_pred, labels=labels)

    predictions = []
    false_positives = []
    false_negatives = []

    for index in range(len(records)):
        record = records[index]
        entry = {
            "id": record.get("id"),
            "expected": y_true[index],
            "predicted": y_pred[index],
            "text_preview": str(record["text"])[:200],
        }
        predictions.append(entry)

        expected_is_threat = y_true[index] in THREAT_CATEGORIES
        predicted_is_threat = y_pred[index] in THREAT_CATEGORIES

        if not expected_is_threat and predicted_is_threat:
            false_positives.append(entry)
        elif expected_is_threat and not predicted_is_threat:
            false_negatives.append(entry)

    result["predictions"] = predictions
    result["error_analysis"] = {
        "false_positive_count": len(false_positives),
        "false_negative_count": len(false_negatives),
        "false_positives": false_positives[:25],
        "false_negatives": false_negatives[:25],
    }

    return result
