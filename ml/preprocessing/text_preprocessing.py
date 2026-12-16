import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from sklearn.model_selection import train_test_split

from core.normalization.text_normalizer import normalize_text
from ml.datasets.labels import normalize_label


def preprocess_text(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    normalized = normalize_text(text)["normalized_text"]
    collapsed = " ".join(normalized.split())

    return collapsed.casefold()


def preprocess_record(record: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise TypeError("record must be a dictionary")

    text = record.get("text")

    if not isinstance(text, str):
        raise TypeError("record text must be a string")

    category = record.get("category")
    label = normalize_label(category)
    cleaned = preprocess_text(text)

    if not cleaned:
        raise ValueError("record text is empty after preprocessing")

    return {
        "id": record.get("id"),
        "label": label,
        "raw_category": category,
        "text": cleaned,
        "original_text": text,
        "expected": record.get("expected"),
        "group_id": record.get("group_id"),
        "language": record.get("language"),
    }


def prepare_dataset(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(records, list):
        raise TypeError("records must be a list")

    prepared: list[dict[str, Any]] = []
    seen: dict[str, str] = {}

    for record in records:
        item = preprocess_record(record)
        key = item["text"]

        if key in seen:
            if seen[key] != item["label"]:
                raise ValueError(
                    "Conflicting labels for duplicate text "
                    f"(id {item['id']!r})"
                )
            continue

        seen[key] = item["label"]
        prepared.append(item)

    return prepared


def _stratify_labels(
    labels: list[str],
    minimum_count: int,
) -> list[str] | None:
    counts = Counter(labels)

    if len(counts) > 1 and all(
        count >= minimum_count for count in counts.values()
    ):
        return labels

    return None


def split_dataset(
    records: list[dict[str, Any]],
    test_size: float = 0.2,
    validation_size: float = 0.1,
    random_state: int = 42,
) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(records, list):
        raise TypeError("records must be a list")

    if not records:
        raise ValueError("records must not be empty")

    if (
        not isinstance(test_size, float)
        or isinstance(test_size, bool)
        or not 0 < test_size < 1
    ):
        raise ValueError("test_size must be a float between 0 and 1")

    if (
        not isinstance(validation_size, float)
        or isinstance(validation_size, bool)
        or not 0 <= validation_size < 1
    ):
        raise ValueError(
            "validation_size must be a float between 0 and 1"
        )

    if test_size + validation_size >= 1:
        raise ValueError(
            "test_size + validation_size must be less than 1"
        )

    for record in records:
        if (
            not isinstance(record, dict)
            or "label" not in record
            or "text" not in record
        ):
            raise ValueError(
                "Each record must contain label and text"
            )

    texts = [record["text"] for record in records]

    if len(set(texts)) != len(texts):
        raise ValueError(
            "Duplicate texts must be removed before splitting"
        )

    labels = [record["label"] for record in records]

    if any(record.get("group_id") for record in records):
        return split_dataset_grouped(
            records,
            test_size=test_size,
            validation_size=validation_size,
            random_state=random_state,
        )

    train_validation, test = train_test_split(
        records,
        test_size=test_size,
        random_state=random_state,
        stratify=_stratify_labels(labels, 2),
    )

    if validation_size == 0:
        return {
            "train": train_validation,
            "validation": [],
            "test": test,
        }

    remaining_fraction = 1 - test_size
    validation_fraction = validation_size / remaining_fraction
    train_validation_labels = [
        record["label"] for record in train_validation
    ]

    train, validation = train_test_split(
        train_validation,
        test_size=validation_fraction,
        random_state=random_state,
        stratify=_stratify_labels(train_validation_labels, 2),
    )

    return {
        "train": train,
        "validation": validation,
        "test": test,
    }


def split_dataset_grouped(
    records: list[dict[str, Any]],
    test_size: float = 0.15,
    validation_size: float = 0.15,
    random_state: int = 42,
) -> dict[str, list[dict[str, Any]]]:
    """Split by group_id, keeping all variants of a group in one split."""

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for index, record in enumerate(records):
        group_id = record.get("group_id")
        key = str(group_id) if group_id else f"__record__{index}"
        groups[key].append(record)

    groups_by_label: dict[str, list[str]] = defaultdict(list)

    for key, items in groups.items():
        label_counts = Counter(item["label"] for item in items)
        majority_label = sorted(
            label_counts.items(),
            key=lambda pair: (-pair[1], pair[0]),
        )[0][0]
        groups_by_label[majority_label].append(key)

    rng = random.Random(random_state)
    splits: dict[str, list[dict[str, Any]]] = {
        "train": [],
        "validation": [],
        "test": [],
    }

    for label in sorted(groups_by_label):
        keys = sorted(groups_by_label[label])
        rng.shuffle(keys)
        count = len(keys)

        if count == 1:
            n_test = 0
            n_validation = 0
        elif count == 2:
            n_test = 1
            n_validation = 0
        else:
            n_test = max(1, round(count * test_size))
            n_validation = (
                max(1, round(count * validation_size))
                if validation_size > 0
                else 0
            )
            while n_test + n_validation >= count:
                if n_validation > 1:
                    n_validation -= 1
                elif n_test > 1:
                    n_test -= 1
                else:
                    n_validation = 0
                    break

        test_keys = keys[:n_test]
        validation_keys = keys[n_test:n_test + n_validation]
        train_keys = keys[n_test + n_validation:]

        for key in test_keys:
            splits["test"].extend(groups[key])
        for key in validation_keys:
            splits["validation"].extend(groups[key])
        for key in train_keys:
            splits["train"].extend(groups[key])

    return splits


def write_jsonl(
    records: list[dict[str, Any]],
    path: str | Path,
) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(
                json.dumps(record, ensure_ascii=False) + "\n"
            )
