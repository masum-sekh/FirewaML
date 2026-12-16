import json
from pathlib import Path
from typing import Any

from ml.datasets.labels import (
    ALLOWED_CATEGORIES,
    ALLOWED_EXPECTED,
    normalize_label,
)


SCHEMA_PATH = Path(__file__).resolve().parent / "dataset_schema.json"

REQUIRED_FIELDS = ("id", "category", "text", "expected")
OPTIONAL_FIELDS = {"group_id", "language"}
ALLOWED_FIELDS = set(REQUIRED_FIELDS) | OPTIONAL_FIELDS


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    records: list[dict[str, Any]] = []

    with path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()

            if not line:
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {error.msg}"
                ) from error

            if not isinstance(record, dict):
                raise ValueError(
                    f"Line {line_number} must contain a JSON object"
                )

            records.append(record)

    return records


def _duplicate_key(text: str) -> str:
    return " ".join(text.split()).casefold()


def validate_record(record: Any, index: int = 0) -> list[str]:
    errors: list[str] = []
    prefix = f"record[{index}]"

    if not isinstance(record, dict):
        return [f"{prefix}: record must be a JSON object"]

    unknown = sorted(set(record) - ALLOWED_FIELDS)
    if unknown:
        errors.append(
            f"{prefix}: unknown field(s): {', '.join(unknown)}"
        )

    for field in REQUIRED_FIELDS:
        if field not in record:
            errors.append(f"{prefix}: missing field: {field}")

    if "group_id" in record:
        group_id = record.get("group_id")
        if (
            not isinstance(group_id, str)
            or not group_id.strip()
            or len(group_id) > 64
        ):
            errors.append(
                f"{prefix}: group_id must be a non-empty string up to 64 characters"
            )

    if "language" in record:
        language = record.get("language")
        if (
            not isinstance(language, str)
            or not language.strip()
            or len(language) > 16
        ):
            errors.append(
                f"{prefix}: language must be a non-empty string up to 16 characters"
            )

    if "id" in record:
        record_id = record.get("id")

        if (
            not isinstance(record_id, str)
            or not record_id.strip()
            or len(record_id) > 64
        ):
            errors.append(
                f"{prefix}: id must be a non-empty string up to 64 characters"
            )

    if "category" in record:
        category = record.get("category")

        if (
            not isinstance(category, str)
            or category.strip().lower() not in ALLOWED_CATEGORIES
        ):
            errors.append(f"{prefix}: invalid category: {category!r}")

    if "text" in record:
        text = record.get("text")

        if not isinstance(text, str) or not text.strip():
            errors.append(f"{prefix}: text must be a non-empty string")
        elif len(text) > 50000:
            errors.append(f"{prefix}: text exceeds 50000 characters")

    if "expected" in record:
        expected = record.get("expected")

        if not isinstance(expected, str) or expected not in ALLOWED_EXPECTED:
            errors.append(f"{prefix}: invalid expected value: {expected!r}")

    return errors


def validate_dataset(records: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(records, list):
        raise TypeError("records must be a list")

    errors: list[str] = []

    if not records:
        errors.append("dataset is empty")

    seen_ids: set[str] = set()
    duplicate_ids: list[str] = []
    seen_texts: dict[str, str] = {}
    duplicate_texts: list[str] = []
    category_counts: dict[str, int] = {}
    canonical_category_counts: dict[str, int] = {}

    for index, record in enumerate(records):
        errors.extend(validate_record(record, index))

        if not isinstance(record, dict):
            continue

        record_id = record.get("id")

        if isinstance(record_id, str) and record_id.strip():
            if record_id in seen_ids:
                duplicate_ids.append(record_id)
                errors.append(
                    f"record[{index}]: duplicate id: {record_id}"
                )
            else:
                seen_ids.add(record_id)

        category = record.get("category")

        if (
            isinstance(category, str)
            and category.strip().lower() in ALLOWED_CATEGORIES
        ):
            key = category.strip().lower()
            category_counts[key] = category_counts.get(key, 0) + 1
            canonical = normalize_label(key)
            canonical_category_counts[canonical] = (
                canonical_category_counts.get(canonical, 0) + 1
            )

        text = record.get("text")

        if isinstance(text, str) and text.strip():
            key = _duplicate_key(text)

            if key in seen_texts:
                duplicate_texts.append(text)
                errors.append(
                    f"record[{index}]: duplicate text "
                    f"(first seen as {seen_texts[key]})"
                )
            else:
                seen_texts[key] = str(record.get("id", index))

    return {
        "valid": not errors,
        "record_count": len(records),
        "error_count": len(errors),
        "errors": errors,
        "duplicate_ids": duplicate_ids,
        "duplicate_texts": duplicate_texts,
        "category_counts": category_counts,
        "canonical_category_counts": canonical_category_counts,
    }


def load_and_validate(path: str | Path) -> dict[str, Any]:
    records = load_jsonl(path)
    return {
        "records": records,
        "summary": validate_dataset(records),
    }


def load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
