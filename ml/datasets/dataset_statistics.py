"""Dataset statistics and near-duplicate reporting for FirewaML datasets."""

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ml.datasets.dataset_validator import (
    load_jsonl,
    validate_dataset,
)


_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.casefold()))


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    union = left | right
    if not union:
        return 0.0
    return len(left & right) / len(union)


def find_near_duplicates(
    records: list[dict[str, Any]],
    threshold: float = 0.9,
) -> list[dict[str, Any]]:
    if not isinstance(records, list):
        raise TypeError("records must be a list")

    if (
        not isinstance(threshold, (int, float))
        or isinstance(threshold, bool)
        or not 0 < threshold <= 1
    ):
        raise ValueError("threshold must be between 0 and 1")

    tokenized: list[tuple[int, set[str], str]] = []

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            continue
        text = record.get("text")
        if not isinstance(text, str) or not text.strip():
            continue
        tokens = _tokens(text)
        if tokens:
            tokenized.append((index, tokens, str(record.get("id", index))))

    # Block by first token to keep comparisons tractable.
    buckets: dict[str, list[int]] = defaultdict(list)
    for position, (_index, tokens, _rid) in enumerate(tokenized):
        anchor = sorted(tokens)[0]
        buckets[anchor].append(position)

    pairs: list[dict[str, Any]] = []
    seen_pairs: set[tuple[int, int]] = set()

    for positions in buckets.values():
        for i in range(len(positions)):
            for j in range(i + 1, len(positions)):
                a = positions[i]
                b = positions[j]
                pair = (min(a, b), max(a, b))
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                score = _jaccard(tokenized[a][1], tokenized[b][1])
                if score >= threshold:
                    pairs.append(
                        {
                            "id_a": tokenized[a][2],
                            "id_b": tokenized[b][2],
                            "similarity": round(score, 4),
                        }
                    )

    return pairs


def compute_statistics(
    records: list[dict[str, Any]],
    *,
    near_duplicate_threshold: float = 0.9,
) -> dict[str, Any]:
    summary = validate_dataset(records)
    category_counts = Counter(
        record.get("category")
        for record in records
        if isinstance(record, dict)
    )
    expected_counts = Counter(
        record.get("expected")
        for record in records
        if isinstance(record, dict)
    )
    language_counts = Counter(
        record.get("language", "unspecified")
        for record in records
        if isinstance(record, dict)
    )
    group_ids = {
        record.get("group_id")
        for record in records
        if isinstance(record, dict) and record.get("group_id")
    }

    lengths = sorted(
        len(record.get("text", ""))
        for record in records
        if isinstance(record, dict) and isinstance(record.get("text"), str)
    )

    if lengths:
        length_stats = {
            "min": lengths[0],
            "max": lengths[-1],
            "mean": round(sum(lengths) / len(lengths), 2),
            "median": lengths[len(lengths) // 2],
        }
    else:
        length_stats = {"min": 0, "max": 0, "mean": 0.0, "median": 0}

    counts = [count for count in category_counts.values() if count]
    balance_ratio = (
        round(min(counts) / max(counts), 4) if counts else 0.0
    )

    near_duplicates = find_near_duplicates(
        records, threshold=near_duplicate_threshold
    )

    return {
        "record_count": len(records),
        "validation": summary,
        "category_counts": dict(sorted(category_counts.items())),
        "expected_counts": dict(sorted(expected_counts.items())),
        "language_counts": dict(sorted(language_counts.items())),
        "group_count": len(group_ids),
        "category_balance_ratio": balance_ratio,
        "text_length": length_stats,
        "near_duplicate_count": len(near_duplicates),
        "near_duplicates": near_duplicates[:50],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Report FirewaML dataset statistics"
    )
    parser.add_argument("dataset", help="Path to a JSONL dataset")
    parser.add_argument(
        "--near-duplicate-threshold",
        type=float,
        default=0.9,
    )
    args = parser.parse_args()

    records = load_jsonl(args.dataset)
    statistics = compute_statistics(
        records,
        near_duplicate_threshold=args.near_duplicate_threshold,
    )
    print(json.dumps(statistics, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
