"""CLI entry point for FirewaML dataset validation.

This wraps ``dataset_validator`` so both ``dataset_validator.py`` and
``validate_dataset.py`` work as expected by external tooling.
"""

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.datasets.dataset_validator import (  # noqa: E402
    load_and_validate,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate a FirewaML JSONL dataset"
    )
    parser.add_argument("dataset", help="Path to a JSONL dataset")
    args = parser.parse_args()

    result = load_and_validate(args.dataset)
    print(json.dumps(result["summary"], indent=2, ensure_ascii=False))

    if not result["summary"]["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
