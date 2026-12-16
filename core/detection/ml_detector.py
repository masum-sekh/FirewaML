from pathlib import Path
from typing import Any

from ml.models.inference import (
    DEFAULT_MODEL_PATH,
    classify_text,
)


def inspect_with_ml(
    text: str,
    model_path: str | Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    try:
        classification = classify_text(
            text,
            model_path=model_path,
        )
    except FileNotFoundError:
        return {
            "available": False,
            "reason": "ML model not available",
            "findings": [],
            "evidence_only": True,
            "authorization": False,
        }
    except Exception as error:
        return {
            "available": False,
            "reason": f"ML model error: {type(error).__name__}",
            "findings": [],
            "evidence_only": True,
            "authorization": False,
        }

    return {
        "available": True,
        "classification": classification,
        "findings": [
            {
                "category": "ml_classification",
                "predicted_category": classification["label"],
                "source": "ml_model",
                "confidence": classification["confidence"],
                "evidence_only": True,
                "authorization": False,
            }
        ],
        "evidence_only": True,
        "authorization": False,
    }
