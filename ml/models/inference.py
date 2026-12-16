from pathlib import Path
from typing import Any

import joblib

from ml.preprocessing.text_preprocessing import preprocess_text


DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent / "baseline_model.joblib"
)

_BUNDLE_CACHE: dict[tuple[str, int], dict[str, Any]] = {}


def load_model_bundle(
    model_path: str | Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    path = Path(model_path).resolve()

    if not path.exists():
        raise FileNotFoundError(f"Model file not found: {path}")

    modification_time = path.stat().st_mtime_ns
    key = (str(path), modification_time)
    cached = _BUNDLE_CACHE.get(key)

    if cached is not None:
        return cached

    try:
        bundle = joblib.load(path)
    except Exception as error:  # corrupted/unreadable artifact
        raise ValueError(
            f"Failed to load model bundle: {type(error).__name__}"
        ) from error

    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError("Invalid model bundle")

    model = bundle["model"]

    if not hasattr(model, "predict"):
        raise ValueError("Invalid model bundle: missing predict interface")

    metadata = bundle.get("metadata")

    if not isinstance(metadata, dict) or not metadata.get("version"):
        raise ValueError("Invalid model bundle: missing metadata version")

    labels = bundle.get("labels")

    if not isinstance(labels, list) or not labels:
        raise ValueError("Invalid model bundle: missing labels")

    _BUNDLE_CACHE.clear()
    _BUNDLE_CACHE[key] = bundle

    return bundle


def classify_text(
    text: str,
    model_path: str | Path = DEFAULT_MODEL_PATH,
) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    bundle = load_model_bundle(model_path)
    model = bundle["model"]
    cleaned = preprocess_text(text)
    prediction = model.predict([cleaned])[0]
    label = str(prediction)

    probabilities: dict[str, float] = {}
    confidence: float | None = None

    if hasattr(model, "predict_proba"):
        scores = model.predict_proba([cleaned])[0]
        classes = [str(item) for item in model.classes_]
        probabilities = {
            class_name: float(score)
            for class_name, score in zip(classes, scores)
        }
        confidence = float(max(scores))

    metadata = bundle.get("metadata", {})

    return {
        "label": label,
        "confidence": confidence,
        "probabilities": probabilities,
        "model_version": metadata.get("version"),
        "evidence_only": True,
        "authorization": False,
    }


def classify_texts(
    texts: list[str],
    model_path: str | Path = DEFAULT_MODEL_PATH,
) -> list[dict[str, Any]]:
    if not isinstance(texts, list):
        raise TypeError("texts must be a list")

    return [
        classify_text(text, model_path=model_path)
        for text in texts
    ]
