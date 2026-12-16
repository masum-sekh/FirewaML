"""Full deterministic inspection for the ``/v1/analyze`` pipeline.

``/v1/analyze`` historically ran only the legacy regex rule engine, which
covers a handful of exact phrasings. Paraphrased instructions therefore reached
the risk scorer with no findings at all. This module runs the legacy engine
*and* the structured detector stack and merges the results, so both endpoints
expose the same deterministic coverage while keeping the original response
shape.

Findings are de-duplicated on ``(category, matched_rule)``. Risk scoring is
already category-based, so merging never inflates a score by itself; it only
adds categories the legacy engine could not see.
"""

from typing import Any

from core.detection.hybrid_detector import detect_all
from core.detection.rule_engine import inspect_text


DETECTORS = ("legacy_rule_engine", "structured_deterministic")


def _key(finding: dict[str, Any]) -> tuple[str, str]:
    category = str(finding.get("category"))
    rule = finding.get("rule_id") or finding.get("matched_rule") or ""
    return (category, str(rule))


def merge_findings(
    legacy: list[dict[str, Any]],
    structured: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Structured findings first, then legacy-only findings, de-duplicated."""

    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for finding in list(structured) + list(legacy):
        key = _key(finding)
        if key in seen:
            continue
        seen.add(key)
        merged.append(finding)

    return merged


def inspect_pipeline(
    text: str,
    *,
    source_type: str | None = None,
    normalization: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run both deterministic detector generations over ``text``."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    legacy = inspect_text(text)
    structured = detect_all(
        text,
        source_type=source_type,
        normalization=normalization,
    )

    findings = merge_findings(legacy.get("findings", []), structured)

    return {
        "findings": findings,
        "match_count": len(findings),
        "suspicious": bool(findings),
        "normalization_changes": legacy.get("normalization_changes", []),
        "detectors": list(DETECTORS),
    }
