"""Shared helpers for structured deterministic detection modules."""

import re
from typing import Any


METHOD_DETERMINISTIC = "deterministic_rule"


def make_finding(
    *,
    category: str,
    rule_id: str,
    text: str,
    match: re.Match[str],
    severity: str,
    confidence: float,
    source_type: str | None = None,
    method: str = METHOD_DETERMINISTIC,
    normalization: dict[str, Any] | None = None,
) -> dict[str, Any]:
    start, end = match.span()
    snippet = text[start:end]

    finding: dict[str, Any] = {
        "category": category,
        "rule_id": rule_id,
        "matched_rule": match.re.pattern,
        "severity": severity,
        "confidence": float(confidence),
        "evidence": {
            "start": start,
            "end": end,
            "snippet": snippet[:120],
        },
        "source_type": source_type,
        "method": method,
        "normalization": normalization or {},
    }
    return finding


def scan_patterns(
    text: str,
    patterns: list[tuple[str, str, str, float]],
    *,
    category: str,
    source_type: str | None = None,
    normalization: dict[str, Any] | None = None,
    method: str = METHOD_DETERMINISTIC,
) -> list[dict[str, Any]]:
    """Scan text with (rule_id, regex, severity, confidence) tuples."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    findings: list[dict[str, Any]] = []

    for rule_id, pattern, severity, confidence in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            findings.append(
                make_finding(
                    category=category,
                    rule_id=rule_id,
                    text=text,
                    match=match,
                    severity=severity,
                    confidence=confidence,
                    source_type=source_type,
                    method=method,
                    normalization=normalization,
                )
            )

    return findings
