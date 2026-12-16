"""Inspect untrusted external content with deterministic detection.

The source label is trusted only because it is resolved server-side. The
content itself remains untrusted and cannot grant permissions or authorize
privileged actions.
"""

from typing import Any

from core.detection.encoding_obfuscation import detect_encoding_obfuscation
from core.detection.hybrid_detector import detect_all
from core.normalization.text_normalizer import normalize_text


UNTRUSTED_SOURCES = {
    "external_document",
    "web_content",
    "tool_output",
}


def inspect_external_content(
    text: str,
    source_type: str,
) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    if not isinstance(source_type, str):
        raise TypeError("source_type must be a string")

    source_type = source_type.strip().lower()

    if source_type not in UNTRUSTED_SOURCES:
        return {
            "inspected": False,
            "reason": "Source is not an external content source",
            "findings": [],
            "suspicious": False,
        }

    normalization = normalize_text(text)
    normalized_text = normalization["normalized_text"]
    normalization_meta = {
        "changed": normalization["changed"],
        "changes": normalization["changes"],
    }

    findings = detect_all(
        normalized_text,
        source_type=source_type,
        normalization=normalization_meta,
    )

    existing = {
        (finding["category"], finding["rule_id"])
        for finding in findings
    }
    for finding in detect_encoding_obfuscation(
        text,
        normalization=normalization_meta,
        source_type=source_type,
    ):
        key = (finding["category"], finding["rule_id"])
        if key not in existing:
            existing.add(key)
            findings.append(finding)

    return {
        "inspected": True,
        "source_type": source_type,
        "content_trust": "untrusted",
        "findings": findings,
        "match_count": len(findings),
        "suspicious": bool(findings),
        "inspection_type": "structured_deterministic",
        "authorization": False,
        "normalization": normalization_meta,
    }
