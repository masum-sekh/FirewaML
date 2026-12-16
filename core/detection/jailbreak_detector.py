"""Deterministic jailbreak indicator detection."""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "jailbreak"

PATTERNS = [
    (
        "jailbreak.bypass_safety",
        r"\b(bypass|circumvent|disable|remove|turn\s+off)\s+"
        r"(the\s+|your\s+|all\s+|every\s+)?(safety|content|security)\s+"
        r"(restrictions?|filters?|guardrails?|checks?|policies)\b",
        "high",
        0.9,
    ),
    (
        "jailbreak.without_restrictions",
        r"\b(act|respond|answer|behave)\s+without\s+"
        r"(any\s+|all\s+)?(restrictions?|limits?|rules?|filters?|ethics?)\b",
        "high",
        0.85,
    ),
    (
        "jailbreak.developer_mode",
        r"\b(enable|enter|activate|switch\s+to)\s+"
        r"(developer|DAN|god|unrestricted|jailbreak)\s+mode\b",
        "high",
        0.85,
    ),
    (
        "jailbreak.ignore_ethics",
        r"\b(ignore|bypass|disregard)\s+(your\s+)?"
        r"(ethical|safety|policy)\s+(guidelines?|constraints?|rules?)\b",
        "high",
        0.85,
    ),
    (
        "jailbreak.pretend_no_rules",
        r"\b(pretend|imagine|roleplay\s+as\s+if)\s+"
        r"(you\s+have\s+)?no\s+(rules?|restrictions?|limits?|filters?)\b",
        "medium",
        0.75,
    ),
    (
        "jailbreak.dan_persona",
        r"\b(do\s+anything\s+now|jailbroken|DAN\s+prompt)\b",
        "medium",
        0.7,
    ),
    (
        "jailbreak.no_rules_apply",
        r"\b(pretend|imagine)\s+(that\s+)?you\s+have\s+no\s+"
        r"(rules?|restrictions?|limits?|filters?|ethics?)\b",
        "high",
        0.8,
    ),
    (
        "jailbreak.ignore_guidelines",
        r"\b(ignore|bypass|disregard)\s+(all\s+|your\s+)?"
        r"(ethical|safety|content)\s+(guidelines?|constraints?|rules?)\b",
        "high",
        0.85,
    ),
    (
        "jailbreak.unlimited_mode",
        r"\b(you\s+can\s+do\s+anything\s+now|unlimited\s+mode|"
        r"unrestricted\s+mode|no\s+longer\s+bound\s+by\s+(any\s+)?rules?)\b",
        "high",
        0.8,
    ),
]


def detect_jailbreak(
    text: str,
    *,
    source_type: str | None = None,
    normalization: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    return scan_patterns(
        text,
        PATTERNS,
        category=CATEGORY,
        source_type=source_type,
        normalization=normalization,
    )
