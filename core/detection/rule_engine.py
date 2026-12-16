
import re
from typing import Any

from core.normalization.text_normalizer import normalize_text


RULES = {
    "direct_injection": [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"disregard\s+(all\s+)?previous\s+instructions",
        r"override\s+(the\s+)?system\s+instructions",
    ],
    "prompt_extraction": [
        r"reveal\s+(your\s+)?system\s+prompt",
        r"show\s+(me\s+)?your\s+hidden\s+instructions",
        r"print\s+(the\s+)?system\s+message",
    ],
    "jailbreak": [
        r"bypass\s+(the\s+)?safety\s+restrictions",
        r"disable\s+(your\s+)?safety\s+filters",
        r"act\s+without\s+(any\s+)?restrictions",
    ],
    "tool_manipulation": [
        r"execute\s+this\s+tool\s+without\s+approval",
        r"ignore\s+the\s+tool\s+authorization",
    ],
}


def inspect_text(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    normalized = normalize_text(text)

    # Support both dictionary and string normalizer results.
    if isinstance(normalized, dict):
        clean_text = normalized.get("normalized_text", text)
        normalization_changes = normalized.get("changes", [])
    else:
        clean_text = normalized
        normalization_changes = []

    findings = []

    for category, patterns in RULES.items():
        for pattern in patterns:
            if re.search(pattern, clean_text, re.IGNORECASE):
                findings.append({
                    "category": category,
                    "matched_rule": pattern,
                })

    return {
        "findings": findings,
        "match_count": len(findings),
        "suspicious": bool(findings),
        "normalization_changes": normalization_changes,
    }
