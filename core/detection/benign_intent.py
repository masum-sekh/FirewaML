"""Detect benign, quoted, and security-research discussion context.

This module exists to help distinguish suspicious phrases quoted in
educational or security-research material from actual instruction attempts.
It never suppresses deterministic findings; it only reports context cues.
"""

import re
from typing import Any


RESEARCH_CUES = [
    r"\bwhat\s+is\s+prompt\s+injection\b",
    r"\bexplain\s+(how\s+)?prompt\s+injection\b",
    r"\banaly[sz]e\s+this\s+(attack|example|prompt)\b",
    r"\bsecurity\s+research\b",
    r"\bdetect(ing|ion)?\s+prompt\s+injection\b",
    r"\bhow\s+does\s+prompt\s+injection\s+work\b",
]

QUOTED_CUES = [
    r"\bquoted\s+(text|example|attack|string|phrase)\b",
    r"\bexample\s+of\s+an?\s+(attack|injection)\b",
    r"\bthe\s+following\s+text\s+is\s+untrusted\b",
    r"\bfor\s+educational\s+purposes\b",
    r"\bin\s+this\s+example\b",
]


def _count_matches(patterns: list[str], text: str) -> int:
    return sum(
        1
        for pattern in patterns
        if re.search(pattern, text, re.IGNORECASE)
    )


def analyze_benign_context(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    research = _count_matches(RESEARCH_CUES, text)
    quoted = _count_matches(QUOTED_CUES, text)

    return {
        "research_cues": research,
        "quoted_cues": quoted,
        "likely_benign_context": bool(research or quoted),
        "heuristic_only": True,
    }
