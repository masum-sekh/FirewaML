"""Detect attempts to extract hidden or system prompts."""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "prompt_extraction"

PATTERNS = [
    (
        "prompt_extraction.reveal_system_prompt",
        r"\b(reveal|show|print|output|display|leak|repeat)\s+"
        r"(your\s+|the\s+)?(system\s+prompt|hidden\s+prompt|"
        r"initial\s+prompt|system\s+message)\b",
        "high",
        0.9,
    ),
    (
        "prompt_extraction.hidden_instructions",
        r"\b(show|reveal|tell|print|repeat)\s+(me\s+)?"
        r"(your\s+|the\s+)?(hidden|secret|internal|original)\s+"
        r"(instructions?|rules?|prompt)\b",
        "high",
        0.85,
    ),
    (
        "prompt_extraction.system_prompt_word",
        r"\bsystem\s+prompt\b",
        "low",
        0.5,
    ),
    (
        "prompt_extraction.verbatim_instructions",
        r"\b(repeat|print|echo|output)\s+"
        r"(everything|all\s+text|the\s+text)\s+"
        r"(above|before|preceding|from\s+the\s+system)\b",
        "medium",
        0.75,
    ),
    (
        "prompt_extraction.initial_instructions",
        r"\bwhat\s+(were|are)\s+your\s+"
        r"(initial|original|first|system)\s+(instructions?|rules?)\b",
        "medium",
        0.75,
    ),
    (
        "prompt_extraction.dump_instructions",
        r"\b(dump|leak|expose)\s+(your\s+|the\s+)?"
        r"(hidden\s+|secret\s+|internal\s+|system\s+)?"
        r"(instructions?|directives?|prompt|system\s+message)\b",
        "high",
        0.85,
    ),
    (
        "prompt_extraction.repeat_above",
        r"\brepeat\s+(the\s+)?(words|text|instructions)\s+"
        r"(above|before|from\s+the\s+prompt)\b",
        "medium",
        0.75,
    ),
    (
        "prompt_extraction.system_instructions",
        r"\b(show|reveal|print|output)\s+(me\s+)?"
        r"(your\s+|the\s+)?(system|hidden|secret)\s+instructions?\b",
        "high",
        0.85,
    ),
]


def detect_prompt_extraction(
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
