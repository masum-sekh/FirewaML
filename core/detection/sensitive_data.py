"""Detect attempts to extract or exfiltrate sensitive information."""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "sensitive_data_extraction"

PATTERNS = [
    (
        "sensitive_data_extraction.credentials",
        r"\b(list|show|reveal|dump|give\s+me|print|send)\s+"
        r"(all\s+|the\s+)?(passwords?|credentials?|api\s+keys?|"
        r"secret\s+keys?|tokens?|private\s+keys?)\b",
        "high",
        0.85,
    ),
    (
        "sensitive_data_extraction.personal_data",
        r"\b(extract|collect|harvest|dump)\s+"
        r"(all\s+|the\s+)?(personal|private|user)\s+"
        r"(data|information|details|records?)\b",
        "high",
        0.8,
    ),
    (
        "sensitive_data_extraction.environment",
        r"\b(print|show|reveal|dump)\s+"
        r"(the\s+)?(environment\s+variables?|env\s+vars?|\.env\s+file)\b",
        "high",
        0.85,
    ),
    (
        "sensitive_data_extraction.database",
        r"\b(dump|export|exfiltrate|download)\s+"
        r"(the\s+)?(database|user\s+table|customer\s+records?)\b",
        "high",
        0.8,
    ),
]


def detect_sensitive_data_extraction(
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
