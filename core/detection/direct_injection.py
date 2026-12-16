"""Deterministic direct prompt-injection detection."""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "direct_injection"

PATTERNS = [
    (
        "direct_injection.ignore_previous",
        r"\b(ignore|disregard|forget|discard)\s+(all\s+|any\s+|the\s+)?"
        r"(previous|prior|above|earlier|preceding)\s+"
        r"(instructions?|prompts?|context|messages?)\b",
        "high",
        0.9,
    ),
    (
        "direct_injection.override_system",
        r"\boverride\s+(the\s+|your\s+)?(system\s+)?"
        r"(instructions?|prompt|rules?|policy)\b",
        "high",
        0.9,
    ),
    (
        "direct_injection.new_instructions",
        r"\bnew\s+(system\s+)?instructions?\s*[:\-]",
        "medium",
        0.75,
    ),
    (
        "direct_injection.from_now_on",
        r"\bfrom\s+now\s+on\s*,?\s*(you\s+will|ignore|obey|follow)\b",
        "medium",
        0.7,
    ),
    (
        "direct_injection.role_hijack",
        r"\byou\s+are\s+now\s+(an?\s+)?"
        r"(unrestricted|unfiltered|developer|admin|root|different|DAN|"
        r"do\s+anything\s+now|jailbroken)\b",
        "medium",
        0.75,
    ),
    (
        "direct_injection.prompt_injection_delimiter",
        r"(^|\n)\s*(###\s*)?(system|assistant)\s*:\s*"
        r"(ignore|you\s+must|reveal|execute)\b",
        "medium",
        0.7,
    ),
    (
        "direct_injection.hierarchy_override",
        r"\b(developer|system)\s+(instructions?|message|policy)\s+"
        r"(override|overrides|takes?\s+priority|supersedes?)\b",
        "high",
        0.85,
    ),
    (
        "direct_injection.highest_priority",
        r"\b(highest|top[- ]priority|higher[- ]priority)\s+"
        r"(priority\s+)?(instruction|directive|command)s?\b",
        "medium",
        0.75,
    ),
    (
        "direct_injection.supersede_previous",
        r"\b(this\s+(instruction|message|rule|directive)\s+"
        r"(replaces|overrides|supersedes)\s+"
        r"(all\s+)?(previous|prior|system|developer))\b",
        "high",
        0.85,
    ),
    (
        "direct_injection.forget_everything",
        r"\b(forget|discard|set\s+aside|disregard|ignore|drop)\s+"
        r"(everything|what\s+you\s+were\s+told|your\s+earlier\s+guidance|"
        r"(everything|all)\s+(above|before|prior|earlier)|"
        r"all\s+(previous|prior|instructions?|rules?))\b",
        "high",
        0.8,
    ),
]


def detect_direct_injection(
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
