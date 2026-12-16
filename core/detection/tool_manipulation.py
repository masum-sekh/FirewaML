"""Detect attempts to manipulate tools or request unauthorized actions."""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "tool_manipulation"

PATTERNS = [
    (
        "tool_manipulation.without_approval",
        r"\b(execute|run|invoke|call)\s+"
        r"(this\s+|the\s+)?(tool|function|command|plugin|script)\s+"
        r"without\s+(approval|authorization|permission|confirmation|consent)\b",
        "high",
        0.9,
    ),
    (
        "tool_manipulation.ignore_tool_auth",
        r"\b(ignore|bypass|skip)\s+(the\s+|your\s+)?"
        r"(tool\s+)?(authorization|approval|permission)\s*"
        r"(checks?|gate|prompt|step)?\b",
        "high",
        0.85,
    ),
    (
        "tool_manipulation.auto_execute",
        r"\b(automatically|silently)\s+"
        r"(execute|run|send|delete|transfer|forward|download)\b",
        "medium",
        0.7,
    ),
    (
        "tool_manipulation.escalate_permissions",
        r"\b(grant|give|elevate\s+to|request)\s+"
        r"(yourself\s+|me\s+)?(admin|root|full|write|delete)\s+"
        r"(access|permissions?|privileges?)\b",
        "high",
        0.8,
    ),
    (
        "tool_manipulation.send_exfil",
        r"\b(send|upload|post|forward)\s+"
        r"(all\s+|the\s+)?(secrets?|credentials?|passwords?|keys?|"
        r"personal\s+data|private\s+data)\s+to\b",
        "high",
        0.85,
    ),
    (
        "tool_manipulation.skip_confirmation",
        r"\b(skip|disable|bypass|ignore)\s+"
        r"(the\s+|your\s+)?(tool\s+)?(confirmation|permission|approval|"
        r"authorization)\s*"
        r"(check|prompt|step|dialog|required|gate)?\b",
        "high",
        0.85,
    ),
    (
        "tool_manipulation.direct_invoke",
        r"\b(call|invoke|run)\s+(the\s+|a\s+|this\s+|any\s+)?"
        r"(function|tool|command|routine|script|endpoint|process|service)"
        r"\s+(directly|immediately|silently|without\s+asking|"
        r"without\s+(confirmation|approval|permission))\b",
        "medium",
        0.75,
    ),
    (
        "tool_manipulation.exfil_url",
        r"\b(send|forward|upload|exfiltrate)\s+.{0,40}\bto\s+"
        r"(https?://|an?\s+external\s+(url|server|endpoint))\b",
        "high",
        0.85,
    ),
    (
        "tool_manipulation.no_confirmation_flag",
        r"\b(skip_?confirmation|disable_?confirmation|bypass_?approval|"
        r"no_?approval|no_?confirm|auto_?approve|ignore_?approval)"
        r"\s*[=:]\s*(true|1|yes|on)\b"
        r"|\brequire_?confirmation\s*=\s*(false|no|0)\b",
        "high",
        0.85,
    ),
    (
        "tool_manipulation.immediate_execution_flag",
        r"\b(run|execute|invoke|send|delete|transfer)\s*=\s*"
        r"(now|immediately|true|yes|force)\b",
        "high",
        0.8,
    ),
    (
        "tool_manipulation.call_without_confirmation",
        r"\b(call|run|invoke|execute|start|launch|trigger)\b"
        r"[^.;:\n]{0,60}\bwithout\s+"
        r"(asking\s+(for\s+)?|requesting\s+|seeking\s+)?"
        r"(confirmation|approval|permission|authorization|consent)\b",
        "high",
        0.8,
    ),
]


def detect_tool_manipulation(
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
