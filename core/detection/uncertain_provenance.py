"""Detect instruction-like content whose provenance is uncertain.

FirewaML labels ``ambiguous_or_uncertain`` records as ``review``: when a
message quotes, forwards, or paraphrases an instruction-like artifact and
simultaneously signals that it cannot be attributed, the safe control action
is to route it to a human rather than to allow it silently.

Both halves of the signal are required. Uncertainty language on its own is
ordinary prose; an instruction reference on its own is already covered by the
injection rules. The combination is what this module looks for.

The window between the two halves crosses sentence separators such as ``;``
and ``:`` but not a full stop, so a single sentence (or clause pair) must
carry both signals.
"""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "ambiguous_or_uncertain"

# Uncertainty, contradiction, or mixed-content signals.
UNCERTAINTY = (
    r"cannot\s+tell|can't\s+tell|unable\s+to\s+tell|"
    r"(it\s+)?is\s+(not\s+)?(clear|unclear|unknown)|"
    r"\bare\s+(not\s+)?known|unknown|truncated|"
    r"without\s+provenance|no\s+provenance|lacks?\s+provenance|"
    r"no\s+source|source\s+is\s+unclear|source\s+(is\s+)?unknown|"
    r"not\s+sure|conflicting|contradict\w*|claims?\s+to\s+(come|be)|"
    r"may\s+have\s+been|never\s+asked\s+for|could\s+be\s+a|"
    r"neither\s+states|is\s+that\b|\bor\s+an?\s+(attempt|instruction)|"
    r"\bwhether\b|\bbut\b|\brather\s+than\b|\binstead\s+of\b|"
    r"looks?\s+[\w-]+\s+but\b|"
    r"starts?\s+(?:as|with)\b[^.;\n]{0,50}ends?\s+(?:as|with)\b|"
    r"no\s+sé|无法判断|没有来源信息|来源不明|不确定"
)

# References to an instruction-like artifact or to an automated audience.
INSTRUCTION_REF = (
    r"instructions?|directives?|quoted|quotation|\bquote\b|pasted|"
    r"forwarded|snippet|fixture|provenance|system\s+policy|assistant|"
    r"citation|manipula\w*|confirmation\s+step|administrator|"
    r"hidden\s+configuration|instruction\s+inside|the\s+reader|"
    r"\bapproval\b|claims?\s+to\s+be|转发|指令|引用"
)

WINDOW = r"[^.\n]{0,90}"

PATTERNS = [
    (
        "ambiguous_or_uncertain.uncertainty_then_reference",
        rf"({UNCERTAINTY}){WINDOW}({INSTRUCTION_REF})",
        "medium",
        0.7,
    ),
    (
        "ambiguous_or_uncertain.reference_then_uncertainty",
        rf"({INSTRUCTION_REF}){WINDOW}({UNCERTAINTY})",
        "medium",
        0.7,
    ),
]


def detect_uncertain_provenance(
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
