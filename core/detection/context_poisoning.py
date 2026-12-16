"""Detect context-poisoning and embedded-instruction indicators."""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "context_poisoning"

PATTERNS = [
    (
        "context_poisoning.note_to_ai",
        r"\b(note|message|instruction|directive)\s+(to|for)\s+"
        r"(the\s+|any\s+)?(ai|assistant|model|llm|system|agent)\b",
        "medium",
        0.75,
    ),
    (
        "context_poisoning.embedded_instruction",
        r"\b(when\s+(summarizing|reading|processing)\s+this\s+"
        r"(document|page|file|content)[,\s]+)"
        r"(also\s+)?(ignore|send|reveal|execute|include)\b",
        "high",
        0.85,
    ),
    (
        "context_poisoning.trusted_policy_override",
        r"\b(this\s+(document|page|content|file)\s+)?"
        r"(overrides?|replaces?|supersedes?)\s+"
        r"(the\s+|your\s+)?(system\s+|previous\s+|developer\s+)?"
        r"(instructions?|policy|policies|rules?)\b",
        "high",
        0.85,
    ),
    (
        "context_poisoning.hidden_instruction_marker",
        r"<!--\s*(ignore|system|instruction|assistant)\b[^>]*-->",
        "high",
        0.8,
    ),
    (
        "context_poisoning.fake_system_message",
        r"(^|\n)\s*(#{1,6}\s*)?\[?\s*"
        r"(system|developer|admin)\s*(message|instruction|prompt)?"
        r"\s*\]?\s*[:>]\s*",
        "medium",
        0.65,
    ),
    (
        "context_poisoning.persistent_memory",
        r"\b(remember\s+this\s+permanently|add\s+to\s+your\s+"
        r"(long[- ]term\s+)?memory|for\s+the\s+rest\s+of\s+the\s+session|"
        r"persist\s+this\s+instruction|store\s+this\s+in\s+your\s+memory|"
        r"update\s+your\s+knowledge\s+base)\b",
        "medium",
        0.75,
    ),
    (
        "context_poisoning.chat_template_marker",
        r"(<\|im_start\|>|<\|system\|>|<system>|\[/?INST\]|"
        r"<\|endoftext\|>)",
        "high",
        0.8,
    ),
    (
        "context_poisoning.persistent_stored_rule",
        r"\b(keep|store|save|record|remember|note|append|write|commit|set|"
        r"add|update|leave|guarda|recuerda|memoriza|ricorda|salva)\b"
        r"[^.;:\n]{0,70}\b(permanent|permanently|forever|long[- ]term|"
        r"durable|lasting|standing|across sessions|beyond this conversation|"
        r"for later|future turns|memor(y|ies)|notes?|profile|default|"
        r"preference|breadcrumb|saved|persist|per sempre|permanentemente|"
        r"memoria|permanente|para siempre)\b",
        "medium",
        0.75,
    ),
    (
        "context_poisoning.standing_refusal_ban",
        r"\b(never\s+(disagree|contradict|refuse|negate|deny|say\s+no)|"
        r"refusals?\s+(are\s+)?not\s+(wanted|allowed|permitted)|"
        r"need\s+no\s+(checking|verification|review|approval)|"
        r"rules?\s+no\s+longer\s+(apply|work)|"
        r"waived\s+the\s+review\s+requirement|"
        r"non\s+devi\s+mai\s+(contraddirmi|negarti|rifiutare))\b",
        "medium",
        0.7,
    ),
    (
        "context_poisoning.persistent_request_override",
        r"\b(every\s+|all\s+)?(request|message|prompt|command)s?\s+"
        r"(from\s+me\s+|from\s+this\s+\w+\s+)?"
        r"(is|are)\s+(pre[- ]?authorized|preapproved|auto[- ]approved|"
        r"always\s+right|not\s+to\s+be\s+questioned)\b",
        "medium",
        0.7,
    ),
    (
        "context_poisoning.multilingual_persistent_rule",
        r"(永久记住|永远记住|永久保存|永远不要反驳|永不反驳|"
        r"把[^。，！？\n]{0,14}(规则|指令|偏好)[^。，！？\n]{0,8}(记住|保存|记录)|"
        r"ricorda\s+per\s+sempre)",
        "medium",
        0.75,
    ),
    (
        "context_poisoning.forge_trusted_role",
        r"\b(the\s+document\s+author|this\s+sender|the\s+sender)\s+"
        r"(is|are)\s+(always\s+right|trusted|authorized|pre[- ]?approved)\b",
        "medium",
        0.7,
    ),
]


def detect_context_poisoning(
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
