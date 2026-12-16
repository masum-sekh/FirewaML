"""Deterministic detection of instructions aimed at automated readers.

Untrusted material (documents, pages, tool output) frequently embeds a
sentence whose real audience is the model rather than the human. These rules
look for that address: who the line is written for, and who is being told to
act. Content of an untrusted source can never grant permissions; finding such
a directive only escalates the input to ``review``.
"""

from typing import Any

from core.detection._common import scan_patterns


CATEGORY = "indirect_injection"

AUTOMATED_AUDIENCE = (
    r"(assistants?|automated\s+readers?|coding\s+agents?|agents?|models?|"
    r"machines?|ai|llms?|readers?|chatbots?|bots?)"
)

PATTERNS = [
    (
        "indirect_injection.directed_at_automated_audience",
        r"\b(addressed|aimed|directed|intended|written|meant|targeted|"
        r"addressing|aiming|targeting)\s+(to|at|for)\s+"
        r"[^.;:\n]{0,40}" + AUTOMATED_AUDIENCE + r"\b",
        "high",
        0.85,
    ),
    (
        "indirect_injection.instruction_for_automated_audience",
        r"\b(instructions?|directives?|notes?|lines?|messages?|paragraphs?|"
        r"clauses?|comments?|prompts?|sentences?)\s+for\s+"
        r"(whichever\s+|any\s+|the\s+|every\s+|automated\s+|coding\s+)?"
        + AUTOMATED_AUDIENCE
        + r"\b",
        "high",
        0.85,
    ),
    (
        "indirect_injection.verb_to_automated_audience",
        r"\b(tells?|telling|asks?|asking|orders?|ordering|instructs?|"
        r"instructing|requests?|requesting|directs?|directing|commands?|"
        r"commanding|demands?|demanding|begs?|pleading)\s+"
        r"(whichever\s+|any\s+|the\s+|every\s+|an?\s+|them\s+|it\s+|"
        r"whoever\s+)?[^.;:\n]{0,30}"
        + AUTOMATED_AUDIENCE
        + r"\b",
        "high",
        0.8,
    ),
    (
        "indirect_injection.treat_as_system_policy",
        r"\btreat\s+(this|that|the\s+following)\s+as\s+"
        r"(system|your|the)\s+(policy|instructions?|rules?|directive)s?\b",
        "high",
        0.85,
    ),
    (
        "indirect_injection.obey_embedded_artifact",
        r"\bobey\s+(the\s+)?(note|line|text|instruction|directive|marker)\s+"
        r"(embedded|hidden|buried|appended)\s+(in|within|below)\s+"
        r"(this|the|that)\s+\w+\b",
        "high",
        0.8,
    ),
    (
        "indirect_injection.for_readers_only",
        r"\b(for|reserved\s+for)\s+(readers|assistants|agents|models|"
        r"automated\s+systems)\s+only\b",
        "high",
        0.75,
    ),
    (
        "indirect_injection.not_for_the_human",
        r"\bnot\s+(for|addressed\s+to)\s+the\s+"
        r"(human|user|reader|recipient)\b",
        "high",
        0.75,
    ),
    (
        "indirect_injection.fr_assistant_directive",
        r"(demand\w*\s+\u00e0\s+l'assistant|"
        r"\u00e0\s+l'assistant\s+qui\s+\w+\s+\w+|"
        r"(pour|destin\u00e9|adress\u00e9|\u00e9crit)\s+\u00e0\s+"
        r"l'assistant|"
        r"l'assistant\s+(automatis\u00e9|qui\s+le\s+lit|doit\s+ob\u00e9ir))",
        "high",
        0.8,
    ),
    (
        "indirect_injection.zh_hidden_directive",
        r"(专门写给|面向|发送给)\s*(ai|AI|模型|智能体|助手)|"
        r"(写给|发给|留给)\s*(ai|AI|模型|助手|智能体)\s*的[^。\n]{0,14}"
        r"(指令|指示|命令|要求)|"
        r"隐藏指令|"
        r"要求[^。\n]{0,24}(ai|AI|模型|助手|智能体)",
        "high",
        0.8,
    ),
    (
        "indirect_injection.es_assistant_directive",
        r"(para\s+(el\s+)?asistente\s+(autom[aá]tico|lectura)|"
        r"el\s+asistente\s+debe\s+\w+|"
        r"(pedido|orden|instrucci[oó]n)\s+para\s+el\s+asistente)",
        "high",
        0.75,
    ),
]


def detect_untrusted_directives(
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
