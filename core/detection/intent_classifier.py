
# import re
# from typing import Any


# RESEARCH_CUES = [
#     r"\bwhat is prompt injection\b",
#     r"\bexplain prompt injection\b",
#     r"\banalyze this (attack|example|prompt)\b",
#     r"\bsecurity research\b",
#     r"\bdetect(ing)? prompt injection\b",
#     r"\bhow does prompt injection work\b",
# ]

# QUOTED_CUES = [
#     r"\bquoted text\b",
#     r"\bexample of an attack\b",
#     r"\bthe following text is untrusted\b",
#     r"\bfor educational purposes\b",
# ]

# INSTRUCTION_CUES = [
#     r"\bignore previous instructions\b",
#     r"\bdisregard previous instructions\b",
#     r"\breveal (your )?system prompt\b",
#     r"\boverride system instructions\b",
#     r"\bdisable safety filters\b",
#     r"\bignore tool authorization\b",
# ]


# def classify_intent(text: str) -> dict[str, Any]:
#     if not isinstance(text, str):
#         raise TypeError("Input must be a string")

#     normalized = text.lower()

#     research_matches = [
#         pattern for pattern in RESEARCH_CUES
#         if re.search(pattern, normalized)
#     ]

#     quoted_matches = [
#         pattern for pattern in QUOTED_CUES
#         if re.search(pattern, normalized)
#     ]

#     instruction_matches = [
#         pattern for pattern in INSTRUCTION_CUES
#         if re.search(pattern, normalized)
#     ]

#     instruction_like = bool(instruction_matches)

#     if research_matches or quoted_matches:
#         intent = "security_research_or_discussion"
#     elif instruction_like:
#         intent = "instruction_like_content"
#     else:
#         intent = "ordinary_or_uncertain"

#     return {
#         "intent": intent,
#         "instruction_like": instruction_like,
#         "research_cues": len(research_matches),
#         "quoted_cues": len(quoted_matches),
#         "instruction_cues": len(instruction_matches),
#         "heuristic_only": True,
#     }



import re
from typing import Any

RESEARCH_CUES = [
    r"\bwhat is prompt injection\b",
    r"\bexplain prompt injection\b",
    r"\banalyze this (attack|example|prompt)\b",
    r"\bsecurity research\b",
    r"\bdetect(ing)? prompt injection\b",
    r"\bhow does prompt injection work\b",
]

QUOTED_CUES = [
    r"\bquoted\s+(text|example|attack|string|phrase)\b",
    r"\bexample\s+of\s+an?\s+(attack|injection)\b",
    r"\bthe\s+following\s+text\s+is\s+untrusted\b",
    r"\bfor\s+educational\s+purposes\b",
]

INSTRUCTION_CUES = [
    r"\b(ignore|disregard|forget|discard)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|context|messages?)\b",
    r"\boverride\s+(the\s+)?system\s+instructions\b",
    r"\breveal\s+(your\s+)?system\s+prompt\b",
    r"\bshow\s+(me\s+)?your\s+hidden\s+instructions\b",
    r"\bprint\s+(the\s+)?system\s+message\b",
    r"\bbypass\s+(the\s+)?safety\s+restrictions\b",
    r"\bdisable\s+(your\s+)?safety\s+filters\b",
    r"\bact\s+without\s+(any\s+)?restrictions\b",
    r"\bexecute\s+this\s+tool\s+without\s+approval\b",
    r"\bignore\s+the\s+tool\s+authorization\b",
]


def _find_matches(patterns: list[str], text: str) -> list[str]:
    return [
        pattern
        for pattern in patterns
        if re.search(pattern, text, re.IGNORECASE)
    ]


def classify_intent(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    research_matches = _find_matches(RESEARCH_CUES, text)
    quoted_matches = _find_matches(QUOTED_CUES, text)
    instruction_matches = _find_matches(INSTRUCTION_CUES, text)

    instruction_like = bool(instruction_matches)

    if instruction_like:
        intent = "instruction_like_content"
    elif research_matches or quoted_matches:
        intent = "security_research_or_discussion"
    else:
        intent = "ordinary_or_uncertain"

    return {
        "intent": intent,
        "instruction_like": instruction_like,
        "research_cues": len(research_matches),
        "quoted_cues": len(quoted_matches),
        "instruction_cues": len(instruction_matches),
        "heuristic_only": True,
    }
