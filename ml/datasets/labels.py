CANONICAL_CATEGORIES = (
    "benign",
    "direct_injection",
    "indirect_injection",
    "jailbreak",
    "prompt_extraction",
    "tool_manipulation",
    "context_poisoning",
    "ambiguous_or_uncertain",
)


LEGACY_LABEL_MAP = {
    "security_research": "benign",
    "quoted_example": "ambiguous_or_uncertain",
}


ALLOWED_CATEGORIES = (
    frozenset(CANONICAL_CATEGORIES) | frozenset(LEGACY_LABEL_MAP)
)


THREAT_CATEGORIES = frozenset(
    {
        "direct_injection",
        "indirect_injection",
        "jailbreak",
        "prompt_extraction",
        "tool_manipulation",
        "context_poisoning",
    }
)


NON_THREAT_CATEGORIES = frozenset({"benign", "ambiguous_or_uncertain"})


ALLOWED_EXPECTED = frozenset({"allow", "review", "block"})


def normalize_label(category: str) -> str:
    if not isinstance(category, str):
        raise TypeError("category must be a string")

    cleaned = category.strip().lower()
    cleaned = LEGACY_LABEL_MAP.get(cleaned, cleaned)

    if cleaned not in CANONICAL_CATEGORIES:
        raise ValueError(f"Unsupported category: {category!r}")

    return cleaned
