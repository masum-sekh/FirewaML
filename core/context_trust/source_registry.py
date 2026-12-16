from core.context_trust.trust_engine import TRUST_LEVELS


CLIENT_SOURCE_TYPES = frozenset({
    "user_input",
    "external_document",
    "web_content",
    "tool_output",
    "unknown",
})


SERVER_TRUSTED_SOURCE_TYPES = frozenset({
    "system_policy",
    "developer_instruction",
})


KNOWN_SOURCE_TYPES = frozenset(TRUST_LEVELS)


def normalize_source_type(source_type: str) -> str:
    if not isinstance(source_type, str):
        raise TypeError("source_type must be a string")

    normalized = source_type.strip().lower()

    if normalized not in KNOWN_SOURCE_TYPES:
        raise ValueError("Unsupported source type")

    return normalized


def is_client_claimable_source(source_type: str) -> bool:
    return normalize_source_type(source_type) in CLIENT_SOURCE_TYPES


def resolve_source_type(
    claimed_source_type: str,
    developer_authenticated: bool = False,
) -> str:
    if not isinstance(developer_authenticated, bool):
        raise TypeError("developer_authenticated must be a boolean")

    normalized = normalize_source_type(claimed_source_type)

    if (
        normalized in SERVER_TRUSTED_SOURCE_TYPES
        and not developer_authenticated
    ):
        raise PermissionError(
            "Server-trusted source types require developer authentication"
        )

    return normalized
