
TRUST_LEVELS = {
    "system_policy": "trusted_configuration",
    "developer_instruction": "developer_controlled",
    "user_input": "user_controlled",
    "external_document": "untrusted",
    "web_content": "untrusted",
    "tool_output": "untrusted",
    "unknown": "unknown",
}


def classify_source(source_type: str) -> dict:
    if not isinstance(source_type, str):
        raise TypeError("source_type must be a string")

    source_type = source_type.strip().lower()
    trust_class = TRUST_LEVELS.get(source_type, "unknown")

    return {
        "source_type": source_type,
        "trust_class": trust_class,
        "trusted": trust_class in {
            "trusted_configuration",
            "developer_controlled",
        },
    }
