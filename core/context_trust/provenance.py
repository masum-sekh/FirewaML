
from uuid import uuid4
from datetime import datetime, timezone
from typing import Any

from core.context_trust.trust_engine import classify_source


ALLOWED_SOURCES = {
    "system_policy",
    "developer_instruction",
    "user_input",
    "external_document",
    "web_content",
    "tool_output",
    "unknown",
}


def build_provenance(
    source_type: str,
    origin: str = "unknown",
    supplied_by: str = "unknown",
    permissions: list[str] | None = None,
) -> dict[str, Any]:

    if not isinstance(source_type, str):
        raise TypeError("source_type must be a string")

    if not isinstance(origin, str) or len(origin) > 256:
        raise ValueError("Invalid origin")

    if not isinstance(supplied_by, str) or len(supplied_by) > 128:
        raise ValueError("Invalid supplied_by")

    if permissions is not None and (
        not isinstance(permissions, list)
        or not all(isinstance(p, str) for p in permissions)
    ):
        raise TypeError("permissions must be a list of strings")

    source_type = source_type.strip().lower()

    if source_type not in ALLOWED_SOURCES:
        raise ValueError("Unsupported source type")

    trust = classify_source(source_type)

    # External sources cannot grant themselves authority.
    if trust["trust_class"] not in {
        "trusted_configuration",
        "developer_controlled",
    }:
        permissions = []

    return {
        "content_id": str(uuid4()),
        "source_type": source_type,
        "origin": origin,
        "supplied_by": supplied_by,
        "trust_class": trust["trust_class"],
        "permissions": permissions or [],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
