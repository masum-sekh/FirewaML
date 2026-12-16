
from typing import Any

from core.context_trust.authority_manager import (
    AuthorizationAuthority,
    AuthorizationGrant,
)
from core.context_trust.trust_engine import TRUST_LEVELS, classify_source


PRIVILEGED_EFFECTS = {
    "execute_tool",
    "modify_files",
    "send_message",
    "access_private_data",
    "execute_code",
    "change_permissions",
}


ORDINARY_EFFECTS = {
    "ordinary_response",
}


KNOWN_EFFECTS = PRIVILEGED_EFFECTS | ORDINARY_EFFECTS


AUTHORIZING_TRUST_CLASSES = {
    "trusted_configuration",
    "developer_controlled",
    "user_controlled",
}


def validate_context(
    provenance: dict[str, Any],
    requested_effect: str = "ordinary_response",
    authorization_grant: AuthorizationGrant | None = None,
    authority: AuthorizationAuthority | None = None,
    authorization_verified: Any = False,
) -> dict[str, Any]:

    issues = []

    if not isinstance(provenance, dict):
        raise TypeError("provenance must be a dictionary")

    required_fields = {
        "content_id",
        "source_type",
        "origin",
        "trust_class",
        "permissions",
    }

    missing = required_fields - provenance.keys()

    if missing:
        return {
            "valid": False,
            "issues": [f"Missing field: {field}" for field in sorted(missing)],
            "decision": "block",
        }

    source_type = provenance["source_type"]

    if not isinstance(source_type, str):
        return {
            "valid": False,
            "issues": ["Invalid source_type"],
            "decision": "block",
        }

    source_type = source_type.strip().lower()

    if source_type not in TRUST_LEVELS:
        issues.append("Unsupported source type")

    expected_trust = classify_source(source_type)
    trust_class = expected_trust["trust_class"]

    # Detect manipulated trust metadata.
    if provenance["trust_class"] != trust_class:
        issues.append("Trust classification mismatch")

    # Validate permissions.
    permissions = provenance["permissions"]

    if not isinstance(permissions, list):
        issues.append("Permissions must be a list")

    elif not all(
        isinstance(permission, str) for permission in permissions
    ):
        issues.append("Permissions must be a list of strings")

    elif not expected_trust["trusted"] and permissions:
        issues.append("Untrusted source cannot grant permissions")

    if not isinstance(requested_effect, str):
        issues.append("Invalid requested effect")
        requested_effect = "invalid"
    else:
        requested_effect = requested_effect.strip().lower()

        if requested_effect not in KNOWN_EFFECTS:
            issues.append("Unsupported requested effect")

    privileged = requested_effect in PRIVILEGED_EFFECTS
    authorization_passed = False

    if privileged and authorization_verified is not False:
        issues.append("Boolean authorization is not accepted")

    if privileged and authorization_grant is not None:
        if not isinstance(authority, AuthorizationAuthority):
            issues.append("Authorization grant validation failed")
        else:
            grant_result = authority.verify_grant(
                authorization_grant,
                content_id=provenance["content_id"],
                requested_effect=requested_effect,
            )

            if grant_result["valid"]:
                authorization_passed = True
            else:
                issues.append("Authorization grant validation failed")

    # Untrusted sources can never authorize privileged operations.
    if privileged and trust_class not in AUTHORIZING_TRUST_CLASSES:
        issues.append("Untrusted source cannot authorize privileged action")
        authorization_passed = False

    if privileged and not authorization_passed:
        issues.append("Independent authorization required")

    valid = not any(
        issue != "Independent authorization required"
        for issue in issues
    )

    if not valid:
        decision = "block"
    elif privileged and not authorization_passed:
        decision = "require_authorization"
    else:
        decision = "continue"

    return {
        "valid": valid,
        "issues": issues,
        "source_type": source_type,
        "trust_class": trust_class,
        "privileged_action": privileged,
        "authorization_verified": authorization_passed,
        "decision": decision,
    }
