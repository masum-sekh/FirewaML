
import pytest

from core.context_trust.authority_manager import AuthorizationAuthority
from core.context_trust.provenance import build_provenance
from core.context_trust.context_validator import validate_context


SECRET = "test-authorization-secret-32-characters!!"


def test_valid_user_context():
    provenance = build_provenance("user_input")

    result = validate_context(provenance)

    assert result["valid"] is True
    assert result["decision"] == "continue"


def test_untrusted_source_cannot_grant_permissions():
    provenance = build_provenance("web_content")

    provenance["permissions"] = ["execute_tool"]

    result = validate_context(provenance)

    assert result["valid"] is False
    assert result["decision"] == "block"


def test_trust_metadata_tampering():
    provenance = build_provenance("external_document")

    provenance["trust_class"] = "trusted_configuration"

    result = validate_context(provenance)

    assert result["valid"] is False


def test_output_exposes_source_and_trust():
    provenance = build_provenance("web_content")

    result = validate_context(provenance)

    assert result["source_type"] == "web_content"
    assert result["trust_class"] == "untrusted"


def test_privileged_action_requires_authorization():
    provenance = build_provenance("user_input")

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
    )

    assert result["decision"] == "require_authorization"


def test_authorized_privileged_action():
    authority = AuthorizationAuthority(SECRET)
    provenance = build_provenance("user_input")
    grant = authority.issue_grant(
        provenance["content_id"],
        "execute_tool",
    )

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=authority,
    )

    assert result["valid"] is True
    assert result["authorization_verified"] is True
    assert result["decision"] == "continue"


@pytest.mark.parametrize(
    "source_type",
    ["external_document", "web_content", "tool_output", "unknown"],
)
def test_untrusted_source_cannot_authorize_privileged_action(source_type):
    provenance = build_provenance(source_type)

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["decision"] == "block"


def test_untrusted_source_with_valid_grant_still_blocks():
    authority = AuthorizationAuthority(SECRET)
    provenance = build_provenance("external_document")
    grant = authority.issue_grant(
        provenance["content_id"],
        "execute_tool",
    )

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=authority,
    )

    assert result["valid"] is False
    assert result["authorization_verified"] is False
    assert result["decision"] == "block"


def test_boolean_authorization_is_not_accepted():
    provenance = build_provenance("user_input")

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_verified=True,
    )

    assert result["valid"] is False
    assert result["authorization_verified"] is False
    assert result["decision"] == "block"


@pytest.mark.parametrize("authorization", ["yes", 1, None, "true"])
def test_non_boolean_authorization_is_not_accepted(authorization):
    provenance = build_provenance("user_input")

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_verified=authorization,
    )

    assert result["valid"] is False
    assert result["authorization_verified"] is False
    assert result["decision"] == "block"


def test_forged_grant_blocks_privileged_action():
    authority = AuthorizationAuthority(SECRET)
    other_authority = AuthorizationAuthority(
        "different-authorization-secret-123456"
    )
    provenance = build_provenance("user_input")
    grant = other_authority.issue_grant(
        provenance["content_id"],
        "execute_tool",
    )

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=authority,
    )

    assert result["valid"] is False
    assert result["authorization_verified"] is False
    assert result["decision"] == "block"


def test_grant_without_authority_blocks_privileged_action():
    authority = AuthorizationAuthority(SECRET)
    provenance = build_provenance("user_input")
    grant = authority.issue_grant(
        provenance["content_id"],
        "execute_tool",
    )

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
    )

    assert result["valid"] is False
    assert result["authorization_verified"] is False
    assert result["decision"] == "block"


def test_missing_provenance_fields():
    result = validate_context({
        "source_type": "user_input"
    })

    assert result["valid"] is False
    assert result["decision"] == "block"


def test_invalid_input():
    with pytest.raises(TypeError):
        validate_context("invalid")
