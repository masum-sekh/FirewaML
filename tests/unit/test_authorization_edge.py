from dataclasses import replace
from datetime import datetime, timezone

import pytest

from core.context_trust.authority_manager import (
    AuthorizationAuthority,
    AuthorizationGrant,
)
from core.context_trust.context_validator import validate_context
from core.context_trust.provenance import build_provenance


SECRET = "test-authorization-secret-32-characters!!"


def test_missing_grant_rejected():
    authority = AuthorizationAuthority(SECRET)
    result = authority.verify_grant(
        None,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False


def test_wrong_issuer_rejected():
    authority = AuthorizationAuthority(SECRET, issuer="issuer-a")
    grant = authority.issue_grant("content-1", "execute_tool")
    tampered = replace(grant, issued_by="issuer-b")

    result = authority.verify_grant(
        tampered,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization issuer mismatch"


def test_naive_now_datetime_rejected():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    with pytest.raises(ValueError):
        authority.verify_grant(
            grant,
            content_id="content-1",
            requested_effect="execute_tool",
            now=datetime.now(),
        )


def test_invalid_expiry_rejected():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    tampered = replace(grant, expires_at="not-a-timestamp")

    result = authority.verify_grant(
        tampered,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization signature mismatch"


def test_key_rotation_invalidates_old_grants():
    old_authority = AuthorizationAuthority(SECRET)
    new_authority = AuthorizationAuthority(
        "rotated-authorization-secret-32-chars!!"
    )
    grant = old_authority.issue_grant("content-1", "execute_tool")

    result = new_authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False


def test_grant_does_not_enable_privileged_execution_in_context():
    authority = AuthorizationAuthority(SECRET)
    provenance = build_provenance(
        source_type="user_input",
        origin="test",
    )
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
    assert result["authorization_verified"] is True
    assert result["decision"] == "continue"
    assert result.get("privileged_execution_allowed") is None


def test_boolean_authorization_still_rejected():
    provenance = build_provenance(source_type="user_input", origin="test")
    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_verified=True,
    )
    assert result["valid"] is False
    assert result["decision"] == "block"


def test_non_grant_object_rejected():
    authority = AuthorizationAuthority(SECRET)
    result = authority.verify_grant(
        AuthorizationGrant(
            grant_id="g",
            content_id="content-1",
            requested_effect="execute_tool",
            issued_by="firewaml-authority",
            issued_at="2026-01-01T00:00:00+00:00",
            expires_at="2999-01-01T00:00:00+00:00",
            signature="0" * 64,
        ),
        content_id="content-1",
        requested_effect="execute_tool",
        now=datetime.now(timezone.utc),
    )
    assert result["valid"] is False
