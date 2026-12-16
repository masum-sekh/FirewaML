
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core.context_trust.authority_manager import (
    AuthorizationAuthority,
    AuthorizationError,
)


SECRET = "test-authorization-secret-32-characters!!"


def test_issue_and_verify_grant():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant(
        "content-1",
        " Execute_Tool ",
    )

    assert grant.requested_effect == "execute_tool"

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="EXECUTE_TOOL",
    )

    assert result["valid"] is True
    assert result["grant_id"] == grant.grant_id


@pytest.mark.parametrize("secret", ["", "short", 123, None])
def test_invalid_secret_rejected(secret):
    with pytest.raises(AuthorizationError):
        AuthorizationAuthority(secret)


@pytest.mark.parametrize("ttl", [0, -1, True, 3601, 1.5, "60"])
def test_invalid_ttl_rejected(ttl):
    authority = AuthorizationAuthority(SECRET)

    with pytest.raises(ValueError):
        authority.issue_grant("content-1", "execute_tool", ttl_seconds=ttl)


def test_grant_is_bound_to_content():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    result = authority.verify_grant(
        grant,
        content_id="content-2",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization content mismatch"


def test_grant_is_bound_to_effect():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="modify_files",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization effect mismatch"


def test_expired_grant_rejected():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant(
        "content-1",
        "execute_tool",
        ttl_seconds=60,
    )

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
        now=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization grant expired"


def test_tampered_signature_rejected():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    tampered = replace(grant, signature="0" * 64)

    result = authority.verify_grant(
        tampered,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization signature mismatch"


def test_tampered_effect_rejected():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    tampered = replace(grant, requested_effect="modify_files")

    result = authority.verify_grant(
        tampered,
        content_id="content-1",
        requested_effect="modify_files",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization signature mismatch"


def test_wrong_issuer_rejected():
    authority = AuthorizationAuthority(SECRET)
    other = AuthorizationAuthority(SECRET, issuer="other-issuer")
    grant = other.issue_grant("content-1", "execute_tool")

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization issuer mismatch"


@pytest.mark.parametrize("grant", [None, "invalid", {}, True])
def test_non_grant_values_rejected(grant):
    authority = AuthorizationAuthority(SECRET)

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
