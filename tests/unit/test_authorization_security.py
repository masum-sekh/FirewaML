from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone

import pytest

from core.context_trust import authority_manager
from core.context_trust.authority_manager import (
    AuthorizationAuthority,
    AuthorizationGrant,
)
from core.context_trust.context_validator import validate_context
from core.context_trust.provenance import build_provenance
from core.enforcement.enforcement_engine import enforce
from core.policy_engine.policy_engine import evaluate_policy


SECRET = "test-authorization-secret-32-characters!!"
OTHER_SECRET = "rotated-authorization-secret-32-chars!!"


def test_replayed_grant_rejected_after_first_use():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    first = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    second = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert first["valid"] is True
    assert second["valid"] is False
    assert second["reason"] == "Authorization grant already used"
    assert authority.consumed_count() == 1


def test_verify_without_consume_allows_repeated_checks():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    for _ in range(3):
        result = authority.verify_grant(
            grant,
            content_id="content-1",
            requested_effect="execute_tool",
            consume=False,
        )
        assert result["valid"] is True

    assert authority.consumed_count() == 0


def test_failed_binding_check_does_not_consume_grant():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    wrong_content = authority.verify_grant(
        grant,
        content_id="content-2",
        requested_effect="execute_tool",
    )
    right_content = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    replay = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert wrong_content["valid"] is False
    assert right_content["valid"] is True
    assert replay["valid"] is False
    assert replay["reason"] == "Authorization grant already used"


def test_revoked_grant_rejected():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    authority.revoke_grant(grant)
    assert authority.is_revoked(grant.grant_id) is True

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant revoked"


def test_revocation_by_grant_id_and_invalid_inputs():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    authority.revoke_grant(grant.grant_id)
    assert authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )["reason"] == "Authorization grant revoked"

    with pytest.raises(TypeError):
        authority.revoke_grant(123)
    with pytest.raises(ValueError):
        authority.revoke_grant("")
    with pytest.raises(ValueError):
        authority.is_revoked("")


def test_revocation_after_use_still_reports_revoked():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    assert authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )["valid"] is True

    authority.revoke_grant(grant)
    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant revoked"


def test_concurrent_verification_allows_only_one_use():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    def attempt(_index):
        return authority.verify_grant(
            grant,
            content_id="content-1",
            requested_effect="execute_tool",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))

    valid_count = sum(1 for result in results if result["valid"])
    rejected = [
        result for result in results if not result["valid"]
    ]
    assert valid_count == 1
    assert all(
        result["reason"] == "Authorization grant already used"
        for result in rejected
    )


def test_concurrent_issue_and_verify_distinct_grants():
    authority = AuthorizationAuthority(SECRET)

    def issue_and_verify(index):
        grant = authority.issue_grant(
            f"content-{index}", "execute_tool"
        )
        return authority.verify_grant(
            grant,
            content_id=f"content-{index}",
            requested_effect="execute_tool",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(issue_and_verify, range(20)))

    assert all(result["valid"] for result in results)


def test_context_validation_consumes_grant_once():
    authority = AuthorizationAuthority(SECRET)
    provenance = build_provenance("user_input", origin="chat")
    grant = authority.issue_grant(
        provenance["content_id"],
        "execute_tool",
    )

    first = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=authority,
    )
    second = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=authority,
    )

    assert first["valid"] is True
    assert first["authorization_verified"] is True
    assert first["decision"] == "continue"
    assert "privileged_execution_allowed" not in first
    assert second["valid"] is False
    assert second["decision"] == "block"
    assert second["authorization_verified"] is False


def test_future_issued_grant_rejected_via_clock_check(monkeypatch):
    authority = AuthorizationAuthority(SECRET)
    real_now = datetime.now(timezone.utc)

    monkeypatch.setattr(
        authority_manager,
        "_utc_now",
        lambda: real_now + timedelta(minutes=10),
    )
    grant = authority.issue_grant("content-1", "execute_tool")
    monkeypatch.undo()

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
        now=real_now,
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant issued in the future"
    assert authority.consumed_count() == 0


def test_expired_grant_not_consumed_on_failed_verification():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    future = datetime.now(timezone.utc) + timedelta(hours=1)

    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
        now=future,
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant expired"
    assert authority.consumed_count() == 0


def test_key_rotation_invalidates_old_grants_and_new_grants_work():
    old_authority = AuthorizationAuthority(SECRET)
    new_authority = AuthorizationAuthority(OTHER_SECRET)
    old_grant = old_authority.issue_grant("content-1", "execute_tool")
    new_grant = new_authority.issue_grant("content-1", "execute_tool")

    assert new_authority.verify_grant(
        old_grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )["reason"] == "Authorization signature mismatch"
    assert new_authority.verify_grant(
        new_grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )["valid"] is True


def test_secret_not_exposed_in_grant_or_verification():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    result = authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    field_names = {field.name for field in fields(AuthorizationGrant)}
    assert "secret" not in field_names
    assert SECRET not in repr(grant)
    assert SECRET not in repr(result)
    assert "signature" not in result


def test_grant_does_not_override_independent_risk_policy():
    authority = AuthorizationAuthority(SECRET)
    provenance = build_provenance("user_input", origin="chat")
    grant = authority.issue_grant(
        provenance["content_id"], "execute_tool"
    )
    context = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=authority,
    )
    policy = evaluate_policy(
        {"risk_score": 90},
        context,
        requested_effect="execute_tool",
    )
    enforcement = enforce(policy)

    assert context["authorization_verified"] is True
    assert policy["decision"] == "block"
    assert enforcement["privileged_execution_allowed"] is False
    assert enforcement["request_forwarding_allowed"] is False


def test_malformed_grant_fields_fail_closed():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")

    for bad_grant in (
        replace(grant, grant_id=""),
        replace(grant, signature=123),
        replace(grant, issued_at="not-a-time"),
        replace(grant, expires_at="not-a-time"),
        replace(grant, expires_at=grant.issued_at),
        replace(grant, content_id=123),
    ):
        result = authority.verify_grant(
            bad_grant,
            content_id="content-1",
            requested_effect="execute_tool",
        )
        assert result["valid"] is False


def test_consume_must_be_boolean():
    authority = AuthorizationAuthority(SECRET)
    grant = authority.issue_grant("content-1", "execute_tool")
    with pytest.raises(TypeError):
        authority.verify_grant(
            grant,
            content_id="content-1",
            requested_effect="execute_tool",
            consume="yes",
        )
