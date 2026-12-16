
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import threading

import pytest

from core.context_trust.authority_manager import AuthorizationError
from core.context_trust.sqlite_authority import (
    SQLiteAuthorizationAuthority,
    SQLiteAuthorizationError,
)


SECRET = "test-authorization-secret-32-characters!!"


@pytest.fixture
def auth_db(tmp_path):
    path = tmp_path / "auth.db"
    authority = SQLiteAuthorizationAuthority(path=path, secret=SECRET)
    yield authority
    authority.close()


def test_sqlite_authority_issue_and_verify_grant(auth_db):
    grant = auth_db.issue_grant(
        "content-1",
        " Execute_Tool ",
    )

    assert grant.requested_effect == "execute_tool"

    result = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="EXECUTE_TOOL",
    )

    assert result["valid"] is True
    assert result["grant_id"] == grant.grant_id


def test_sqlite_authority_invalid_secret_rejected(tmp_path):
    with pytest.raises(AuthorizationError):
        SQLiteAuthorizationAuthority(path=tmp_path / "a.db", secret="")

    with pytest.raises(AuthorizationError):
        SQLiteAuthorizationAuthority(path=tmp_path / "a.db", secret="short")

    with pytest.raises(AuthorizationError):
        SQLiteAuthorizationAuthority(path=tmp_path / "a.db", secret=123)


def test_sqlite_authority_invalid_path_rejected():
    with pytest.raises(AuthorizationError):
        SQLiteAuthorizationAuthority(path="", secret=SECRET)


def test_sqlite_authority_grant_is_bound_to_content(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    result = auth_db.verify_grant(
        grant,
        content_id="content-2",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization content mismatch"


def test_sqlite_authority_grant_is_bound_to_effect(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    result = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="modify_files",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization effect mismatch"


def test_sqlite_authority_expired_grant_rejected(auth_db):
    grant = auth_db.issue_grant(
        "content-1",
        "execute_tool",
        ttl_seconds=60,
    )

    result = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
        now=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization grant expired"


def test_sqlite_authority_tampered_signature_rejected(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")
    tampered = replace(grant, signature="0" * 64)

    result = auth_db.verify_grant(
        tampered,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization signature mismatch"


def test_sqlite_authority_wrong_issuer_rejected(auth_db):
    other = SQLiteAuthorizationAuthority(
        path=auth_db.path.parent / "other.db",
        secret=SECRET,
        issuer="other-issuer",
    )
    grant = other.issue_grant("content-1", "execute_tool")

    result = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert result["valid"] is False
    assert result["reason"] == "Authorization issuer mismatch"
    other.close()


def test_sqlite_authority_replayed_grant_rejected_after_first_use(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    first = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    second = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    assert first["valid"] is True
    assert second["valid"] is False
    assert second["reason"] == "Authorization grant already used"
    assert auth_db.consumed_count() == 1


def test_sqlite_authority_revoked_grant_rejected(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    auth_db.revoke_grant(grant)
    assert auth_db.is_revoked(grant.grant_id) is True

    result = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant revoked"


def test_sqlite_authority_revocation_by_grant_id(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    auth_db.revoke_grant(grant.grant_id)
    assert auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )["reason"] == "Authorization grant revoked"

    with pytest.raises(TypeError):
        auth_db.revoke_grant(123)
    with pytest.raises(ValueError):
        auth_db.revoke_grant("")
    with pytest.raises(ValueError):
        auth_db.is_revoked("")


def test_sqlite_authority_concurrent_verification_allows_only_one_use(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    def attempt(_index):
        return auth_db.verify_grant(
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


def test_sqlite_authority_persists_across_reopen(tmp_path):
    path = tmp_path / "auth.db"

    authority1 = SQLiteAuthorizationAuthority(path=path, secret=SECRET)
    grant = authority1.issue_grant("content-1", "execute_tool")
    authority1.revoke_grant(grant)
    authority1.close()

    authority2 = SQLiteAuthorizationAuthority(path=path, secret=SECRET)
    assert authority2.is_revoked(grant.grant_id) is True

    result = authority2.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant revoked"

    new_grant = authority2.issue_grant("content-2", "execute_tool")
    result2 = authority2.verify_grant(
        new_grant,
        content_id="content-2",
        requested_effect="execute_tool",
    )
    assert result2["valid"] is True
    authority2.close()


def test_sqlite_authority_consumed_count_after_restart(tmp_path):
    path = tmp_path / "auth.db"

    authority1 = SQLiteAuthorizationAuthority(path=path, secret=SECRET)
    grant = authority1.issue_grant("content-1", "execute_tool")
    authority1.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )
    assert authority1.consumed_count() == 1
    authority1.close()

    authority2 = SQLiteAuthorizationAuthority(path=path, secret=SECRET)
    assert authority2.consumed_count() == 1
    authority2.close()


def test_sqlite_authority_key_rotation_invalidates_old_grants(tmp_path):
    path_a = tmp_path / "auth_a.db"
    path_b = tmp_path / "auth_b.db"

    old_authority = SQLiteAuthorizationAuthority(path=path_a, secret=SECRET)
    new_authority = SQLiteAuthorizationAuthority(
        path=path_b,
        secret="rotated-authorization-secret-32-chars!!",
    )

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

    old_authority.close()
    new_authority.close()


def test_sqlite_authority_secret_not_exposed(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")
    result = auth_db.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
    )

    field_names = set(grant.__dataclass_fields__.keys())
    assert "secret" not in field_names
    assert SECRET not in repr(grant)
    assert SECRET not in repr(result)
    assert "signature" not in result


def test_sqlite_authority_malformed_grant_fields_fail_closed(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    for bad_grant in (
        replace(grant, grant_id=""),
        replace(grant, signature=123),
        replace(grant, issued_at="not-a-time"),
        replace(grant, expires_at="not-a-time"),
        replace(grant, expires_at=grant.issued_at),
        replace(grant, content_id=123),
    ):
        result = auth_db.verify_grant(
            bad_grant,
            content_id="content-1",
            requested_effect="execute_tool",
        )
        assert result["valid"] is False


def test_sqlite_authority_consume_must_be_boolean(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")
    with pytest.raises(TypeError):
        auth_db.verify_grant(
            grant,
            content_id="content-1",
            requested_effect="execute_tool",
            consume="yes",
        )


def test_sqlite_authority_verify_without_consume_allows_repeated_checks(auth_db):
    grant = auth_db.issue_grant("content-1", "execute_tool")

    for _ in range(3):
        result = auth_db.verify_grant(
            grant,
            content_id="content-1",
            requested_effect="execute_tool",
            consume=False,
        )
        assert result["valid"] is True

    assert auth_db.consumed_count() == 0


def test_sqlite_authority_grant_does_not_enable_privileged_execution(auth_db):
    from core.context_trust.context_validator import validate_context
    from core.context_trust.provenance import build_provenance

    provenance = build_provenance("user_input", origin="test")
    grant = auth_db.issue_grant(
        provenance["content_id"],
        "execute_tool",
    )

    result = validate_context(
        provenance,
        requested_effect="execute_tool",
        authorization_grant=grant,
        authority=auth_db,
    )
    assert result["authorization_verified"] is True
    assert result["decision"] == "continue"
    assert result.get("privileged_execution_allowed") is None


def test_sqlite_authority_invalid_ttl_rejected(auth_db):
    with pytest.raises(ValueError):
        auth_db.issue_grant("content-1", "execute_tool", ttl_seconds=0)

    with pytest.raises(ValueError):
        auth_db.issue_grant("content-1", "execute_tool", ttl_seconds=3601)

    with pytest.raises(ValueError):
        auth_db.issue_grant("content-1", "execute_tool", ttl_seconds=True)


def test_sqlite_authority_is_instance_of_authorization_authority(auth_db):
    from core.context_trust.authority_manager import AuthorizationAuthority

    assert isinstance(auth_db, AuthorizationAuthority)
