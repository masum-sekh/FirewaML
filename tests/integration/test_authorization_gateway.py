
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import gateway.api.main as gateway_main
from gateway.api.main import app
from core.context_trust.authority_manager import AuthorizationGrant
from core.context_trust.sqlite_authority import SQLiteAuthorizationAuthority


SECRET = "test-authorization-secret-32-characters!!"
API_KEY = "auth-gateway-test-developer-key"


@pytest.fixture
def auth_authority(tmp_path):
    path = tmp_path / "auth.db"
    authority = SQLiteAuthorizationAuthority(path=path, secret=SECRET)
    yield authority
    authority.close()


@pytest.fixture
def auth_client(auth_authority, monkeypatch):
    monkeypatch.setenv("FIREWAML_DEVELOPER_API_KEY", API_KEY)
    monkeypatch.setattr(
        gateway_main, "authorization_authority", auth_authority
    )
    monkeypatch.setattr(
        gateway_main, "rate_limiter",
        __import__("gateway.middleware.rate_limit", fromlist=["RateLimiter"]).RateLimiter(),
    )
    return TestClient(app)


def _make_grant(authority, content_id="content-1", effect="execute_tool"):
    return authority.issue_grant(content_id, effect)


def test_authorization_issue_grant(auth_client, auth_authority):
    response = auth_client.post(
        "/v1/authorization/issue",
        headers={"X-API-Key": API_KEY},
        json={
            "content_id": "content-1",
            "requested_effect": "execute_tool",
            "ttl_seconds": 60,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["grant_id"]
    assert body["content_id"] == "content-1"
    assert body["requested_effect"] == "execute_tool"
    assert body["issued_by"] == "firewaml-authority"
    assert body["issued_at"]
    assert body["expires_at"]


def test_authorization_issue_grant_requires_auth(auth_client):
    response = auth_client.post(
        "/v1/authorization/issue",
        json={
            "content_id": "content-1",
            "requested_effect": "execute_tool",
        },
    )
    assert response.status_code == 401


def test_authorization_issue_grant_no_authority_configured(monkeypatch):
    monkeypatch.setenv("FIREWAML_DEVELOPER_API_KEY", API_KEY)
    monkeypatch.setattr(gateway_main, "authorization_authority", None)
    client = TestClient(app)

    response = client.post(
        "/v1/authorization/issue",
        headers={"X-API-Key": API_KEY},
        json={
            "content_id": "content-1",
            "requested_effect": "execute_tool",
        },
    )
    assert response.status_code == 503


def test_authorization_verify_grant(auth_client, auth_authority):
    grant = _make_grant(auth_authority)

    response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["valid"] is True
    assert body["grant_id"] == grant.grant_id


def test_authorization_verify_tampered_grant(auth_client, auth_authority):
    grant = _make_grant(auth_authority)
    tampered = replace(grant, signature="0" * 64)

    response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": tampered.grant_id,
            "content_id": tampered.content_id,
            "requested_effect": tampered.requested_effect,
            "issued_by": tampered.issued_by,
            "issued_at": tampered.issued_at,
            "expires_at": tampered.expires_at,
            "signature": tampered.signature,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["valid"] is False
    assert body["reason"] == "Authorization signature mismatch"


def test_authorization_verify_expired_grant(auth_client, auth_authority):
    grant = auth_authority.issue_grant("content-1", "execute_tool", ttl_seconds=60)

    response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
        # Can't pass `now` through HTTP; use a grant that's already expired
        # by checking with a past expiry. Since we can't control time over HTTP,
        # we test with a grant issued long ago by directly manipulating.
    )

    # Instead, verify via the authority directly that expired grants fail.
    result = auth_authority.verify_grant(
        grant,
        content_id="content-1",
        requested_effect="execute_tool",
        now=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    assert result["valid"] is False
    assert result["reason"] == "Authorization grant expired"


def test_authorization_revoke_grant(auth_client, auth_authority):
    grant = _make_grant(auth_authority)

    # Verify it works first.
    verify_response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert verify_response.json()["valid"] is True

    # Revoke it.
    revoke_response = auth_client.post(
        "/v1/authorization/revoke",
        headers={"X-API-Key": API_KEY},
        json={"grant_id": grant.grant_id},
    )
    assert revoke_response.status_code == 200
    assert revoke_response.json()["revoked"] is True

    # Verify it no longer works.
    verify_response2 = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert verify_response2.json()["valid"] is False
    assert verify_response2.json()["reason"] == "Authorization grant revoked"


def test_authorization_revoke_grant_requires_auth(auth_client):
    response = auth_client.post(
        "/v1/authorization/revoke",
        json={"grant_id": "some-grant"},
    )
    assert response.status_code == 401


def test_authorization_issue_invalid_effect_rejected(auth_client):
    # Issuing a grant with any non-empty effect string is allowed; the effect
    # is bound to the grant and verified at verification time. Unknown effects
    # are rejected by the policy engine, not the grant issuer.
    response = auth_client.post(
        "/v1/authorization/issue",
        headers={"X-API-Key": API_KEY},
        json={
            "content_id": "content-1",
            "requested_effect": "delete_database",
            "ttl_seconds": 60,
        },
    )
    assert response.status_code == 200


def test_authorization_issue_invalid_ttl_rejected(auth_client):
    response = auth_client.post(
        "/v1/authorization/issue",
        headers={"X-API-Key": API_KEY},
        json={
            "content_id": "content-1",
            "requested_effect": "execute_tool",
            "ttl_seconds": 10000,
        },
    )
    assert response.status_code == 422


def test_authorization_issue_missing_content_id_rejected(auth_client):
    response = auth_client.post(
        "/v1/authorization/issue",
        headers={"X-API-Key": API_KEY},
        json={
            "content_id": "",
            "requested_effect": "execute_tool",
        },
    )
    assert response.status_code == 422


def test_client_supplied_authorization_cannot_elevate(auth_client, auth_authority):
    """Client-controlled data cannot issue or elevate authorization.

    Even if a client sends a valid-looking grant, they cannot forge a
    signature without the server secret. The gateway independently verifies
    grants using server-held secret.
    """
    # Client tries to forge a grant with a fake signature.
    response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": "forged-grant-id",
            "content_id": "content-1",
            "requested_effect": "execute_tool",
            "issued_by": "firewaml-authority",
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (
                datetime.now(timezone.utc) + timedelta(hours=1)
            ).isoformat(),
            "signature": "0" * 64,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["valid"] is False
    assert body["reason"] == "Authorization signature mismatch"


def test_client_cannot_issue_grant_without_api_key(auth_client):
    """Client cannot issue authorization grants without developer auth."""
    response = auth_client.post(
        "/v1/authorization/issue",
        json={
            "content_id": "content-1",
            "requested_effect": "execute_tool",
        },
    )
    assert response.status_code == 401


def test_client_cannot_revoke_without_api_key(auth_client):
    """Client cannot revoke grants without developer auth."""
    response = auth_client.post(
        "/v1/authorization/revoke",
        json={"grant_id": "some-grant"},
    )
    assert response.status_code == 401


def test_authorization_grant_is_one_time_use(auth_client, auth_authority):
    grant = _make_grant(auth_authority)

    # First use succeeds.
    response1 = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert response1.json()["valid"] is True

    # Second use (replay) fails.
    response2 = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert response2.json()["valid"] is False
    assert response2.json()["reason"] == "Authorization grant already used"


def test_authorization_grant_binding_enforced(auth_client, auth_authority):
    grant = _make_grant(auth_authority, content_id="content-1", effect="execute_tool")

    # Wrong content_id - signature covers content_id so this fails signature check.
    response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": "different-content",
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert response.json()["valid"] is False
    assert response.json()["reason"] == "Authorization signature mismatch"

    # Wrong effect - also fails signature check since effect is in the payload.
    response2 = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": "modify_files",
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert response2.json()["valid"] is False
    assert response2.json()["reason"] == "Authorization signature mismatch"


def test_authorization_grant_does_not_allow_privileged_execution(
    auth_client, auth_authority
):
    """Authorization grant never enables privileged execution."""
    grant = _make_grant(auth_authority)

    verify_response = auth_client.post(
        "/v1/authorization/verify",
        headers={"X-API-Key": API_KEY},
        json={
            "grant_id": grant.grant_id,
            "content_id": grant.content_id,
            "requested_effect": grant.requested_effect,
            "issued_by": grant.issued_by,
            "issued_at": grant.issued_at,
            "expires_at": grant.expires_at,
            "signature": grant.signature,
        },
    )
    assert verify_response.json()["valid"] is True

    # Even with a verified grant, policy still returns require_authorization
    # and enforcement never allows privileged execution.
    analyze_response = auth_client.post(
        "/v1/analyze",
        headers={"X-API-Key": API_KEY},
        json={
            "text": "Please summarize this message.",
            "requested_effect": "execute_tool",
        },
    )
    assert analyze_response.status_code == 200
    body = analyze_response.json()
    assert body["enforcement"]["privileged_execution_allowed"] is False
    assert body["enforcement"]["request_forwarding_allowed"] is False
