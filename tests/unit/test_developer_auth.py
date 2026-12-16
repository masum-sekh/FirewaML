
from gateway.authorization.developer_auth import (
    API_KEY_ENV_VAR,
    MIN_API_KEY_LENGTH,
    authenticate_developer,
    get_configured_api_key,
)


VALID_KEY = "k" * MIN_API_KEY_LENGTH


def test_authentication_not_configured(monkeypatch):
    monkeypatch.delenv(API_KEY_ENV_VAR, raising=False)

    assert get_configured_api_key() is None
    result = authenticate_developer(VALID_KEY)
    assert result.authenticated is False


def test_short_configured_key_is_ignored(monkeypatch):
    monkeypatch.setenv(API_KEY_ENV_VAR, "short-key")

    assert get_configured_api_key() is None
    result = authenticate_developer("short-key")
    assert result.authenticated is False


def test_valid_key_authenticates(monkeypatch):
    monkeypatch.setenv(API_KEY_ENV_VAR, VALID_KEY)

    result = authenticate_developer(VALID_KEY)

    assert result.authenticated is True


def test_invalid_or_missing_key_rejected(monkeypatch):
    monkeypatch.setenv(API_KEY_ENV_VAR, VALID_KEY)

    assert authenticate_developer("wrong-key").authenticated is False
    assert authenticate_developer(None).authenticated is False
    assert authenticate_developer("").authenticated is False
    assert authenticate_developer(123).authenticated is False
