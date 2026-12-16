
import pytest

from core.context_trust.source_registry import (
    is_client_claimable_source,
    normalize_source_type,
    resolve_source_type,
)


def test_client_source_type_normalized():
    assert resolve_source_type(" User_Input ") == "user_input"
    assert resolve_source_type("external_document") == "external_document"


@pytest.mark.parametrize(
    "source_type",
    ["system_policy", "developer_instruction"],
)
def test_server_trusted_source_requires_authentication(source_type):
    with pytest.raises(PermissionError):
        resolve_source_type(source_type)


@pytest.mark.parametrize(
    "source_type",
    ["system_policy", "developer_instruction"],
)
def test_authenticated_developer_can_claim_server_source(source_type):
    assert (
        resolve_source_type(
            source_type,
            developer_authenticated=True,
        )
        == source_type
    )


def test_unsupported_source_type_rejected():
    with pytest.raises(ValueError):
        resolve_source_type("attacker_supplied_source")


def test_non_string_source_type_rejected():
    with pytest.raises(TypeError):
        resolve_source_type(123)


def test_non_boolean_authentication_flag_rejected():
    with pytest.raises(TypeError):
        resolve_source_type("user_input", developer_authenticated="yes")


def test_normalize_source_type():
    assert normalize_source_type(" WEB_CONTENT ") == "web_content"


def test_client_claimable_sources():
    assert is_client_claimable_source("user_input") is True
    assert is_client_claimable_source("web_content") is True
    assert is_client_claimable_source("system_policy") is False
