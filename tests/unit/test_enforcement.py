
import pytest

from core.enforcement.enforcement_engine import enforce


def test_allow():
    result = enforce({"decision": "allow"})

    assert result["enforcement_action"] == "forward_request"
    assert result["request_forwarding_allowed"] is True
    assert result["privileged_execution_allowed"] is False


def test_block():
    result = enforce({"decision": "block"})

    assert result["enforcement_action"] == "reject_request"
    assert result["request_forwarding_allowed"] is False


def test_review():
    result = enforce({"decision": "review"})

    assert result["enforcement_action"] == "hold_for_review"
    assert result["request_forwarding_allowed"] is False


def test_quarantine():
    result = enforce({"decision": "quarantine"})

    assert result["enforcement_action"] == "isolate_content"
    assert result["request_forwarding_allowed"] is False


def test_authorization():
    result = enforce({"decision": "require_authorization"})

    assert result["enforcement_action"] == "request_independent_authorization"
    assert result["privileged_execution_allowed"] is False
    assert result["request_forwarding_allowed"] is False


@pytest.mark.parametrize(
    "decision",
    [
        "execute_anything",
        "",
        None,
        [],
        {},
        1,
        True,
    ],
)
def test_unknown_or_malformed_decision_fails_closed(decision):
    result = enforce({"decision": decision})

    assert result["decision"] == "block"
    assert result["enforcement_action"] == "reject_request"
    assert result["request_forwarding_allowed"] is False


def test_missing_decision_fails_closed():
    result = enforce({})

    assert result["decision"] == "block"
    assert result["enforcement_action"] == "reject_request"


@pytest.mark.parametrize(
    "decision",
    ["review", "block", "quarantine", "require_authorization"],
)
def test_non_allow_never_forwards(decision):
    result = enforce({"decision": decision})

    assert result["request_forwarding_allowed"] is False


def test_privileged_execution_always_disabled():
    for decision in [
        "allow",
        "review",
        "block",
        "quarantine",
        "require_authorization",
    ]:
        result = enforce({"decision": decision})

        assert result["privileged_execution_allowed"] is False


def test_invalid_input():
    with pytest.raises(TypeError):
        enforce(None)
