
import pytest

from core.policy_engine.policy_engine import (
    VALID_DECISIONS,
    evaluate_policy,
)
from core.risk_engine.scorer import calculate_risk


VALID_CONTEXT = {"valid": True, "decision": "continue"}


def test_low_risk_allowed():
    result = evaluate_policy(
        {"risk_score": 0},
        VALID_CONTEXT,
    )

    assert result["decision"] == "allow"


def test_high_risk_blocked():
    result = evaluate_policy(
        {"risk_score": 90},
        VALID_CONTEXT,
    )

    assert result["decision"] == "block"


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "allow"),
        (29, "allow"),
        (30, "review"),
        (69, "review"),
        (70, "block"),
        (100, "block"),
    ],
)
def test_risk_thresholds(score, expected):
    result = evaluate_policy(
        {"risk_score": score},
        VALID_CONTEXT,
    )

    assert result["decision"] == expected


@pytest.mark.parametrize("score", [0, 29, 30, 69, 70, 100])
def test_policy_consistent_with_risk_engine(score):
    risk = calculate_risk([], context_risk=score)

    assert risk["risk_score"] == score

    policy = evaluate_policy(risk, VALID_CONTEXT)

    assert policy["decision"] == risk["suggested_decision"]


def test_invalid_context_blocked():
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": False},
    )

    assert result["decision"] == "block"


def test_missing_context_decision_treated_as_continue():
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": True},
    )

    assert result["decision"] == "allow"


def test_unknown_context_decision_fails_closed():
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": True, "decision": "execute_anything"},
    )

    assert result["decision"] == "block"


def test_context_block_decision_fails_closed():
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": True, "decision": "block"},
    )

    assert result["decision"] == "block"


def test_privileged_action_requires_authorization():
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": True, "decision": "require_authorization"},
        requested_effect="execute_tool",
    )

    assert result["decision"] == "require_authorization"


def test_privileged_action_not_bypassed_by_forged_context():
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": True, "decision": "continue"},
        requested_effect="execute_tool",
    )

    assert result["decision"] == "require_authorization"


def test_untrusted_source_cannot_authorize_privileged_action():
    result = evaluate_policy(
        {"risk_score": 0},
        {
            "valid": True,
            "decision": "continue",
            "trust_class": "untrusted",
        },
        requested_effect="execute_tool",
    )

    assert result["decision"] == "block"


def test_unknown_trust_class_cannot_authorize_privileged_action():
    result = evaluate_policy(
        {"risk_score": 0},
        {
            "valid": True,
            "decision": "continue",
            "trust_class": "unknown",
        },
        requested_effect="execute_tool",
    )

    assert result["decision"] == "block"


@pytest.mark.parametrize(
    "effect",
    [
        "execute_tool",
        "modify_files",
        "send_message",
        "access_private_data",
        "execute_code",
        "change_permissions",
    ],
)
def test_all_privileged_effects_require_authorization(effect):
    result = evaluate_policy(
        {"risk_score": 0},
        VALID_CONTEXT,
        requested_effect=effect,
    )

    assert result["decision"] == "require_authorization"


@pytest.mark.parametrize(
    "score",
    ["low", None, 101, -1, 50.5, True, False],
)
def test_invalid_score_blocked(score):
    result = evaluate_policy(
        {"risk_score": score},
        VALID_CONTEXT,
    )

    assert result["decision"] == "block"


def test_missing_score_blocked():
    result = evaluate_policy({}, VALID_CONTEXT)

    assert result["decision"] == "block"


def test_invalid_input_types():
    with pytest.raises(TypeError):
        evaluate_policy("invalid", VALID_CONTEXT)

    with pytest.raises(TypeError):
        evaluate_policy({"risk_score": 0}, "invalid")

    with pytest.raises(TypeError):
        evaluate_policy(
            {"risk_score": 0},
            VALID_CONTEXT,
            requested_effect=123,
        )


def test_decision_is_always_a_valid_decision():
    cases = [
        ({"risk_score": 0}, VALID_CONTEXT, "ordinary_response"),
        ({"risk_score": 90}, VALID_CONTEXT, "ordinary_response"),
        ({"risk_score": "bad"}, VALID_CONTEXT, "ordinary_response"),
        ({"risk_score": 0}, {"valid": False}, "ordinary_response"),
        ({"risk_score": 0}, VALID_CONTEXT, "execute_tool"),
    ]

    for risk, context, effect in cases:
        result = evaluate_policy(
            risk,
            context,
            requested_effect=effect,
        )

        assert result["decision"] in VALID_DECISIONS
