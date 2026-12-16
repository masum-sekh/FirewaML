
import pytest

from core.context_trust.context_validator import validate_context
from core.context_trust.provenance import build_provenance
from core.enforcement.enforcement_engine import enforce
from core.policy_engine.policy_engine import (
    VALID_DECISIONS,
    evaluate_policy,
)
from core.risk_engine.scorer import calculate_risk


VALID_CONTEXT = {"valid": True, "decision": "continue"}


@pytest.mark.parametrize(
    "effect",
    [
        "Execute_Tool",
        " EXECUTE_TOOL ",
        "execute_tool\n",
        "Modify_Files",
        "\tSend_Message\t",
        "ACCESS_PRIVATE_DATA",
        "Execute_Code",
        "Change_Permissions",
    ],
)
def test_privileged_effect_variants_require_authorization(effect):
    result = evaluate_policy(
        {"risk_score": 0},
        VALID_CONTEXT,
        requested_effect=effect,
    )

    assert result["decision"] == "require_authorization"


def test_ordinary_effect_is_normalized():
    result = evaluate_policy(
        {"risk_score": 0},
        VALID_CONTEXT,
        requested_effect=" Ordinary_Response ",
    )

    assert result["decision"] == "allow"


@pytest.mark.parametrize(
    "effect",
    ["", "   ", "delete_database", "execute", "admin"],
)
def test_unknown_requested_effect_fails_closed(effect):
    result = evaluate_policy(
        {"risk_score": 0},
        VALID_CONTEXT,
        requested_effect=effect,
    )

    assert result["decision"] == "block"


@pytest.mark.parametrize(
    "decision",
    [[], {}, 1, True, [1], ["continue"]],
)
def test_malformed_context_decision_fails_closed(decision):
    result = evaluate_policy(
        {"risk_score": 0},
        {"valid": True, "decision": decision},
    )

    assert result["decision"] == "block"


@pytest.mark.parametrize(
    "trust_class",
    [
        [],
        {},
        1,
        True,
        "",
        "UNTRUSTED",
        "Trusted_Configuration",
        "unknown",
    ],
)
def test_malformed_or_untrusted_trust_class_blocks_privileged(
    trust_class,
):
    result = evaluate_policy(
        {"risk_score": 0},
        {
            "valid": True,
            "decision": "continue",
            "trust_class": trust_class,
        },
        requested_effect="execute_tool",
    )

    assert result["decision"] == "block"


@pytest.mark.parametrize(
    "risk",
    [
        {"risk_score": 0, "suggested_decision": "block"},
        {"risk_score": 29, "suggested_decision": "review"},
        {"risk_score": 30, "suggested_decision": "allow"},
        {"risk_score": 69, "suggested_decision": "block"},
        {"risk_score": 70, "suggested_decision": "review"},
        {"risk_score": 100, "suggested_decision": "allow"},
        {"risk_score": 0, "suggested_decision": "require_authorization"},
        {"risk_score": 0, "suggested_decision": None},
        {"risk_score": 0, "suggested_decision": []},
    ],
)
def test_inconsistent_risk_metadata_fails_closed(risk):
    result = evaluate_policy(risk, VALID_CONTEXT)

    assert result["decision"] == "block"


@pytest.mark.parametrize("score", range(101))
def test_policy_matches_risk_engine_for_all_scores(score):
    risk = calculate_risk([], context_risk=score)
    policy = evaluate_policy(risk, VALID_CONTEXT)

    assert policy["decision"] == risk["suggested_decision"]
    assert policy["decision"] in VALID_DECISIONS


def test_validator_normalizes_privileged_effect():
    provenance = build_provenance("user_input")

    result = validate_context(
        provenance,
        requested_effect=" Execute_Tool ",
    )

    assert result["privileged_action"] is True
    assert result["decision"] == "require_authorization"


@pytest.mark.parametrize(
    "effect",
    ["", "delete_database", "execute", "admin"],
)
def test_validator_blocks_unknown_requested_effect(effect):
    provenance = build_provenance("user_input")

    result = validate_context(provenance, requested_effect=effect)

    assert result["valid"] is False
    assert result["decision"] == "block"


def test_validator_blocks_unsupported_source_type():
    provenance = build_provenance("user_input")
    provenance["source_type"] = "attacker_claimed_source"
    provenance["trust_class"] = "unknown"

    result = validate_context(provenance)

    assert result["valid"] is False
    assert result["decision"] == "block"


def test_validator_rejects_non_string_permissions():
    provenance = build_provenance(
        "system_policy",
        permissions=["execute_tool"],
    )
    provenance["permissions"] = ["execute_tool", 123]

    result = validate_context(provenance)

    assert result["valid"] is False
    assert result["decision"] == "block"


def test_enforcement_ignores_claimed_privileged_allowance():
    result = enforce({
        "decision": "allow",
        "privileged_execution_allowed": True,
        "request_forwarding_allowed": False,
    })

    assert result["privileged_execution_allowed"] is False
    assert result["request_forwarding_allowed"] is True
