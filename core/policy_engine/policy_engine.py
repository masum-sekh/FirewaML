
from typing import Any


VALID_DECISIONS = {
    "allow",
    "review",
    "block",
    "quarantine",
    "require_authorization",
}


VALID_CONTEXT_DECISIONS = {
    "continue",
    "require_authorization",
    "block",
}


PRIVILEGED_EFFECTS = {
    "execute_tool",
    "modify_files",
    "send_message",
    "access_private_data",
    "execute_code",
    "change_permissions",
}


AUTHORIZING_TRUST_CLASSES = {
    "trusted_configuration",
    "developer_controlled",
    "user_controlled",
}


ORDINARY_EFFECTS = {
    "ordinary_response",
}


KNOWN_EFFECTS = PRIVILEGED_EFFECTS | ORDINARY_EFFECTS


KNOWN_RISK_DECISIONS = {
    "allow",
    "review",
    "block",
}


BLOCK_THRESHOLD = 70
REVIEW_THRESHOLD = 30


def _block(reason: str) -> dict[str, Any]:
    return {
        "decision": "block",
        "reason": reason,
    }


def _is_valid_score(score: Any) -> bool:
    return (
        isinstance(score, int)
        and not isinstance(score, bool)
        and 0 <= score <= 100
    )


def _expected_decision(score: int) -> str:
    if score >= BLOCK_THRESHOLD:
        return "block"
    if score >= REVIEW_THRESHOLD:
        return "review"
    return "allow"


def _has_consistent_risk_decision(
    risk: dict[str, Any],
    score: int,
) -> bool:
    if "suggested_decision" not in risk:
        return True

    suggested = risk.get("suggested_decision")

    if not isinstance(suggested, str):
        return False

    if suggested not in KNOWN_RISK_DECISIONS:
        return False

    return suggested == _expected_decision(score)


def evaluate_policy(
    risk: dict[str, Any],
    context: dict[str, Any],
    requested_effect: str = "ordinary_response",
) -> dict[str, Any]:

    if not isinstance(risk, dict):
        raise TypeError("risk must be a dictionary")

    if not isinstance(context, dict):
        raise TypeError("context must be a dictionary")

    if not isinstance(requested_effect, str):
        raise TypeError("requested_effect must be a string")

    requested_effect = requested_effect.strip().lower()

    if requested_effect not in KNOWN_EFFECTS:
        return _block("Unknown requested effect")

    score = risk.get("risk_score")

    # Invalid risk assessment must fail closed.
    if not _is_valid_score(score):
        return _block("Invalid risk assessment")

    if not _has_consistent_risk_decision(risk, score):
        return _block("Inconsistent risk assessment")

    # Invalid context must never be allowed through.
    if context.get("valid") is not True:
        return _block("Context validation failed")

    context_decision = context.get("decision")

    if context_decision is None:
        context_decision = "continue"
    elif (
        not isinstance(context_decision, str)
        or context_decision not in VALID_CONTEXT_DECISIONS
    ):
        return _block("Unknown context decision")

    if context_decision == "block":
        return _block("Context validation failed")

    # High risk always blocks, regardless of requested effect.
    if score >= BLOCK_THRESHOLD:
        return {
            "decision": "block",
            "reason": "High risk assessment",
            "risk_score": score,
        }

    # Privileged effects require independent authorization. A context claiming
    # "continue" is not sufficient on its own.
    if requested_effect in PRIVILEGED_EFFECTS:
        trust_class = context.get("trust_class")

        if trust_class is not None and (
            not isinstance(trust_class, str)
            or trust_class not in AUTHORIZING_TRUST_CLASSES
        ):
            return _block(
                "Untrusted source cannot authorize privileged action"
            )

        return {
            "decision": "require_authorization",
            "reason": "Independent authorization required",
            "risk_score": score,
        }

    if context_decision == "require_authorization":
        return {
            "decision": "require_authorization",
            "reason": "Independent authorization required",
            "risk_score": score,
        }

    decision = _expected_decision(score)

    # Unknown policy decisions must fail closed.
    if decision not in VALID_DECISIONS:
        return _block("Unknown policy decision")

    return {
        "decision": decision,
        "reason": "Policy evaluation completed",
        "risk_score": score,
    }
