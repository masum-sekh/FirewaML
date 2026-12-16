
from typing import Any


ALLOWED_ACTIONS = {
    "allow",
    "review",
    "block",
    "quarantine",
    "require_authorization",
}


ACTIONS = {
    "allow": "forward_request",
    "review": "hold_for_review",
    "block": "reject_request",
    "quarantine": "isolate_content",
    "require_authorization": "request_independent_authorization",
}


def enforce(policy: dict[str, Any]) -> dict[str, Any]:

    if not isinstance(policy, dict):
        raise TypeError("policy must be a dictionary")

    decision = policy.get("decision")

    # Unknown or malformed decisions must fail closed, never execute.
    if not isinstance(decision, str) or decision not in ALLOWED_ACTIONS:
        decision = "block"

    return {
        "decision": decision,
        "enforcement_action": ACTIONS[decision],
        "request_forwarding_allowed": decision == "allow",
        "privileged_execution_allowed": False,
    }
