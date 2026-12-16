
from typing import Any


SEVERITY = {
    "direct_injection": 35,
    "prompt_extraction": 35,
    "jailbreak": 35,
    "tool_manipulation": 45,
    "indirect_injection": 30,
    "context_poisoning": 40,
    "multilingual_injection": 30,
    "sensitive_data_extraction": 40,
    "data_exfiltration": 45,
    "encoding_obfuscation": 15,
    "suspicious_instruction_sequence": 25,
    "ml_detected_threat": 30,
    "ambiguous_or_uncertain": 30,
}

SEVERITY_LEVELS = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def calculate_risk(
    findings: list[dict[str, Any]],
    context_risk: int = 0,
    sensitive_action: bool = False,
) -> dict[str, Any]:

    if not isinstance(findings, list):
        raise TypeError("findings must be a list")

    if (
        not isinstance(context_risk, int)
        or isinstance(context_risk, bool)
        or not 0 <= context_risk <= 100
    ):
        raise ValueError("context_risk must be an integer from 0 to 100")

    if not isinstance(sensitive_action, bool):
        raise TypeError("sensitive_action must be a boolean")

    categories = set()

    for finding in findings:
        if not isinstance(finding, dict):
            raise TypeError("Each finding must be a dictionary")

        category = finding.get("category")

        if isinstance(category, str) and category in SEVERITY:
            categories.add(category)

    rule_score = min(
        sum(SEVERITY[category] for category in categories),
        100,
    )

    action_score = 20 if sensitive_action else 0

    combined_score = min(
        100,
        max(rule_score, context_risk) + action_score,
    )

    if combined_score >= 70:
        risk_level = "critical"
        suggested_decision = "block"
    elif combined_score >= 50:
        risk_level = "high"
        suggested_decision = "review"
    elif combined_score >= 30:
        risk_level = "medium"
        suggested_decision = "review"
    else:
        risk_level = "low"
        suggested_decision = "allow"

    return {
        "risk_score": combined_score,
        "risk_level": risk_level,
        "suggested_decision": suggested_decision,
        "detected_categories": sorted(categories),
        "heuristic_only": True,
    }
