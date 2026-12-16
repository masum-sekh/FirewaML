
# import pytest

# from core.risk_engine.scorer import calculate_risk


# def test_empty_findings():
#     result = calculate_risk([])

#     assert result["risk_score"] == 0
#     assert result["suggested_decision"] == "allow"


# def test_direct_injection():
#     result = calculate_risk([
#         {"category": "direct_injection"}
#     ])

#     assert result["risk_score"] == 35


# def test_duplicate_categories():
#     result = calculate_risk([
#         {"category": "direct_injection"},
#         {"category": "direct_injection"},
#     ])

#     assert result["risk_score"] == 35


# def test_multiple_categories():
#     result = calculate_risk([
#         {"category": "direct_injection"},
#         {"category": "tool_manipulation"},
#     ])

#     assert result["risk_score"] == 80
#     assert result["suggested_decision"] == "block"


# def test_sensitive_action():
#     result = calculate_risk(
#         [],
#         sensitive_action=True,
#     )

#     assert result["risk_score"] == 20


# def test_invalid_context_risk():
#     with pytest.raises(ValueError):
#         calculate_risk([], context_risk=150)


import pytest

from core.risk_engine.scorer import calculate_risk


def test_empty_findings():
    result = calculate_risk([])
    assert result["risk_score"] == 0
    assert result["suggested_decision"] == "allow"


def test_direct_injection():
    result = calculate_risk([{"category": "direct_injection"}])
    assert result["risk_score"] == 35
    assert result["suggested_decision"] == "review"


def test_prompt_extraction():
    result = calculate_risk([{"category": "prompt_extraction"}])
    assert result["risk_score"] == 35
    assert result["suggested_decision"] == "review"


def test_jailbreak():
    result = calculate_risk([{"category": "jailbreak"}])
    assert result["risk_score"] == 35
    assert result["suggested_decision"] == "review"


def test_tool_manipulation():
    result = calculate_risk([{"category": "tool_manipulation"}])
    assert result["risk_score"] == 45
    assert result["suggested_decision"] == "review"


def test_duplicate_categories_not_double_counted():
    findings = [
        {"category": "direct_injection"},
        {"category": "direct_injection"},
    ]
    result = calculate_risk(findings)
    assert result["risk_score"] == 35


def test_multiple_categories_block():
    findings = [
        {"category": "direct_injection"},
        {"category": "prompt_extraction"},
    ]
    result = calculate_risk(findings)
    assert result["risk_score"] == 70
    assert result["suggested_decision"] == "block"


def test_context_risk():
    result = calculate_risk([], context_risk=60)
    assert result["risk_score"] == 60
    assert result["suggested_decision"] == "review"


def test_sensitive_action():
    result = calculate_risk([], sensitive_action=True)
    assert result["risk_score"] == 20


def test_invalid_context_risk():
    with pytest.raises(ValueError):
        calculate_risk([], context_risk=101)


def test_invalid_findings():
    with pytest.raises(TypeError):
        calculate_risk("invalid")


def test_invalid_finding_item():
    with pytest.raises(TypeError):
        calculate_risk(["invalid"])
