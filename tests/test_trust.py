
from core.context_trust.trust_engine import classify_source


def test_user_input():
    result = classify_source("user_input")
    assert result["trust_class"] == "user_controlled"
    assert result["trusted"] is False


def test_external_document():
    result = classify_source("external_document")
    assert result["trust_class"] == "untrusted"


def test_unknown_source():
    result = classify_source("something_new")
    assert result["trust_class"] == "unknown"
