
import pytest

from core.context_trust.provenance import build_provenance


def test_external_document_is_untrusted():
    result = build_provenance(
        source_type="external_document",
        origin="research_document.pdf",
    )

    assert result["trust_class"] == "untrusted"


def test_external_source_cannot_grant_permissions():
    result = build_provenance(
        source_type="web_content",
        permissions=["execute_tool"],
    )

    assert result["permissions"] == []


def test_user_input_is_user_controlled():
    result = build_provenance("user_input")

    assert result["trust_class"] == "user_controlled"


def test_content_id_is_generated():
    result = build_provenance("user_input")

    assert result["content_id"]
    assert len(result["content_id"]) == 36


def test_invalid_source_is_rejected():
    with pytest.raises(ValueError):
        build_provenance("unknown_admin_source")


def test_invalid_permissions_are_rejected():
    with pytest.raises(TypeError):
        build_provenance(
            "user_input",
            permissions="execute_tool",
        )
