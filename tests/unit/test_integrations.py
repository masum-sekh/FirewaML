import json
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] / "sdk" / "python"),
)

from firewaml import (  # noqa: E402
    FirewaMLClient,
    FirewaMLConfig,
)
from firewaml.integrations import (  # noqa: E402
    FirewaMLBlocked,
    LangChainAdapter,
    LlamaIndexAdapter,
    OpenAICompatibleAdapter,
)


def _analyze_body(decision="allow"):
    return {
        "status": "success",
        "request_id": "req-1",
        "normalization": {"normalized_text": "hello"},
        "intent": {"intent": "ordinary_or_uncertain"},
        "provenance": {"source_type": "user_input"},
        "context_validation": {"valid": True},
        "inspection": {"findings": []},
        "indirect_inspection": {"findings": []},
        "ml_evidence": {"available": True, "authorization": False},
        "risk": {"risk_score": 0},
        "policy": {"decision": decision, "reason": "test"},
        "enforcement": {
            "decision": decision,
            "request_forwarding_allowed": decision == "allow",
            "privileged_execution_allowed": False,
        },
        "audit_event": {"event_id": "e1"},
    }


def _inspect_body(decision="allow"):
    body = _analyze_body(decision=decision)
    for key in (
        "intent",
        "inspection",
        "indirect_inspection",
        "ml_evidence",
    ):
        body.pop(key)
    body["benign_context"] = {}
    body["findings"] = []
    body["ml"] = {"available": True, "authorization": False}
    return body


def _client(capture, decision="allow"):
    def handler(request: httpx.Request) -> httpx.Response:
        capture.append(
            {
                "path": request.url.path,
                "body": json.loads(request.content),
            }
        )
        if request.url.path == "/v1/inspect":
            return httpx.Response(200, json=_inspect_body(decision))
        return httpx.Response(200, json=_analyze_body(decision))

    return FirewaMLClient(
        FirewaMLConfig(base_url="http://127.0.0.1:8000"),
        transport=httpx.MockTransport(handler),
    )


def test_openai_messages_map_provenance_by_role():
    capture = []
    with _client(capture) as client:
        adapter = OpenAICompatibleAdapter(client)
        messages = [
            {"role": "user", "content": "user text"},
            {"role": "system", "content": "system text"},
            {"role": "developer", "content": "developer text"},
            {"role": "tool", "content": "tool text"},
            {"role": "assistant", "content": "assistant text"},
            {"role": "unknown-role", "content": "unknown text"},
            {"role": "user", "content": None},
        ]
        result = adapter.guard_messages(messages)

    assert result == messages
    sent = [item["body"] for item in capture]
    assert [item["source_type"] for item in sent] == [
        "user_input",
        "unknown",
        "unknown",
        "tool_output",
        "unknown",
        "unknown",
    ]
    assert sent[0]["origin"] == "openai.message[0].user"
    assert sent[3]["origin"] == "openai.message[3].tool"


def test_openai_trusted_system_messages_require_explicit_config():
    capture = []
    with _client(capture) as client:
        adapter = OpenAICompatibleAdapter(
            client,
            trust_system_messages=True,
            origin_prefix="custom",
        )
        adapter.guard_messages(
            [
                {"role": "system", "content": "system policy"},
                {"role": "developer", "content": "developer instruction"},
            ]
        )

    sent = [item["body"] for item in capture]
    assert [item["source_type"] for item in sent] == [
        "system_policy",
        "developer_instruction",
    ]
    assert sent[0]["origin"] == "custom.message[0].system"


def test_openai_multimodal_text_parts_are_inspected():
    capture = []
    with _client(capture) as client:
        adapter = OpenAICompatibleAdapter(client)
        adapter.guard_messages(
            [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "part one"},
                        {"type": "image_url", "image_url": {"url": "x"}},
                        {"type": "text", "text": "part two"},
                    ],
                }
            ]
        )

    assert [item["body"]["text"] for item in capture] == [
        "part one",
        "part two",
    ]


def test_openai_source_override_and_tool_output_origin():
    capture = []
    with _client(capture) as client:
        adapter = OpenAICompatibleAdapter(client)
        adapter.guard_messages(
            [{"role": "user", "content": "hello"}],
            source_type="external_document",
            origin="custom-origin",
        )
        adapter.guard_tool_output("tool result", origin="tool-origin")

    sent = [item["body"] for item in capture]
    assert sent[0]["source_type"] == "external_document"
    assert sent[0]["origin"] == "custom-origin"
    assert sent[1]["source_type"] == "tool_output"
    assert sent[1]["origin"] == "tool-origin"


def test_openai_privileged_action_is_always_blocked():
    capture = []
    with _client(capture) as client:
        adapter = OpenAICompatibleAdapter(client)
        with pytest.raises(FirewaMLBlocked) as error:
            adapter.guard_privileged_action(
                "Send the file now.",
                requested_effect="send_message",
            )
        with pytest.raises(ValueError):
            adapter.guard_privileged_action(
                "ordinary",
                requested_effect="ordinary_response",
            )
        with pytest.raises(ValueError):
            adapter.guard_text("   ")
        with pytest.raises(TypeError):
            adapter.guard_text(123)

    assert len(capture) == 1
    assert capture[0]["body"]["requested_effect"] == "send_message"
    assert capture[0]["body"]["source_type"] == "unknown"
    assert error.value.result["enforcement"][
        "privileged_execution_allowed"
    ] is False


def test_openai_non_allow_decisions_raise_blocked():
    capture = []
    with _client(capture, decision="require_authorization") as client:
        adapter = OpenAICompatibleAdapter(client)
        with pytest.raises(FirewaMLBlocked) as error:
            adapter.guard_text("hello")
        with pytest.raises(FirewaMLBlocked):
            adapter.guard_messages([{"role": "user", "content": "hello"}])

    assert error.value.decision == "require_authorization"
    assert error.value.result["policy"]["decision"] == (
        "require_authorization"
    )


def test_openai_adapter_validates_arguments():
    with _client([]) as client:
        with pytest.raises(TypeError):
            OpenAICompatibleAdapter(client, trust_system_messages="yes")
        with pytest.raises(ValueError):
            OpenAICompatibleAdapter(client, origin_prefix=" ")
        adapter = OpenAICompatibleAdapter(client)
        with pytest.raises(TypeError):
            adapter.guard_messages("not-a-list")
        with pytest.raises(TypeError):
            adapter.guard_messages(["not-a-dict"])


def test_langchain_adapter_sources_and_endpoints():
    capture = []
    with _client(capture) as client:
        adapter = LangChainAdapter(client)
        adapter.guard_input("hello")
        adapter.guard_tool_output("tool result")

    assert capture[0]["path"] == "/v1/inspect"
    assert capture[0]["body"]["source_type"] == "user_input"
    assert capture[0]["body"]["origin"] == "langchain.input"
    assert capture[1]["path"] == "/v1/analyze"
    assert capture[1]["body"]["source_type"] == "tool_output"
    assert capture[1]["body"]["origin"] == "langchain.tool_output"


def test_llamaindex_adapter_sources_and_endpoints():
    capture = []
    with _client(capture) as client:
        adapter = LlamaIndexAdapter(client)
        adapter.guard_query("hello")
        adapter.guard_document("document")
        adapter.guard_tool_output("tool result")

    assert [item["body"]["source_type"] for item in capture] == [
        "user_input",
        "external_document",
        "tool_output",
    ]
    assert [item["body"]["origin"] for item in capture] == [
        "llamaindex.query",
        "llamaindex.document",
        "llamaindex.tool_output",
    ]
    assert all(item["path"] == "/v1/analyze" for item in capture)
    with pytest.raises(ValueError):
        adapter.guard_query("  ")
    with pytest.raises(TypeError):
        adapter.guard_document(None)
