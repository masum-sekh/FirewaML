
import json

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from providers.registry import ProviderRegistry

router = APIRouter()
registry = ProviderRegistry()


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str
    messages: list[dict] = Field(min_length=1)
    temperature: float = Field(default=0.7, ge=0, le=2)
    max_tokens: int | None = Field(default=None, gt=0)

    @field_validator("messages")
    @classmethod
    def validate_message_roles(cls, messages):
        allowed_roles = {"user", "assistant"}

        for index, message in enumerate(messages):
            role = message.get("role")

            if not isinstance(role, str) or role not in allowed_roles:
                raise ValueError(
                    f"Unsupported message role at index {index}"
                )

        return messages


@router.post("/v1/chat/completions")
async def chat_completions(
    request: ChatRequest,
    http_request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    from gateway.api.main import (
        AnalyzeRequest,
        _analyze_request,
        _record_audit,
    )

    serialized_messages = json.dumps(
        request.messages,
        ensure_ascii=False,
    )

    if len(serialized_messages) > 50000:
        raise HTTPException(
            status_code=422,
            detail="Serialized messages exceed the 50000-character analysis limit",
        )

    analysis = _analyze_request(
        AnalyzeRequest(text=serialized_messages),
        http_request,
        x_api_key,
        require_developer_auth=True,
    )
    if not analysis["enforcement"]["request_forwarding_allowed"]:
        raise HTTPException(
            status_code=403,
            detail={
                "decision": analysis["policy"]["decision"],
                "reason": analysis["policy"]["reason"],
                "request_id": analysis["request_id"],
            },
        )

    request_id = analysis["request_id"]

    try:
        provider = registry.get_provider("lm_studio")
        result = await provider.chat_completion(
            model=request.model,
            messages=request.messages,
            temperature=request.temperature,
            max_tokens=request.max_tokens,
        )
    except Exception:
        _record_audit(
            "chat_provider_failed",
            decision="block",
            reason="LLM provider request failed",
            source_type="user_input",
            requested_effect="ordinary_response",
            request_id=request_id,
        )
        raise HTTPException(
            status_code=502,
            detail="LLM provider request failed",
        )

    _record_audit(
        "chat_provider_completed",
        decision="allow",
        reason="Security policy allowed provider forwarding",
        request_forwarding_allowed=True,
        privileged_execution_allowed=False,
        authenticated_developer=analysis["audit_event"].get(
            "authenticated_developer"
        ),
        request_id=request_id,
    )

    return result
