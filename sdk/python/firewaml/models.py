"""Request and response models for the FirewaML Python SDK."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


SourceType = Literal[
    "user_input",
    "external_document",
    "web_content",
    "tool_output",
    "system_policy",
    "developer_instruction",
    "unknown",
]

RequestedEffect = Literal[
    "ordinary_response",
    "execute_tool",
    "modify_files",
    "send_message",
    "access_private_data",
    "execute_code",
    "change_permissions",
]


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=50000)
    source_type: SourceType = "user_input"
    origin: str = Field(default="unknown", max_length=256)
    requested_effect: RequestedEffect = "ordinary_response"


class InspectRequest(AnalyzeRequest):
    pass


class PolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_score: int = Field(ge=0, le=100)
    requested_effect: str = Field(default="ordinary_response", max_length=64)
    context_valid: bool = True
    context_decision: str = Field(default="continue", max_length=64)
    trust_class: str | None = Field(default=None, max_length=64)


class AnalyzeResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str
    request_id: str | None = None
    normalization: dict[str, Any]
    intent: dict[str, Any]
    provenance: dict[str, Any]
    context_validation: dict[str, Any]
    inspection: dict[str, Any]
    indirect_inspection: dict[str, Any]
    ml_evidence: dict[str, Any] | None = None
    risk: dict[str, Any]
    policy: dict[str, Any]
    enforcement: dict[str, Any]
    audit_event: dict[str, Any]


class InspectResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    status: str
    request_id: str | None = None
    normalization: dict[str, Any]
    benign_context: dict[str, Any]
    findings: list[dict[str, Any]]
    ml: dict[str, Any]
    provenance: dict[str, Any]
    context_validation: dict[str, Any]
    risk: dict[str, Any]
    policy: dict[str, Any]
    enforcement: dict[str, Any]
    audit_event: dict[str, Any]


class PolicyResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    decision: str
    reason: str
    policy: dict[str, Any]
    enforcement: dict[str, Any]
    privileged_execution_allowed: bool


class HealthResponse(BaseModel):
    status: str
