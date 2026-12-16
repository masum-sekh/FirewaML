"""Optional adapters that route AI requests through a local FirewaML gateway.

These adapters only protect traffic that is explicitly routed through them.
They do not intercept arbitrary network traffic, execute tools, or send
content to cloud services. Applications must opt in by calling an adapter
before forwarding content to a model or tool.
"""

from typing import Any, NoReturn

from firewaml.client import FirewaMLClient
from firewaml.exceptions import FirewaMLError
from firewaml.models import AnalyzeRequest, InspectRequest


class FirewaMLBlocked(FirewaMLError):
    """Raised when FirewaML does not allow the request."""

    def __init__(self, result: dict[str, Any]):
        self.result = result
        policy = result.get("policy", {})
        decision = policy.get("decision", "block")
        self.decision = decision
        super().__init__(f"Request blocked by FirewaML policy: {decision}")


def _decision(result: dict[str, Any]) -> str:
    return str(result.get("policy", {}).get("decision", "block"))


def _assert_allowed(result: dict[str, Any]) -> dict[str, Any]:
    if _decision(result) != "allow":
        raise FirewaMLBlocked(result)
    if result.get("enforcement", {}).get("privileged_execution_allowed"):
        raise FirewaMLBlocked(result)
    return result


def _validate_text(text: Any, name: str = "text") -> str:
    if not isinstance(text, str):
        raise TypeError(f"{name} must be a string")
    if not text.strip():
        raise ValueError(f"{name} must not be empty")
    return text


def _message_text(content: Any) -> list[str]:
    if isinstance(content, str):
        return [content] if content.strip() else []
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict):
                text = part.get("text")
                if isinstance(text, str) and text.strip():
                    parts.append(text)
        return parts
    return []


class OpenAICompatibleAdapter:
    """Guard prompts before they are sent to an OpenAI-compatible API.

    Only requests passed through ``guard_*`` methods are inspected. The
    adapter never calls a model and never executes tools.
    """

    def __init__(
        self,
        client: FirewaMLClient,
        *,
        trust_system_messages: bool = False,
        origin_prefix: str = "openai",
    ):
        if not isinstance(trust_system_messages, bool):
            raise TypeError("trust_system_messages must be a boolean")
        if (
            not isinstance(origin_prefix, str)
            or not origin_prefix.strip()
            or len(origin_prefix) > 128
        ):
            raise ValueError("origin_prefix must be a short non-empty string")
        self._client = client
        self._trust_system_messages = trust_system_messages
        self._origin_prefix = origin_prefix.strip()

    def _role_source_type(self, role: Any) -> str:
        normalized = role.strip().lower() if isinstance(role, str) else "unknown"
        if normalized == "user":
            return "user_input"
        if normalized in {"tool", "function"}:
            return "tool_output"
        if normalized == "system":
            return (
                "system_policy"
                if self._trust_system_messages
                else "unknown"
            )
        if normalized == "developer":
            return (
                "developer_instruction"
                if self._trust_system_messages
                else "unknown"
            )
        return "unknown"

    def guard_text(
        self,
        text: str,
        *,
        source_type: str = "user_input",
        origin: str | None = None,
        requested_effect: str = "ordinary_response",
    ) -> dict[str, Any]:
        text = _validate_text(text)
        result = self._client.analyze(
            AnalyzeRequest(
                text=text,
                source_type=source_type,
                origin=origin or f"{self._origin_prefix}.text",
                requested_effect=requested_effect,
            )
        ).model_dump()
        return _assert_allowed(result)

    def guard_messages(
        self,
        messages: list[dict[str, Any]],
        *,
        source_type: str | None = None,
        origin: str | None = None,
    ) -> list[dict[str, Any]]:
        if not isinstance(messages, list):
            raise TypeError("messages must be a list")

        for index, message in enumerate(messages):
            if not isinstance(message, dict):
                raise TypeError("each message must be a dict")
            role = message.get("role", "unknown")
            effective_source = (
                source_type
                if source_type is not None
                else self._role_source_type(role)
            )
            role_label = (
                role.strip().lower()
                if isinstance(role, str) and role.strip()
                else "unknown"
            )
            effective_origin = origin or (
                f"{self._origin_prefix}.message[{index}].{role_label[:48]}"
            )
            for text in _message_text(message.get("content")):
                self.guard_text(
                    text,
                    source_type=effective_source,
                    origin=effective_origin,
                )

        return messages

    def guard_tool_output(
        self,
        text: str,
        *,
        origin: str | None = None,
    ) -> dict[str, Any]:
        return self.guard_text(
            text,
            source_type="tool_output",
            origin=origin or f"{self._origin_prefix}.tool_output",
        )

    def guard_privileged_action(
        self,
        text: str,
        *,
        requested_effect: str = "execute_tool",
        origin: str | None = None,
    ) -> NoReturn:
        if requested_effect == "ordinary_response":
            raise ValueError(
                "requested_effect must be a privileged effect"
            )
        text = _validate_text(text)
        result = self._client.analyze(
            AnalyzeRequest(
                text=text,
                source_type="unknown",
                origin=origin or f"{self._origin_prefix}.privileged",
                requested_effect=requested_effect,
            )
        ).model_dump()
        raise FirewaMLBlocked(result)


class LangChainAdapter:
    """Guard LangChain inputs that the application routes through the gateway."""

    def __init__(self, client: FirewaMLClient):
        self._client = client

    def guard_input(
        self,
        text: str,
        *,
        source_type: str = "user_input",
        origin: str = "langchain.input",
    ) -> dict[str, Any]:
        text = _validate_text(text)
        result = self._client.inspect(
            InspectRequest(
                text=text,
                source_type=source_type,
                origin=origin,
            )
        ).model_dump()
        return _assert_allowed(result)

    def guard_tool_output(
        self,
        text: str,
        *,
        origin: str = "langchain.tool_output",
    ) -> dict[str, Any]:
        text = _validate_text(text)
        result = self._client.analyze(
            AnalyzeRequest(
                text=text,
                source_type="tool_output",
                origin=origin,
            )
        ).model_dump()
        return _assert_allowed(result)


class LlamaIndexAdapter:
    """Guard LlamaIndex queries that the application routes through the gateway."""

    def __init__(self, client: FirewaMLClient):
        self._client = client

    def guard_query(
        self,
        query: str,
        *,
        source_type: str = "user_input",
        origin: str = "llamaindex.query",
    ) -> dict[str, Any]:
        query = _validate_text(query, "query")
        result = self._client.analyze(
            AnalyzeRequest(
                text=query,
                source_type=source_type,
                origin=origin,
            )
        ).model_dump()
        return _assert_allowed(result)

    def guard_document(
        self,
        text: str,
        *,
        source_type: str = "external_document",
        origin: str = "llamaindex.document",
    ) -> dict[str, Any]:
        text = _validate_text(text)
        result = self._client.analyze(
            AnalyzeRequest(
                text=text,
                source_type=source_type,
                origin=origin,
            )
        ).model_dump()
        return _assert_allowed(result)

    def guard_tool_output(
        self,
        text: str,
        *,
        origin: str = "llamaindex.tool_output",
    ) -> dict[str, Any]:
        return self.guard_document(
            text,
            source_type="tool_output",
            origin=origin,
        )
