
import os
import httpx

from providers.base import BaseProvider


class LMStudioProvider(BaseProvider):

    def __init__(self):
        self.base_url = os.getenv(
            "LM_STUDIO_BASE_URL",
            "http://localhost:1234/v1"
        ).rstrip("/")

        self.api_key = os.getenv(
            "LM_STUDIO_API_KEY", ""
        )

        self.timeout = float(
            os.getenv("LM_STUDIO_TIMEOUT", "120")
        )

    def _headers(self):
        headers = {
            "Content-Type": "application/json"
        }

        if self.api_key:
            headers["Authorization"] = (
                f"Bearer {self.api_key}"
            )

        return headers

    async def list_models(self):
        async with httpx.AsyncClient(
            timeout=self.timeout
        ) as client:

            response = await client.get(
                f"{self.base_url}/models",
                headers=self._headers()
            )

            response.raise_for_status()
            return response.json()

    async def chat_completion(
        self,
        model: str,
        messages: list,
        **kwargs
    ):
        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
        }

        allowed_options = {
            "temperature",
            "top_p",
            "max_tokens",
            "stop",
            "frequency_penalty",
            "presence_penalty",
        }

        for key, value in kwargs.items():
            if key in allowed_options:
                payload[key] = value

        async with httpx.AsyncClient(
            timeout=self.timeout
        ) as client:

            response = await client.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=self._headers()
            )

            response.raise_for_status()
            return response.json()
