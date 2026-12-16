"""Configuration for the FirewaML Python SDK."""

from dataclasses import dataclass
import math
from urllib.parse import urlsplit


DEFAULT_BASE_URL = "http://127.0.0.1:8000"


@dataclass(frozen=True)
class FirewaMLConfig:
    base_url: str = DEFAULT_BASE_URL
    api_key: str | None = None
    timeout_seconds: float = 10.0
    max_retries: int = 2
    backoff_seconds: float = 0.25
    verify_ssl: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.base_url, str):
            raise ValueError("base_url must start with http:// or https://")

        raw_url = self.base_url
        if not all(char.isprintable() for char in raw_url):
            raise ValueError("base_url contains non-printable characters")

        normalized_url = raw_url.strip().rstrip("/")
        parsed = urlsplit(normalized_url)
        if (
            not normalized_url
            or any(char.isspace() for char in normalized_url)
            or parsed.scheme not in {"http", "https"}
            or not parsed.netloc
        ):
            raise ValueError("base_url must start with http:// or https://")

        object.__setattr__(self, "base_url", normalized_url)

        if self.api_key is not None and (
            not isinstance(self.api_key, str)
            or not self.api_key.strip()
        ):
            raise ValueError("api_key must be a non-empty string or None")

        if (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive")

        if (
            not isinstance(self.max_retries, int)
            or isinstance(self.max_retries, bool)
            or not 0 <= self.max_retries <= 10
        ):
            raise ValueError("max_retries must be an integer from 0 to 10")

        if (
            not isinstance(self.backoff_seconds, (int, float))
            or isinstance(self.backoff_seconds, bool)
            or not math.isfinite(self.backoff_seconds)
            or self.backoff_seconds < 0
        ):
            raise ValueError("backoff_seconds must be non-negative")

        if not isinstance(self.verify_ssl, bool):
            raise ValueError("verify_ssl must be a boolean")

    def headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers
