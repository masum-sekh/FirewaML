from dataclasses import dataclass
from hmac import compare_digest
import os


MIN_API_KEY_LENGTH = 16
API_KEY_ENV_VAR = "FIREWAML_DEVELOPER_API_KEY"


@dataclass(frozen=True)
class DeveloperAuthResult:
    authenticated: bool
    reason: str


def get_configured_api_key() -> str | None:
    value = os.environ.get(API_KEY_ENV_VAR, "")

    if not value or len(value) < MIN_API_KEY_LENGTH:
        return None

    return value


def authenticate_developer(api_key: str | None) -> DeveloperAuthResult:
    configured = get_configured_api_key()

    if configured is None:
        return DeveloperAuthResult(
            authenticated=False,
            reason="Developer authentication not configured",
        )

    if not isinstance(api_key, str) or not api_key:
        return DeveloperAuthResult(
            authenticated=False,
            reason="Missing API key",
        )

    if compare_digest(api_key, configured):
        return DeveloperAuthResult(
            authenticated=True,
            reason="Authenticated developer",
        )

    return DeveloperAuthResult(
        authenticated=False,
        reason="Invalid API key",
    )
