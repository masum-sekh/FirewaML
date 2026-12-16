"""Exceptions raised by the FirewaML Python SDK."""


class FirewaMLError(Exception):
    """Base exception for all SDK errors."""


class FirewaMLConnectionError(FirewaMLError):
    """Raised when the local gateway cannot be reached."""


class FirewaMLTimeoutError(FirewaMLError):
    """Raised when a request to the gateway times out."""


class FirewaMLResponseError(FirewaMLError):
    """Raised for unexpected or invalid gateway responses."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class FirewaMLAuthenticationError(FirewaMLResponseError):
    """Raised on 401/403 authentication or authorization failures."""


class FirewaMLRateLimitError(FirewaMLResponseError):
    """Raised when the gateway rate limit is exceeded (HTTP 429)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = 429,
        retry_after: float | None = None,
    ):
        super().__init__(message, status_code=status_code)
        self.retry_after = retry_after


class FirewaMLValidationError(FirewaMLResponseError):
    """Raised when the gateway rejects input validation (HTTP 422)."""
