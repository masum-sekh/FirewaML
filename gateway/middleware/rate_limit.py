from collections import deque
from dataclasses import dataclass
import threading
import time
from typing import Callable


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after_seconds: float


class RateLimiter:
    def __init__(
        self,
        max_requests: int = 120,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        if (
            not isinstance(max_requests, int)
            or isinstance(max_requests, bool)
            or max_requests <= 0
        ):
            raise ValueError("max_requests must be a positive integer")

        if (
            not isinstance(window_seconds, (int, float))
            or isinstance(window_seconds, bool)
            or window_seconds <= 0
        ):
            raise ValueError("window_seconds must be a positive number")

        if not callable(clock):
            raise TypeError("clock must be callable")

        self._max_requests = max_requests
        self._window_seconds = float(window_seconds)
        self._clock = clock
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def window_seconds(self) -> float:
        return self._window_seconds

    def check(self, key: str) -> RateLimitDecision:
        if not isinstance(key, str) or not key:
            raise ValueError("rate limit key must be a non-empty string")

        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._events.setdefault(key, deque())

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(
                    0.0,
                    bucket[0] + self._window_seconds - now,
                )
                return RateLimitDecision(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            bucket.append(now)

            return RateLimitDecision(
                allowed=True,
                remaining=self._max_requests - len(bucket),
                retry_after_seconds=0.0,
            )

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
