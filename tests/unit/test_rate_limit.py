
import pytest

from gateway.middleware.rate_limit import RateLimiter


def test_rate_limit_blocks_after_max_requests():
    now = [0.0]
    limiter = RateLimiter(
        max_requests=2,
        window_seconds=10.0,
        clock=lambda: now[0],
    )

    first = limiter.check("client-a")
    second = limiter.check("client-a")
    third = limiter.check("client-a")

    assert first.allowed is True
    assert first.remaining == 1
    assert second.allowed is True
    assert second.remaining == 0
    assert third.allowed is False
    assert third.remaining == 0
    assert third.retry_after_seconds == 10.0


def test_rate_limit_resets_after_window():
    now = [0.0]
    limiter = RateLimiter(
        max_requests=1,
        window_seconds=10.0,
        clock=lambda: now[0],
    )

    assert limiter.check("client-a").allowed is True
    assert limiter.check("client-a").allowed is False

    now[0] = 10.0

    assert limiter.check("client-a").allowed is True


def test_rate_limit_is_per_key():
    limiter = RateLimiter(max_requests=1, window_seconds=60.0)

    assert limiter.check("client-a").allowed is True
    assert limiter.check("client-b").allowed is True


def test_rate_limit_reset():
    limiter = RateLimiter(max_requests=1, window_seconds=60.0)

    assert limiter.check("client-a").allowed is True
    assert limiter.check("client-a").allowed is False

    limiter.reset()

    assert limiter.check("client-a").allowed is True


@pytest.mark.parametrize(
    ("max_requests", "window_seconds"),
    [
        (0, 60.0),
        (-1, 60.0),
        (True, 60.0),
        (1, 0),
        (1, -5.0),
        (1, True),
    ],
)
def test_invalid_rate_limiter_config_rejected(
    max_requests,
    window_seconds,
):
    with pytest.raises(ValueError):
        RateLimiter(
            max_requests=max_requests,
            window_seconds=window_seconds,
        )


@pytest.mark.parametrize("key", ["", None, 123])
def test_invalid_rate_limit_key_rejected(key):
    limiter = RateLimiter()

    with pytest.raises(ValueError):
        limiter.check(key)
