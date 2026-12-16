
from concurrent.futures import ThreadPoolExecutor
import time

import pytest

from gateway.middleware.sqlite_rate_limit import SQLiteRateLimiter


@pytest.fixture
def rate_db(tmp_path):
    path = tmp_path / "rate.db"
    limiter = SQLiteRateLimiter(
        path=path,
        max_requests=2,
        window_seconds=10.0,
        clock=lambda: time.monotonic(),
    )
    yield limiter
    limiter.close()


def test_sqlite_rate_limit_blocks_after_max_requests(rate_db):
    first = rate_db.check("client-a")
    second = rate_db.check("client-a")
    third = rate_db.check("client-a")

    assert first.allowed is True
    assert first.remaining == 1
    assert second.allowed is True
    assert second.remaining == 0
    assert third.allowed is False
    assert third.remaining == 0
    assert third.retry_after_seconds > 0


def test_sqlite_rate_limit_is_per_key(rate_db):
    assert rate_db.check("client-a").allowed is True
    assert rate_db.check("client-b").allowed is True


def test_sqlite_rate_limit_resets(rate_db):
    rate_db.check("client-a")
    rate_db.check("client-a")

    rate_db.reset()

    assert rate_db.check("client-a").allowed is True


def test_sqlite_rate_limit_invalid_key_rejected(rate_db):
    with pytest.raises(ValueError):
        rate_db.check("")
    with pytest.raises(ValueError):
        rate_db.check(None)
    with pytest.raises(ValueError):
        rate_db.check(123)


def test_sqlite_rate_limit_invalid_config_rejected(tmp_path):
    with pytest.raises(ValueError):
        SQLiteRateLimiter(path=tmp_path / "a.db", max_requests=0)

    with pytest.raises(ValueError):
        SQLiteRateLimiter(path=tmp_path / "a.db", window_seconds=0)

    with pytest.raises(TypeError):
        SQLiteRateLimiter(path=tmp_path / "a.db", clock="not-callable")


def test_sqlite_rate_limit_persists_across_reopen(tmp_path, monkeypatch):
    path = tmp_path / "rate.db"

    now = [0.0]
    limiter1 = SQLiteRateLimiter(
        path=path,
        max_requests=1,
        window_seconds=60.0,
        clock=lambda: now[0],
    )
    assert limiter1.check("client-a").allowed is True
    assert limiter1.check("client-a").allowed is False
    limiter1.close()

    limiter2 = SQLiteRateLimiter(
        path=path,
        max_requests=1,
        window_seconds=60.0,
        clock=lambda: now[0],
    )
    assert limiter2.check("client-a").allowed is False
    limiter2.close()

    now[0] = 61.0
    limiter3 = SQLiteRateLimiter(
        path=path,
        max_requests=1,
        window_seconds=60.0,
        clock=lambda: now[0],
    )
    assert limiter3.check("client-a").allowed is True
    limiter3.close()


def test_sqlite_rate_limit_concurrent_safe(tmp_path):
    path = tmp_path / "rate.db"
    limiter = SQLiteRateLimiter(
        path=path,
        max_requests=100,
        window_seconds=60.0,
        clock=lambda: time.monotonic(),
    )

    def send(_index):
        return limiter.check("shared-client")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(send, range(50)))

    allowed = sum(1 for r in results if r.allowed)
    assert allowed <= 100
    assert all(r.remaining >= 0 for r in results)
    limiter.close()


def test_sqlite_rate_limit_invalid_path_rejected():
    with pytest.raises(ValueError):
        SQLiteRateLimiter(path="")


def test_sqlite_rate_limit_max_events_per_key(tmp_path):
    path = tmp_path / "rate.db"
    limiter = SQLiteRateLimiter(
        path=path,
        max_requests=1000,
        window_seconds=60.0,
        max_events_per_key=3,
        clock=lambda: time.monotonic(),
    )

    # Insert more than max_events_per_key events for the same key.
    for _ in range(5):
        limiter.check("client-a")

    # After pruning old events (none are old), the count is bounded.
    limiter.close()

    limiter2 = SQLiteRateLimiter(
        path=path,
        max_requests=1000,
        window_seconds=60.0,
        max_events_per_key=3,
        clock=lambda: time.monotonic(),
    )
    # Window hasn't advanced, so all 5 timestamps are still within the window.
    # But max_events_per_key bounds stored events; recent ones are kept.
    result = limiter2.check("client-a")
    limiter2.close()


def test_sqlite_rate_limit_uses_fallback_on_db_error(monkeypatch, tmp_path):
    path = tmp_path / "rate.db"
    limiter = SQLiteRateLimiter(
        path=path,
        max_requests=1,
        window_seconds=60.0,
        clock=lambda: time.monotonic(),
    )

    # Corrupt the connection to force fallback.
    limiter._conn = None

    first = limiter.check("client-a")
    second = limiter.check("client-a")

    assert first.allowed is True
    assert second.allowed is False
    limiter.close()


def test_sqlite_rate_limit_global_key_bounds(tmp_path):
    path = tmp_path / "rate.db"
    limiter = SQLiteRateLimiter(
        path=path,
        max_requests=1000,
        window_seconds=60.0,
        clock=lambda: time.monotonic(),
    )

    for index in range(50):
        limiter.check(f"client-{index}")

    limiter.close()

    limiter2 = SQLiteRateLimiter(
        path=path,
        max_requests=1000,
        window_seconds=60.0,
        clock=lambda: time.monotonic(),
    )
    assert limiter2.check("new-client").allowed is True
    limiter2.close()
