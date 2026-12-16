import math
import sys
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] / "sdk" / "python"),
)

from firewaml import FirewaMLConfig  # noqa: E402


def test_config_normalizes_base_url():
    config = FirewaMLConfig(base_url="  http://127.0.0.1:8000/  ")
    assert config.base_url == "http://127.0.0.1:8000"


@pytest.mark.parametrize(
    "base_url",
    [
        "http://",
        "http:///missing-host",
        "http://127.0.0.1:8000 path",
        "https://example.com\n",
        "ftp://127.0.0.1",
        "localhost:8000",
        123,
    ],
)
def test_config_rejects_invalid_base_url(base_url):
    with pytest.raises(ValueError):
        FirewaMLConfig(base_url=base_url)


@pytest.mark.parametrize("api_key", ["", "   ", 123])
def test_config_rejects_invalid_api_key(api_key):
    with pytest.raises(ValueError):
        FirewaMLConfig(api_key=api_key)


@pytest.mark.parametrize(
    "overrides",
    [
        {"timeout_seconds": 0},
        {"timeout_seconds": -1},
        {"timeout_seconds": True},
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": float("inf")},
        {"backoff_seconds": -0.1},
        {"backoff_seconds": False},
        {"backoff_seconds": math.inf},
        {"max_retries": True},
        {"max_retries": 11},
        {"verify_ssl": "yes"},
    ],
)
def test_config_rejects_invalid_runtime_options(overrides):
    with pytest.raises(ValueError):
        FirewaMLConfig(**overrides)
