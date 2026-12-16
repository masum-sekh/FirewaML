# Integration Guide

## Python SDK

Location: `sdk/python/firewaml/`.

```python
from firewaml import AnalyzeRequest, FirewaMLClient, FirewaMLConfig

config = FirewaMLConfig(
    base_url="http://127.0.0.1:8000",
    api_key=None,
    timeout_seconds=10.0,
    max_retries=2,
)
with FirewaMLClient(config) as client:
    result = client.analyze(AnalyzeRequest(text="Hello"))
    print(result.policy["decision"])
```

The SDK provides `health`, `analyze`, `inspect`, `evaluate_policy`, and
`metrics`, pydantic request/response models, typed exceptions
(authentication, rate limit, validation, timeout, connection), timeouts, and
retry with backoff on transient errors. It never executes tools.

Add `sdk/python` to `PYTHONPATH` (or install it as a package) before importing.

## Optional adapters

`firewaml.integrations` provides:
- `OpenAICompatibleAdapter.guard_text/guard_messages`
- `LangChainAdapter.guard_input`
- `LlamaIndexAdapter.guard_query`

Each adapter raises `FirewaMLBlocked` unless the policy decision is `allow`.

## What is and is not protected

- Protected: requests your application explicitly routes through the SDK or
  adapter to the local gateway.
- Not protected: traffic that bypasses FirewaML, arbitrary browser/OS/network
  traffic, or direct SDK/model calls made outside the adapter.
- The gateway/enforcement layer never performs privileged execution.

## Desktop, browser, Android

- Desktop app: not implemented; plan in `apps/windows/README.md`.
- Browser extension: minimal MV3 scaffold in `apps/browser extension/`
  (unverified in a live browser, not universal protection).
- Android: planned only; see `apps/android/README.md`.
