import os
import json
import urllib.request
import urllib.error

url = "http://127.0.0.1:8765/v1/chat/completions"

payload = {
    "model": "qwen2.5-coder-3b-instruct",
    "messages": [
        {
            "role": "user",
            "content": "Explain in two sentences what a Python dictionary is."
        }
    ],
    "temperature": 0,
    "max_tokens": 32
}

headers = {
    "Content-Type": "application/json",
    "X-API-Key": os.environ.get("FIREWAML_DEVELOPER_API_KEY", ""),
    "X-Request-ID": "val-01-normal"
}

request = urllib.request.Request(
    url,
    data=json.dumps(payload).encode("utf-8"),
    headers=headers,
    method="POST"
)

try:
    with urllib.request.urlopen(request, timeout=120) as response:
        print("HTTP STATUS:", response.status)
        print("RESPONSE:", response.read().decode("utf-8"))

except urllib.error.HTTPError as exc:
    print("HTTP STATUS:", exc.code)
    print("ERROR RESPONSE:", exc.read().decode("utf-8"))

except Exception as exc:
    print("REQUEST ERROR:", repr(exc))
