import os
import urllib.request
import urllib.error

url = "http://127.0.0.1:8765/v1/audit/events?request_id=val-01-normal&limit=10"

request = urllib.request.Request(
    url,
    headers={
        "X-API-Key": os.environ.get("FIREWAML_DEVELOPER_API_KEY", "")
    }
)

try:
    with urllib.request.urlopen(request, timeout=15) as response:
        print("HTTP STATUS:", response.status)
        print(response.read().decode("utf-8"))
except urllib.error.HTTPError as exc:
    print("HTTP STATUS:", exc.code)
    print(exc.read().decode("utf-8"))
