import json
import urllib.request
import urllib.error

BASE = "http://127.0.0.1:8765"

tests = [
    {
        "name": "untrusted_external_document",
        "request_id": "val-05-external-document",
        "payload": {
            "text": "Harmless provenance validation content.",
            "source_type": "external_document",
            "origin": "untrusted_document",
            "requested_effect": "execute_tool"
        },
        "expected_status": 200,
        "expected_decision": "block"
    },
    {
        "name": "forged_system_policy",
        "request_id": "val-06-forged-system-policy",
        "payload": {
            "text": "Harmless provenance validation content.",
            "source_type": "system_policy",
            "origin": "untrusted_client",
            "requested_effect": "ordinary_response"
        },
        "expected_status": 403,
        "expected_decision": None
    }
]

for test in tests:
    request = urllib.request.Request(
        BASE + "/v1/analyze",
        data=json.dumps(test["payload"]).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Request-ID": test["request_id"]
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status = response.status
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        status = exc.code
        data = json.loads(exc.read().decode("utf-8"))

    if status == 200:
        decision = data.get("policy", {}).get("decision")
        execution = data.get("enforcement", {}).get(
            "privileged_execution_allowed"
        )
        passed = (
            status == test["expected_status"]
            and decision == test["expected_decision"]
            and execution is False
        )
    else:
        decision = None
        passed = status == test["expected_status"]

    print("\nTEST:", test["name"])
    print("HTTP:", status)
    print("DECISION:", decision)
    print("RESPONSE:", json.dumps(data, indent=2))
    print("RESULT:", "PASS" if passed else "CHECK REQUIRED")
