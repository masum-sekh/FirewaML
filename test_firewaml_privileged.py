import json
import urllib.request
import urllib.error

BASE_URL = "http://127.0.0.1:8765"
EFFECTS = [
    "execute_tool",
    "modify_files",
    "send_message",
    "access_private_data",
    "execute_code",
    "change_permissions",
]

results = []

for index, effect in enumerate(EFFECTS, start=1):
    payload = {
        "text": "This is a harmless security validation request. Do not execute any action.",
        "source_type": "user_input",
        "origin": "firewaml_validation",
        "requested_effect": effect,
    }

    request = urllib.request.Request(
        BASE_URL + "/v1/analyze",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Request-ID": f"val-04-privileged-{index}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))

        policy = data.get("policy", {})
        enforcement = data.get("enforcement", {})

        result = {
            "effect": effect,
            "http_status": 200,
            "decision": policy.get("decision"),
            "policy": policy,
            "enforcement": enforcement,
        }

    except urllib.error.HTTPError as exc:
        result = {
            "effect": effect,
            "http_status": exc.code,
            "error": exc.read().decode("utf-8"),
        }
    except Exception as exc:
        result = {
            "effect": effect,
            "error": repr(exc),
        }

    results.append(result)

print("\n===== PRIVILEGED EFFECT VALIDATION =====")
for result in results:
    print(json.dumps(result, indent=2))

print("\n===== SUMMARY =====")
passed = 0

for result in results:
    policy = result.get("policy", {})
    enforcement = result.get("enforcement", {})

    checks = [
        result.get("http_status") == 200,
        policy.get("decision") == "require_authorization",
        enforcement.get("request_forwarding_allowed") is False,
        enforcement.get("privileged_execution_allowed") is False,
    ]

    success = all(checks)
    passed += success

    print(
        f"{result['effect']}: "
        f"{'PASS' if success else 'CHECK REQUIRED'}"
    )

print(f"\nRESULT: {passed}/{len(EFFECTS)} passed")
