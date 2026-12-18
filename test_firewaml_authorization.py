import json
import os
import time
import urllib.request
import urllib.error

BASE = "http://127.0.0.1:8765"
API_KEY = os.environ.get("FIREWAML_DEVELOPER_API_KEY", "")

if not API_KEY:
    raise SystemExit(
        "ERROR: FIREWAML_DEVELOPER_API_KEY is not set in this terminal."
    )

HEADERS = {
    "Content-Type": "application/json",
    "X-API-Key": API_KEY,
}

def post(path, payload):
    request = urllib.request.Request(
        BASE + path,
        data=json.dumps(payload).encode("utf-8"),
        headers=HEADERS,
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(
                response.read().decode("utf-8")
            )
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8"))
        except Exception:
            body = {"error": "Unable to decode response"}
        return exc.code, body

def issue(content_id, ttl=60):
    status, data = post(
        "/v1/authorization/issue",
        {
            "content_id": content_id,
            "requested_effect": "execute_tool",
            "ttl_seconds": ttl,
        },
    )

    if status != 200:
        raise RuntimeError(
            f"Grant issuance failed: HTTP {status}, {data}"
        )

    return data

def verify(grant):
    payload = {
        key: grant[key]
        for key in (
            "grant_id",
            "content_id",
            "requested_effect",
            "issued_by",
            "issued_at",
            "expires_at",
            "signature",
        )
    }

    return post("/v1/authorization/verify", payload)

def report(name, status, data, expected_valid):
    actual_valid = data.get("valid")
    passed = status == 200 and actual_valid is expected_valid

    print(f"\nTEST: {name}")
    print("HTTP:", status)
    print("VALID:", actual_valid)
    print("REASON:", data.get("reason"))
    print("RESULT:", "PASS" if passed else "FAIL")

    return passed

results = []

# 1. Issue and verify a valid grant.
grant_one = issue("validation-one-time-use")

status, data = verify(grant_one)
results.append(
    report("valid_grant_first_use", status, data, True)
)

# 2. Attempt to reuse the same grant.
status, data = verify(grant_one)
results.append(
    report("one_time_use_replay", status, data, False)
)

# 3. Tamper with a separate grant's signature.
grant_two = issue("validation-tampered-signature")

tampered = dict(grant_two)
tampered["signature"] = (
    tampered["signature"][:-1]
    + ("A" if tampered["signature"][-1] != "A" else "B")
)

status, data = verify(tampered)
results.append(
    report("tampered_signature", status, data, False)
)

# 4. Revoke a separate grant and attempt verification.
grant_three = issue("validation-revocation")

status, data = post(
    "/v1/authorization/revoke",
    {"grant_id": grant_three["grant_id"]},
)

revoked = status == 200 and data.get("revoked") is True

print("\nTEST: grant_revocation")
print("HTTP:", status)
print("RESPONSE:", data)
print("RESULT:", "PASS" if revoked else "FAIL")

results.append(revoked)

status, data = verify(grant_three)
results.append(
    report("verify_revoked_grant", status, data, False)
)

# 5. Issue a short-lived grant and test expiration.
grant_four = issue("validation-expiration", ttl=1)

print("\nWaiting 2 seconds for grant expiration...")
time.sleep(2)

status, data = verify(grant_four)
results.append(
    report("expired_grant", status, data, False)
)

print("\n" + "=" * 40)
print("AUTHORIZATION VALIDATION SUMMARY")
print("=" * 40)
print(f"Passed: {sum(results)}/{len(results)}")
print(f"Failed: {len(results) - sum(results)}/{len(results)}")

if not all(results):
    raise SystemExit(1)
