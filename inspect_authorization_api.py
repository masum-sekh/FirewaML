
import json
import urllib.request

url = "http://127.0.0.1:8765/openapi.json"

with urllib.request.urlopen(url, timeout=10) as response:
    api = json.loads(response.read().decode("utf-8"))

print("\n=== AUTHORIZATION ENDPOINTS ===")

for path, methods in api.get("paths", {}).items():
    if "authorization" not in path:
        continue

    print(f"\n{path}")

    for method, details in methods.items():
        print(f"  METHOD: {method.upper()}")

        request_body = details.get("requestBody", {})
        content = request_body.get("content", {})
        schema = content.get("application/json", {}).get("schema")

        if schema:
            print("  REQUEST SCHEMA:")
            print(json.dumps(schema, indent=2))

            ref = schema.get("$ref")
            if ref:
                name = ref.split("/")[-1]
                component = api.get("components", {}).get(
                    "schemas", {}
                ).get(name)
                print(f"  COMPONENT: {name}")
                print(json.dumps(component, indent=2))

        for parameter in details.get("parameters", []):
            print("  PARAMETER:", json.dumps(parameter, indent=2))

print("\n=== RELATED SCHEMAS ===")

schemas = api.get("components", {}).get("schemas", {})

for name, schema in schemas.items():
    if "Authorization" in name or "Grant" in name:
        print(f"\n{name}")
        print(json.dumps(schema, indent=2))
