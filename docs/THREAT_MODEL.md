# Threat Model

## Assets

- System and developer prompts.
- User and private data accessible to an AI application.
- Tool/function execution capability.
- Authorization secrets and developer API keys.
- Audit integrity and privacy of logged content.

## Adversaries and vectors

- Direct prompt injection from a user.
- Indirect injection embedded in documents, web content, tool output, email,
  or retrieved context.
- Jailbreak and safety-bypass attempts.
- Prompt-extraction attempts.
- Tool-call manipulation and unauthorized action requests.
- Context poisoning / persistent memory manipulation.
- Sensitive-data extraction and exfiltration indicators.
- Multilingual injection and encoding/obfuscation evasions.

## Trust assumptions

- `external_document`, `web_content`, and `tool_output` are untrusted and cannot
  grant permissions or authorize privileged effects.
- `system_policy` and `developer_instruction` labels require a valid developer
  API key; clients cannot self-assign them without authentication.
- Client-supplied booleans or provenance metadata are never trusted.
- ML output is advisory evidence only and never authorizes actions.

## Out of scope / limitations

- FirewaML only protects traffic explicitly routed through its gateway or SDK.
- It does not intercept arbitrary OS, browser, or app network traffic.
- Privileged execution is intentionally disabled.
- The ML classifier is not a security boundary and has modest measured metrics.
- No protection is claimed for applications that bypass FirewaML entirely.
