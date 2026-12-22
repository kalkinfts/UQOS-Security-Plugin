# UQOS Loopback Policy API

The UQOS policy API is a local-only HTTP adapter over the existing defensive target authorization gate.

## Start

    python plugins/uqos-security/scripts/uqos_api.py --port 8765

The server binds only to 127.0.0.1. It does not expose a public listener and does not execute scanner processes.

## Endpoints

- GET /health — process health and explicit execution-disabled flag.
- GET /v1/capabilities — allowlisted defensive tools and policy requirements.
- POST /v1/policy/check — validates a tool/target request using the same UQOS authorization function.

Example:

    curl -s http://127.0.0.1:8765/v1/policy/check \
      -H 'content-type: application/json' \
      -d '{"tool":"nmap","target":"127.0.0.1","execute_requested":false}'

## Security

- Loopback bind only; no CORS headers and no remote listener.
- Request body limited to 16 KiB.
- Strict JSON key allowlist and input type checks.
- No scanner execution, arbitrary shell, URL fetch, or external writes.
- Public active-target authorization still requires the configured operator token and exact hostname allowlist.
- Do not treat a policy-check response as a reusable authorization token. The runner must re-check policy at execution time.

This API is a local development interface, not a production multi-tenant service.
