"""Read-only MCP interface for UQOS defensive-security policy checks.

Install the optional MCP dependency with:
    python -m pip install -r plugins/uqos-security/requirements-mcp.txt

Run from the repository root:
    python -m plugins.uqos_security.scripts.uqos_mcp

This server does not execute scanners or mutate targets. It exposes capability
metadata and the existing authorization gate so an agent can check scope before
an operator separately invokes the approved runner.
"""
from __future__ import annotations

from typing import Any

from plugins.uqos_security.scripts.uqos_safeguards import ALLOWED_TOOLS, authorize


def uqos_capabilities() -> dict[str, Any]:
    """Return the active defensive-tool allowlist and safety defaults."""
    return {
        "service": "UQOS Security Policy MCP",
        "version": "1.0.0",
        "execution_enabled": False,
        "default_mode": "dry-run",
        "allowlisted_tools": sorted(ALLOWED_TOOLS),
        "public_target_requirements": [
            "operator-provided UQOS_AUTH_TOKEN",
            "exact hostname in UQOS_AUTHORIZED_TARGETS",
        ],
        "scope": "authorization checks only; no scanner execution",
    }


def uqos_policy_check(tool: str, target: str, execute_requested: bool = False) -> dict[str, Any]:
    """Evaluate the existing UQOS target-scope gate without launching a scanner."""
    decision = authorize(tool=tool, target=target, execute=execute_requested)
    return {
        "service": "UQOS Security Policy MCP",
        "scanner_launched": False,
        **decision,
    }


def build_server():
    """Create the optional stdio MCP server; imported lazily to keep core tests dependency-free."""
    from mcp.server.fastmcp import FastMCP

    server = FastMCP("UQOS Security Policy")
    server.tool()(uqos_capabilities)
    server.tool()(uqos_policy_check)
    return server


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
