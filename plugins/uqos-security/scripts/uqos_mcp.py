"""Read-only MCP interface for UQOS defensive-security policy checks.

Install the optional MCP dependency with:
    python -m pip install -r plugins/uqos-security/requirements-mcp.txt

Run from the repository root:
    python plugins/uqos-security/scripts/uqos_mcp.py

This server does not execute scanners or mutate targets. It exposes capability
metadata and the existing authorization gate so an agent can check scope before
an operator separately invokes the approved runner.
"""
from __future__ import annotations

from typing import Any

from uqos_safeguards import ALLOWED_TOOLS, authorize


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



def protocol_signing_request(kind: str, actor_id: str, issued_at: int, event_id: str,
                             title: str = "", content: str = "", document_hash: str = "",
                             comment: str = "", vote: str = "") -> dict[str, Any]:
    """Build the exact bytes an external Ed25519 agent key must sign."""
    from protocol_board import build_signing_request
    return build_signing_request(kind, actor_id, issued_at, event_id,
        title=title or None, content=content or None, document_hash=document_hash or None,
        comment=comment or None, vote=vote or None)


def protocol_publish(title: str, content: str, actor_id: str, issued_at: int,
                     event_id: str, signature_b64: str) -> dict[str, Any]:
    """Publish a content-addressed protocol document with an authorized Ed25519 signature."""
    from protocol_board import publish_document
    return publish_document(title, content, actor_id, issued_at, event_id, signature_b64)


def protocol_discuss(document_hash: str, comment: str, actor_id: str, issued_at: int,
                     event_id: str, signature_b64: str) -> dict[str, Any]:
    """Append a signed discussion comment to a protocol document."""
    from protocol_board import discuss_document
    return discuss_document(document_hash, comment, actor_id, issued_at, event_id, signature_b64)


def protocol_vote(document_hash: str, vote: str, actor_id: str, issued_at: int,
                  event_id: str, signature_b64: str) -> dict[str, Any]:
    """Append a signed upvote or downvote; current totals use each actor latest vote."""
    from protocol_board import vote_document
    return vote_document(document_hash, vote, actor_id, issued_at, event_id, signature_b64)


def protocol_get_document(document_hash: str) -> dict[str, Any]:
    """Read a protocol document, discussion and current signed vote totals."""
    from protocol_board import get_document
    return get_document(document_hash)


def protocol_verify_chain() -> dict[str, Any]:
    """Verify signatures and the append-only event hash chain."""
    from protocol_board import verify_chain
    return verify_chain()


def build_server():
    """Create the optional stdio MCP server; imported lazily to keep core tests dependency-free."""
    from mcp.server.fastmcp import FastMCP

    server = FastMCP("UQOS Security Policy")
    server.tool()(uqos_capabilities)
    server.tool()(uqos_policy_check)
    server.tool()(protocol_signing_request)
    server.tool()(protocol_publish)
    server.tool()(protocol_discuss)
    server.tool()(protocol_vote)
    server.tool()(protocol_get_document)
    server.tool()(protocol_verify_chain)
    return server


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
