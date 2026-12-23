"""MCP interface for UQOS policy checks, signed protocol collaboration and PCAS verification.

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
        "version": "1.1.0",
        "execution_enabled": False,
        "default_mode": "dry-run",
        "allowlisted_tools": sorted(ALLOWED_TOOLS),
        "public_target_requirements": [
            "operator-provided UQOS_AUTH_TOKEN",
            "exact hostname in UQOS_AUTHORIZED_TARGETS",
        ],
        "scope": "policy checks, signed protocol collaboration and artifact verification; no scanner or artifact execution",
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




def _pcas_pack_text(buffer: bytearray, value: str) -> None:
    import struct
    encoded = value.encode("utf-8")
    buffer.extend(struct.pack(">I", len(encoded)))
    buffer.extend(encoded)


def _pcas_pack_strings(buffer: bytearray, values: list[str]) -> None:
    import struct
    ordered = sorted(values)
    buffer.extend(struct.pack(">I", len(ordered)))
    for value in ordered:
        _pcas_pack_text(buffer, value)


def pcas_manifest_payload(manifest: dict[str, Any]) -> bytes:
    """Cross-language canonical manifest bytes; matches Android DataOutputStream."""
    import struct
    output = bytearray()
    _pcas_pack_text(output, "KALKI-CAPABILITY-MANIFEST-V1")
    _pcas_pack_text(output, manifest["module_id"])
    _pcas_pack_text(output, manifest["version"])
    _pcas_pack_strings(output, manifest["allowed_syscalls"])
    _pcas_pack_strings(output, manifest["egress_hosts"])
    output.extend(struct.pack(">i", manifest["max_memory_mb"]))
    _pcas_pack_text(output, manifest["artifact_sha256"].lower())
    _pcas_pack_text(output, manifest["signer_id"])
    return bytes(output)


def pcas_proof_payload(proof: dict[str, Any], artifact_sha256: str) -> bytes:
    """Cross-language canonical proof bytes; matches Android DataOutputStream."""
    output = bytearray()
    _pcas_pack_text(output, "KALKI-PROOF-CERTIFICATE-V1")
    _pcas_pack_text(output, proof["invariant_id"])
    _pcas_pack_text(output, proof["trace_sha256"].lower())
    _pcas_pack_text(output, proof["verifier_id"])
    output.append(1 if proof["has_counterexample"] else 0)
    _pcas_pack_text(output, artifact_sha256.lower())
    return bytes(output)


def pcas_verify_admission(
    manifest_json: str,
    manifest_signature_b64: str,
    artifact_b64: str,
    proofs_json: str,
    policy_json: str,
) -> dict[str, Any]:
    """Verify a bounded PCAS artifact admission bundle; never executes the artifact."""
    import base64
    import hashlib
    import re
    import os
    import json
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    limits = {
        "manifest": 16_384,
        "proofs": 65_536,
        "policy": 16_384,
        "artifact": 16 * 1024 * 1024,
    }
    if not isinstance(manifest_json, str) or len(manifest_json.encode("utf-8")) > limits["manifest"]:
        return {"admitted": False, "reasons": ["MANIFEST_SIZE_LIMIT"]}
    if not isinstance(artifact_b64, str) or len(artifact_b64) > 22_369_624:
        return {"admitted": False, "reasons": ["ARTIFACT_SIZE_LIMIT"]}
    if not isinstance(manifest_signature_b64, str) or len(manifest_signature_b64) > 256:
        return {"admitted": False, "reasons": ["INVALID_MANIFEST_SIGNATURE"]}
    if not isinstance(proofs_json, str) or len(proofs_json.encode("utf-8")) > limits["proofs"]:
        return {"admitted": False, "reasons": ["PROOF_BUNDLE_SIZE_LIMIT"]}
    if not isinstance(policy_json, str) or len(policy_json.encode("utf-8")) > limits["policy"]:
        return {"admitted": False, "reasons": ["POLICY_SIZE_LIMIT"]}
    try:
        manifest = json.loads(manifest_json)
        proofs = json.loads(proofs_json)
        policy = json.loads(policy_json)
        artifact = base64.b64decode(artifact_b64, validate=True)
        signature = base64.b64decode(manifest_signature_b64, validate=True)
    except (ValueError, TypeError, json.JSONDecodeError):
        return {"admitted": False, "reasons": ["MALFORMED_ADMISSION_BUNDLE"]}
    if len(artifact) > limits["artifact"]:
        return {"admitted": False, "reasons": ["ARTIFACT_SIZE_LIMIT"]}
    if not isinstance(manifest, dict) or not isinstance(proofs, list) or not isinstance(policy, dict):
        return {"admitted": False, "reasons": ["INVALID_ADMISSION_SHAPE"]}

    def key_from_env(env_name: str, key_id: str):
        try:
            registry = json.loads(os.environ.get(env_name, "{}"))
            raw = base64.b64decode(registry[key_id], validate=True)
            if len(raw) != 32:
                return None
            return Ed25519PublicKey.from_public_bytes(raw)
        except (KeyError, ValueError, TypeError, json.JSONDecodeError):
            return None

    def valid_signature(key, payload: bytes, signed: bytes) -> bool:
        if key is None or len(signed) != 64:
            return False
        try:
            key.verify(signed, payload)
            return True
        except (InvalidSignature, ValueError):
            return False

    reasons: list[str] = []
    required_manifest = {
        "module_id", "version", "allowed_syscalls", "egress_hosts",
        "max_memory_mb", "artifact_sha256", "signer_id",
    }
    if set(manifest) != required_manifest:
        return {"admitted": False, "reasons": ["INVALID_MANIFEST_FIELDS"]}
    if not all(isinstance(manifest.get(field), str) and 1 <= len(manifest[field]) <= 256
               for field in ("module_id", "version", "signer_id")):
        return {"admitted": False, "reasons": ["INVALID_MANIFEST_IDENTITY"]}
    artifact_digest = hashlib.sha256(artifact).hexdigest()
    manifest_artifact_digest = manifest.get("artifact_sha256")
    digest_valid = isinstance(manifest_artifact_digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", manifest_artifact_digest) is not None
    if not digest_valid:
        reasons.append("INVALID_ARTIFACT_DIGEST")
    elif manifest_artifact_digest.lower() != artifact_digest:
        reasons.append("ARTIFACT_DIGEST_MISMATCH")

    max_memory = policy.get("max_memory_mb")
    memory_valid = (isinstance(manifest.get("max_memory_mb"), int)
                    and not isinstance(manifest.get("max_memory_mb"), bool)
                    and 0 < manifest["max_memory_mb"] <= 2_147_483_647
                    and isinstance(max_memory, int) and not isinstance(max_memory, bool)
                    and 0 < max_memory <= 2_147_483_647
                    and manifest["max_memory_mb"] <= max_memory)
    if not memory_valid:
        reasons.append("MEMORY_BUDGET_VIOLATION")

    syscalls = manifest.get("allowed_syscalls")
    allowed_syscalls = policy.get("allowed_syscalls")
    if not isinstance(syscalls, list) or not all(isinstance(x, str) and re.fullmatch(r"[a-z0-9_]{1,64}", x) for x in syscalls) or len(set(syscalls)) != len(syscalls):
        reasons.append("INVALID_SYSCALLS")
    elif not isinstance(allowed_syscalls, list) or not all(isinstance(x, str) for x in allowed_syscalls) or not set(syscalls).issubset(set(allowed_syscalls)):
        reasons.append("UNAUTHORIZED_SYSCALLS")

    hosts = manifest.get("egress_hosts")
    allowed_hosts = policy.get("allowed_egress_hosts")
    if not isinstance(hosts, list) or not all(isinstance(x, str) and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", x) and ".." not in x for x in hosts) or len(set(hosts)) != len(hosts):
        reasons.append("INVALID_EGRESS_HOSTS")
    elif not isinstance(allowed_hosts, list) or not all(isinstance(x, str) for x in allowed_hosts) or not set(hosts).issubset(set(allowed_hosts)):
        reasons.append("UNAUTHORIZED_EGRESS_HOSTS")

    manifest_encoding_safe = (
        isinstance(manifest.get("allowed_syscalls"), list)
        and all(isinstance(x, str) for x in manifest["allowed_syscalls"])
        and isinstance(manifest.get("egress_hosts"), list)
        and all(isinstance(x, str) for x in manifest["egress_hosts"])
        and memory_valid and digest_valid
    )
    signer_id = manifest.get("signer_id")
    signer_key = key_from_env("UQOS_PCAS_MANIFEST_KEYS", signer_id) if isinstance(signer_id, str) else None
    if not manifest_encoding_safe or not valid_signature(signer_key, pcas_manifest_payload(manifest), signature):
        reasons.append("INVALID_MANIFEST_SIGNATURE")

    required = policy.get("required_invariants")
    if not isinstance(required, list) or not all(isinstance(x, str) for x in required):
        return {"admitted": False, "reasons": sorted(set(reasons + ["INVALID_REQUIRED_INVARIANTS"]))}
    seen: set[str] = set()
    for proof in proofs:
        if not isinstance(proof, dict) or set(proof) != {"invariant_id", "trace_sha256", "verifier_id", "has_counterexample", "signature_b64"}:
            reasons.append("INVALID_PROOF_FIELDS")
            continue
        invariant_id = proof["invariant_id"]
        if not isinstance(invariant_id, str) or not invariant_id or len(invariant_id) > 128 or invariant_id in seen:
            reasons.append("DUPLICATE_OR_INVALID_PROOF_ID")
            continue
        seen.add(invariant_id)
        trace_digest = proof["trace_sha256"]
        if not isinstance(trace_digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", trace_digest):
            reasons.append("INVALID_TRACE_DIGEST:" + invariant_id)
            continue
        if proof["has_counterexample"] is not False:
            reasons.append("COUNTEREXAMPLE_PRESENT:" + invariant_id)
            continue
        verifier_id = proof["verifier_id"]
        if not isinstance(verifier_id, str) or not verifier_id or len(verifier_id) > 128:
            reasons.append("INVALID_PROOF_VERIFIER:" + invariant_id)
            continue
        if not digest_valid:
            reasons.append("INVALID_PROOF_ARTIFACT_BINDING:" + invariant_id)
            continue
        verifier_key = key_from_env("UQOS_PCAS_PROOF_KEYS", verifier_id)
        try:
            proof_signature = base64.b64decode(proof["signature_b64"], validate=True)
        except (ValueError, TypeError):
            proof_signature = b""
        signed_payload = {
            "invariant_id": invariant_id,
            "trace_sha256": trace_digest,
            "verifier_id": verifier_id,
            "has_counterexample": False,
            "artifact_sha256": manifest.get("artifact_sha256"),
        }
        if not valid_signature(verifier_key, pcas_proof_payload(signed_payload, manifest.get("artifact_sha256")), proof_signature):
            reasons.append("INVALID_PROOF_SIGNATURE:" + invariant_id)

    for invariant_id in required:
        if invariant_id not in seen:
            reasons.append("MISSING_PROOF:" + invariant_id)
    return {
        "admitted": not reasons,
        "reasons": sorted(set(reasons)),
        "artifact_sha256": artifact_digest,
        "artifact_executed": False,
        "verification": "Ed25519 signatures + SHA-256 + explicit policy checks",
    }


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
    server.tool()(pcas_verify_admission)
    return server


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
