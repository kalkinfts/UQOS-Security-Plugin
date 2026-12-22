from __future__ import annotations

import json
from pathlib import Path

import pytest
import sys

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
from uqos_mcp import uqos_capabilities, uqos_policy_check


ROOT = Path(__file__).resolve().parents[3]


def test_mcp_manifest_matches_read_only_server_contract():
    manifest = json.loads((ROOT / "mcp" / "uqos-security.mcp.json").read_text())
    assert manifest["transport"]["type"] == "stdio"
    assert manifest["security"]["scanner_execution"] is False
    names = {tool["name"] for tool in manifest["tools"]}
    assert {"uqos_capabilities", "uqos_policy_check"} <= names
    assert {
        "protocol_signing_request", "protocol_publish", "protocol_discuss",
        "protocol_vote", "protocol_get_document", "protocol_verify_chain",
    } <= names


def test_capabilities_explicitly_disable_scanner_execution():
    result = uqos_capabilities()
    assert result["execution_enabled"] is False
    assert result["scope"] == "authorization checks only; no scanner execution"


def test_policy_check_never_launches_scanner(monkeypatch):
    monkeypatch.delenv("UQOS_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("UQOS_AUTHORIZED_TARGETS", raising=False)
    result = uqos_policy_check("nmap", "127.0.0.1", False)
    assert result["authorized"] is True
    assert result["mode"] == "dry-run"
    assert result["scanner_launched"] is False


def test_policy_check_rejects_non_allowlisted_tool():
    with pytest.raises(ValueError, match="Tool not allowlisted"):
        uqos_policy_check("shell", "127.0.0.1", False)


def test_public_active_scope_fails_closed_without_token(monkeypatch):
    monkeypatch.delenv("UQOS_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("UQOS_AUTHORIZED_TARGETS", "example.org")
    with pytest.raises(PermissionError, match="UQOS_AUTH_TOKEN"):
        uqos_policy_check("nmap", "example.org", True)

def test_pcas_admission_verifies_ed25519_manifest_and_proof(monkeypatch):
    import base64
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from uqos_mcp import pcas_manifest_payload, pcas_proof_payload, pcas_verify_admission

    def b64(value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    manifest_private = Ed25519PrivateKey.generate()
    proof_private = Ed25519PrivateKey.generate()
    manifest_public = manifest_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    proof_public = proof_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    monkeypatch.setenv("UQOS_PCAS_MANIFEST_KEYS", json.dumps({"release": b64(manifest_public)}))
    monkeypatch.setenv("UQOS_PCAS_PROOF_KEYS", json.dumps({"z3-ci": b64(proof_public)}))

    artifact = b"pchs-artifact-v1"
    artifact_hash = hashlib.sha256(artifact).hexdigest()
    manifest = {
        "module_id": "kalki.router",
        "version": "1.0.0",
        "allowed_syscalls": ["clock_gettime", "futex"],
        "egress_hosts": ["mesh.internal"],
        "max_memory_mb": 128,
        "artifact_sha256": artifact_hash,
        "signer_id": "release",
    }
    manifest_signature = manifest_private.sign(pcas_manifest_payload(manifest))
    proof_payload = {
        "invariant_id": "idempotent_retry",
        "trace_sha256": "a" * 64,
        "verifier_id": "z3-ci",
        "has_counterexample": False,
        "artifact_sha256": artifact_hash,
    }
    proof_signature = proof_private.sign(pcas_proof_payload(proof_payload, artifact_hash))
    proof = {**{k: v for k, v in proof_payload.items() if k != "artifact_sha256"},
             "signature_b64": b64(proof_signature)}
    policy = {
        "max_memory_mb": 256,
        "allowed_syscalls": ["clock_gettime", "futex", "epoll_wait"],
        "allowed_egress_hosts": ["mesh.internal"],
        "required_invariants": ["idempotent_retry"],
    }
    result = pcas_verify_admission(
        json.dumps(manifest), b64(manifest_signature), b64(artifact),
        json.dumps([proof]), json.dumps(policy),
    )
    assert result["admitted"] is True
    assert result["artifact_executed"] is False
    assert result["reasons"] == []


def test_pcas_admission_fails_closed_on_missing_proof_and_capability_escalation(monkeypatch):
    import base64
    from uqos_mcp import pcas_verify_admission

    monkeypatch.setenv("UQOS_PCAS_MANIFEST_KEYS", "{}")
    monkeypatch.setenv("UQOS_PCAS_PROOF_KEYS", "{}")
    artifact = b"artifact"
    manifest = {
        "module_id": "kalki.worker", "version": "1",
        "allowed_syscalls": ["execve"], "egress_hosts": ["evil.example"],
        "max_memory_mb": 999, "artifact_sha256": "0" * 64, "signer_id": "unknown",
    }
    policy = {
        "max_memory_mb": 64, "allowed_syscalls": ["read"],
        "allowed_egress_hosts": ["mesh.internal"], "required_invariants": ["bounded_queue"],
    }
    result = pcas_verify_admission(
        json.dumps(manifest), base64.b64encode(b"bad").decode(),
        base64.b64encode(artifact).decode(), "[]", json.dumps(policy),
    )
    assert result["admitted"] is False
    assert "ARTIFACT_DIGEST_MISMATCH" in result["reasons"]
    assert "MEMORY_BUDGET_VIOLATION" in result["reasons"]
    assert "UNAUTHORIZED_SYSCALLS" in result["reasons"]
    assert "UNAUTHORIZED_EGRESS_HOSTS" in result["reasons"]
    assert "MISSING_PROOF:bounded_queue" in result["reasons"]


def test_mcp_manifest_registers_pcas_admission_tool():
    manifest = json.loads((ROOT / "mcp" / "uqos-security.mcp.json").read_text())
    tool = next(item for item in manifest["tools"] if item["name"] == "pcas_verify_admission")
    assert tool["input_schema"]["additionalProperties"] is False
    assert manifest["security"]["scanner_execution"] is False

def test_pcas_canonical_payload_matches_cross_language_golden_vectors():
    from uqos_mcp import pcas_manifest_payload, pcas_proof_payload

    manifest = {
        "module_id": "kalki.router",
        "version": "1.0.0",
        "allowed_syscalls": ["futex", "clock_gettime"],
        "egress_hosts": ["mesh.internal"],
        "max_memory_mb": 128,
        "artifact_sha256": "ab" * 32,
        "signer_id": "release",
    }
    expected_manifest = (
        "0000001c4b414c4b492d4341504142494c4954592d4d414e49464553542d5631"
        "0000000c6b616c6b692e726f7574657200000005312e302e30000000020000000d"
        "636c6f636b5f67657474696d65000000056675746578000000010000000d6d657368"
        "2e696e7465726e616c000000800000004061626162616261626162616261626162"
        "616261626162616261626162616261626162616261626162616261626162616261"
        "6261626162616261626162616261626162616261620000000772656c65617365"
    )
    assert pcas_manifest_payload(manifest).hex() == expected_manifest

    proof = {
        "invariant_id": "idempotent_retry",
        "trace_sha256": "aa" * 32,
        "verifier_id": "z3-ci",
        "has_counterexample": False,
    }
    expected_proof = (
        "0000001a4b414c4b492d50524f4f462d43455254494649434154452d5631"
        "000000106964656d706f74656e745f726574727900000040616161616161616161"
        "616161616161616161616161616161616161616161616161616161616161616161"
        "616161616161616161616161616161616161000000057a332d636900000000"
        "406162616261626162616261626162616261626162616261626162616261626162"
        "616261626162616261626162616261626162616261626162616261626162"
    )
    assert pcas_proof_payload(proof, "ab" * 32).hex() == expected_proof
