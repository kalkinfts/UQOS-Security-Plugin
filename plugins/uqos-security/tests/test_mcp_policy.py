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
