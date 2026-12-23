from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
from uqos_api import UQOSHTTPServer, UQOSRequestHandler


@pytest.fixture
def api_server():
    server = UQOSHTTPServer(("127.0.0.1", 0), UQOSRequestHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def request(url: str, method: str = "GET", payload: dict | None = None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def test_health_is_read_only(api_server):
    status, body = request(api_server + "/health")
    assert status == 200
    assert body["execution_enabled"] is False


def test_capabilities_are_available(api_server):
    status, body = request(api_server + "/v1/capabilities")
    assert status == 200
    assert body["execution_enabled"] is False
    assert body["allowlisted_tools"]


def test_policy_check_returns_decision_without_launching_scanner(api_server):
    status, body = request(api_server + "/v1/policy/check", "POST", {
        "tool": "nmap", "target": "127.0.0.1", "execute_requested": False
    })
    assert status == 200
    assert body["authorized"] is True
    assert body["scanner_launched"] is False


def test_policy_check_rejects_unknown_fields(api_server):
    status, body = request(api_server + "/v1/policy/check", "POST", {
        "tool": "nmap", "target": "127.0.0.1", "shell": "echo unsafe"
    })
    assert status == 400
    assert body["error"] == "invalid_request"


def test_unknown_route_is_not_found(api_server):
    status, body = request(api_server + "/admin")
    assert status == 404
    assert body["error"] == "not_found"
