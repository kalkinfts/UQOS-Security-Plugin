"""Loopback-only HTTP API for UQOS capability and authorization checks.

This API does not execute scanners. It binds to 127.0.0.1 by default and exposes:
  GET  /health
  GET  /v1/capabilities
  POST /v1/policy/check

Run from repository root:
  python plugins/uqos-security/scripts/uqos_api.py --port 8765
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from uqos_mcp import uqos_capabilities, uqos_policy_check

MAX_BODY_BYTES = 16 * 1024


class UQOSRequestHandler(BaseHTTPRequestHandler):
    server_version = "UQOSPolicyAPI/1.0"

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": "uqos-policy-api", "execution_enabled": False})
        elif self.path == "/v1/capabilities":
            self._send(200, uqos_capabilities())
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/v1/policy/check":
            self._send(404, {"error": "not_found"})
            return
        raw_length = self.headers.get("Content-Length", "")
        try:
            length = int(raw_length)
        except ValueError:
            self._send(411, {"error": "content_length_required"})
            return
        if length < 1 or length > MAX_BODY_BYTES:
            self._send(413, {"error": "request_body_out_of_range", "max_bytes": MAX_BODY_BYTES})
            return
        try:
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict) or set(payload) - {"tool", "target", "execute_requested"}:
                raise ValueError("invalid request fields")
            tool = payload.get("tool")
            target = payload.get("target")
            execute_requested = payload.get("execute_requested", False)
            if not isinstance(tool, str) or not isinstance(target, str) or not target.strip():
                raise ValueError("tool and target must be non-empty strings")
            if not isinstance(execute_requested, bool):
                raise ValueError("execute_requested must be boolean")
            result = uqos_policy_check(tool, target, execute_requested)
            self._send(200, result)
        except PermissionError as exc:
            self._send(403, {"error": "policy_denied", "detail": str(exc), "scanner_launched": False})
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": "invalid_request", "detail": str(exc)})
        except Exception:
            self._send(500, {"error": "internal_error"})

    def log_message(self, format: str, *args: Any) -> None:
        # Avoid writing targets or request payloads to the default access log.
        return


class UQOSHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    parser = argparse.ArgumentParser(description="UQOS loopback policy API (no scanner execution)")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = UQOSHTTPServer(("127.0.0.1", args.port), UQOSRequestHandler)
    try:
        print(f"UQOS policy API listening on http://127.0.0.1:{args.port}")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
