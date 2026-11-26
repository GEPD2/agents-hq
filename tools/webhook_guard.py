"""
Shared gate for the agent webhook servers (127.0.0.1:8763-8770).

Loopback alone is not a boundary: any page open in the operator's browser can
send a cross-origin "simple" POST to localhost, and DNS rebinding can make it
same-origin. Every POST therefore needs:
  - Host header equal to 127.0.0.1:<port> or localhost:<port>  (rebinding)
  - Content-Type: application/json  (forces a CORS preflight the server never answers)
  - X-AHQ-Token equal to AGENT_WEBHOOK_TOKEN  (per-install secret from setup_stack.py)
  - a body no larger than MAX_BODY

Usage inside a BaseHTTPRequestHandler.do_POST:
    data = webhook_guard.check(self, "/webhook/agent10", "10")
    if data is None:
        return
"""

import hmac
import json
import os

MAX_BODY = 64 * 1024
TOKEN_HEADER = "X-AHQ-Token"


def _token() -> str:
    return os.environ.get("AGENT_WEBHOOK_TOKEN", "").strip()


def _reply(handler, code: int, msg: str) -> None:
    body = json.dumps({"error": msg}).encode()
    try:
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    except BrokenPipeError:
        pass


def _log_reject(agent_id: str, reason: str) -> None:
    try:
        from event_log import log_event
        log_event(agent_id, "webhook_rejected", "rejected", detail=reason)
    except Exception:
        pass


def check(handler, expected_path: str, agent_id: str) -> dict | None:
    """Validate the request; return the parsed JSON object, or None after replying with an error."""
    if handler.path != expected_path:
        _reply(handler, 404, "not found")
        return None

    port = handler.server.server_address[1]
    host = (handler.headers.get("Host") or "").strip().lower()
    if host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
        _log_reject(agent_id, "bad host")
        _reply(handler, 400, "bad host")
        return None

    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        _log_reject(agent_id, "bad content-type")
        _reply(handler, 415, "content-type must be application/json")
        return None

    expected = _token()
    supplied = (handler.headers.get(TOKEN_HEADER) or "").strip()
    if not expected:
        _log_reject(agent_id, "server token unset")
        _reply(handler, 503, "AGENT_WEBHOOK_TOKEN is not configured; run setup_stack.py start")
        return None
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        _log_reject(agent_id, "bad token")
        _reply(handler, 401, "unauthorized")
        return None

    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        length = -1
    if length < 0 or length > MAX_BODY:
        _reply(handler, 413, "body too large")
        return None

    raw = handler.rfile.read(length) if length else b""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        _reply(handler, 400, "invalid JSON")
        return None
    if not isinstance(data, dict):
        _reply(handler, 400, "JSON body must be an object")
        return None
    return data
