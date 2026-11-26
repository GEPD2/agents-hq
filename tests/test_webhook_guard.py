import io
import json

import pytest

import webhook_guard


class FakeServer:
    server_address = ("127.0.0.1", 8770)


class FakeHandler:
    def __init__(self, headers, body=b"", path="/webhook/agent10"):
        self.path = path
        self.headers = headers
        self.rfile = io.BytesIO(body)
        self.wfile = io.BytesIO()
        self.server = FakeServer()
        self.code = None

    def send_response(self, code):
        self.code = code

    def send_header(self, *a):
        pass

    def end_headers(self):
        pass


def make(body=b"{}", **over):
    h = {"Host": "127.0.0.1:8770", "Content-Type": "application/json",
         "X-AHQ-Token": "secret", "Content-Length": str(len(body))}
    h.update(over)
    return FakeHandler({k: v for k, v in h.items() if v is not None}, body)


@pytest.fixture(autouse=True)
def token(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_WEBHOOK_TOKEN", "secret")
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path))


def test_accepts_valid_request():
    h = make(json.dumps({"since": 6}).encode())
    assert webhook_guard.check(h, "/webhook/agent10", "10") == {"since": 6}


@pytest.mark.parametrize("over,code", [
    ({"X-AHQ-Token": "wrong"}, 401),
    ({"X-AHQ-Token": None}, 401),
    ({"Content-Type": "text/plain"}, 415),
    ({"Host": "evil.example:8770"}, 400),
    ({"Host": "127.0.0.1:9999"}, 400),
    ({"Content-Length": str(10 ** 7)}, 413),
])
def test_rejects(over, code):
    h = make(**over)
    assert webhook_guard.check(h, "/webhook/agent10", "10") is None
    assert h.code == code


def test_fails_closed_without_server_token(monkeypatch):
    monkeypatch.setenv("AGENT_WEBHOOK_TOKEN", "")
    h = make()
    assert webhook_guard.check(h, "/webhook/agent10", "10") is None
    assert h.code == 503


def test_wrong_path_404():
    h = make()
    h.path = "/other"
    assert webhook_guard.check(h, "/webhook/agent10", "10") is None
    assert h.code == 404


def test_non_object_json_rejected():
    h = make(b"[1,2]")
    assert webhook_guard.check(h, "/webhook/agent10", "10") is None
    assert h.code == 400
