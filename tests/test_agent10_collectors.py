import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("agent10", ROOT / "agent_10_darkweb" / "agent_10_darkweb.py")
agent10 = importlib.util.module_from_spec(spec)
sys.modules["agent10"] = agent10
spec.loader.exec_module(agent10)

NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize("payload", [
    [{"victim": "Acme Corp", "group": "lockbit3", "attackdate": NOW, "country": "GR", "activity": "Energy", "website": "acme.gr"},
     {"post_title": "Beta Ltd", "group_name": "akira", "discovered": NOW}],
    {"victims": [{"victim": "Acme Corp", "group": "lockbit3", "attackdate": NOW},
                 {"post_title": "Beta Ltd", "group_name": "akira", "discovered": NOW}]},
])
def test_ransomware_live_shapes(monkeypatch, payload):
    monkeypatch.setattr(agent10, "_ransomware_live_get", lambda path: payload)
    items = agent10.collect_ransomware(12)
    victims = [i for i in items if not i.get("_group_profile")]
    groups = {i["group"] for i in items if i.get("_group_profile")}
    assert {v["victim"] for v in victims} == {"Acme Corp", "Beta Ltd"}
    assert groups == {"lockbit3", "akira"}


def test_old_victims_filtered(monkeypatch):
    monkeypatch.setattr(agent10, "_ransomware_live_get",
                        lambda path: [{"victim": "Old", "group": "x", "attackdate": "2020-01-01T00:00:00Z"}])
    assert agent10.collect_ransomware(12) == []


def test_pro_key_switches_host(monkeypatch):
    seen = {}

    def fake_get(url, headers=None):
        seen["url"], seen["headers"] = url, headers or {}
        return b"[]"

    monkeypatch.setattr(agent10, "_http_get", fake_get)
    monkeypatch.delenv("RANSOMWARE_LIVE_API_KEY", raising=False)
    agent10._ransomware_live_get("/recentvictims")
    assert seen["url"] == "https://api.ransomware.live/v2/recentvictims"
    monkeypatch.setenv("RANSOMWARE_LIVE_API_KEY", "k")
    agent10._ransomware_live_get("/recentvictims")
    assert seen["url"].startswith("https://api-pro.ransomware.live/") and seen["headers"] == {"X-API-KEY": "k"}


def test_llm_failure_raises(monkeypatch):
    monkeypatch.setattr(agent10, "require_loaded", lambda kind, default: "m:1")
    monkeypatch.setattr(agent10, "call_options", lambda name: {"keep_alive": -1})

    def boom(*a, **k):
        raise OSError("HTTP Error 404: model not found")
    monkeypatch.setattr(agent10.urllib.request, "urlopen", boom)
    with pytest.raises(RuntimeError, match="Ollama call failed"):
        agent10.ollama_call([{"role": "user", "content": "x"}], stream=False)


def test_stopped_model_blocks_without_loading(monkeypatch):
    import llm_config
    calls = []

    class Resp:
        def __init__(self, body):
            self.body = body

        def read(self):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        url = req if isinstance(req, str) else req.full_url
        calls.append(url)
        if url.endswith("/api/ps"):
            return Resp(b'{"models": []}')
        raise AssertionError(f"unexpected Ollama call {url}")

    monkeypatch.setattr(llm_config.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(agent10.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match="is stopped"):
        agent10.ollama_call([{"role": "user", "content": "x"}], stream=False)
    assert all(u.endswith("/api/ps") for u in calls), calls


def test_payload_caps_reply_and_stops_at_observation(monkeypatch):
    sent = {}
    monkeypatch.setattr(agent10, "require_loaded", lambda kind, default: "m:1")
    monkeypatch.setattr(agent10, "call_options", lambda name: {"keep_alive": -1})

    class Resp:
        def __iter__(self):
            return iter([b'{"message": {"content": "THOUGHT: ok"}}'])

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(req, timeout=None):
        import json as _j
        sent.update(_j.loads(req.data))
        return Resp()
    monkeypatch.setattr(agent10.urllib.request, "urlopen", fake)
    assert agent10.ollama_call([{"role": "user", "content": "x"}], stream=False).startswith("THOUGHT")
    assert sent["options"]["num_predict"] <= sent["options"]["num_ctx"] // 3 and "OBSERVATION:" in sent["options"]["stop"]
    assert sent["keep_alive"] == -1


def test_lookup_terms_from_list_or_csv():
    assert agent10._as_terms(["Qilin", "qilin", "Akira", ""]) == ["Qilin", "Akira"]
    assert agent10._as_terms("Qilin, Akira; LockBit") == ["Qilin", "Akira", "LockBit"]
    assert agent10._as_terms("LockBit victims 2024") == ["LockBit victims 2024"]


def test_batched_lookup_and_profiles(monkeypatch):
    import rag_mysql
    asked, saved = [], []
    monkeypatch.setattr(rag_mysql, "rag_lookup", lambda q, n_results=3: asked.append(q) or "[RAG_LOOKUP] Not in knowledge base - new intelligence.")
    monkeypatch.setattr(rag_mysql, "rag_ingest_threat_actor", lambda n, d: saved.append(n) or f"[UPDATE_TA] Upserted profile for {n}")
    out = agent10.dispatch_tool("rag_lookup", {"query": ["Qilin", "Akira"]})
    assert asked == ["Qilin", "Akira"] and "2 names checked" in out and "no earlier notes (not a sign that it is new)" in out
    out = agent10.dispatch_tool("update_threat_actor", {"profiles": [{"name": "Qilin", "data": "x"}, {"name": "Akira", "data": "y"}]})
    assert saved == ["Qilin", "Akira"] and "2 profile(s) written" in out


def test_profiles_accept_group_and_reject_unknown(monkeypatch):
    import rag_mysql
    saved = []
    monkeypatch.setattr(rag_mysql, "rag_ingest_threat_actor", lambda n, d: saved.append(n) or f"[UPDATE_TA] {n}")
    out = agent10.dispatch_tool("update_threat_actor", {"profiles": [{"group": "INCRANSOM", "victims": ["Brit Ltd"]},
                                                                     {"name": "unknown", "data": "x"}, {"data": "no name"}]})
    assert saved == ["INCRANSOM"] and "2 skipped" in out


def test_victim_site_never_takes_the_ransomware_live_page():
    assert agent10._victim_site({"url": "https://www.ransomware.live/id/Q2luZWxh"}) == ""
    assert agent10._victim_site({"website": "britinsurance.com", "url": "https://www.ransomware.live/id/x"}) == "britinsurance.com"
    assert agent10._victim_site({"domain": "", "url": "https://acme.example/"}) == "https://acme.example/"
