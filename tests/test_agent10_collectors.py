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
    def boom(*a, **k):
        raise OSError("HTTP Error 404: model not found")
    monkeypatch.setattr(agent10.urllib.request, "urlopen", boom)
    with pytest.raises(RuntimeError, match="Ollama call failed"):
        agent10.ollama_call([{"role": "user", "content": "x"}], stream=False)
