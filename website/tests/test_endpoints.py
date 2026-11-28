def test_status_shape(client):
    r = client.get("/api/status")
    assert r.status_code == 200
    d = r.json()
    assert set(d.keys()) == {"tor", "vpn", "proxy", "agents"}
    for k in ("tor", "vpn", "proxy"):
        assert isinstance(d[k], bool)


def test_report_path_traversal_blocked(client):
    r = client.get("/api/reports/..%2f..%2f..%2fetc%2fpasswd")
    assert r.status_code == 404


def test_settings_env_key_allowlist(client):
    r = client.post("/api/settings/env", json={"key": "NOT_ALLOWED", "value": "x"})
    assert r.status_code == 400


def test_settings_onion_rejects_bad_value(client):
    r = client.post("/api/settings/onion", json={"targets": {"ok": "not a valid onion value !!!\n"}})
    assert r.status_code in (400, 404)  # 404 if agent-10 script absent in the test tree


def test_map_ips_country_aggregates(client):
    r = client.get("/api/map/ips")
    assert r.status_code == 200
    d = r.json()
    assert "countries" in d and isinstance(d["countries"], list)
    assert "resolver" in d and "total_ips" in d


def test_account_endpoint_shape(client):
    r = client.get("/api/settings/account")
    assert r.status_code == 200
    assert "username" in r.json()


def test_activity_recent_shape(client):
    r = client.get("/api/activity/recent?limit=5")
    assert r.status_code == 200
    d = r.json()
    assert "findings" in d and isinstance(d["findings"], list)


def test_metrics_shape(client):
    r = client.get("/api/metrics")
    assert r.status_code == 200
    d = r.json()
    assert "tiles" in d
    for key in ("reports", "kb_docs", "threat_actors", "critical"):
        assert key in d["tiles"]
        tile = d["tiles"][key]
        assert "value" in tile and "series" in tile and isinstance(tile["series"], list)


def test_events_endpoint_shape(client):
    r = client.get("/api/events")
    assert r.status_code == 200
    body = r.json()
    assert "events" in body and "types" in body


def test_events_rejects_bad_filter(client):
    assert client.get("/api/events?agent=x1").status_code == 400
    assert client.get("/api/events?event=nope").status_code == 400


def test_evidence_bad_run_id(client):
    assert client.get("/api/evidence/..%2Fetc").status_code in (400, 404)
    assert client.get("/api/evidence/DW_bad").status_code == 400


def test_evidence_by_report_none(client):
    r = client.get("/api/evidence/by-report/nothing.md")
    assert r.status_code == 200 and r.json()["run_id"] is None


def test_settings_watchlist_rejects_bad_ticker(client):
    r = client.post("/api/settings/watchlist", json={"watchlist": {"tech": ["MSFT", "bad ticker;"]}})
    assert r.status_code == 400


def test_logout_requires_post(client):
    assert client.get("/logout").status_code in (404, 405)


def test_favicon_without_login(anon_client):
    r = anon_client.get("/favicon.ico")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("image/svg+xml")


def test_models_endpoint_when_ollama_down(client, monkeypatch):
    import services.ollama as ollama_svc

    def down(timeout=5):
        raise OSError("connection refused")
    monkeypatch.setattr(ollama_svc, "installed_models", down)
    monkeypatch.setattr(ollama_svc, "loaded", down)
    body = client.get("/api/settings/models").json()
    assert body["models"] == [] and "not reachable" in body["error"]
    assert body["default_agent_model"] == "qwen2.5:14b"


def test_models_save_rejects_uninstalled(client, monkeypatch, tmp_path):
    import services.ollama as ollama_svc
    monkeypatch.setattr(ollama_svc, "LLM_CONFIG", tmp_path / "llm.json")
    monkeypatch.setattr(ollama_svc, "installed_models", lambda timeout=5: [{"name": "qwen3-30b-iq3:latest"}])
    r = client.post("/api/settings/models", json={"kind": "agent", "name": "qwen2.5:14b"})
    assert r.status_code == 400
    r = client.post("/api/settings/models", json={"kind": "agent", "name": "qwen3-30b-iq3:latest"})
    assert r.status_code == 200
    assert "qwen3-30b-iq3:latest" in (tmp_path / "llm.json").read_text()



def _fake_ollama(monkeypatch, tmp_path, ram_gb=8.0, vram_gb=4.0, loaded=()):
    import services.ollama as o
    posts = []
    monkeypatch.setattr(o, "LLM_CONFIG", tmp_path / "llm.json")
    monkeypatch.setattr(o, "installed_models", lambda timeout=5: [
        {"name": "big:1", "size": 13_000_000_000, "size_gb": 13.0},
        {"name": "small:1", "size": 2_000_000_000, "size_gb": 2.0},
        {"name": "embed:1", "size": 300_000_000, "size_gb": 0.3}])
    monkeypatch.setattr(o, "capabilities", lambda n: ["embedding"] if n.startswith("embed") else ["completion"])
    monkeypatch.setattr(o, "loaded", lambda timeout=5: [{"name": n, "size_gb": 2.0, "vram_gb": 1.0, "ram_gb": 1.0} for n in loaded])
    monkeypatch.setattr(o, "memory", lambda: {"ram_total_gb": 15.0, "ram_available_gb": ram_gb, "vram_gb": vram_gb})
    monkeypatch.setattr(o, "_post", lambda path, body, timeout=30: posts.append((path, body)) or {})
    o._phase.clear()
    return o, posts


def test_warm_refuses_oversize_without_force(client, monkeypatch, tmp_path):
    _fake_ollama(monkeypatch, tmp_path, ram_gb=6.0, vram_gb=4.0)
    r = client.post("/api/settings/models/warm", json={"kind": "agent", "name": "big:1"})
    assert r.status_code == 409 and r.json()["needs_force"] is True


def test_warm_loads_with_keep_alive_forever(client, monkeypatch, tmp_path):
    import time
    o, posts = _fake_ollama(monkeypatch, tmp_path)
    r = client.post("/api/settings/models/warm", json={"kind": "agent", "name": "small:1"})
    assert r.status_code == 200 and r.json()["phase"] == "warming"
    for _ in range(50):
        if posts:
            break
        time.sleep(0.02)
    # loads with the agents' context window, so their first call does not reload the model
    assert ("/api/generate", {"model": "small:1", "keep_alive": -1, "options": {"num_ctx": o.NUM_CTX}}) in posts
    assert "small:1" in (tmp_path / "llm.json").read_text()


def test_warm_rejects_embedding_and_unknown(client, monkeypatch, tmp_path):
    _fake_ollama(monkeypatch, tmp_path)
    assert client.post("/api/settings/models/warm", json={"kind": "agent", "name": "embed:1"}).status_code == 400
    assert client.post("/api/settings/models/warm", json={"kind": "agent", "name": "nope:1"}).status_code == 400


def test_stop_unloads_with_keep_alive_zero(client, monkeypatch, tmp_path):
    o, posts = _fake_ollama(monkeypatch, tmp_path, loaded=["small:1"])
    (tmp_path / "llm.json").write_text('{"agent_model": "small:1"}')
    r = client.post("/api/settings/models/stop", json={"kind": "agent"})
    assert r.status_code == 200 and r.json()["phase"] == "stopped"
    assert ("/api/generate", {"model": "small:1", "keep_alive": 0}) in posts
    import json as _j
    assert _j.loads((tmp_path / "llm.json").read_text())["agent_stop_at"] > 0   # agents cancel on this


def test_models_endpoint_reports_phase_and_memory(client, monkeypatch, tmp_path):
    _fake_ollama(monkeypatch, tmp_path, loaded=["small:1"])
    (tmp_path / "llm.json").write_text('{"agent_model": "small:1"}')
    d = client.get("/api/settings/models").json()
    assert d["phase"]["agent"]["phase"] == "ready"
    assert d["memory"]["ram_total_gb"] == 15.0
    assert [m["name"] for m in d["models"] if not m["selectable"]] == ["embed:1"]


def test_priority_counts_prefer_agent_comment():
    from services.report_parser import parse_priority_counts
    text = "# T\n## CRITICAL - section\n- item\n<!-- agents-hq priority: CRITICAL=4 HIGH=0 MEDIUM=4 LOW=0 -->\n"
    assert parse_priority_counts(text) == {"CRITICAL": 4, "HIGH": 0, "MEDIUM": 4, "LOW": 0}


def test_priority_counts_ignore_headings():
    from services.report_parser import parse_priority_counts
    text = "## CRITICAL - New Victims\n# # CRITICAL - empty heading\n| host | CRITICAL |\n- HIGH: exposed RDP\n"
    assert parse_priority_counts(text) == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0}
