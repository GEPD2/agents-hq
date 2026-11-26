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
