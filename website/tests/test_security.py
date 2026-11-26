def test_security_headers_present(client):
    r = client.get("/login")
    assert r.headers.get("Content-Security-Policy")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_csp_has_no_wildcard_cors(client):
    # CORS wildcard was removed; no Access-Control-Allow-Origin: *
    r = client.get("/login")
    assert r.headers.get("Access-Control-Allow-Origin") != "*"


def test_csp_has_no_external_hosts(client):
    csp = client.get("/login").headers["Content-Security-Policy"]
    assert "unpkg.com" not in csp
    assert "cartocdn" not in csp
    assert "jsdelivr" not in csp          # libraries are vendored now
    assert "https://" not in csp          # zero external hosts
    assert "script-src 'self';" in csp     # no inline scripts or on* handlers


def test_templates_have_no_inline_scripts():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for path in list((root / "templates").glob("*.html")) + list((root / "static" / "js").glob("*.js")):
        text = path.read_text()
        assert not re.search(r"<script>(?!</script>)", text), f"inline <script> in {path.name}"
        assert not re.search(r"\son(click|change|input|load|error|submit)\s*=", text), f"on* handler in {path.name}"


def test_markdown_render_is_sanitized():
    from pathlib import Path
    js = Path(__file__).resolve().parent.parent / "static" / "js"
    for name in ("report_view.js", "threat_actors.js"):
        text = (js / name).read_text()
        assert "marked.parse(" not in text, f"{name} must use safeMarkdown (DOMPurify)"
    assert "DOMPurify.sanitize" in (js / "safe-md.js").read_text()


def test_bad_host_rejected(anon_client):
    r = anon_client.get("/login", headers={"Host": "evil.example"})
    assert r.status_code == 400


def test_rate_limit_batch_start(client):
    # Limit is 5/min; the 6th within the window should be refused.
    codes = [client.post("/api/batch/start", json={"targets": "", "mode": "adaptive"}).status_code
             for _ in range(7)]
    assert 429 in codes
