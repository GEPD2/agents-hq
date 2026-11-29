"""Static checks on docker-compose.yml for things that broke silently before."""
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
ROOT = Path(__file__).resolve().parent.parent
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
SERVICES = COMPOSE["services"]


def test_website_sees_the_migrations():
    web = SERVICES["website"]
    env = {e.split("=", 1)[0]: e.split("=", 1)[1] for e in web["environment"]}
    target = env.get("MIGRATIONS_DIR")
    assert target, "website needs MIGRATIONS_DIR (the build context has no mysql/ folder)"
    assert any(v.split(":")[0] == "./mysql/migrations" and v.split(":")[1] == target for v in web["volumes"])


def test_every_external_image_is_digest_pinned():
    for name, svc in SERVICES.items():
        image = svc.get("image", "")
        if image and not image.startswith("agents-hq"):
            assert "@sha256:" in image, f"{name}: {image} is not digest-pinned"


def test_only_loopback_ports():
    for name, svc in SERVICES.items():
        for p in svc.get("ports", []):
            assert str(p).startswith("127.0.0.1:"), f"{name} publishes {p} beyond loopback"
    n8n = SERVICES["n8n"]
    assert n8n.get("network_mode") == "host"
    assert "N8N_LISTEN_ADDRESS=127.0.0.1" in n8n["environment"]


def test_no_docker_socket_and_no_default_db_password():
    text = (ROOT / "docker-compose.yml").read_text()
    assert "docker.sock" not in text
    assert "MYSQL_PASSWORD:-" not in text and "MYSQL_ROOT_PASSWORD:-" not in text


def test_website_waits_for_healthy_mysql():
    dep = SERVICES["website"]["depends_on"]
    assert isinstance(dep, dict) and dep.get("mysql", {}).get("condition") == "service_healthy", \
        "migrations run once at startup: the website must wait for a healthy MySQL"


def test_website_healthcheck_does_not_need_wget():
    test = " ".join(SERVICES["website"]["healthcheck"]["test"])
    assert "wget" not in test and "curl" not in test, "python:3.12-slim has neither wget nor curl"


def test_no_workflow_loads_a_model():
    """Nothing loads a model on its own: only the panel's Warm up does (n8n test workflow used /api/generate)."""
    import json
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for f in [root / "n8n_stack_test_workflow.json", *sorted((root / "n8n_workflows").glob("*.json"))]:
        text = json.dumps(json.loads(f.read_text(encoding="utf-8")))
        assert "/api/generate" not in text and "/api/chat" not in text, f.name


def test_webhook_ports_agree_everywhere():
    """Each agent's port is written in three places (agent default, compose healthcheck, panel); they must agree."""
    import re
    import sys
    from pathlib import Path
    import yaml
    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root / "website"))
    from services.agent_monitor import AGENTS
    services = yaml.safe_load((root / "docker-compose.yml").read_text())["services"]
    by_container = {s.get("container_name"): s for s in services.values()}
    checked = 0
    for aid, a in AGENTS.items():
        if not a.get("port"):
            continue
        src = (root / a["script"]).read_text(encoding="utf-8")
        default = int(re.search(r'N8N_WEBHOOK_PORT", "(\d+)"', src).group(1))
        health = " ".join(by_container[a["container"]]["healthcheck"]["test"])
        assert default == a["port"] and f":{a['port']}/health" in health, aid
        checked += 1
    assert checked == 8
