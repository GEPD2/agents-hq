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
