"""Unit tests for the shared agent modules (tools/) and Agent-10 evidence.
Offline: no network, no MySQL, no Docker. Run from the repo root: pytest tests/"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "agent_10_darkweb"))

import pytest  # noqa: E402

import event_log  # noqa: E402
import replay  # noqa: E402
import rag_mysql  # noqa: E402
import facts  # noqa: E402
import evidence  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_event_log(tmp_path, monkeypatch):
    """Never write to the real reports/events or reports/logs: every module that logs
    (webhook_guard, Agent-02, Agent-10) goes through these event_log globals."""
    monkeypatch.setattr(event_log, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(event_log, "EVENTS_DIR", tmp_path / "events")
    monkeypatch.setattr(event_log, "EVENTS_FILE", tmp_path / "events" / "events.jsonl")
    monkeypatch.setattr(event_log, "LOGS_DIR", tmp_path / "logs")
    # fixtures and replay reports also stay out of the real reports/ (tools/replay.py)
    monkeypatch.setattr(replay, "FIXTURE_DIR", tmp_path / "fixtures")
    monkeypatch.setattr(replay, "REPLAY_DIR", tmp_path / "replay")
    monkeypatch.setattr(replay, "ACTIVE", False)
    # no test reaches the real MySQL on this host (the knowledge-base lookup now runs before every LLM loop)
    def _no_db(*a, **k):
        raise RuntimeError("no database in unit tests")
    monkeypatch.setattr(rag_mysql, "_conn", _no_db)
    # no test writes to the real reports/evidence or its custody chain (Agent-10 evidence.py)
    monkeypatch.setattr(evidence, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(evidence, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(evidence, "CUSTODY_FILE", tmp_path / "evidence" / "custody.jsonl")
    # the per-run lookup state (tools/facts.py) starts empty in every test
    facts.CHECKED.clear()
    monkeypatch.setattr(facts, "UNREACHABLE", False)
    monkeypatch.setattr(facts, "GUARDED", 0)
    yield
