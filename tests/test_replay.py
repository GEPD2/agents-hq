"""Fixtures, replay without side effects, and the scorecard (tools/replay.py, tests/eval/scorecard.py)."""

import importlib.util
import json
from pathlib import Path

import replay
import agent_10_darkweb as agent10

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("scorecard", ROOT / "tests" / "eval" / "scorecard.py")
scorecard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scorecard)


def test_fixture_saved_and_loaded():
    p = replay.save_fixture("10", [{"title": "x", "score": 90}], {"lookback_hours": 24})
    fx = replay.load_fixture(p.name)            # bare name resolves inside FIXTURE_DIR
    assert fx["items"][0]["title"] == "x" and fx["meta"]["lookback_hours"] == 24


def test_no_fixture_during_replay(monkeypatch):
    monkeypatch.setattr(replay, "ACTIVE", True)
    assert replay.save_fixture("10", [{"title": "x"}]) is None


def test_fixture_cap(monkeypatch):
    monkeypatch.setattr(replay, "MAX_FIXTURES_PER_AGENT", 2)
    for k in range(4):
        (replay.FIXTURE_DIR).mkdir(parents=True, exist_ok=True)
        (replay.FIXTURE_DIR / f"agent10_2026010{k}T000000Z.json").write_text('{"items": []}')
    replay.save_fixture("10", [])
    assert len(list(replay.FIXTURE_DIR.glob("agent10_*.json"))) == 2


def test_replay_dispatch_has_no_side_effects(monkeypatch):
    import rag_mysql
    monkeypatch.setattr(rag_mysql, "rag_ingest_threat_actor", lambda *a: (_ for _ in ()).throw(AssertionError("wrote")))
    monkeypatch.setattr(replay, "ACTIVE", True)
    out = agent10.dispatch_tool("update_threat_actor", {"profiles": [{"name": "QILIN", "data": "x"}]})
    assert out.startswith("[REPLAY]")


def _report(tmp_path, md, items):
    rp = tmp_path / "DARKWEB_x.md"
    rp.write_text(md)
    (tmp_path / "DARKWEB_x.md.items.json").write_text(json.dumps({"fixture": "f.json", "items": items}))
    return scorecard.score(rp)


ITEMS = [{"title": "[RANSOMWARE] INCRANSOM → Brit Ltd (GB)", "score": 90, "victim": "Brit Ltd", "group": "INCRANSOM"},
         {"title": "[SEC 8-K] BOSTON SCIENTIFIC CORP - cyber", "score": 85, "entity": "BOSTON SCIENTIFIC CORP"},
         {"title": "[OHLCV] META (Meta): ▲6.64% - VOL", "score": 50, "summary": "Price: $1 (▲6.64%, large move) | RSI: 52 (neutral)"}]


def test_scorecard_counts_model_platform_and_missing(tmp_path):
    md = ("# R\n## Executive Summary\nQuiet.\n## Key Findings\n- Brit Ltd listed by INCRANSOM; META -0.3%.\n"
          "## Platform Recommendations\n- Agent-05: scan Brit Ltd\n- Buy META\n")
    r = _report(tmp_path, md, ITEMS)
    assert (r["critical_total"], r["critical_by_model"], r["critical_missing"]) == (2, 1, 1)
    assert r["figures_wrong_unflagged"] == 1 and r["recs_forbidden"] == 1 and r["recs_no_agent"] == 1


def test_scorecard_clean_report(tmp_path):
    md = ("# R\n## Executive Summary\nTwo critical items.\n## Key Findings\n- Brit Ltd listed by INCRANSOM.\n"
          "- META +6.64%, RSI 52.\n\n_Platform: CRITICAL items the findings above do not mention:_\n\n"
          "- **(SEC 8-K) BOSTON SCIENTIFIC CORP - cyber**\n## Platform Recommendations\n- Agent-01: OSINT on Brit Ltd\n")
    r = _report(tmp_path, md, ITEMS)
    assert r["critical_by_platform"] == 1 and all(r[k] == 0 for k in scorecard.MUST_BE_ZERO)


def test_agent10_replay_end_to_end_offline(monkeypatch):
    """LLM stopped: the replay still ends cleanly, writes nothing to the DB and no fixture."""
    import rag_mysql
    fx = replay.save_fixture("10", [{"title": "[RANSOMWARE] QILIN → Acme", "score": 90, "victim": "Acme", "group": "QILIN",
                                     "source": "ransomware.live", "url": "https://example.invalid/a", "summary": "x"}])
    monkeypatch.setattr(agent10, "ollama_call", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("Model x is stopped")))
    for fn in ("rag_ingest", "rag_ingest_threat_actor", "set_threat_actor_techniques"):
        if hasattr(rag_mysql, fn):
            monkeypatch.setattr(rag_mysql, fn, lambda *a, **k: (_ for _ in ()).throw(AssertionError(fn)))
    monkeypatch.setattr(agent10, "REPORTS_DIR", agent10.REPORTS_DIR)   # run_replay redirects it; restore after
    before = set(replay.FIXTURE_DIR.glob("*.json"))
    agent10.run_replay(str(fx))
    assert replay.ACTIVE and set(replay.FIXTURE_DIR.glob("*.json")) == before
