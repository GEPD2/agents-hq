"""Regression tests for the lab audit of 2026-11-28 (panel script paths, RAG dates, Agent-02 scope)."""
import datetime
import re
from pathlib import Path

import rag_mysql

ROOT = Path(__file__).resolve().parent.parent


def test_panel_agent_scripts_exist():
    src = (ROOT / "website" / "services" / "agent_monitor.py").read_text(encoding="utf-8")
    scripts = re.findall(r'"script":\s*"([^"]+)"', src)
    assert scripts, "no script entries found"
    missing = [s for s in scripts if not (ROOT / s).is_file()]
    assert not missing, missing


def test_rag_lookup_marks_results_as_earlier_knowledge(monkeypatch):
    class Cur:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, *a): pass
        def fetchall(self):
            return [{"content": "SPACEBEARS hit SternKlinik", "source": "agent10_darkweb",
                     "doc_timestamp": datetime.datetime(2026, 11, 27, 11, 49)}]

    class Conn:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def cursor(self): return Cur()

    monkeypatch.setattr(rag_mysql, "_HAS_PYMYSQL", True)
    monkeypatch.setattr(rag_mysql, "_conn", lambda: Conn())
    out = rag_mysql.rag_lookup("SternKlinik")
    assert "stored 2026-11-27" in out and "not today's items" in out and "SternKlinik" in out


def test_prompts_never_send_agent02_at_third_parties():
    for rel in ("agent_08_news_intel/agent_08_news_intel.py", "agent_09_market_intel/agent_09_market_intel.py",
                "agent_10_darkweb/agent_10_darkweb.py"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert "8-K to Agent-02" not in src, rel
        assert "Agent-02 CVE recon on their" not in src, rel
        assert "Agent-02 full CVE/exploit scan" not in src, rel
        assert "authorised to test (own assets)" in src, rel


def test_rag_miss_never_calls_a_subject_new():
    src = (ROOT / "tools" / "rag_mysql.py").read_text(encoding="utf-8")
    assert "- new intelligence." not in src and "This does not mean the " in src
