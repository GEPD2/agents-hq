"""Leaked passwords never reach any copy except the evidence capture (tools/redact.py).

Rules, checked on synthetic combo text and on every stored run: the secret is gone, the address stays, the
mask is idempotent, and each output path (fixtures, normalised items, extract_iocs, reports, console log,
event log, knowledge base, threat actors) applies it.
"""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "eval"))
import corpus  # noqa: E402
import event_log  # noqa: E402
import normalize  # noqa: E402
import rag_mysql  # noqa: E402
import redact  # noqa: E402
import replay  # noqa: E402
import report_builder as rb  # noqa: E402

SECRETS = ["Secr3t!pass", "hunter2hunter2", "p@ss;word|99", "ΚωδικόςΜου1"]
COMBOS = [f"{u}@{d}{sep}{s}" for u, d in (("alice", "example.com"), ("bob.k", "mail.example.org"))
          for sep in (":", " : ", ";", "|") for s in SECRETS]
TEXT = "dump for sale:\n" + "\n".join(COMBOS) + "\ncontact admin@example.net for more"


def leaked(text: str) -> list[str]:
    return [s for s in SECRETS if s in text]


@pytest.mark.parametrize("combo", COMBOS)
def test_mask_removes_the_secret_keeps_the_address_and_is_idempotent(combo):
    out = redact.mask_credentials(combo)
    assert not leaked(out) and out.split("@")[0] in out and redact.MASK in out
    assert redact.mask_credentials(out) == out


def test_text_without_pairs_is_unchanged():
    for t in ("contact admin@example.net for more", "CVE-2026-1234 at 10.0.0.1", "", None, 42):
        assert redact.mask_credentials(t) == t


def test_mask_item_reaches_nested_fields():
    item = {"title": COMBOS[0], "summary": TEXT, "tags": [COMBOS[1]], "meta": {"raw": COMBOS[2]}, "score": 90}
    out = redact.mask_item(item)
    assert not leaked(json.dumps(out, ensure_ascii=False)) and out["score"] == 90
    assert item["title"] == COMBOS[0]          # the caller's copy (evidence) is not changed


RUNS = corpus.load()


@pytest.mark.parametrize("run", RUNS, ids=[r["id"] for r in RUNS])
def test_no_run_output_holds_an_unmasked_pair(run):
    """On every stored run with a combo planted in each item: normalised items and the report are clean."""
    items = [{**i, "summary": f"{i.get('summary', '')} {TEXT}"} for i in run["items"]] or [{"title": "x", "summary": TEXT}]
    norm = [normalize.normalize_item(i) for i in items]
    assert not leaked(json.dumps(norm, ensure_ascii=False))
    report = rb.compose(run["analysis"] + "\n" + TEXT, norm, {"agent": "test"}, None)
    assert not leaked(report)
    assert not redact.CRED_RE.search(report), "an email:password pair left unmasked"


def test_extract_iocs_observation_is_masked():
    import agent_10_darkweb as a10
    out = a10.tool_extract_iocs(TEXT)
    assert "Credentials" in out and not leaked(out) and "alice@example.com" in out


def test_fixture_is_masked_and_the_caller_keeps_the_raw_item(tmp_path):
    raw = [{"title": "dump", "summary": TEXT}]
    path = replay.save_fixture("10", raw)
    assert path and not leaked(path.read_text(encoding="utf-8"))
    assert raw[0]["summary"] == TEXT


def test_console_log_and_event_fields_are_masked(tmp_path):
    log = tmp_path / "agent99.log"
    tee = event_log._Tee(open(tmp_path / "out.txt", "w"), log)
    tee.write(TEXT + "\n")
    assert not leaked(log.read_text(encoding="utf-8"))
    event_log.log_event("99", "error", "failed", detail=COMBOS[0])
    assert not leaked(event_log.EVENTS_FILE.read_text(encoding="utf-8"))


class _FakeConn:
    rows: list = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def cursor(self):
        return self

    def execute(self, sql, args=()):
        _FakeConn.rows.append(args)

    def executemany(self, sql, rows):
        _FakeConn.rows.extend(rows)

    def fetchone(self):
        return None

    def commit(self):
        pass


def test_knowledge_base_and_threat_actor_writes_are_masked(monkeypatch):
    _FakeConn.rows = []
    monkeypatch.setattr(rag_mysql, "_conn", lambda: _FakeConn())
    monkeypatch.setattr(rag_mysql, "_HAS_PYMYSQL", True)
    rag_mysql.rag_ingest(TEXT * 5, source="test")
    rag_mysql.rag_ingest_threat_actor("GRP", TEXT)
    stored = json.dumps(_FakeConn.rows, default=str, ensure_ascii=False)
    assert _FakeConn.rows and not leaked(stored)


def test_evidence_capture_keeps_the_text_exactly_as_collected(tmp_path, monkeypatch):
    """The one unmasked copy: its hashes, timestamp and custody chain depend on every byte."""
    import evidence
    monkeypatch.setattr(evidence, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(evidence, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(evidence, "CUSTODY_FILE", tmp_path / "evidence" / "custody.jsonl")
    raw = [{"title": "dump", "summary": TEXT}]
    ev = evidence.capture(raw, {"agent": "10"})
    cap = (Path(ev["dir"]) / "capture.jsonl").read_text(encoding="utf-8")
    assert all(s in cap for s in SECRETS)
