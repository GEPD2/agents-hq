import json
import os

import pytest

import evidence


@pytest.fixture()
def ev(monkeypatch, tmp_path):
    monkeypatch.setattr(evidence, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(evidence, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(evidence, "CUSTODY_FILE", tmp_path / "evidence" / "custody.jsonl")
    return evidence


ITEMS = [{"title": "[RANSOMWARE] X -> Acme", "group": "LockBit", "source": "ransomware.live", "url": "u1"},
         {"title": "paste", "source": "pastebin", "url": "u2"}]


def test_capture_hashes_and_custody(ev):
    r = ev.capture(ITEMS, {"transport": "clearnet"})
    d = ev.run_dir(r["run_id"])
    assert oct(os.stat(d / "capture.jsonl").st_mode)[-3:] == "444"
    manifest = json.loads((d / "manifest.json").read_text())
    assert manifest["item_count"] == 2 and len(manifest["items"]) == 2
    acts = [e["action"] for e in ev.custody_entries(r["run_id"])]
    assert acts == ["collected", "hashed"]
    assert ev.verify_custody_chain()[0]


def test_verify_detects_capture_tamper(ev):
    r = ev.capture(ITEMS, {})
    d = ev.run_dir(r["run_id"])
    p = d / "capture.jsonl"
    os.chmod(p, 0o644)
    p.write_text(p.read_text().replace("Acme", "Acmf"))
    res = ev.verify(r["run_id"])
    bad = {c["check"] for c in res["checks"] if not c["ok"]}
    assert "capture.jsonl hash" in bad and "per-item hashes" in bad
    assert not res["ok"]


def test_verify_detects_report_tamper(ev, tmp_path):
    r = ev.capture(ITEMS, {})
    rep = tmp_path / "DARKWEB_x.md"
    rep.write_text("report")
    ev.record_report(r["run_id"], rep)
    rep.write_text("report edited")
    res = ev.verify(r["run_id"])
    assert any(c["check"].startswith("report") and not c["ok"] for c in res["checks"])


def test_custody_chain_detects_edit(ev):
    ev.capture(ITEMS, {})
    lines = ev.CUSTODY_FILE.read_text().splitlines()
    e = json.loads(lines[0]); e["detail"] = "999 items"
    lines[0] = json.dumps(e)
    ev.CUSTODY_FILE.write_text("\n".join(lines) + "\n")
    ok, msg = ev.verify_custody_chain()
    assert not ok and "line 1" in msg


def test_timestamp_failure_is_recorded_not_raised(ev, monkeypatch):
    r = ev.capture(ITEMS, {})
    monkeypatch.setattr(ev, "TSA_URL", "http://127.0.0.1:9/tsr")
    monkeypatch.setattr(ev, "TSA_TIMEOUT", 1)
    st = ev.timestamp(r["run_id"])
    assert st["tsa_status"] == "failed"
    assert ev.read_status(r["run_id"])["tsa_status"] == "failed"
    assert ev.custody_entries(r["run_id"])[-1]["action"] == "timestamp_failed"


def test_run_id_validation(ev):
    for bad in ("../x", "DW_/../../etc", "x"):
        with pytest.raises(ValueError):
            ev.run_dir(bad)


def test_run_state_and_abort_on_restart(ev):
    r = ev.capture(ITEMS, {})
    ev.set_run_state(r["run_id"], "running")
    assert ev.read_status(r["run_id"])["run_state"] == "running"
    assert ev.mark_unfinished_aborted() == [r["run_id"]]
    st = ev.read_status(r["run_id"])
    assert st["run_state"] == "aborted"
    assert ev.custody_entries(r["run_id"])[-1]["action"] == "aborted"
    assert ev.verify_custody_chain()[0]
    assert ev.mark_unfinished_aborted() == []


def test_status_merge_keeps_timestamp_fields(ev, monkeypatch):
    r = ev.capture(ITEMS, {})
    monkeypatch.setattr(ev, "TSA_URL", "http://127.0.0.1:9/tsr")
    monkeypatch.setattr(ev, "TSA_TIMEOUT", 1)
    ev.timestamp(r["run_id"])
    ev.set_run_state(r["run_id"], "finished")
    st = ev.read_status(r["run_id"])
    assert st["tsa_status"] == "failed" and st["run_state"] == "finished"


def test_stopped_state_is_recorded(ev):
    r = ev.capture(ITEMS, {})
    ev.set_run_state(r["run_id"], "stopped", "stopped by the operator")
    st = ev.read_status(r["run_id"])
    assert st["run_state"] == "stopped" and "operator" in st["run_state_detail"]
    assert ev.mark_unfinished_aborted() == []          # stopped is final, never re-marked aborted
