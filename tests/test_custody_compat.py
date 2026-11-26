"""The website appends 'exported' entries to the same custody chain the agent writes.
Both implementations must produce entries the other accepts."""
import importlib.util
from pathlib import Path

import evidence

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("evidence_store", ROOT / "website" / "services" / "evidence_store.py")
store = importlib.util.module_from_spec(spec)
spec.loader.exec_module(store)


def test_agent_and_website_share_one_chain(monkeypatch, tmp_path):
    for mod in (evidence, store):
        monkeypatch.setattr(mod, "REPORTS_DIR", tmp_path)
        monkeypatch.setattr(mod, "EVIDENCE_DIR", tmp_path / "evidence")
        monkeypatch.setattr(mod, "CUSTODY_FILE", tmp_path / "evidence" / "custody.jsonl")
    r = evidence.capture([{"title": "a"}], {})
    assert store.valid_run_id(r["run_id"])
    store.append_custody("exported", r["run_id"], r["manifest_sha256"], "case x zip")
    evidence.custody("verified", r["run_id"], r["manifest_sha256"], "ok")
    assert evidence.verify_custody_chain()[0]
    assert store.chain_status()["ok"]
    check = store.check_run(r["run_id"])
    assert check["ok"], check["checks"]
