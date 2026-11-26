"""
Read-side of Agent-10 evidence (reports/evidence/) for the control panel.

The panel re-checks SHA-256 hashes and the custody hash chain. It does not verify
the RFC 3161 token (the website image has no openssl CLI); that is
`agent_10_darkweb.py --verify <run_id>`. The only write is an 'exported' custody
entry when a case ZIP includes a run. The chain format matches
agent_10_darkweb/evidence.py and must stay in sync with it.
"""

import fcntl
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "/agents-hq/reports"))
EVIDENCE_DIR = REPORTS_DIR / "evidence"
CUSTODY_FILE = EVIDENCE_DIR / "custody.jsonl"
GENESIS = "0" * 64
_RUN_RE = re.compile(r"^DW_\d{8}T\d{6}Z_[0-9a-f]{6}$")


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def _sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def valid_run_id(run_id: str) -> bool:
    return bool(_RUN_RE.match(run_id or ""))


def _custody() -> list[dict]:
    if not CUSTODY_FILE.exists():
        return []
    out = []
    for line in CUSTODY_FILE.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"_bad": line[:80]})
    return out


def chain_status() -> dict:
    prev = GENESIS
    entries = _custody()
    for n, e in enumerate(entries, 1):
        if "_bad" in e:
            return {"ok": False, "detail": f"line {n}: not JSON", "entries": len(entries)}
        if e.get("prev_hash") != prev:
            return {"ok": False, "detail": f"line {n}: prev_hash mismatch", "entries": len(entries)}
        if _entry_hash(e) != e.get("entry_hash"):
            return {"ok": False, "detail": f"line {n}: entry edited", "entries": len(entries)}
        prev = e["entry_hash"]
    return {"ok": True, "detail": "chain intact", "entries": len(entries)}


def _status(d: Path) -> dict:
    try:
        return json.loads((d / "status.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {"tsa_status": "none"}


def list_runs(limit: int = 100) -> list[dict]:
    if not EVIDENCE_DIR.exists():
        return []
    reports = {}
    for e in _custody():
        if e.get("action") == "report_written":
            reports[e.get("run_id")] = e.get("detail")
    runs = []
    for d in sorted((p for p in EVIDENCE_DIR.iterdir() if p.is_dir() and valid_run_id(p.name)), reverse=True)[:limit]:
        st = _status(d)
        runs.append({
            "run_id": d.name,
            "tsa_status": st.get("tsa_status"),
            "gen_time": st.get("gen_time"),
            "report": reports.get(d.name),
        })
    return runs


def run_for_report(filename: str) -> str | None:
    name = Path(filename).name
    for e in reversed(_custody()):
        if e.get("action") == "report_written" and e.get("detail") == name:
            return e.get("run_id")
    return None


def check_run(run_id: str) -> dict:
    """Hash re-check of one run (no TSA verification here)."""
    if not valid_run_id(run_id):
        raise ValueError("bad run id")
    d = EVIDENCE_DIR / run_id
    if not d.is_dir():
        raise FileNotFoundError(run_id)
    checks = []

    def add(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    manifest = {}
    try:
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError) as e:
        add("manifest.json readable", False, str(e))
    if manifest:
        cap = d / "capture.jsonl"
        add("capture.jsonl hash", cap.exists() and _sha_file(cap) == manifest.get("files", {}).get("capture.jsonl"))
        man_sha = _sha_file(d / "manifest.json")
        entries = [e for e in _custody() if e.get("run_id") == run_id]
        hashed = [e for e in entries if e.get("action") == "hashed"]
        add("manifest matches custody", bool(hashed) and hashed[0].get("sha256") == man_sha)
        for e in entries:
            if e.get("action") == "report_written" and e.get("detail"):
                rp = REPORTS_DIR / Path(e["detail"]).name
                add(f"report {rp.name} unchanged", rp.exists() and _sha_file(rp) == e.get("sha256"))
    else:
        entries, man_sha = [], None
    cs = chain_status()
    add("custody chain", cs["ok"], cs["detail"])
    st = _status(d)
    return {
        "run_id": run_id,
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
        "manifest_sha256": man_sha,
        "item_count": manifest.get("item_count"),
        "created_utc": manifest.get("created_utc"),
        "tsa": {k: st.get(k) for k in ("tsa_status", "gen_time", "tsa_url", "error")},
        "custody": [{k: e.get(k) for k in ("seq", "ts_utc", "actor", "action", "sha256", "detail")} for e in entries],
    }


def append_custody(action: str, run_id: str, sha256: str | None, detail: str | None, actor: str = "website") -> None:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    with open(CUSTODY_FILE, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            f.seek(0)
            prev, seq = GENESIS, 0
            for line in f:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line)
                        prev, seq = last.get("entry_hash", prev), int(last.get("seq", seq))
                    except ValueError:
                        continue
            entry = {
                "seq": seq + 1,
                "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "actor": actor,
                "action": action,
                "run_id": run_id,
                "sha256": sha256,
                "detail": detail,
                "prev_hash": prev,
            }
            entry["entry_hash"] = _entry_hash(entry)
            f.seek(0, os.SEEK_END)
            f.write(_canonical(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def run_files(run_id: str) -> list[Path]:
    if not valid_run_id(run_id):
        return []
    d = EVIDENCE_DIR / run_id
    names = ("capture.jsonl", "manifest.json", "manifest.tsq", "manifest.tsr", "status.json")
    return [d / n for n in names if (d / n).is_file()]
