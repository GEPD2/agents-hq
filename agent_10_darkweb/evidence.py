"""
Evidence integrity for Agent-10 captures.

Per run, before scoring or the LLM touches anything:
  reports/evidence/<run_id>/capture.jsonl   raw collected items, canonical JSON, one per line
  reports/evidence/<run_id>/manifest.json   SHA-256 of every item and of capture.jsonl
  reports/evidence/<run_id>/manifest.tsq    RFC 3161 query (SHA-256 of manifest.json)
  reports/evidence/<run_id>/manifest.tsr    RFC 3161 reply from FreeTSA
  reports/evidence/<run_id>/status.json     timestamp status (mutable, not part of the hashes)
  reports/evidence/custody.jsonl            append-only chain of custody, hash-chained

Only the SHA-256 of manifest.json leaves the machine (inside the timestamp query).
Captured files are made read-only (0444). Tampering with any byte breaks either the
manifest hashes, the TSA signature or the custody chain, and verify() reports which.

Stdlib plus the openssl CLI (already in the agent image).
"""

import fcntl
import hashlib
import json
import os
import secrets
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", str(Path(__file__).resolve().parent.parent / "reports")))
EVIDENCE_DIR = REPORTS_DIR / "evidence"
CUSTODY_FILE = EVIDENCE_DIR / "custody.jsonl"
TSA_URL = os.environ.get("TSA_URL", "https://freetsa.org/tsr")
TSA_DIR = Path(__file__).resolve().parent / "tsa"
TSA_CA = TSA_DIR / "cacert.pem"
TSA_CERT = TSA_DIR / "tsa.crt"
TSA_TIMEOUT = 20
SCHEMA = 1
TOOL = "agents-hq/agent10-evidence/1"
GENESIS = "0" * 64


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def new_run_id() -> str:
    return "DW_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + secrets.token_hex(3)


def run_dir(run_id: str) -> Path:
    if not run_id.startswith("DW_") or "/" in run_id or ".." in run_id or len(run_id) > 40:
        raise ValueError("bad run_id")
    return EVIDENCE_DIR / run_id


# Chain of custody

def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return sha256_bytes(canonical(body).encode())


def custody(action: str, run_id: str, sha256: str | None = None, detail: str | None = None,
            actor: str = "agent10") -> dict:
    """Append one hash-chained custody entry. flock makes it safe across containers."""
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
                "ts_utc": utc_now(),
                "actor": actor,
                "action": action,
                "run_id": run_id,
                "sha256": sha256,
                "detail": detail,
                "prev_hash": prev,
            }
            entry["entry_hash"] = _entry_hash(entry)
            f.seek(0, os.SEEK_END)
            f.write(canonical(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
    return entry


def verify_custody_chain() -> tuple[bool, str]:
    if not CUSTODY_FILE.exists():
        return True, "no custody log yet"
    prev = GENESIS
    with open(CUSTODY_FILE, "r", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                return False, f"line {n}: not JSON"
            if entry.get("prev_hash") != prev:
                return False, f"line {n}: prev_hash does not match the previous entry"
            if _entry_hash(entry) != entry.get("entry_hash"):
                return False, f"line {n}: entry_hash mismatch (entry edited)"
            prev = entry["entry_hash"]
    return True, "chain intact"


def custody_entries(run_id: str) -> list[dict]:
    out = []
    if CUSTODY_FILE.exists():
        for line in CUSTODY_FILE.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("run_id") == run_id:
                out.append(e)
    return out


# Capture and hashing

def _item_record(seq: int, item: dict) -> dict:
    return {"seq": seq, "item": item}


def capture(items: list[dict], meta: dict) -> dict:
    """Freeze the raw collection. Returns {"run_id", "manifest_sha256", "dir"}."""
    run_id = new_run_id()
    d = run_dir(run_id)
    d.mkdir(parents=True, exist_ok=False)

    cap_path = d / "capture.jsonl"
    item_hashes = []
    with open(cap_path, "w", encoding="utf-8") as f:
        for seq, item in enumerate(items, 1):
            line = canonical(_item_record(seq, item))
            f.write(line + "\n")
            item_hashes.append({
                "seq": seq,
                "sha256": sha256_bytes(line.encode()),
                "source": str(item.get("source", ""))[:200],
                "url": str(item.get("url", item.get("link", "")))[:500],
            })

    manifest = {
        "schema": SCHEMA,
        "tool": TOOL,
        "run_id": run_id,
        "created_utc": utc_now(),
        "meta": meta,
        "item_count": len(items),
        "files": {"capture.jsonl": sha256_file(cap_path)},
        "items": item_hashes,
    }
    man_path = d / "manifest.json"
    man_path.write_text(json.dumps(manifest, sort_keys=True, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    man_sha = sha256_file(man_path)
    for p in (cap_path, man_path):
        os.chmod(p, 0o444)

    custody("collected", run_id, manifest["files"]["capture.jsonl"], f"{len(items)} items")
    custody("hashed", run_id, man_sha, "manifest.json")
    return {"run_id": run_id, "manifest_sha256": man_sha, "dir": str(d)}


# RFC 3161 timestamp (FreeTSA)

def _openssl(args: list[str], data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=30)


def _write_status(d: Path, status: dict) -> None:
    """Merge into status.json (mutable, not part of the hashes): timestamp and run state share it."""
    current = {}
    try:
        current = json.loads((d / "status.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        pass
    current.update(status)
    (d / "status.json").write_text(json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8")

def read_status(run_id: str) -> dict:
    try:
        return json.loads((run_dir(run_id) / "status.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {"tsa_status": "none"}


def _gen_time(tsr: Path) -> str | None:
    r = _openssl(["ts", "-reply", "-in", str(tsr), "-text"])
    for line in r.stdout.decode(errors="replace").splitlines():
        if line.strip().startswith("Time stamp:"):
            raw = line.split(":", 1)[1].strip()
            for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S.%f %Y %Z"):
                try:
                    dt = datetime.strptime(" ".join(raw.split()), fmt).replace(tzinfo=timezone.utc)
                    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                except ValueError:
                    continue
            return raw
    return None


def _verify_tsr(d: Path) -> tuple[bool, str]:
    if not (TSA_CA.exists() and TSA_CERT.exists()):
        return False, "FreeTSA certificates missing in agent_10_darkweb/tsa/"
    r = _openssl(["ts", "-verify", "-in", str(d / "manifest.tsr"), "-queryfile", str(d / "manifest.tsq"),
                  "-CAfile", str(TSA_CA), "-untrusted", str(TSA_CERT)])
    out = (r.stdout + r.stderr).decode(errors="replace").strip()
    ok = r.returncode == 0 and "Verification: OK" in out
    # openssl also warns "certificate from tsa.crt is not a CA cert" on success: report the verdict
    # line, plus the error lines on failure, not that warning
    lines = [l for l in out.splitlines() if l.strip()]
    verdict = [l for l in lines if l.startswith("Verification:")]
    errors = [l for l in lines if "error" in l.lower() and "not a CA cert" not in l]
    return ok, "; ".join(verdict + ([] if ok else errors))[-300:] or out[-300:]


def timestamp(run_id: str) -> dict:
    """Request an RFC 3161 token for manifest.json. Never raises; records the outcome."""
    d = run_dir(run_id)
    status = {"tsa_url": TSA_URL, "requested_utc": utc_now()}
    try:
        tsq = d / "manifest.tsq"
        r = _openssl(["ts", "-query", "-data", str(d / "manifest.json"), "-sha256", "-cert", "-out", str(tsq)])
        if r.returncode != 0:
            raise RuntimeError("openssl ts -query failed: " + r.stderr.decode(errors="replace")[-200:])
        req = urllib.request.Request(
            TSA_URL, data=tsq.read_bytes(), method="POST",
            headers={"Content-Type": "application/timestamp-query", "User-Agent": "agents-hq-evidence"},
        )
        with urllib.request.urlopen(req, timeout=TSA_TIMEOUT) as resp:
            body = resp.read(1 << 20)
        tsr = d / "manifest.tsr"
        tsr.write_bytes(body)
        ok, msg = _verify_tsr(d)
        status.update({
            "tsa_status": "ok" if ok else "unverified",
            "gen_time": _gen_time(tsr),
            "verify": msg,
            "tsr_sha256": sha256_file(tsr),
        })
        for p in (tsq, tsr):
            os.chmod(p, 0o444)
        custody("timestamped", run_id, status["tsr_sha256"], f"{status['tsa_status']} genTime={status['gen_time']}")
    except Exception as e:
        status.update({"tsa_status": "failed", "error": str(e)[:300]})
        custody("timestamp_failed", run_id, None, str(e)[:200])
    _write_status(d, status)
    return status


def retimestamp(run_id: str) -> dict:
    """Retry a failed timestamp. The token then only proves existence from its own genTime."""
    d = run_dir(run_id)
    for name in ("manifest.tsq", "manifest.tsr"):
        p = d / name
        if p.exists():
            os.chmod(p, 0o644)
            p.unlink()
    return timestamp(run_id)


# Report attachment and verification

def record_report(run_id: str, report_path: Path) -> str:
    sha = sha256_file(report_path)
    custody("report_written", run_id, sha, report_path.name)
    return sha


def report_section(run_id: str, manifest_sha: str, status: dict) -> str:
    gen = status.get("gen_time") or "n/a"
    tsa = status.get("tsa_status", "none")
    lines = [
        "",
        "## Evidence Integrity",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| Run ID | `{run_id}` |",
        f"| Raw capture | `reports/evidence/{run_id}/capture.jsonl` |",
        f"| Manifest SHA-256 | `{manifest_sha}` |",
        f"| RFC 3161 (FreeTSA) | {tsa} |",
        f"| TSA genTime (UTC) | {gen} |",
        "",
        "The capture was hashed before any scoring or LLM step; this report is derived from it.",
        f"Verify: `python3 agent_10_darkweb/agent_10_darkweb.py --verify {run_id}`",
    ]
    if tsa == "failed":
        lines.append("Timestamp failed at capture time. A later `--retimestamp` proves existence only from its own genTime.")
    return "\n".join(lines) + "\n"


def verify(run_id: str) -> dict:
    """Re-check every hash, the TSA token and the custody chain for one run."""
    d = run_dir(run_id)
    result = {"run_id": run_id, "checks": []}

    def check(name, ok, msg=""):
        result["checks"].append({"check": name, "ok": bool(ok), "detail": msg})

    try:
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError) as e:
        check("manifest.json readable", False, str(e))
        result["ok"] = False
        return result

    cap = d / "capture.jsonl"
    check("capture.jsonl hash", cap.exists() and sha256_file(cap) == manifest["files"]["capture.jsonl"])
    by_seq = {i["seq"]: i["sha256"] for i in manifest.get("items", [])}
    bad = []
    if cap.exists():
        for n, line in enumerate(cap.read_text(encoding="utf-8").splitlines(), 1):
            if by_seq.get(n) != sha256_bytes(line.encode()):
                bad.append(n)
    check("per-item hashes", not bad and len(by_seq) == manifest.get("item_count"), f"bad items: {bad[:10]}" if bad else "")

    man_sha = sha256_file(d / "manifest.json")
    hashed = [e for e in custody_entries(run_id) if e.get("action") == "hashed"]
    check("manifest matches custody 'hashed' entry", bool(hashed) and hashed[0].get("sha256") == man_sha)

    if (d / "manifest.tsr").exists():
        ok, msg = _verify_tsr(d)
        check("RFC 3161 token (FreeTSA)", ok, msg)
    else:
        check("RFC 3161 token (FreeTSA)", False, "no token; run --retimestamp")

    for e in custody_entries(run_id):
        if e.get("action") == "report_written" and e.get("detail"):
            rp = REPORTS_DIR / Path(e["detail"]).name
            check(f"report {rp.name} unchanged", rp.exists() and sha256_file(rp) == e.get("sha256"))

    ok, msg = verify_custody_chain()
    check("custody chain", ok, msg)
    result["ok"] = all(c["ok"] for c in result["checks"])
    custody("verified", run_id, man_sha, "ok" if result["ok"] else "FAILED")
    return result


def set_run_state(run_id: str, state: str, detail: str | None = None) -> None:
    """running -> finished | finished_no_report | failed | aborted, kept in status.json."""
    _write_status(run_dir(run_id), {"run_state": state, "run_state_utc": utc_now(),
                                    **({"run_state_detail": detail[:300]} if detail else {})})


def mark_unfinished_aborted() -> list[str]:
    """Runs still 'running' when the agent server starts were cut off (crash, restart, hang)."""
    out = []
    if not EVIDENCE_DIR.exists():
        return out
    for d in sorted(p for p in EVIDENCE_DIR.iterdir() if p.is_dir() and p.name.startswith("DW_")):
        try:
            st = json.loads((d / "status.json").read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            continue
        if st.get("run_state") == "running":
            set_run_state(d.name, "aborted", "agent restarted before the run finished")
            custody("aborted", d.name, None, "agent restarted before the run finished")
            out.append(d.name)
    return out


def store_db(run_id: str, manifest_sha: str, status: dict, report_file: str | None) -> None:
    """Best-effort row in evidence_runs for the control panel."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
        from rag_mysql import _conn
        conn = _conn()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO evidence_runs (run_id, manifest_sha256, tsa_status, tsa_gen_time, report_file, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, UTC_TIMESTAMP()) "
                    "ON DUPLICATE KEY UPDATE tsa_status=VALUES(tsa_status), tsa_gen_time=VALUES(tsa_gen_time), "
                    "report_file=VALUES(report_file)",
                    (run_id, manifest_sha, status.get("tsa_status", "none"), status.get("gen_time"), report_file),
                )
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        try:
            from event_log import log_event
            log_event("10", "error", "failed", detail=f"evidence_runs insert: {e}")
        except Exception:
            pass
