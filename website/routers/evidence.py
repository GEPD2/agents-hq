import json
import os
from pathlib import Path

from fastapi import APIRouter, HTTPException

from services import evidence_store

router = APIRouter()

ATTACK_INDEX = Path(os.environ.get("AGENTS_BASE_DIR", "/agents-hq")) / "data" / "attack" / "attack-index.json"


@router.get("/evidence")
async def evidence_runs(limit: int = 100):
    limit = max(1, min(limit, 500))
    return {"runs": evidence_store.list_runs(limit), "custody": evidence_store.chain_status()}


@router.get("/evidence/by-report/{filename}")
async def evidence_for_report(filename: str):
    run_id = evidence_store.run_for_report(filename)
    if not run_id:
        return {"run_id": None}
    return evidence_store.check_run(run_id)


@router.get("/evidence/{run_id}")
async def evidence_run(run_id: str):
    try:
        return evidence_store.check_run(run_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="bad run id")
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="run not found")


def _index() -> dict:
    try:
        return json.loads(ATTACK_INDEX.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}


@router.get("/attack/summary")
async def attack_summary(days: int = 90):
    days = max(1, min(days, 3650))
    idx = _index()
    rows = []
    try:
        from services.mysql_client import _conn
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute(
                    "SELECT technique_id, confidence, COUNT(*) AS n, COUNT(DISTINCT subject) AS subjects "
                    "FROM attack_mappings WHERE created_at >= UTC_TIMESTAMP() - INTERVAL %s DAY "
                    "GROUP BY technique_id, confidence",
                    (days,),
                )
                rows = cur.fetchall()
    except Exception:
        rows = []
    techniques = idx.get("techniques", {})
    out = {}
    for r in rows:
        tid = r["technique_id"]
        t = techniques.get(tid, {})
        e = out.setdefault(tid, {"id": tid, "name": t.get("name", tid), "tactics": t.get("tactics", []),
                                 "high": 0, "low": 0, "subjects": 0})
        e["high" if r["confidence"] == "high" else "low"] += int(r["n"])
        e["subjects"] = max(e["subjects"], int(r["subjects"]))
    tactics = [{"shortname": k, **v} for k, v in idx.get("tactics", {}).items()]
    tactics.sort(key=lambda t: t.get("id") or "")
    return {
        "attack_version": idx.get("attack_version"),
        "installed": bool(idx),
        "tactics": tactics,
        "techniques": sorted(out.values(), key=lambda e: -(e["high"] + e["low"])),
    }
