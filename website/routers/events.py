import json
import os
import re
from collections import deque
from pathlib import Path

from fastapi import APIRouter, HTTPException

router = APIRouter()

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "/agents-hq/reports"))
EVENTS_DIR = REPORTS_DIR / "events"
_AGENT_RE = re.compile(r"^\d{2}$")
_EVENTS = {"run_start", "run_end", "tool_call", "report_written", "error", "webhook_rejected"}


def _tail(limit: int) -> list[dict]:
    """Newest-last list of the last `limit` events across the current and rotated file."""
    rows: deque = deque(maxlen=limit)
    for name in ("events.1.jsonl", "events.jsonl"):
        path = EVENTS_DIR / name
        if not path.exists():
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    rows.append(obj)
    return list(rows)


@router.get("/events")
async def list_events(limit: int = 300, agent: str = "", event: str = ""):
    limit = max(1, min(limit, 2000))
    if agent and not _AGENT_RE.match(agent):
        raise HTTPException(status_code=400, detail="agent must be two digits")
    if event and event not in _EVENTS:
        raise HTTPException(status_code=400, detail="unknown event type")
    rows = _tail(5000)
    if agent:
        rows = [r for r in rows if r.get("agent") == agent]
    if event:
        rows = [r for r in rows if r.get("event") == event]
    rows = rows[-limit:]
    rows.reverse()
    return {"events": rows, "count": len(rows), "types": sorted(_EVENTS)}
