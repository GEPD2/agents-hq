"""
Fixtures and replay for agents 08, 09, 10: measure a change on the same input instead of on live feeds.

Live feeds change between runs, so a report that looks better may only reflect different data (lab,
2026-11-28). Every normal run saves the raw collected items it scored as a fixture; `--replay <fixture>`
runs scoring, the LLM analysis and the report on exactly those items, and tests/eval/scorecard.py scores
the result the same way every time.

Replay is side-effect free: nothing is stored in the knowledge base or threat_actors, no evidence capture,
and reports go to reports/replay/ with a sidecar <report>.items.json holding the scored items.
"""

import json
import os
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", str(Path(__file__).resolve().parent.parent / "reports")))
FIXTURE_DIR = REPORTS_DIR / "fixtures"
REPLAY_DIR = REPORTS_DIR / "replay"
SIDE_EFFECT_TOOLS = {"rag_ingest", "update_threat_actor"}
MAX_FIXTURES_PER_AGENT = 30

ACTIVE = False          # set by an agent's --replay; checked by its dispatch and pipeline
SOURCE = ""             # fixture file name of the active replay
STARTED = 0.0           # monotonic start of the active replay
STATS: Counter = Counter()   # iterations and tool calls of the active replay (lab result-019: wall time varied 3x)


def save_fixture(agent_id: str, items: list[dict], meta: dict | None = None) -> Path | None:
    """Keep the raw items of a live run (never during a replay). Old fixtures beyond the cap are removed."""
    if ACTIVE:
        return None
    try:
        FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = FIXTURE_DIR / f"agent{agent_id}_{stamp}.json"
        from redact import mask_item
        items = [mask_item(i) if isinstance(i, dict) else i for i in items]   # evidence keeps the raw copy
        path.write_text(json.dumps({"agent": agent_id, "created_utc": stamp, "meta": meta or {}, "items": items},
                                   ensure_ascii=False, default=str, indent=1), encoding="utf-8")
        old = sorted(FIXTURE_DIR.glob(f"agent{agent_id}_*.json"))
        for f in old[:-MAX_FIXTURES_PER_AGENT]:
            f.unlink()
        return path
    except OSError:
        return None


def load_fixture(path: str) -> dict:
    p = Path(path)
    if not p.is_absolute() and not p.exists():
        p = FIXTURE_DIR / p
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data.get("items"), list):
        raise ValueError(f"{p} is not a fixture (no items list)")
    return {**data, "_path": str(p)}


def start(path: str) -> dict:
    """Enter replay mode for this process and return the fixture."""
    global ACTIVE, SOURCE, STARTED
    fx = load_fixture(path)
    ACTIVE, SOURCE, STARTED = True, Path(fx["_path"]).name, time.monotonic()
    STATS.clear()
    REPLAY_DIR.mkdir(parents=True, exist_ok=True)
    return fx


def skipped(tool: str) -> str:
    return f"[REPLAY] {tool} not stored (replay runs have no side effects)"


def tick(name: str) -> None:
    """Count one loop iteration or tool call (replay only)."""
    if ACTIVE:
        STATS[name] += 1


def run_stats() -> dict:
    """Wall time, iterations, tool calls and the LLM settings of the active replay, to see what drives timing."""
    import llm_config
    return {"wall_s": round(time.monotonic() - STARTED, 1) if STARTED else None,
            "iterations": STATS.get("iteration", 0),
            "tools": {k: v for k, v in sorted(STATS.items()) if k != "iteration"},
            "num_ctx": llm_config.NUM_CTX, "num_predict": llm_config.NUM_PREDICT}


def write_sidecar(report_path, scored_items: list[dict]) -> None:
    """The scored items next to a replay report, for the scorecard, with the run's timing."""
    if not ACTIVE or not report_path:
        return
    p = Path(report_path)
    p.with_name(p.name + ".items.json").write_text(
        json.dumps({"fixture": SOURCE, "run": run_stats(), "items": scored_items}, ensure_ascii=False, default=str,
                   indent=1), encoding="utf-8")
