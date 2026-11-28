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
from datetime import datetime, timezone
from pathlib import Path

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", str(Path(__file__).resolve().parent.parent / "reports")))
FIXTURE_DIR = REPORTS_DIR / "fixtures"
REPLAY_DIR = REPORTS_DIR / "replay"
SIDE_EFFECT_TOOLS = {"rag_ingest", "update_threat_actor"}
MAX_FIXTURES_PER_AGENT = 30

ACTIVE = False          # set by an agent's --replay; checked by its dispatch and pipeline
SOURCE = ""             # fixture file name of the active replay


def save_fixture(agent_id: str, items: list[dict], meta: dict | None = None) -> Path | None:
    """Keep the raw items of a live run (never during a replay). Old fixtures beyond the cap are removed."""
    if ACTIVE:
        return None
    try:
        FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = FIXTURE_DIR / f"agent{agent_id}_{stamp}.json"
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
    global ACTIVE, SOURCE
    fx = load_fixture(path)
    ACTIVE, SOURCE = True, Path(fx["_path"]).name
    REPLAY_DIR.mkdir(parents=True, exist_ok=True)
    return fx


def skipped(tool: str) -> str:
    return f"[REPLAY] {tool} not stored (replay runs have no side effects)"


def write_sidecar(report_path, scored_items: list[dict]) -> None:
    """The scored items next to a replay report, for the scorecard."""
    if not ACTIVE or not report_path:
        return
    p = Path(report_path)
    p.with_name(p.name + ".items.json").write_text(
        json.dumps({"fixture": SOURCE, "items": scored_items}, ensure_ascii=False, default=str, indent=1),
        encoding="utf-8")
