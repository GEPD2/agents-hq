"""
Every (report, items) pair the platform has stored, for rule-level tests and the scorecard.

A rule is accepted when it holds on all stored runs, not on one example (lab result-018 discussion). Sources:
  replay     reports/replay/<report>.md + <report>.md.items.json   (scored items of that replay)
  evidence   reports/DARKWEB_*.md whose Evidence section names a run_id with reports/evidence/<id>/capture.jsonl
  case       labels with inline items (tests/eval/labels.jsonl), so the tests have data on a fresh clone

Each entry: {"id", "source", "agent", "analysis", "items"}. "analysis" is the report part above the platform's
"## Run Metadata" section, i.e. the model text plus the platform notes that compose() adds to it.
Nothing here writes a file.
"""

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTS = Path(os.environ.get("AHQ_CORPUS_REPORTS", str(ROOT / "reports")))
_RUN_ID = re.compile(r"\bDW_\d{8}T\d{6}Z_[0-9a-f]{6}\b")
_PREFIX_AGENT = {"DARKWEB": "10", "INTEL": "08", "MARKET": "09"}


def analysis_part(report_text: str) -> str:
    cut = report_text.find("\n## Run Metadata")
    return report_text if cut == -1 else report_text[:cut]


def _agent(name: str) -> str:
    return _PREFIX_AGENT.get(name.split("_", 1)[0].upper(), "?")


def _replay() -> list[dict]:
    out = []
    for side in sorted((REPORTS / "replay").glob("*.md.items.json")):
        rep = side.with_name(side.name[: -len(".items.json")])
        if rep.exists():
            out.append({"id": f"replay/{rep.name}", "source": "replay", "agent": _agent(rep.name),
                        "analysis": analysis_part(rep.read_text(encoding="utf-8")),
                        "items": json.loads(side.read_text(encoding="utf-8")).get("items", [])})
    return out


def _evidence() -> list[dict]:
    out = []
    for rep in sorted(REPORTS.glob("DARKWEB_*.md")):
        text = rep.read_text(encoding="utf-8")
        m = _RUN_ID.search(text)
        cap = REPORTS / "evidence" / m.group(0) / "capture.jsonl" if m else None
        if not cap or not cap.exists():
            continue
        items = []
        for line in cap.read_text(encoding="utf-8").splitlines():
            try:
                it = json.loads(line).get("item")
            except ValueError:
                continue
            if isinstance(it, dict):
                items.append(it)
        if items:
            out.append({"id": f"evidence/{rep.name}", "source": "evidence", "agent": "10",
                        "analysis": analysis_part(text), "items": items})
    return out


def _cases() -> list[dict]:
    """Labels with inline items (tests/eval/labels.jsonl) as one-bullet runs."""
    out = []
    labels = Path(__file__).resolve().parent / "labels.jsonl"
    for line in labels.read_text(encoding="utf-8").splitlines() if labels.exists() else []:
        row = json.loads(line)
        if "items" not in row:
            continue
        section = "Platform Recommendations" if row["kind"] == "rec" else "Key Findings"
        out.append({"id": f"case/{row['id']}", "source": "case", "agent": "?",
                    "analysis": f"# Case {row['id']}\n\n## {section}\n\n{row['line']}\n", "items": row["items"]})
    return out


def load(sources=("replay", "evidence", "case")) -> list[dict]:
    fn = {"replay": _replay, "evidence": _evidence, "case": _cases}
    return [e for s in sources for e in fn[s]()]


def fixtures() -> list[dict]:
    """Raw items of every stored fixture (for normalisation rules)."""
    out = []
    for f in sorted((REPORTS / "fixtures").glob("agent*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        out.append({"id": f"fixture/{f.name}", "agent": str(data.get("agent", "?")), "items": data.get("items", [])})
    return out


if __name__ == "__main__":
    corpus = load()
    print(f"{len(corpus)} runs:", {s: sum(1 for e in corpus if e["source"] == s) for s in ("replay", "evidence", "case")})
    print(f"{len(fixtures())} fixtures")
