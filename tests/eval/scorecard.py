#!/usr/bin/env python3
"""
Scorecard for an intel report produced by `--replay` (agents 08, 09, 10): the same checks every time,
so a change is accepted only when no number gets worse.

    python3 tests/eval/scorecard.py reports/replay/INTEL_x.md [more reports ...]   (table)
    python3 tests/eval/scorecard.py --json reports/replay/INTEL_x.md                (one JSON object per line)

It reads the report and its sidecar <report>.items.json (the scored items of the replay).

Metrics (lower is better unless noted):
  critical_total            CRITICAL items in the run (information)
  critical_by_model         CRITICAL items a model-written Key Findings bullet names (higher is better)
  critical_by_platform      CRITICAL items the platform had to append
  critical_missing          CRITICAL items named nowhere in Key Findings (must be 0)
  figures_checked           ticker percentages / RSI values in model bullets (information)
  figures_wrong             of those, not equal to the item (annotated or not)
  figures_wrong_unflagged   wrong and without an "item data" note (must be 0)
  cves_invalid              CVE ids / placeholders in findings that are not in the items
  cves_invalid_unflagged    of those, without an "unverified" note (must be 0)
  recs_total / recs_no_agent    Platform Recommendations bullets, and those naming no agent
  recs_forbidden            Agent-02 or Agent-05 aimed at a victim or filer from the items (must be 0)
  empty_headings            headings with nothing under them (must be 0)
  model_words               words the model wrote in Executive Summary + Key Findings (information)
  wall_s / iterations / rag_lookups   replay timing from the sidecar's "run" block (information; "n/a" on
                            sidecars written before result-019, a missing count is 0)
"""

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import report_builder as rb  # noqa: E402  same matcher and figure check as the platform (lab result-016)

HEADING = re.compile(r"^(#{1,6})\s+(.*)")
CVE_LIKE = re.compile(r"\bCVE-[0-9X]{2,}(?:-[0-9X]+)?\b", re.I)
CVE_FULL = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
AGENT = re.compile(r"\bAgent[-\s]?0?(\d{1,2})\b", re.I)
BULLET = re.compile(r"^\s*[-*]\s+\S")
PLATFORM_NOTE = re.compile(r"^_(Platform:|The model wrote no findings)")


def sections(md: str) -> dict[str, list[str]]:
    out, cur = {}, None
    for line in md.splitlines():
        m = HEADING.match(line)
        if m:
            cur = m.group(2).strip().lower()
            out.setdefault(cur, [])
        elif cur is not None:
            out[cur].append(line)
    return out


def find(secs: dict, word: str) -> list[str]:
    for k, v in secs.items():
        if word in k:
            return v
    return []


def score(report: Path) -> dict:
    md = report.read_text(encoding="utf-8")
    side = Path(str(report) + ".items.json")
    side_data = json.loads(side.read_text(encoding="utf-8")) if side.exists() else {}
    items = side_data.get("items", [])
    run = side_data.get("run") or {}
    secs = sections(md)
    findings = find(secs, "key findings")
    model_bullets, platform_bullets, after_note = [], [], False
    for line in findings:
        if PLATFORM_NOTE.match(line.strip()):
            after_note = True
        elif BULLET.match(line):
            (platform_bullets if after_note else model_bullets).append(line)
    model_text = " ".join(model_bullets).lower()
    platform_text = " ".join(platform_bullets).lower()

    critical = [i for i in items if int(i.get("score") or 0) >= 80]
    by_model = [i for i in critical if rb.item_mentioned(model_text, i)]
    # platform bullets carry the item title; the shared matcher reads names from it
    by_platform = [i for i in critical if i not in by_model
                   and (rb.item_mentioned(platform_text, i)
                        or str(i.get("title", ""))[:60].lower().replace("[", "(").replace("]", ")") in platform_text)]

    facts = rb._ohlcv_facts(items)
    checked = wrong = wrong_unflagged = 0
    for line in model_bullets:
        c, bad = rb.figure_mismatches(line, facts)
        checked += c
        wrong += len(bad)
        wrong_unflagged += len(bad) if bad and "item data" not in line else 0
    corpus_cves = {c.lower() for i in items for c in CVE_FULL.findall(f"{i.get('title', '')} {i.get('summary', '')}")}
    cves_invalid = cves_unflagged = 0
    for line in model_bullets:
        bad = [c for c in CVE_LIKE.findall(line) if c.lower() not in corpus_cves]
        cves_invalid += len(bad)
        cves_unflagged += len(bad) if bad and "unverified" not in line else 0
    recs = [l for l in find(secs, "recommendation") if BULLET.match(l)]
    blocked = [l for l in recs if "Platform removed a recommendation" in l]
    forbidden = sum(1 for l in recs if l not in blocked
                    and {a.lstrip("0") for a in AGENT.findall(l)} & {"2", "5"} and rb._third_party_target(l, items))
    # a section heading (## and deeper) with nothing under it; the # title is followed by ## directly
    titles = {m.group(2).strip().lower() for m in map(HEADING.match, md.splitlines()) if m and len(m.group(1)) == 1}
    empty = sum(1 for k, v in secs.items() if k not in titles and not any(x.strip() for x in v))
    words = sum(len(" ".join(find(secs, w)).split()) for w in ("executive summary",)) + len(" ".join(model_bullets).split())
    return {
        "report": report.name, "fixture": side_data.get("fixture"),
        "critical_total": len(critical), "critical_by_model": len(by_model),
        "critical_by_platform": len(by_platform), "critical_missing": len(critical) - len(by_model) - len(by_platform),
        "figures_checked": checked, "figures_wrong": wrong, "figures_wrong_unflagged": wrong_unflagged,
        "cves_invalid": cves_invalid, "cves_invalid_unflagged": cves_unflagged,
        "recs_total": len(recs), "recs_no_agent": sum(1 for l in recs if not AGENT.search(l)),
        "recs_forbidden": forbidden, "recs_blocked": len(blocked), "empty_headings": empty, "model_words": words,
        # 0 when the run block has no call; "n/a" only for sidecars written before the run block existed
        "wall_s": run.get("wall_s", "n/a") if run else "n/a", "iterations": run.get("iterations", 0) if run else "n/a",
        "rag_lookups": (run.get("tools") or {}).get("rag_lookup", 0) if run else "n/a",
    }


MUST_BE_ZERO = ("critical_missing", "figures_wrong_unflagged", "cves_invalid_unflagged", "recs_forbidden", "empty_headings")


def main(argv: list[str]) -> int:
    as_json = "--json" in argv
    paths = [Path(a) for a in argv[1:] if a != "--json"]
    if not paths:
        print(__doc__)
        return 2
    rows = [score(p) for p in paths]
    if as_json:
        for r in rows:
            print(json.dumps(r))
    else:
        keys = [k for k in rows[0] if k not in ("report", "fixture")]
        print("metric".ljust(26) + "".join(r["report"][:24].ljust(26) for r in rows))
        for k in keys:
            print(k.ljust(26) + "".join(str(r[k]).ljust(26) for r in rows) + ("  <- must be 0" if k in MUST_BE_ZERO else ""))
    return 1 if any(r[k] for r in rows for k in MUST_BE_ZERO) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
