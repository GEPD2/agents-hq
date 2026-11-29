"""
Hand labels from the lab results, evaluated against the current report_builder rules.

    python3 tests/eval/labels.py            precision / recall per kind, and every label the rules get wrong
    python3 tests/eval/labels.py --record   store the current numbers as the baseline (labels_baseline.json)

Kinds (tests/eval/labels.jsonl):
  ground   is the Key Findings bullet flagged (unverified / names no collected item)?
  mention  does the line name the item (shared matcher)?
  rec      is the Platform Recommendations bullet removed (Agent-02/05 at a third party)?
A row has its items inline, or names a stored run (tests/eval/corpus.py) and the line / item it is about by a
SHA-256 prefix (no collected text in the repo); rows whose run is not on this machine are skipped. A rule change is accepted only when no kind gets a lower
precision or recall than the baseline.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tools"))
import corpus  # noqa: E402
import report_builder as rb  # noqa: E402

LABELS = HERE / "labels.jsonl"
BASELINE = HERE / "labels_baseline.json"


def rows() -> list[dict]:
    return [json.loads(l) for l in LABELS.read_text(encoding="utf-8").splitlines() if l.strip()]


def _resolve(row: dict, runs: dict) -> tuple[str, list[dict], dict | None] | None:
    """(line, items, item) for a row, or None when its stored run is not available."""
    if "items" in row:
        items = row["items"]
        return row["line"], items, items[row.get("item", 0)] if row["kind"] == "mention" else None
    run = runs.get(row["run"])
    if not run:
        return None
    line = next((l for l in run["analysis"].splitlines() if _sha(rb.strip_notes(l)) == row["line_sha"]), None)
    if line is None:
        return None
    item = None
    if row["kind"] == "mention":
        item = next((i for i in run["items"] if _sha(str(i.get("title", ""))) == row["item_sha"]), None)
        if item is None:
            return None
    return rb.strip_notes(line), run["items"], item


def _sha(text: str) -> str:
    """Rows about stored runs name their line and item by hash, so no collected text goes into the repo."""
    import hashlib
    return hashlib.sha256(text.strip().encode()).hexdigest()[:16]


def predict(kind: str, line: str, items: list[dict], item: dict | None) -> bool:
    if kind == "ground":
        out, _ = rb.ground_findings(f"# R\n## Key Findings\n{line}\n", items)
        return "unverified" in out or "names no collected item" in out
    if kind == "mention":
        return rb.item_mentioned(line, item)
    if kind == "rec":
        return "Platform removed" in rb.check_recommendations(f"# R\n## Platform Recommendations\n{line}\n", items)
    raise ValueError(kind)


def evaluate() -> tuple[dict, list[dict], int]:
    runs = {r["id"]: r for r in corpus.load(("replay", "evidence"))}
    stats, wrong, skipped = {}, [], 0
    for row in rows():
        res = _resolve(row, runs)
        if res is None:
            skipped += 1
            continue
        got = predict(row["kind"], *res)
        s = stats.setdefault(row["kind"], {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
        s[("t" if got == row["expect"] else "f") + ("p" if got else "n")] += 1
        if got != row["expect"]:
            wrong.append({**{k: row[k] for k in ("id", "kind", "source", "note")}, "expect": row["expect"], "got": got})
    return stats, wrong, skipped


def mode() -> str:
    """'lexicon' when tools/lexicon.py has learned data on this machine, else 'cold' (fresh clone); each mode
    has its own baseline, so the cold-start fallback is guarded too."""
    import lexicon
    return "lexicon" if lexicon._words() else "cold"


def rates(s: dict) -> tuple[float, float]:
    p = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else 1.0
    r = s["tp"] / (s["tp"] + s["fn"]) if s["tp"] + s["fn"] else 1.0
    return round(p, 3), round(r, 3)


def main(argv) -> int:
    stats, wrong, skipped = evaluate()
    print(f"[{mode()}] {sum(sum(s.values()) for s in stats.values())} labels evaluated, {skipped} skipped (run not on this machine)")
    for kind, s in sorted(stats.items()):
        p, r = rates(s)
        print(f"  {kind:8} precision {p:.3f}  recall {r:.3f}  {s}")
    for w in wrong:
        print(f"  WRONG {w['id']} {w['kind']}: expected {w['expect']}, got {w['got']} ({w['source']}: {w['note']})")
    if "--record" in argv:
        base = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
        base[mode()] = {k: dict(zip(("precision", "recall"), rates(s))) for k, s in stats.items()}
        BASELINE.write_text(json.dumps(base, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"baseline [{mode()}] written to {BASELINE.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
