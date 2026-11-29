"""The lab's hand labels (tests/eval/labels.jsonl) against the current rules: no kind may lose precision or
recall compared with tests/eval/labels_baseline.json. Improve a rule, then `python3 tests/eval/labels.py --record`."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "eval"))
import labels  # noqa: E402


def test_labels_do_not_regress():
    stats, wrong, _ = labels.evaluate()
    base = json.loads(labels.BASELINE.read_text(encoding="utf-8"))[labels.mode()]
    for kind, s in stats.items():
        p, r = labels.rates(s)
        b = base.get(kind, {"precision": 0, "recall": 0})
        assert p >= b["precision"] and r >= b["recall"], (kind, p, r, b, [w for w in wrong if w["kind"] == kind])


def test_every_label_is_well_formed():
    for row in labels.rows():
        assert row["kind"] in ("ground", "mention", "rec") and isinstance(row["expect"], bool), row["id"]
        assert ("items" in row and "line" in row) or ("run" in row and "line_sha" in row), row["id"]
        assert row.get("source") and row.get("note"), row["id"]
