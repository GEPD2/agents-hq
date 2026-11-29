"""Replay sidecars carry the run's timing, so a slow replay can be traced to iterations or tool calls."""

import json

import replay


def test_sidecar_records_wall_time_iterations_and_tools(tmp_path, monkeypatch):
    fx = tmp_path / "agent09_x.json"
    fx.write_text(json.dumps({"agent": "09", "items": []}))
    monkeypatch.setattr(replay, "REPLAY_DIR", tmp_path / "replay")
    replay.start(str(fx))
    try:
        for name in ("iteration", "rag_lookup", "iteration", "file_write", "rag_lookup"):
            replay.tick(name)
        report = tmp_path / "R.md"
        report.write_text("# R\n")
        replay.write_sidecar(report, [{"title": "t"}])
        run = json.loads((tmp_path / "R.md.items.json").read_text())["run"]
        assert run["iterations"] == 2 and run["tools"] == {"file_write": 1, "rag_lookup": 2}
        assert run["wall_s"] >= 0 and run["num_ctx"] >= 8192
    finally:
        replay.ACTIVE, replay.STARTED = False, 0.0
        replay.STATS.clear()


def test_tick_counts_nothing_outside_a_replay():
    replay.STATS.clear()
    replay.tick("iteration")
    assert not replay.STATS


def test_scorecard_prints_zero_and_na_never_empty(tmp_path):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent / "eval"))
    import scorecard
    new, old = tmp_path / "NEW.md", tmp_path / "OLD.md"
    for p in (new, old):
        p.write_text("# R\n## Executive Summary\nok\n")
    (tmp_path / "NEW.md.items.json").write_text(json.dumps(
        {"fixture": "f", "run": {"wall_s": 1.0, "iterations": 2, "tools": {"file_write": 1}}, "items": []}))
    (tmp_path / "OLD.md.items.json").write_text(json.dumps({"fixture": "f", "items": []}))
    a, b = scorecard.score(new), scorecard.score(old)
    assert (a["wall_s"], a["iterations"], a["rag_lookups"]) == (1.0, 2, 0)
    assert (b["wall_s"], b["iterations"], b["rag_lookups"]) == ("n/a", "n/a", "n/a")
