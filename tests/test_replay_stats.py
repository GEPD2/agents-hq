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
