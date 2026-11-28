import json
import re
import threading

import event_log


def _setup(monkeypatch, tmp_path):
    monkeypatch.setattr(event_log, "EVENTS_DIR", tmp_path / "events")
    monkeypatch.setattr(event_log, "EVENTS_FILE", tmp_path / "events" / "events.jsonl")


def test_utc_z_and_fields(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)
    event_log.log_event("10", "run_start", target="x\ny", detail="d")
    row = json.loads((tmp_path / "events" / "events.jsonl").read_text())
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", row["ts_utc"])
    assert row["agent"] == "10" and row["event"] == "run_start"
    assert "\n" not in row["target"]


def test_unknown_event_becomes_error(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)
    event_log.log_event("01", "nonsense")
    assert json.loads((tmp_path / "events" / "events.jsonl").read_text())["event"] == "error"


def test_concurrent_appends_stay_whole_lines(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)
    threads = [threading.Thread(target=lambda: [event_log.log_event("08", "tool_call", detail="x" * 200) for _ in range(50)])
               for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    lines = (tmp_path / "events" / "events.jsonl").read_text().splitlines()
    assert len(lines) == 400
    assert all(json.loads(l)["agent"] == "08" for l in lines)


def test_rotation(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)
    monkeypatch.setattr(event_log, "ROTATE_BYTES", 500)
    for _ in range(20):
        event_log.log_event("09", "run_end")
    assert (tmp_path / "events" / "events.1.jsonl").exists()


def test_logged_run_records_start_end_error(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)

    @event_log.logged_run("04", target_arg="target")
    def ok(target):
        return 1

    @event_log.logged_run("04", target_arg="target")
    def bad(target):
        raise RuntimeError("boom")

    ok("a.com")
    try:
        bad("b.com")
    except RuntimeError:
        pass
    evs = [json.loads(l)["event"] for l in (tmp_path / "events" / "events.jsonl").read_text().splitlines()]
    assert evs == ["run_start", "run_end", "run_start", "error"]


def test_logged_run_llm_interruption_is_partial_not_crash(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)

    @event_log.logged_run("08")
    def run():
        raise RuntimeError("Ollama call failed (model m): stopped by the operator (Settings > LLM model > Stop)")

    out = run()                     # no exception
    assert "run ended without the LLM" in out
    rows = [json.loads(l) for l in (tmp_path / "events" / "events.jsonl").read_text().splitlines()]
    assert [r["event"] for r in rows] == ["run_start", "error", "run_end"] and rows[-1]["status"] == "partial"


def test_logged_run_other_runtime_errors_still_raise(monkeypatch, tmp_path):
    import pytest
    _setup(monkeypatch, tmp_path)

    @event_log.logged_run("08")
    def run():
        raise RuntimeError("something else broke")
    with pytest.raises(RuntimeError):
        run()


def test_run_end_names_the_report(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path)

    @event_log.logged_run("08")
    def run():
        event_log.log_event("08", "report_written", report="/r/INTEL_x.md")
        return "ok"

    run()
    rows = [json.loads(l) for l in (tmp_path / "events" / "events.jsonl").read_text().splitlines()]
    assert rows[-1]["event"] == "run_end" and rows[-1]["report"] == "INTEL_x.md"
