"""
Shared, human-readable event log for all agents.

One JSON object per line in reports/events/events.jsonl, timestamps in UTC
(ISO 8601 with Z). This is a viewing aid for the operator, not evidence: it is
not hashed or chained (Agent-10 keeps its own custody log for that).

Each line is written with a single os.write on an O_APPEND descriptor, which
the kernel keeps atomic for small writes, so several containers can share the
file without locks. Lines are capped well below 4 KB.

Also provides tee_stdout(agent_id): mirrors the agent's console output to
reports/logs/agentNN.log so the control panel can tail it without the Docker
socket.
"""

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", str(Path(__file__).resolve().parent.parent / "reports")))
EVENTS_DIR = REPORTS_DIR / "events"
EVENTS_FILE = EVENTS_DIR / "events.jsonl"
LOGS_DIR = REPORTS_DIR / "logs"
ROTATE_BYTES = 10 * 1024 * 1024
MAX_FIELD = 300
MAX_LINE = 3800

EVENTS = {"run_start", "run_end", "tool_call", "report_written", "error", "webhook_rejected"}
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _clip(value) -> str | None:
    if value is None:
        return None
    from redact import mask_credentials
    s = mask_credentials(_CTRL.sub(" ", str(value)))
    return s if len(s) <= MAX_FIELD else s[:MAX_FIELD] + "..."


def _rotate(path: Path, limit: int) -> None:
    try:
        if path.stat().st_size >= limit:
            os.replace(path, path.with_name(path.stem + ".1" + path.suffix))
    except FileNotFoundError:
        pass
    except OSError:
        pass


_last_report: dict[str, str] = {}   # agent -> report written during the current run (for run_end)


def log_event(agent: str, event: str, status: str = "ok", target=None, report=None, detail=None) -> None:
    """Append one event line. Never raises: logging must not break an agent run."""
    if event == "report_written" and report:
        _last_report[str(agent)] = Path(str(report)).name
    try:
        if event not in EVENTS:
            event = "error"
        entry = {
            "ts_utc": utc_now(),
            "agent": _clip(agent),
            "event": event,
            "status": _clip(status),
        }
        if target is not None:
            entry["target"] = _clip(target)
        if report is not None:
            entry["report"] = _clip(Path(str(report)).name)
        if detail is not None:
            entry["detail"] = _clip(detail)
        line = json.dumps(entry, ensure_ascii=False)
        if len(line.encode()) > MAX_LINE:
            entry.pop("detail", None)
            line = json.dumps(entry, ensure_ascii=False)
        EVENTS_DIR.mkdir(parents=True, exist_ok=True)
        _rotate(EVENTS_FILE, ROTATE_BYTES)
        fd = os.open(EVENTS_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
    except Exception:
        pass


LLM_INTERRUPTIONS = ("is stopped", "stopped by the operator", "LLM reply exceeded",
                     "Ollama call failed", "Ollama not reachable", "Ollama unreachable")


def is_llm_interruption(e: BaseException) -> bool:
    """RuntimeErrors raised by tools/llm_config.py and the agents' LLM calls."""
    return isinstance(e, RuntimeError) and any(m in str(e) for m in LLM_INTERRUPTIONS)


def logged_run(agent_id: str, target_arg: str | None = None):
    """Decorator: log run_start / run_end / error around an agent's main pipeline."""
    def wrap(fn):
        import functools
        import inspect
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def inner(*args, **kwargs):
            target = None
            if target_arg:
                try:
                    target = sig.bind_partial(*args, **kwargs).arguments.get(target_arg)
                except TypeError:
                    target = None
            _last_report.pop(agent_id, None)
            log_event(agent_id, "run_start", target=target)
            try:
                result = fn(*args, **kwargs)
            except RuntimeError as e:
                if not is_llm_interruption(e):
                    log_event(agent_id, "error", "failed", target=target, detail=str(e))
                    raise
                # model stopped, Stop pressed mid-run, reply over its time limit, Ollama down:
                # an expected end of the run, recorded like Agent-10 does, without a traceback
                log_event(agent_id, "error", "failed", target=target, detail=str(e))
                log_event(agent_id, "run_end", "partial", target=target,
                          report=_last_report.pop(agent_id, None), detail=f"LLM: {e}")
                return f"[Agent-{agent_id}] run ended without the LLM: {e}"
            except Exception as e:
                log_event(agent_id, "error", "failed", target=target, detail=str(e))
                raise
            log_event(agent_id, "run_end", target=target, report=_last_report.pop(agent_id, None))
            return result
        return inner
    return wrap


class _Tee:
    def __init__(self, stream, path: Path):
        self._stream = stream
        self._path = path
        self._buf = ""

    def write(self, data):
        n = self._stream.write(data)
        try:
            self._buf += _ANSI.sub("", data)
            if "\n" in self._buf:
                lines, self._buf = self._buf.rsplit("\n", 1)
                _rotate(self._path, ROTATE_BYTES)
                from redact import mask_credentials
                with open(self._path, "a", encoding="utf-8") as f:
                    f.write(mask_credentials(lines) + "\n")
        except Exception:
            pass
        return n

    def flush(self):
        self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def tee_stdout(agent_id: str) -> None:
    """Mirror stdout/stderr to reports/logs/agent<NN>.log (ANSI codes stripped)."""
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        path = LOGS_DIR / f"agent{agent_id}.log"
        if not isinstance(sys.stdout, _Tee):
            sys.stdout = _Tee(sys.stdout, path)
        if not isinstance(sys.stderr, _Tee):
            sys.stderr = _Tee(sys.stderr, path)
    except Exception:
        pass
