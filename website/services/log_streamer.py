import asyncio
import re
import subprocess
import time
import uuid
import os
from pathlib import Path
from typing import AsyncGenerator

from services.agent_monitor import AGENTS, AGENTS_BASE_DIR, set_running, clear_running

REPORTS_DIR = Path(os.environ.get("REPORTS_DIR", "/agents-hq/reports"))

_SAFE_ARG_RE = re.compile(r'^[A-Za-z0-9 ./:_@?=&%+,\-\[\]{}#!*]+$')
_ARG_MAX_LEN = 512


def _validate_subprocess_arg(value: str, name: str) -> str:
    """Allowlist-validate a user-supplied string before it enters a subprocess command."""
    if len(value) > _ARG_MAX_LEN:
        raise ValueError(f"{name} exceeds {_ARG_MAX_LEN} characters")
    if any(c in value for c in ("\x00", "\n", "\r")):
        raise ValueError(f"{name} contains invalid characters")
    if not _SAFE_ARG_RE.match(value):
        raise ValueError(f"{name} contains disallowed characters")
    return value


def _find_new_report(since_ts: float) -> str | None:
    if not REPORTS_DIR.exists():
        return None
    candidates = [
        f for f in REPORTS_DIR.glob("*.md")
        if f.stat().st_mtime >= since_ts
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda f: f.stat().st_mtime).name


def _try_alert(since_ts: float) -> None:
    try:
        report = _find_new_report(since_ts)
        if report:
            from services.alerter import check_and_alert
            check_and_alert(report)
    except Exception as e:
        print(f"[ALERT] post-run check failed: {e}")

# job_id -> {"process": Popen, "queue": asyncio.Queue, "agent_id": str}
_jobs: dict[str, dict] = {}


async def spawn_agent(agent_id: str, params: dict) -> str:
    agent = AGENTS.get(agent_id)
    if not agent:
        raise ValueError(f"Unknown agent: {agent_id}")

    job_id = str(uuid.uuid4())[:8]

    if agent["type"] == "webhook":
        job_id = await _spawn_via_webhook(agent_id, agent, params, job_id)
    elif agent["type"] == "subprocess":
        job_id = await _spawn_subprocess(agent_id, agent, params, job_id)
    else:
        raise ValueError(f"Agent {agent_id} cannot be triggered (type: {agent['type']})")

    set_running(agent_id, job_id)
    return job_id


async def _spawn_via_webhook(agent_id: str, agent: dict, params: dict, job_id: str) -> str:
    import json
    import urllib.request

    port = agent["port"]
    path = agent["webhook_path"]
    url = f"http://localhost:{port}{path}"

    body = json.dumps(params).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={
            "Content-Type": "application/json",
            "X-AHQ-Token": os.environ.get("AGENT_WEBHOOK_TOKEN", ""),
        },
        method="POST",
    )

    q: asyncio.Queue = asyncio.Queue()
    _jobs[job_id] = {"queue": q, "agent_id": agent_id, "type": "webhook"}

    async def _fire():
        start_ts = time.time()
        try:
            await q.put(f"[TRIGGER] POST {url} body={json.dumps(params)}")
            loop = asyncio.get_event_loop()
            resp = await loop.run_in_executor(None, lambda: urllib.request.urlopen(req, timeout=300))
            data = json.loads(resp.read())
            result_text = data.get("result", data.get("status", str(data)))
            for line in str(result_text).splitlines():
                await q.put(line)
            await q.put("[DONE]")
        except Exception as e:
            await q.put(f"[ERROR] {e}")
            await q.put("[DONE]")
        finally:
            clear_running(agent_id)
            _try_alert(start_ts)

    asyncio.create_task(_fire())
    return job_id


async def _spawn_subprocess(agent_id: str, agent: dict, params: dict, job_id: str) -> str:
    script = agent.get("script")
    if not script:
        raise ValueError(f"No script for agent {agent_id}")

    base_dir = Path(AGENTS_BASE_DIR).resolve()
    script_path = (base_dir / script).resolve()
    if base_dir not in script_path.parents:
        raise ValueError(f"Invalid script path for agent {agent_id}")

    cmd = ["python3", str(script_path)]

    target = params.get("target", "")
    if target:
        cmd += ["--target", _validate_subprocess_arg(target, "target")]

    since = params.get("since")
    if since is not None:
        since_int = int(since)
        if since_int < 0 or since_int > 24 * 365:
            raise ValueError("since is out of allowed range")
        cmd += ["--since", str(since_int)]

    q: asyncio.Queue = asyncio.Queue()

    env = os.environ.copy()
    env_file = Path(AGENTS_BASE_DIR) / "agent_01_osint" / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                env[k.strip()] = v.strip().strip('"').strip("'")

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )

    _jobs[job_id] = {"queue": q, "process": process, "agent_id": agent_id, "type": "subprocess"}

    async def _reader():
        start_ts = time.time()
        loop = asyncio.get_event_loop()
        try:
            while True:
                line = await loop.run_in_executor(None, process.stdout.readline)
                if not line:
                    break
                await q.put(line.rstrip())
        finally:
            process.wait()
            await q.put("[DONE]")
            clear_running(agent_id)
            _try_alert(start_ts)

    asyncio.create_task(_reader())
    return job_id


async def stream_job(job_id: str) -> AsyncGenerator[str, None]:
    job = _jobs.get(job_id)
    if not job:
        yield "data: [ERROR] Job not found\n\n"
        yield "data: [DONE]\n\n"
        return

    q = job["queue"]
    while True:
        try:
            line = await asyncio.wait_for(q.get(), timeout=60.0)
            yield f"data: {line}\n\n"
            if line == "[DONE]":
                break
        except asyncio.TimeoutError:
            yield "data: [HEARTBEAT]\n\n"


LOGS_DIR = REPORTS_DIR / "logs"
_AGENT_ID_RE = re.compile(r"^\d{2}$")


async def stream_agent_log(agent_id: str) -> AsyncGenerator[str, None]:
    """Tail reports/logs/agent<NN>.log (written by each agent, see tools/event_log.py)."""
    if not _AGENT_ID_RE.match(agent_id):
        yield "data: [ERROR] bad agent id\n\n"
        return
    path = LOGS_DIR / f"agent{agent_id}.log"
    if not path.exists():
        yield "data: No log yet for this agent (it writes reports/logs/ after its first start)\n\n"
        yield "data: [DONE]\n\n"
        return
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 8192))
        if size > 8192:
            f.readline()
        for line in f.read().splitlines()[-50:]:
            yield f"data: {line}\n\n"
        idle = 0.0
        while True:
            line = f.readline()
            if line:
                idle = 0.0
                yield f"data: {line.rstrip()}\n\n"
                continue
            await asyncio.sleep(1.0)
            idle += 1.0
            if idle >= 60.0:
                idle = 0.0
                yield "data: [HEARTBEAT]\n\n"
            try:
                if path.stat().st_size < f.tell():
                    f.seek(0)
            except FileNotFoundError:
                break
