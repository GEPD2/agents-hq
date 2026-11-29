"""
Which Ollama model the agents use, chosen by the operator from the models installed.

Order of precedence, read on every call so a change applies to the next run without restarts:
  1. runtime/config/llm.json  {"agent_model": "...", "rag_model": "..."}  (control panel Settings
     or `python3 setup_stack.py models --set NAME`)
  2. AGENT_MODEL / RAG_MODEL environment variables
  3. the agent's built-in default (qwen2.5:14b, phi3:mini for agent_03 query.py)

installed_models() lists what Ollama has (GET /api/tags), so a choice can be checked
before it is saved.

Nothing here ever loads a model. The operator warms a model up (and stops it) in the control panel;
agents only run while their chosen model is loaded (GET /api/ps), otherwise require_loaded() raises.
Every agent call passes keep_alive -1 so it never shortens the "loaded until Stop" setting.
"""

import json
import os
import re
import time
import urllib.request
from pathlib import Path

CONFIG_FILE = Path(__file__).resolve().parent.parent / "runtime" / "config" / "llm.json"
# One place for the Ollama address and the fallback models (lab audit 2026-11-28: the address was written in
# 3 forms and the default model in 12 places). 127.0.0.1, not "localhost", which can resolve to ::1.
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "127.0.0.1")
OLLAMA_PORT = int(os.environ.get("OLLAMA_PORT", "11434"))
OLLAMA_URL = os.environ.get("OLLAMA_URL", f"http://{OLLAMA_HOST}:{OLLAMA_PORT}")
DEFAULT_AGENT_MODEL = "qwen2.5:14b"   # used only when nothing is chosen in the panel and AGENT_MODEL is unset
DEFAULT_RAG_MODEL = "phi3:mini"
_NAME_RE = re.compile(r"^[A-Za-z0-9._:/\-]{1,128}$")
KEYS = {"agent": ("agent_model", "AGENT_MODEL"), "rag": ("rag_model", "RAG_MODEL")}


def _read() -> dict:
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError, OSError):
        return {}


def model(kind: str, default: str) -> str:
    key, env = KEYS[kind]
    chosen = str(_read().get(key) or "").strip()
    if chosen and _NAME_RE.match(chosen):
        return chosen
    return (os.environ.get(env) or "").strip() or default


def agent_model(default: str = DEFAULT_AGENT_MODEL) -> str:
    return model("agent", default)


def rag_model(default: str = "phi3:mini") -> str:
    return model("rag", default)


def installed_models(timeout: int = 5) -> list[dict]:
    """[{"name", "size_gb", "family", "parameters", "quantization"}] sorted by name."""
    with urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=timeout) as r:
        data = json.loads(r.read())
    out = []
    for m in data.get("models", []):
        d = m.get("details") or {}
        out.append({
            "name": m.get("name") or m.get("model"),
            "size_gb": round((m.get("size") or 0) / 1e9, 1),
            "family": d.get("family"),
            "parameters": d.get("parameter_size"),
            "quantization": d.get("quantization_level"),
        })
    return sorted((m for m in out if m["name"]), key=lambda m: m["name"])


def set_model(kind: str, name: str, installed: list[str] | None = None) -> None:
    """Save the choice. Refuses names that Ollama does not have installed."""
    if kind not in KEYS:
        raise ValueError("kind must be 'agent' or 'rag'")
    if not _NAME_RE.match(name or ""):
        raise ValueError("invalid model name")
    names = installed if installed is not None else [m["name"] for m in installed_models()]
    if name not in names:
        raise ValueError(f"model {name!r} is not installed in Ollama (ollama pull {name})")
    data = _read()
    data[KEYS[kind][0]] = name
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, CONFIG_FILE)


def loaded_models(timeout: int = 5) -> list[str]:
    """Names of the models Ollama has in memory right now (GET /api/ps)."""
    with urllib.request.urlopen(f"{OLLAMA_URL}/api/ps", timeout=timeout) as r:
        data = json.loads(r.read())
    return [m.get("name") or m.get("model") for m in data.get("models", []) if m.get("name") or m.get("model")]


def require_loaded(kind: str = "agent", default: str | None = None) -> str:
    """The chosen model, if it is loaded. Otherwise raise: agents never load a model themselves."""
    name = model(kind, default or (DEFAULT_AGENT_MODEL if kind == "agent" else DEFAULT_RAG_MODEL))
    try:
        loaded = loaded_models()
    except Exception as e:
        raise RuntimeError(f"Ollama not reachable at {OLLAMA_URL}: {e}") from e
    if name not in loaded:
        raise RuntimeError(f"Model {name} is stopped: warm it up in Settings > LLM model")
    return name


_caps: dict[str, list[str]] = {}


def capabilities(name: str, timeout: int = 5) -> list[str]:
    """Model capabilities from POST /api/show (e.g. completion, tools, thinking, embedding), cached."""
    if name not in _caps:
        req = urllib.request.Request(f"{OLLAMA_URL}/api/show", data=json.dumps({"model": name}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                _caps[name] = list(json.loads(r.read()).get("capabilities") or [])
        except Exception:
            return []
    return _caps[name]


def call_options(name: str) -> dict:
    """Extra fields for every agent chat call: keep the model loaded until Stop, and turn off the
    separate thinking pass of thinking models (ReAct steps need the answer, not a long monologue)."""
    opts = {"keep_alive": -1}
    if "thinking" in capabilities(name):
        opts["think"] = False
    return opts


# Limits for every agent reply. Without num_predict a looping model never stops (lab result-005:
# 11 minutes of the same two sentences), and urllib's timeout is per read, not per reply.
# num_ctx: Ollama's default window is 4096 tokens. Agents 07-10 send up to 45 items plus instructions
# (Agent-09's first request alone is about 3,900 tokens) and the 1,536-token reply shares the window, so the
# start of the prompt (rules, labels, items) was silently dropped (lab, 2026-11-28). Override with LLM_NUM_CTX.
# Every caller (all agents, website warm-up and chat) must ask for the SAME window: Ollama reloads the
# model whenever num_ctx changes, so mixed values reload 13 GB between agents.
NUM_CTX = int(os.environ.get("LLM_NUM_CTX", "12288"))
# temperature 0.1 as agents 01/02/03/05/06 already use: 07-10 ran at the model default (~0.6-0.7), which
# made figures drift from the items (lab audit 2026-11-28).
# num_predict: a full report sent as one JSON string in file_write needs ~3,000 tokens; at 1536 the reply was
# cut and the report came out empty or headings-only (lab audit 2026-11-28, A5). Override with LLM_NUM_PREDICT.
NUM_PREDICT = int(os.environ.get("LLM_NUM_PREDICT", "3072"))
GEN_OPTIONS = {"num_predict": NUM_PREDICT, "repeat_penalty": 1.1, "num_ctx": NUM_CTX, "temperature": 0.1}
CALL_DEADLINE = int(os.environ.get("LLM_CALL_DEADLINE", "300"))


def stop_requested_at(kind: str = "agent") -> float:
    """Epoch seconds of the operator's last Stop for this kind (written by the panel), or 0."""
    try:
        return float(_read().get(f"{kind}_stop_at") or 0)
    except (TypeError, ValueError):
        return 0.0


class CallGuard:
    """Call check() while reading a streamed reply: raises when the reply runs past CALL_DEADLINE or the
    operator pressed Stop after the call began. Raising inside the read closes the connection, which is
    what makes Ollama abandon the generation and finally unload the model."""

    def __init__(self, kind: str = "agent", deadline: int | None = None):
        self.kind = kind
        self.deadline = deadline or CALL_DEADLINE
        self.t0 = time.monotonic()
        self.wall0 = time.time()
        self._next_flag_check = 0.0

    def check(self) -> None:
        now = time.monotonic()
        if now - self.t0 > self.deadline:
            raise RuntimeError(f"LLM reply exceeded {self.deadline} s, aborted")
        if now >= self._next_flag_check:
            self._next_flag_check = now + 2.0
            if stop_requested_at(self.kind) > self.wall0:
                raise RuntimeError("stopped by the operator (Settings > LLM model > Stop)")
