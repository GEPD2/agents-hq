"""
Which Ollama model the agents use, chosen by the operator from the models installed.

Order of precedence, read on every call so a change applies to the next run without restarts:
  1. runtime/config/llm.json  {"agent_model": "...", "rag_model": "..."}  (control panel Settings
     or `python3 setup_stack.py models --set NAME`)
  2. AGENT_MODEL / RAG_MODEL environment variables
  3. the agent's built-in default (qwen2.5:14b, phi3:mini for agent_03 query.py)

installed_models() lists what Ollama has (GET /api/tags), so a choice can be checked
before it is saved.
"""

import json
import os
import re
import urllib.request
from pathlib import Path

CONFIG_FILE = Path(__file__).resolve().parent.parent / "runtime" / "config" / "llm.json"
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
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


def agent_model(default: str = "qwen2.5:14b") -> str:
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
