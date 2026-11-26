import json
import os
import re
import urllib.request
from pathlib import Path

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "localhost")
OLLAMA_PORT = int(os.environ.get("OLLAMA_PORT", "11434"))
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:14b")
# Same choice file the agents read (tools/llm_config.py); written from Settings > LLM model.
LLM_CONFIG = Path(os.environ.get("AGENTS_BASE_DIR", "/agents-hq")) / "runtime" / "config" / "llm.json"
_NAME_RE = re.compile(r"^[A-Za-z0-9._:/\-]{1,128}$")
KEYS = {"agent": "agent_model", "rag": "rag_model"}


def chosen_models() -> dict:
    try:
        data = json.loads(LLM_CONFIG.read_text(encoding="utf-8"))
        return {k: data.get(v) for k, v in KEYS.items()} if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError, OSError):
        return {}


def current_model() -> str:
    m = chosen_models().get("agent") or ""
    return m if _NAME_RE.match(m) else OLLAMA_MODEL


def installed_models(timeout: int = 5) -> list[dict]:
    """Models Ollama has installed (GET /api/tags)."""
    with urllib.request.urlopen(f"http://{OLLAMA_HOST}:{OLLAMA_PORT}/api/tags", timeout=timeout) as r:
        data = json.loads(r.read())
    out = []
    for m in data.get("models", []):
        d = m.get("details") or {}
        name = m.get("name") or m.get("model")
        if name:
            out.append({"name": name, "size_gb": round((m.get("size") or 0) / 1e9, 1),
                        "family": d.get("family"), "parameters": d.get("parameter_size"),
                        "quantization": d.get("quantization_level")})
    return sorted(out, key=lambda m: m["name"])


def set_model(kind: str, name: str) -> None:
    if kind not in KEYS:
        raise ValueError("kind must be 'agent' or 'rag'")
    if not _NAME_RE.match(name or ""):
        raise ValueError("invalid model name")
    if name not in {m["name"] for m in installed_models()}:
        raise ValueError(f"model {name!r} is not installed in Ollama (ollama pull {name})")
    try:
        data = json.loads(LLM_CONFIG.read_text(encoding="utf-8"))
        data = data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        data = {}
    data[KEYS[kind]] = name
    LLM_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = LLM_CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, LLM_CONFIG)

_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)


def chat(messages: list[dict], model: str | None = None, timeout: int = 240) -> str:
    """Non-streaming chat call to Ollama. Returns assistant text, <think> stripped."""
    payload = json.dumps({
        "model": model or current_model(),
        "messages": messages,
        "stream": True,
    }).encode()
    req = urllib.request.Request(
        f"http://{OLLAMA_HOST}:{OLLAMA_PORT}/api/chat",
        data=payload, headers={"Content-Type": "application/json"}, method="POST",
    )
    full = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for raw in resp:
                line = raw.decode().strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    full += obj.get("message", {}).get("content", "")
                except json.JSONDecodeError:
                    pass
    except Exception as e:
        return f"[OLLAMA] Error: {e}"
    return _THINK_RE.sub("", full).strip()


def is_available() -> bool:
    try:
        url = f"http://{OLLAMA_HOST}:{OLLAMA_PORT}/api/tags"
        with urllib.request.urlopen(url, timeout=3) as r:
            return r.status == 200
    except Exception:
        return False
