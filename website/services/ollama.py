import json
import os
import re
import threading
import time
import urllib.request

# must equal tools/llm_config.NUM_CTX (Ollama reloads the model when the window changes)
NUM_CTX = int(os.environ.get("LLM_NUM_CTX", "12288"))
from pathlib import Path

# Mirrors tools/llm_config.py (the website image has no tools/); tests/test_llm_config.py checks they agree.
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "127.0.0.1")
OLLAMA_PORT = int(os.environ.get("OLLAMA_PORT", "11434"))
DEFAULT_AGENT_MODEL = "qwen2.5:14b"
DEFAULT_RAG_MODEL = "phi3:mini"
# the same fallback the agents use: AGENT_MODEL from the root .env, else the built-in default
OLLAMA_MODEL = os.environ.get("AGENT_MODEL") or os.environ.get("OLLAMA_MODEL") or DEFAULT_AGENT_MODEL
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
            out.append({"name": name, "size": m.get("size") or 0, "size_gb": round((m.get("size") or 0) / 1e9, 1),
                        "family": d.get("family"), "parameters": d.get("parameter_size"),
                        "quantization": d.get("quantization_level")})
    return sorted(out, key=lambda m: m["name"])


def _update_config(values: dict) -> None:
    try:
        data = json.loads(LLM_CONFIG.read_text(encoding="utf-8"))
        data = data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        data = {}
    data.update(values)
    LLM_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = LLM_CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, LLM_CONFIG)


def set_model(kind: str, name: str) -> None:
    if kind not in KEYS:
        raise ValueError("kind must be 'agent' or 'rag'")
    if not _NAME_RE.match(name or ""):
        raise ValueError("invalid model name")
    if name not in {m["name"] for m in installed_models()}:
        raise ValueError(f"model {name!r} is not installed in Ollama (ollama pull {name})")
    _update_config({KEYS[kind]: name})


# Warm-up / stop. Nothing is ever loaded automatically: only these two calls change what Ollama holds.
# The source of truth for "loaded" is GET /api/ps; the phase below only covers the seconds of a load.
GPU_VRAM_GB = float(os.environ.get("GPU_VRAM_GB") or 0)
_phase: dict[str, dict] = {}
_lock = threading.Lock()
_caps: dict[str, list[str]] = {}


def _post(path: str, body: dict, timeout: int = 30) -> dict:
    req = urllib.request.Request(f"http://{OLLAMA_HOST}:{OLLAMA_PORT}{path}", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def loaded(timeout: int = 5) -> list[dict]:
    """Models in memory now (GET /api/ps): name, total size, part in VRAM, part in RAM, expiry."""
    with urllib.request.urlopen(f"http://{OLLAMA_HOST}:{OLLAMA_PORT}/api/ps", timeout=timeout) as r:
        data = json.loads(r.read())
    out = []
    for m in data.get("models", []):
        size, vram = m.get("size") or 0, m.get("size_vram") or 0
        out.append({"name": m.get("name") or m.get("model"), "size_gb": round(size / 1e9, 1),
                    "vram_gb": round(vram / 1e9, 1), "ram_gb": round((size - vram) / 1e9, 1),
                    "expires_at": m.get("expires_at")})
    return out


def capabilities(name: str) -> list[str]:
    if name not in _caps:
        try:
            _caps[name] = list(_post("/api/show", {"model": name}, timeout=10).get("capabilities") or [])
        except Exception:
            return []
    return _caps[name]


def memory() -> dict:
    """Host RAM from /proc/meminfo (the website shares the host's kernel), VRAM from GPU_VRAM_GB."""
    info = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            if k in ("MemTotal", "MemAvailable"):
                info[k] = int(v.split()[0]) * 1024
    except OSError:
        pass
    return {"ram_total_gb": round(info.get("MemTotal", 0) / 1e9, 1),
            "ram_available_gb": round(info.get("MemAvailable", 0) / 1e9, 1),
            "vram_gb": GPU_VRAM_GB}


def phase(kind: str) -> dict:
    """idle | warming | ready | error for one kind, reconciled with /api/ps."""
    name = chosen_models().get(kind)
    with _lock:
        st = dict(_phase.get(kind) or {})
    if st.get("phase") == "warming":
        return st
    try:
        is_loaded = bool(name) and name in {m["name"] for m in loaded()}
    except Exception as e:
        return {"phase": "error", "model": name, "error": f"Ollama not reachable: {e}"}
    if is_loaded:
        return {"phase": "ready", "model": name}
    if st.get("phase") == "error" and st.get("model") == name:
        return st
    return {"phase": "stopped", "model": name}


def _unload(name: str) -> None:
    _post("/api/generate", {"model": name, "keep_alive": 0}, timeout=60)


def warm(kind: str, name: str, force: bool = False) -> dict:
    """Validate, save the choice, unload this kind's previous model, then load the new one in the
    background (keep_alive -1: stays until Stop). Raises ValueError for a refusal the UI can show."""
    if kind not in KEYS:
        raise ValueError("kind must be 'agent' or 'rag'")
    models = {m["name"]: m for m in installed_models()}
    if name not in models:
        raise ValueError(f"model {name!r} is not installed in Ollama")
    caps = capabilities(name)
    if caps and "completion" not in caps:
        raise ValueError(f"{name} cannot generate text (capabilities: {', '.join(caps)})")
    with _lock:
        if (_phase.get(kind) or {}).get("phase") == "warming":
            raise ValueError("a warm-up is already running")
    previous = chosen_models().get(kind)
    in_memory = {m["name"]: m for m in loaded()}
    freed = in_memory[previous]["size_gb"] if previous in in_memory and previous != name else 0
    mem = memory()
    need = round(models[name]["size"] / 1e9, 1)
    have = round(mem["ram_available_gb"] + mem["vram_gb"] + freed, 1)
    if name not in in_memory and need > have and not force:
        raise ValueError(f"needs about {need} GB, about {have} GB free (RAM + VRAM); load anyway?|fit")
    set_model(kind, name)
    with _lock:
        _phase[kind] = {"phase": "warming", "model": name, "started": time.time()}

    def run():
        try:
            if freed:
                _unload(previous)
            # same num_ctx as the agents, or their first call reloads the model (tools/llm_config.NUM_CTX)
            _post("/api/generate", {"model": name, "keep_alive": -1, "options": {"num_ctx": NUM_CTX}}, timeout=900)
            with _lock:
                _phase[kind] = {"phase": "ready", "model": name}
        except Exception as e:
            with _lock:
                _phase[kind] = {"phase": "error", "model": name, "error": str(e)[:300]}

    threading.Thread(target=run, daemon=True).start()
    return {"phase": "warming", "model": name, "need_gb": need, "free_gb": have}


def stop(kind: str) -> dict:
    """Unload this kind's model (keep_alive 0). Agents are blocked until the next warm-up."""
    if kind not in KEYS:
        raise ValueError("kind must be 'agent' or 'rag'")
    name = chosen_models().get(kind)
    if not name:
        raise ValueError("no model chosen")
    # Agents read this mark while streaming and drop their connection within about 2 s; Ollama only
    # unloads a model after its in-flight request ends, so the mark is what makes Stop take effect.
    _update_config({f"{kind}_stop_at": time.time()})
    _unload(name)
    with _lock:
        _phase[kind] = {"phase": "stopped", "model": name}
    return {"phase": "stopped", "model": name}


_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)


def chat(messages: list[dict], model: str | None = None, timeout: int = 240) -> str:
    """Non-streaming chat call to Ollama. Returns assistant text, <think> stripped.
    Uses the model only if it is already loaded: the panel never loads one implicitly."""
    model = model or current_model()
    try:
        if model not in {m["name"] for m in loaded()}:
            return f"[OLLAMA] Model {model} is stopped: warm it up in Settings > LLM model"
    except Exception as e:
        return f"[OLLAMA] Error: {e}"
    payload = json.dumps({
        "model": model,
        "keep_alive": -1,
        "options": {"num_ctx": NUM_CTX},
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
