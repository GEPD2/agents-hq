import json

import pytest

import llm_config


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_config, "CONFIG_FILE", tmp_path / "llm.json")
    monkeypatch.delenv("AGENT_MODEL", raising=False)
    monkeypatch.delenv("RAG_MODEL", raising=False)
    return tmp_path / "llm.json"


def test_default_then_env_then_file(cfg, monkeypatch):
    assert llm_config.agent_model() == "qwen2.5:14b"
    monkeypatch.setenv("AGENT_MODEL", "llama3.1:8b")
    assert llm_config.agent_model() == "llama3.1:8b"
    cfg.write_text(json.dumps({"agent_model": "qwen3-30b-iq3:latest"}))
    assert llm_config.agent_model() == "qwen3-30b-iq3:latest"
    assert llm_config.rag_model() == "phi3:mini"


def test_empty_env_is_unset(monkeypatch):
    monkeypatch.setenv("AGENT_MODEL", "")
    assert llm_config.agent_model() == "qwen2.5:14b"


def test_bad_name_in_file_is_ignored(cfg):
    cfg.write_text(json.dumps({"agent_model": "x; rm -rf /"}))
    assert llm_config.agent_model() == "qwen2.5:14b"


def test_set_model_only_installed(cfg):
    llm_config.set_model("agent", "qwen3-30b-iq3:latest", ["qwen3-30b-iq3:latest"])
    assert json.loads(cfg.read_text())["agent_model"] == "qwen3-30b-iq3:latest"
    with pytest.raises(ValueError, match="not installed"):
        llm_config.set_model("agent", "qwen2.5:14b", ["qwen3-30b-iq3:latest"])
    with pytest.raises(ValueError):
        llm_config.set_model("other", "qwen3-30b-iq3:latest", ["qwen3-30b-iq3:latest"])
    llm_config.set_model("rag", "qwen3-30b-iq3:latest", ["qwen3-30b-iq3:latest"])
    data = json.loads(cfg.read_text())
    assert data == {"agent_model": "qwen3-30b-iq3:latest", "rag_model": "qwen3-30b-iq3:latest"}


class _Resp:
    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_ollama(monkeypatch, loaded=(), caps=("completion",)):
    seen = []

    def urlopen(req, timeout=None):
        url = req if isinstance(req, str) else req.full_url
        seen.append(url)
        if url.endswith("/api/ps"):
            return _Resp(json.dumps({"models": [{"name": n} for n in loaded]}).encode())
        if url.endswith("/api/show"):
            return _Resp(json.dumps({"capabilities": list(caps)}).encode())
        raise AssertionError(f"llm_config must never call {url}")
    monkeypatch.setattr(llm_config.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(llm_config, "_caps", {})
    return seen


def test_require_loaded_refuses_stopped_model(cfg, monkeypatch):
    cfg.write_text(json.dumps({"agent_model": "qwen3-30b-iq3:latest"}))
    _fake_ollama(monkeypatch, loaded=[])
    with pytest.raises(RuntimeError, match="is stopped"):
        llm_config.require_loaded()


def test_require_loaded_returns_loaded_model(cfg, monkeypatch):
    cfg.write_text(json.dumps({"agent_model": "qwen3-30b-iq3:latest"}))
    _fake_ollama(monkeypatch, loaded=["qwen3-30b-iq3:latest"])
    assert llm_config.require_loaded() == "qwen3-30b-iq3:latest"


def test_require_loaded_when_ollama_down(monkeypatch):
    def down(*a, **k):
        raise OSError("connection refused")
    monkeypatch.setattr(llm_config.urllib.request, "urlopen", down)
    with pytest.raises(RuntimeError, match="not reachable"):
        llm_config.require_loaded()


def test_call_options_keep_alive_and_think(monkeypatch):
    _fake_ollama(monkeypatch, caps=("completion", "tools", "thinking"))
    assert llm_config.call_options("q3") == {"keep_alive": -1, "think": False}
    _fake_ollama(monkeypatch, caps=("completion",))
    assert llm_config.call_options("plain") == {"keep_alive": -1}


def test_set_model_never_loads(cfg, monkeypatch):
    seen = _fake_ollama(monkeypatch)
    llm_config.set_model("agent", "m:1", ["m:1"])
    assert not any("generate" in u or "chat" in u for u in seen)


def test_call_guard_deadline(monkeypatch):
    g = llm_config.CallGuard(deadline=5)
    g.t0 -= 10
    with pytest.raises(RuntimeError, match="exceeded 5 s"):
        g.check()


def test_call_guard_operator_stop(cfg):
    g = llm_config.CallGuard()
    g.check()                                   # no stop mark yet
    cfg.write_text(json.dumps({"agent_stop_at": g.wall0 + 1}))
    g._next_flag_check = 0
    with pytest.raises(RuntimeError, match="stopped by the operator"):
        g.check()


def test_old_stop_mark_does_not_cancel_new_call(cfg):
    import time
    cfg.write_text(json.dumps({"agent_stop_at": time.time() - 60}))
    llm_config.CallGuard().check()


def test_gen_options_cap_reply_length():
    # capped, and leaves at least two thirds of the window for the prompt
    assert 2048 <= llm_config.GEN_OPTIONS["num_predict"] <= llm_config.NUM_CTX // 3
    assert llm_config.GEN_OPTIONS["repeat_penalty"] > 1.0


def test_one_context_window_everywhere():
    """Ollama reloads the model when num_ctx changes, so every caller must use llm_config.NUM_CTX."""
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    assert llm_config.GEN_OPTIONS["num_ctx"] == llm_config.NUM_CTX >= 8192
    for f in list(root.glob("agent_*/*.py")) + [root / "website" / "services" / "ollama.py"]:
        for m in re.finditer(r'"num_ctx"\s*:\s*([^,}\n]+)', f.read_text(encoding="utf-8")):
            assert m.group(1).strip() == "NUM_CTX", f"{f.name}: num_ctx {m.group(1)}"


def test_agent_temperature_is_low():
    # agents 07-10 ran at the model default (~0.6-0.7); figures drifted from the items (lab audit 2026-11-28)
    assert llm_config.GEN_OPTIONS["temperature"] <= 0.2


def test_website_mirrors_llm_config():
    """The website image has no tools/, so it keeps a copy of these values; they must not drift."""
    import re
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "website" / "services" / "ollama.py").read_text(encoding="utf-8")
    assert f'DEFAULT_AGENT_MODEL = "{llm_config.DEFAULT_AGENT_MODEL}"' in src
    assert f'DEFAULT_RAG_MODEL = "{llm_config.DEFAULT_RAG_MODEL}"' in src
    assert re.search(r'LLM_NUM_CTX", "(\d+)"', src).group(1) == str(llm_config.NUM_CTX)
    assert 'OLLAMA_HOST", "127.0.0.1"' in src and llm_config.OLLAMA_HOST == "127.0.0.1"


def test_agents_take_address_and_default_model_from_llm_config():
    import re
    from pathlib import Path
    for f in Path(__file__).resolve().parent.parent.glob("agent_*/*.py"):
        src = f.read_text(encoding="utf-8")
        assert not re.search(r'^OLLAMA_HOST\s*=\s*"', src, re.M), f.name
        assert not re.search(r'^(AGENT|RAG)_MODEL_DEFAULT\s*=\s*"', src, re.M), f.name
