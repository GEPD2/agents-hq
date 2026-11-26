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
