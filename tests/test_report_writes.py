"""Every agent writes LLM-named reports through tools/safe_write.write_report (lab audit 2026-11-28:
agents 01, 05 and 06 wrote with their own regex, without the resolve check, prefix or unescape)."""

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load(rel):
    spec = importlib.util.spec_from_file_location(rel.replace("/", "_"), ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_report_tool_uses_safe_write():
    for f in sorted(ROOT.glob("agent_*/*.py")):
        src = f.read_text(encoding="utf-8")
        for m in re.finditer(r"\ndef (tool_file_write\w*)\(.*?(?=\ndef |\Z)", src, re.S):
            assert "write_report(" in m.group(0), f"{f.name}: {m.group(1)} bypasses safe_write"


def test_agent05_name_from_llm_is_confined(tmp_path, monkeypatch):
    a5 = _load("agent_05_redteam/agent_05_redteam.py")
    monkeypatch.setattr(a5, "REPORTS_DIR", tmp_path)
    out = a5.tool_file_write("../../etc/cron.d/x", "# R\\n\\nline one\\nline two")
    written = list(tmp_path.iterdir())
    assert len(written) == 1 and written[0].name.startswith("REDTEAM_") and "Saved" in out
    assert written[0].read_text().count("\n") >= 3          # escaped newlines repaired


def test_agent06_report_keeps_re_prefix(tmp_path, monkeypatch):
    a6 = _load("agent_06_ghidra/agent_06_ghidra.py")
    monkeypatch.setattr(a6, "REPORTS_DIR", tmp_path)
    a6.tool_file_write("/samples/../ls", "# R\n", "fast")
    assert [p.name.startswith("re_fast_ls_") for p in tmp_path.iterdir()] == [True]
