"""PRIVACY.md must name every external host the code can contact or link to, so the declaration cannot fall
behind the code (2026-11-29: the panel's Yahoo Finance call was missing from the old text)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCANNED = ["agent_01_osint", "agent_02_task", "agent_03_rag", "agent_04_orchestrator", "agent_05_redteam",
           "agent_06_ghidra", "agent_07_crypto", "agent_08_news_intel", "agent_09_market_intel",
           "agent_10_darkweb", "website/services", "website/routers", "tools"]
_HOST = re.compile(r"https?://([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})", re.I)
_LOCAL = {"localhost", "www.w3.org"}


def code_hosts() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for d in SCANNED:
        for p in sorted((ROOT / d).rglob("*.py")):
            if "venv" in p.parts or p.name.startswith("test_"):
                continue
            for h in _HOST.findall(p.read_text(encoding="utf-8", errors="replace")):
                h = h.lower()
                if h not in _LOCAL and not h.endswith(".onion"):
                    out.setdefault(d, set()).add(h)
    return out


def test_privacy_doc_names_every_external_host():
    doc = (ROOT / "PRIVACY.md").read_text(encoding="utf-8").lower()
    missing = {d: sorted(h for h in hosts if f"`{h}`" not in doc) for d, hosts in code_hosts().items()}
    missing = {d: h for d, h in missing.items() if h}
    assert not missing, f"add these hosts to the appendix of PRIVACY.md: {missing}"
