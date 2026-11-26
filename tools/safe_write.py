"""
Write an agent report inside REPORTS_DIR only.

The filename often comes from the LLM, and the LLM reads untrusted text
(paste sites, leak posts, news feeds). A prompt injection could ask for
"../evidence/custody.jsonl" or an absolute path. This reduces the name to a
safe basename, forces the agent's prefix and extension, and refuses any path
that resolves outside the reports directory.
"""

import re
from pathlib import Path

_UNSAFE = re.compile(r"[^A-Za-z0-9_.\-]")
_ALLOWED_EXT = (".md", ".txt")


def safe_report_path(reports_dir: Path, filename: str, prefix: str) -> Path:
    base = Path(str(filename).replace("\\", "/")).name
    base = _UNSAFE.sub("_", base).lstrip(".")[:150] or "report"
    if not base.lower().endswith(_ALLOWED_EXT):
        base += ".md"
    if not base.upper().startswith(prefix.upper()):
        base = f"{prefix}{base}"
    root = Path(reports_dir).resolve()
    path = (root / base).resolve()
    if path.parent != root:
        raise ValueError("report path escapes the reports directory")
    return path


def write_report(reports_dir: Path, filename: str, content: str, prefix: str) -> Path:
    path = safe_report_path(reports_dir, filename, prefix)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
