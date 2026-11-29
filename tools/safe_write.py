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


LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def unescape_if_needed(content: str) -> str:
    """Some models send file_write content still JSON-escaped: no real newline, many literal \\n.
    That renders as one run-on paragraph, so turn the escapes back into characters."""
    literal, real = content.count("\\n"), content.count("\n")
    # all escaped, or mostly escaped with a few real breaks mixed in (lab result-010, Agent-08)
    if literal >= 2 and (real == 0 or literal >= 3 and literal >= real):
        return content.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
    return content


def priority_comment(counts: dict) -> str:
    """Machine-readable tier counts from the agent's own scoring; the panel reads this instead of
    counting the words CRITICAL / HIGH in headings."""
    return "<!-- agents-hq priority: " + " ".join(f"{k}={int(counts.get(k, 0))}" for k in LEVELS) + " -->"


def write_report(reports_dir: Path, filename: str, content: str, prefix: str,
                 priority: dict | None = None, unescape: bool = True) -> Path:
    """unescape=False for content that report_builder.compose already repaired: a second pass over the whole
    report would also rewrite literal "\\n" inside quoted items (lab audit 2026-11-28)."""
    if unescape:
        content = unescape_if_needed(content)
    if priority is not None:
        content = content.rstrip("\n") + "\n\n" + priority_comment(priority) + "\n"
    path = safe_report_path(reports_dir, filename, prefix)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
