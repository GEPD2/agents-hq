"""House rule: code stays readable, no decorative separators (runs of ---, ===, +++,
box-drawing characters) and no em-dash. Functional markdown tables, PEM markers and
the '---' join strings the LLM reads are allowed."""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT = {".py", ".js", ".css", ".html", ".yml", ".yaml", ".sql", ".sh", ".conf"}
BAD = re.compile(r"(-{3,}|={3,}|\+{3,}|[─━═╔╗╚╝╠╣║│┌┐└┘├┤┬┴┼]|—)")
ALLOWED = (
    re.compile(r"\|-{2,}"),                # markdown table rows
    re.compile(r"-----(BEGIN|END) "),       # PEM markers
    re.compile(r"\\n---\\n"),               # '---' separators in text the LLM reads
    re.compile(r"[\"']---[\"']"),            # markdown horizontal rule as a string item
    re.compile(r"[^=!<>]===[^=]|!=="),      # JS strict equality
)
SELF = Path(__file__).resolve()


def files():
    try:
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.split()
    except (FileNotFoundError, subprocess.CalledProcessError):
        import pytest
        pytest.skip("needs git and a work tree to know which files are part of the repo")
    for f in out:
        p = ROOT / f
        if p.is_file() and p.resolve() != SELF and (p.suffix in EXT or p.name in ("Dockerfile",)) and "static/vendor" not in f:
            yield p


def test_no_decorative_separators():
    hits = []
    for p in files():
        for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if BAD.search(line) and not any(a.search(line) for a in ALLOWED):
                hits.append(f"{p.relative_to(ROOT)}:{n}: {line.strip()[:80]}")
    assert not hits, "\n".join(hits[:40])
