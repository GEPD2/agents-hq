"""
Which words are names and which are ordinary words, learned from the text the platform has stored.

Hand-written word lists grew one lab case at a time ("Same", "SAIC", "wa", ...). The general rule used here:
a name is a word the stored text writes with a capital letter in the middle of a sentence (Brit, Kavilco,
NVIDIA: >= 80% of its mid-sentence uses), an ordinary word is one it mostly writes in lower case (the, same,
victim, cybersecurity: <= 50%). Words in between, and words seen fewer than MIN_SEEN times, are "unknown"
and are judged by how the bullet itself writes them.

    python3 tools/lexicon.py build    count over fixtures, replay sidecars, evidence captures and reports,
                                      write runtime/config/lexicon.json (local data, gitignored)
    python3 tools/lexicon.py show W   kind and counts of words

Without a lexicon file (fresh clone) the cold-start lists below decide; they are the fallback, not the rule.
"""

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEXICON_FILE = Path(os.environ.get("AHQ_LEXICON", str(ROOT / "runtime" / "config" / "lexicon.json")))
NAME_RATIO, COMMON_RATIO, MIN_SEEN = 0.8, 0.5, 3

# cold start only (no lexicon yet): sentence starters and report vocabulary
FALLBACK_COMMON = {
    "the", "this", "these", "that", "those", "a", "an", "same", "multiple", "several", "new", "recent", "another",
    "both", "all", "most", "many", "some", "no", "one", "two", "three", "critical", "high", "medium", "low", "key",
    "major", "significant", "potential", "possible", "ongoing", "active", "increased", "continued", "further",
    "notable", "overall", "there", "it", "its", "their", "agent", "platform", "recommendation", "recommendations",
    "findings", "executive", "summary", "run", "items", "item", "report", "data", "threat", "threats", "activity",
    "security", "cybersecurity", "ransomware", "group", "groups", "market", "sec", "price", "prices", "stock",
    "stocks", "monitor", "agents-hq", "osint", "ioc", "iocs", "cve", "dark", "web", "intel", "brief", "notes",
    "actor", "actors"}

_SPLIT = re.compile(r"(?<=[.!?:;])\s+|\n+|\s[-|•→]\s|\*\*|\(|\)|\[|\]")
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9&'\-]*")
# URLs, e-mail addresses, domains and code are written in lower case whatever the word is ("www.sternklinik.net",
# "/group/incransom"), so they are removed before counting
_NOT_PROSE = re.compile(r"https?://\S+|\b\S+@\S+|\b[\w\-]+(?:\.[\w\-]+)+\b|`[^`]*`|/\S*")


def count(texts) -> tuple[Counter, Counter]:
    """Mid-sentence uses of each word: capitalised (or all caps) vs lower case."""
    cap, low = Counter(), Counter()
    for text in texts:
        for sentence in _SPLIT.split(_NOT_PROSE.sub(" ", text or "")):
            for w in _WORD.findall(sentence)[1:]:          # the first word of a sentence says nothing
                (cap if w[0].isupper() else low)[w.lower()] += 1
    return cap, low


def stored_texts() -> list[str]:
    sys.path.insert(0, str(ROOT / "tests" / "eval"))
    import corpus
    texts = []
    for fx in corpus.fixtures():
        texts += [f"{i.get('title', '')}. {i.get('summary', '')}" for i in fx["items"]]
    for run in corpus.load(("replay", "evidence")):
        texts += [f"{i.get('title', '')}. {i.get('summary', '')}" for i in run["items"]]
        texts.append(run["analysis"])
    texts += [p.read_text(encoding="utf-8") for p in sorted((ROOT / "reports").glob("*.md"))]
    return texts


def build(texts=None, path: Path = LEXICON_FILE) -> dict:
    cap, low = count(stored_texts() if texts is None else texts)
    words = {w: [cap[w], low[w]] for w in set(cap) | set(low) if cap[w] + low[w] >= MIN_SEEN}
    data = {"schema": 1, "name_ratio": NAME_RATIO, "common_ratio": COMMON_RATIO, "words": dict(sorted(words.items()))}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
    _cache.clear()
    return data


_cache: dict = {}


def _words() -> dict | None:
    if "words" not in _cache:
        try:
            _cache["words"] = json.loads(LEXICON_FILE.read_text(encoding="utf-8"))["words"]
        except (OSError, ValueError, KeyError):
            _cache["words"] = None
    return _cache["words"]


def kind(word: str) -> str:
    """'name', 'common' or 'unknown' for a word (any case)."""
    w = word.lower().strip(".-'")
    words = _words()
    if words is None or w not in words:
        return "common" if w in FALLBACK_COMMON else "unknown"
    cap, low = words[w]
    ratio = cap / (cap + low)
    if ratio >= NAME_RATIO:
        return "name"
    return "common" if ratio <= COMMON_RATIO or w in FALLBACK_COMMON else "unknown"


def is_name(word: str, written: str | None = None) -> bool:
    """A name by the corpus, or (unknown word) written with a capital in this text."""
    k = kind(word)
    if k == "unknown":
        w = written if written is not None else word
        return bool(w) and w[0].isupper()
    return k == "name"


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        d = build()
        n = len(d["words"])
        names = sum(1 for w in d["words"] if kind(w) == "name")
        common = sum(1 for w in d["words"] if kind(w) == "common")
        print(f"{LEXICON_FILE}: {n} words, {names} names, {common} common, {n - names - common} unknown")
    elif len(sys.argv) > 2 and sys.argv[1] == "show":
        for w in sys.argv[2:]:
            print(w, kind(w), (_words() or {}).get(w.lower()))
    else:
        print(__doc__)
