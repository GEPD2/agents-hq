"""
MITRE ATT&CK mapping for collected intel items (used by Agent-10).

Data: data/attack/attack-index.json, built offline from the pinned Enterprise
STIX bundle by tools/build_attack_index.py. No network access at run time.

Three sources, each labelled so the analyst can weigh them:
  attack-group / attack-software  the item's group name matches an ATT&CK group or
                                  software entry (name or alias); its documented
                                  techniques are attached. confidence: high
  keyword                         curated phrase rules on the item text. confidence: low
  llm                             T-ids the LLM wrote, kept only if they exist in the
                                  index. confidence: low
"""

import json
import re
from pathlib import Path

INDEX_FILE = Path(__file__).resolve().parent.parent / "data" / "attack" / "attack-index.json"

_T_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_STRIP = re.compile(r"[^a-z0-9]")
_SUFFIX = re.compile(r"(ransomware|ransom|team|group|gang|locker)$")
_VERSION = re.compile(r"(v?\d+(\d|\.)*)$")

# phrase (regex, lowercase text) -> technique ids
KEYWORD_RULES = [
    (r"\bencrypt|\bransom", ["T1486"]),
    (r"\bleak|\bexfiltrat|stolen data|data dump|\bpublished data", ["T1567", "T1041"]),
    (r"\bextort", ["T1657"]),
    (r"\brdp\b|\bvpn\b|\bcitrix\b|remote desktop", ["T1133"]),
    (r"credential|combo ?list|\blogins?\b|password", ["T1078"]),
    (r"access (for sale|broker)|initial access", ["T1650", "T1078"]),
    (r"\bexploit|\bcve-\d{4}-\d+|\b0-?day\b|zero-?day|\brce\b", ["T1190"]),
    (r"exploit for sale|selling exploit|0-?day for sale", ["T1588.005"]),
    (r"\bmalware for sale|\brat\b|\bstealer\b|\bloader\b", ["T1588.001"]),
    (r"phish", ["T1566"]),
    (r"shadow cop|delete backups|backup deletion", ["T1490"]),
]
_RULES = [(re.compile(p), ids) for p, ids in KEYWORD_RULES]

_index = None
_lookup = None   # exact normalized names and aliases
_bare = None     # same names without a version suffix (lockbit30 -> lockbit)
_DOT_ZERO = re.compile(r"(\d)\.0\b")


def norm(name: str) -> str:
    """Lowercase alphanumerics without a trailing 'ransomware'/'team'/... word. Digits are kept
    (APT28 and APT29 must stay distinct); match_actor() retries without a version suffix."""
    n = _STRIP.sub("", str(name).lower())
    stripped = _SUFFIX.sub("", n)
    return stripped if len(stripped) >= 3 else n


def load_index() -> dict | None:
    global _index, _lookup, _bare
    if _index is None:
        try:
            _index = json.loads(INDEX_FILE.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            _index = {}
        _lookup, _bare = {}, {}

        def add(table, key, actor):
            if len(key) >= 3 and actor not in table.setdefault(key, []):
                table[key].append(actor)

        for a in _index.get("actors", []):
            for n in [a["name"], *a.get("aliases", [])]:
                for variant in {n, _DOT_ZERO.sub(r"\1", n)}:   # "LockBit 3.0" also as "LockBit 3"
                    k = norm(variant)
                    add(_lookup, k, a)
                    bare = _VERSION.sub("", k)
                    if bare != k and len(bare) >= 4:
                        add(_bare, bare, a)
    return _index or None


def index_version() -> str | None:
    idx = load_index()
    return idx.get("attack_version") if idx else None


def _technique(tid: str) -> dict | None:
    idx = load_index() or {}
    return idx.get("techniques", {}).get(tid)


def _mk(subject, tid, source, confidence, actor=None):
    t = _technique(tid)
    if not t:
        return None
    return {
        "subject": subject,
        "technique_id": tid,
        "technique": t["name"],
        "tactics": t.get("tactics", []),
        "source": source,
        "confidence": confidence,
        "actor_id": actor["id"] if actor else None,
        "actor_name": actor["name"] if actor else None,
    }


def match_actor(group: str) -> list[dict]:
    """Match a leak-site group name to ATT&CK groups/software, most precise rule first:
    exact name or alias ('LockBit 3.0', 'lockbit3'), then without a version suffix
    ('lockbit' -> every LockBit version), then with 0 read as o ('Cl0p' -> 'Clop').
    APT28 vs APT29 stay distinct: a bare key shorter than 4 characters is never used."""
    load_index()
    exact, bare_t = _lookup or {}, _bare or {}
    for key in dict.fromkeys((norm(group), norm(_DOT_ZERO.sub(r"\1", group)))):
        if key in exact:
            return list(exact[key])
        bare = _VERSION.sub("", key)
        if len(bare) >= 4:
            if bare in exact:
                return list(exact[bare])
            if bare in bare_t:
                return list(bare_t[bare])
        folded = key.replace("0", "o")
        if folded != key:
            for table in (exact, bare_t):
                if folded in table:
                    return list(table[folded])
    return []


def map_items(items: list[dict]) -> list[dict]:
    """Return de-duplicated mappings for the run. Empty list if the index is missing."""
    if not load_index():
        return []
    seen, out = set(), []

    def add(m):
        if m:
            key = (m["subject"], m["technique_id"], m["source"])
            if key not in seen:
                seen.add(key)
                out.append(m)

    for item in items:
        group = (item.get("group") or "").strip()
        subject = group or item.get("track") or "unattributed"
        if group and group.lower() != "unknown":
            for actor in match_actor(group):
                src = "attack-group" if actor["kind"] == "group" else "attack-software"
                for tid in actor["techniques"]:
                    add(_mk(group, tid, src, "high", actor))
        text = " ".join(str(item.get(k, "")) for k in ("title", "summary", "content")).lower()
        for rx, ids in _RULES:
            if rx.search(text):
                for tid in ids:
                    add(_mk(subject, tid, "keyword", "low"))
    return out


def validate_llm_ids(text: str, subject: str = "llm-analysis") -> tuple[list[dict], list[str]]:
    """T-ids mentioned in LLM output: (accepted mappings, rejected ids not in ATT&CK)."""
    if not load_index():
        return [], []
    ok, bad = [], []
    for tid in sorted(set(_T_RE.findall(text or ""))):
        m = _mk(subject, tid, "llm", "low")
        (ok.append(m) if m else bad.append(tid))
    return ok, bad


def section_markdown(mappings: list[dict], rejected: list[str] | None = None) -> str:
    version = index_version()
    lines = ["", "## MITRE ATT&CK Mapping", ""]
    if version is None:
        lines.append("ATT&CK index not installed (data/attack/attack-index.json); mapping skipped.")
        return "\n".join(lines) + "\n"
    lines.append(f"ATT&CK Enterprise v{version}, offline index. "
                 "high = documented technique of a matched ATT&CK group/software; "
                 "low = keyword rule or LLM suggestion.")
    lines.append("")
    if not mappings:
        lines.append("No techniques mapped this run.")
    else:
        lines += ["| Subject | ATT&CK entry | Technique | Tactics | Source | Confidence |",
                  "|---------|--------------|-----------|---------|--------|------------|"]
        order = {"high": 0, "low": 1}
        for m in sorted(mappings, key=lambda m: (m["subject"].lower(), order.get(m["confidence"], 2), m["technique_id"])):
            entry = f'{m["actor_id"]} {m["actor_name"]}' if m["actor_id"] else ""
            subj = m["subject"].replace("|", "/")
            lines.append(f'| {subj} | {entry} | {m["technique_id"]} {m["technique"]} | '
                         f'{", ".join(m["tactics"])} | {m["source"]} | {m["confidence"]} |')
    if rejected:
        lines += ["", f"Rejected LLM technique ids (not in ATT&CK): {', '.join(rejected)}"]
    return "\n".join(lines) + "\n"


def techniques_by_subject(mappings: list[dict]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for m in mappings:
        out.setdefault(m["subject"], [])
        if m["technique_id"] not in out[m["subject"]]:
            out[m["subject"]].append(m["technique_id"])
    return out


def store_db(run_id: str, mappings: list[dict]) -> None:
    """Best-effort rows in attack_mappings for the control panel."""
    if not mappings:
        return
    try:
        from rag_mysql import _conn
        conn = _conn()
        try:
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO attack_mappings (run_id, subject, technique_id, tactic, source, confidence, actor_id, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, UTC_TIMESTAMP())",
                    [(run_id, m["subject"][:255], m["technique_id"], ",".join(m["tactics"])[:255],
                      m["source"], m["confidence"], m["actor_id"]) for m in mappings],
                )
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        try:
            from event_log import log_event
            log_event("10", "error", "failed", detail=f"attack_mappings insert: {e}")
        except Exception:
            pass
