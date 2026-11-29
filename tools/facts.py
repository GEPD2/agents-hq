"""
Facts the platform derives from the scored items itself, so the model is not asked to do them (lab result-018:
the model looked up the watchlist instead of the run's group, and sent an empty threat-actor list).

  lookup_terms(items)   the names a knowledge-base lookup must cover: every group, and the victim / filer of
                        every item scored HIGH or above, plus their CVE ids, highest score first
  group_facts(items)    per ransomware group: victims, sectors, countries, dates, counts, from the item fields

  guarded_lookup(...)   the model's rag_lookup: a term the platform already checked, or one that is not in this
                        run's items, is answered without a database call (lab result-019: 4 lookups, 2 already
                        in the block and 2 for a name taken from earlier dated notes)

All of them work only on item fields (group, victim, entity, title, summary, date, score), never on a list of names.
"""

import re

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_COUNTRY = re.compile(r"\(([A-Z]{2})\)\s*$")
_SECTOR = re.compile(r"Sector:\s*([^|]+?)\s*(?:\||$)")


def _usable(v) -> str:
    v = str(v or "").strip()
    return "" if not v or v.lower() in ("unknown", "unknown filer", "n/a") else v


def lookup_terms(items: list[dict], limit: int = 20, min_score: int = 60) -> list[str]:
    seen, out = set(), []

    def add(t):
        t = _usable(t)
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)

    ranked = sorted(items, key=lambda i: -int(i.get("score") or 0))
    for it in ranked:
        add(it.get("group"))
    for it in ranked:
        if int(it.get("score") or 0) >= min_score:
            add(it.get("victim"))
            add(it.get("entity"))
            for c in _CVE.findall(str(it.get("title") or "")):
                add(c.upper())
    return out[:limit]


def group_facts(items: list[dict]) -> dict[str, dict]:
    facts: dict[str, dict] = {}
    for it in items:
        group = _usable(it.get("group")).upper()
        if not group:
            continue
        f = facts.setdefault(group, {"victims": [], "sectors": [], "countries": [], "first_seen": "", "last_seen": "",
                                     "victim_posts": 0, "top_score": 0})
        victim = _usable(it.get("victim"))
        if victim:
            f["victim_posts"] += 1
            if victim not in f["victims"]:
                f["victims"].append(victim)
        sector = _SECTOR.search(str(it.get("summary") or ""))
        if sector and sector.group(1).strip() and sector.group(1).strip() not in f["sectors"]:
            f["sectors"].append(sector.group(1).strip())
        country = _COUNTRY.search(str(it.get("title") or ""))
        if country and country.group(1) not in f["countries"]:
            f["countries"].append(country.group(1))
        day = str(it.get("date") or "")[:10]
        if day:
            f["first_seen"] = min(filter(None, [f["first_seen"], day]))
            f["last_seen"] = max(filter(None, [f["last_seen"], day]))
        f["top_score"] = max(f["top_score"], int(it.get("score") or 0))
    return facts


def facts_markdown(group: str, f: dict) -> str:
    rows = [f"- Victim posts this run: {f['victim_posts']}",
            f"- Victims: {', '.join(f['victims']) or 'none named'}",
            f"- Sectors: {', '.join(f['sectors']) or 'not given'}",
            f"- Countries: {', '.join(f['countries']) or 'not given'}",
            f"- Seen: {f['first_seen'] or '?'} to {f['last_seen'] or '?'}"]
    return "## Platform facts (from collected items)\n\n" + "\n".join(rows)


CHECKED: set[str] = set()      # term_key of every term looked up in this run (platform block + model lookups)
UNREACHABLE = False            # the platform lookup of this run found the database unreachable
GUARDED = 0                    # model lookups this run that brought no new term (lab result-020: 9 of them)
WRITE_AFTER, CLOSE_AFTER = 2, 3
WRITE_NOW = ("Every name of this run is already checked. Do not call rag_lookup again: call file_write now with "
             "the full Markdown report (Executive Summary, Key Findings, Platform Recommendations), then FINAL.")
CLOSED = "[RAG_LOOKUP] closed for this run: every name is checked. " + WRITE_NOW


def term_key(term: str) -> str:
    """One spelling for a name, the shared one (report_builder._name_seq: case, punctuation and company
    suffixes ignored), so "J M SMUCKER Co." and "J M Smucker Co (SJM)" are the same lookup."""
    import report_builder as rb
    return " ".join(rb._name_seq(term)) or str(term or "").strip().lower()


def in_run(term: str, items: list[dict]) -> bool:
    """The term names one of this run's items: the shared matcher (report_builder.item_mentioned), or its key
    as a whole-word sequence of the items' text (CVE ids, groups, tickers). Never a raw substring test
    (lab result-020: the trailing dot of "J M SMUCKER Co." made a HIGH filer "not part of this run")."""
    import report_builder as rb
    if any(rb.item_mentioned(term, it) for it in items):
        return True
    key = term_key(term)
    words = " " + " ".join(rb._name_seq(" ".join(
        f"{i.get('title', '')} {i.get('summary', '')} {i.get('group', '')} {i.get('victim', '')} "
        f"{i.get('entity', '')} {i.get('ticker', '')}" for i in items))) + " "
    return bool(key) and f" {key} " in words


_QUERY_KEYS = ("query", "queries", "names", "name", "terms", "term", "q", "keywords", "entities")


def lookup_query(params: dict):
    """The lookup value whatever key the model used (lab result-020: {"names": [...]} was read as no term),
    as tool names already are; a single unnamed parameter is taken as the query."""
    if not isinstance(params, dict):
        return params or ""
    for k in _QUERY_KEYS:
        if params.get(k):
            return params[k]
    vals = [v for v in params.values() if isinstance(v, (str, list)) and v]
    return vals[0] if len(vals) == 1 else ""


def guarded_lookup(terms: list[str], items: list[dict], lookup) -> str:
    """rag_lookup for the model. `lookup(list_of_terms) -> str` runs only for terms that are part of this run's
    items and not yet checked; the rest get a short answer, so a repeat adds no new context. A lookup that
    brings nothing new counts against the loop: from the WRITE_AFTER-th the answer says to write the report,
    from the CLOSE_AFTER-th rag_lookup is closed for the run (lab result-020: the guard saved database calls
    but the model still spent all 12 iterations asking)."""
    global GUARDED
    if GUARDED >= CLOSE_AFTER:
        GUARDED += 1
        return CLOSED
    done, outside, new = [], [], []
    for t in terms:
        t = str(t or "").strip()
        if not t:
            continue
        k = term_key(t)
        if k in CHECKED:
            done.append(t)
        elif items and not in_run(t, items):
            outside.append(t)
        else:
            new.append(t)
    parts = []
    if done:
        parts.append(f"already checked above (see the knowledge block / earlier observation): {', '.join(done)}")
    if outside:
        parts.append(f"not part of this run's items, not looked up: {', '.join(outside)}")
    if new and UNREACHABLE:
        parts.append(f"knowledge base unreachable this run, not looked up: {', '.join(new)}")
    elif new:
        CHECKED.update(term_key(t) for t in new)
        parts.append(lookup(new))
    if not new or UNREACHABLE:
        GUARDED += 1
        if GUARDED >= WRITE_AFTER:
            parts.append(WRITE_NOW)
    return "\n".join(parts) if parts else "[RAG_LOOKUP] no term given"


UNREACHABLE_NOTE = ("Knowledge base unreachable this run: earlier notes could not be checked (database not "
                    "reachable from this host). Judge every item from today's data only; rag_lookup will not work.")


def knowledge_block(items: list[dict], agent: str = "platform") -> str:
    """The knowledge-base lookup for lookup_terms(items), ready to put under the items in the first message.
    Empty when there is nothing to look up. When the database cannot be reached the block says so and an error
    event is logged (lab result-020: a VPN blocked the database and every run went on silently without it)."""
    global UNREACHABLE, GUARDED
    CHECKED.clear()
    UNREACHABLE, GUARDED = False, 0
    terms = lookup_terms(items)
    if not terms:
        return ""
    try:
        from rag_mysql import lookup_many
        text = lookup_many(terms)
        failed = text.count("lookup unavailable") == len(terms)
    except Exception:
        failed = True
    if failed:
        UNREACHABLE = True
        try:
            from event_log import log_event
            log_event(agent, "error", "failed", detail=f"knowledge base unreachable: {len(terms)} lookup terms not checked")
        except Exception:
            pass
        return UNREACHABLE_NOTE
    CHECKED.update(term_key(t) for t in terms)
    return ("Knowledge base, already checked by the platform for every group, victim, filer and CVE above "
            "(earlier notes are dated and are not today's items):\n" + text.split("\n", 1)[-1])
