"""
The data part of the intel reports (agents 08, 09, 10) is written by code, not by the model.

Local models copied the report template and left every heading empty (lab status 2026-11-27). The
agents already hold the scored items, so the platform writes the run metadata and the item list by
priority; the model only writes the analysis (summary, findings, recommendations). compose() also drops
any heading the model left empty.
"""

import re

TIERS = (("CRITICAL", 80, 101), ("HIGH", 60, 80), ("MEDIUM", 30, 60), ("LOW", -1, 30))
MAX_PER_TIER = 25
_HEADING = re.compile(r"^(#{1,6})\s+\S")
_BULLET = re.compile(r"^\s*(?:[-*+]|\d{1,3}[.)])\s+\S")
_BULLET_PREFIX = re.compile(r"^\s*(?:[-*+]|\d{1,3}[.)])\s+")


def _section_bullets(lines: list[str], word: str) -> list[int]:
    """Indices of bullet lines ("-", "*", "+", "1." or "1)") inside every section whose heading contains `word`,
    including its subsections ("### ..." under "## Key Findings"). One iterator for all checks, so numbered
    lists and subheadings no longer hide bullets from them (lab audit 2026-11-28)."""
    idx, level = [], None
    for i, line in enumerate(lines):
        m = _HEADING.match(line)
        if m:
            lv = len(m.group(1))
            if level is not None and lv > level:
                continue
            level = lv if word in line.lower() else None
        elif level is not None and _BULLET.match(line):
            idx.append(i)
    return idx
_WS = re.compile(r"\s+")

ANALYSIS_INSTRUCTIONS = """Report you write with file_write (Markdown). The platform adds the run metadata and the
complete list of collected items by priority itself, so do NOT copy item lists or empty template headings.
Write only analysis, with content under every heading you use:
  # {title} - {ts}
  ## Executive Summary        3 to 6 sentences on what matters most in this run
  ## Key Findings             bullets; start with EVERY CRITICAL item, then HIGH; each names the item,
                             group, CVE or ticker it is about; use the item's own labels for size
{extra}  ## Platform Recommendations specific actions, each naming the agent (Agent-01/02/05/06) and the target
Leave a heading out rather than leave it empty. State only what the collected items say: every Key Finding
must name the item (title, group, CVE, ticker or company) it comes from; findings that match no item are
flagged as unverified in the report."""


def counts_sentence(counts: dict) -> str:
    c = {k: int(counts.get(k, 0)) for k, _, _ in TIERS}
    return f"This run scored {c['CRITICAL']} CRITICAL, {c['HIGH']} HIGH, {c['MEDIUM']} MEDIUM and {c['LOW']} LOW items."


def counts_instruction(counts: dict) -> str:
    """The exact tier counts for the prompt: without them the model guessed (Agent-08 called a run with
    16 CRITICAL and 11 HIGH items "all Medium")."""
    return ("Priority counts from the platform's scoring, use these exact numbers and never relabel items: "
            + counts_sentence(counts) + " Each item in the data carries its own tier.")


# Filler only: "None.", "N/A", "No findings this run." A line that goes on ("No findings of note, but Acme Corp was
# hit by QILIN.") is content and must survive (lab audit 2026-11-28: the old rule deleted such sections).
_PLACEHOLDER = re.compile(r"^\s*(?:[-*]\s*)?(?:none|n/?a|nil|nothing(?: to report)?|not applicable|"
                          r"no (?:data|items|findings|filings|activity|entries)\b(?![^.]*[,;:])"
                          r"(?![^.]*\b(?:but|except|however|although|apart|besides)\b)[^.]{0,30})\.?\s*$", re.IGNORECASE)


def strip_empty_sections(md: str) -> str:
    """Remove headings that have no text before the next heading of the same or a higher level."""
    lines = (md or "").splitlines()
    keep = [True] * len(lines)
    for i, line in enumerate(lines):
        m = _HEADING.match(line)
        if not m or i == 0:
            continue
        level = len(m.group(1))
        j = i + 1
        has_body = False
        while j < len(lines):
            n = _HEADING.match(lines[j])
            if n and len(n.group(1)) <= level:
                break
            if lines[j].strip() and not n and not _PLACEHOLDER.match(lines[j]):
                has_body = True
                break
            j += 1
        if not has_body:
            keep[i] = False
    for i, line in enumerate(lines):
        if _PLACEHOLDER.match(line) and i > 0:
            k = i - 1
            while k >= 0 and not lines[k].strip():
                k -= 1
            if k >= 0 and _HEADING.match(lines[k]) and not keep[k]:
                keep[i] = False
    out = "\n".join(l for l, k in zip(lines, keep) if k)
    return re.sub(r"\n{3,}", "\n\n", out).strip() + "\n"


def _clean(text, limit: int) -> str:
    t = _WS.sub(" ", str(text or "")).strip()
    return t if len(t) <= limit else t[: limit - 3] + "..."


def _md_escape(text: str) -> str:
    # items come from feeds and leak sites: keep them from opening links, images or HTML of their own
    return text.replace("[", "(").replace("]", ")").replace("<", "&lt;").replace(">", "&gt;")


def items_section(items: list[dict], counts: dict | None = None) -> str:
    lines = ["## Collected Items by Priority", "",
             "_Written by the platform from the collected data, highest score first._", ""]
    if counts:
        lines += [counts_sentence(counts), ""]
    if not items:
        return "\n".join(lines + ["No items in this run.", ""])
    for tier, lo, hi in TIERS:
        group = [i for i in items if lo <= int(i.get("score") or 0) < hi]
        if not group:
            continue
        lines += [f"### {tier} ({len(group)})", ""]
        for it in group[:MAX_PER_TIER]:
            title = _md_escape(_clean(it.get("title"), 160)) or "(untitled)"
            meta = ", ".join(x for x in (_clean(it.get("source"), 60), _clean(it.get("date"), 25)) if x)
            url = str(it.get("url") or "")
            link = f" ([source]({url}))" if url.startswith(("https://", "http://")) and " " not in url else ""
            lines.append(f"- **{title}**" + (f" _{_md_escape(meta)}_" if meta else "") + link)
            summary = _md_escape(_clean(it.get("summary"), 300))
            if summary:
                lines.append(f"  {summary}")
        if len(group) > MAX_PER_TIER:
            lines.append(f"- ... {len(group) - MAX_PER_TIER} more {tier} items (all in the raw capture)")
        lines.append("")
    return "\n".join(lines)


def metadata_section(meta: dict) -> str:
    rows = [f"| {k} | {_md_escape(_clean(v, 120))} |" for k, v in meta.items() if v not in (None, "")]
    return "\n".join(["## Run Metadata", "", "| Field | Value |", "|-------|-------|", *rows, ""])


def compose(model_md: str, items: list[dict], meta: dict, counts: dict | None = None) -> str:
    """Model analysis (empty headings removed) + code-written metadata and item list."""
    from safe_write import unescape_if_needed
    analysis = strip_empty_sections(unescape_if_needed(model_md or ""))
    analysis, _ = ground_findings(analysis, items)
    analysis = temper_moves(analysis, items)
    analysis = check_numbers(analysis, items)
    analysis = ensure_findings(analysis, items)
    analysis = check_recommendations(analysis, items)
    analysis = add_counts_to_summary(analysis, counts)
    return analysis.rstrip("\n") + "\n\n" + metadata_section(meta) + "\n" + items_section(items, counts)


def fill_summary(path, final_text: str) -> bool:
    """If the written report has no analysis text before the platform sections, put the model's FINAL
    message there as the Executive Summary. Returns True when it changed the file."""
    from pathlib import Path as _P
    p = _P(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return False
    final = (final_text or "").strip()
    if not final:
        return False
    head, sep, tail = text.partition("\n## Run Metadata")
    # Decide on the Executive Summary alone: platform text elsewhere in the head (ensure_findings' CRITICAL
    # block, the bold count line) must not block the model's FINAL text (lab audit 2026-11-28).
    m = _SUMMARY_SECTION.search(head)
    if m:
        own = [l for l in m.group(1).splitlines() if l.strip() and not _COUNT_LINE.match(l.strip())]
        if own:
            return False
        head = head[:m.end(1)].rstrip("\n") + "\n\n" + final + "\n\n" + head[m.end(1):]
    else:
        lines = head.splitlines()
        if lines and lines[0].startswith("# "):
            head = lines[0] + "\n\n## Executive Summary\n\n" + final + "\n\n" + "\n".join(lines[1:])
        else:
            head = "# Report\n\n## Executive Summary\n\n" + final + "\n\n" + head
    head = strip_empty_sections(head)
    title, nl, rest = head.partition("\n")
    head = title + "\n\n" + rest.lstrip("\n").rstrip("\n") + "\n"
    p.write_text(head + sep + tail, encoding="utf-8")
    return True


_SUMMARY_SECTION = re.compile(r"(?ms)^##[ \t]+Executive Summary[^\n]*\n(.*?)(?=^##[ \t]|\Z)")
_COUNT_LINE = re.compile(r"^\*\*This run scored .*\*\*$")


_TOKEN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b|\b[A-Z][A-Za-z0-9&.\-]{2,}\b")
_COMMON = {w.lower() for w in (
    "The", "This", "These", "Critical", "High", "Medium", "Low", "Agent", "Platform", "Recommendation",
    "Recommendations", "Key", "Findings", "Executive", "Summary", "Run", "Items", "Item", "Report", "Data",
    "Threat", "Threats", "Activity", "Security", "Cybersecurity", "Ransomware", "Group", "Groups", "Market",
    "SEC", "Price", "Prices", "Stock", "Stocks", "Recent", "New", "Multiple", "Several", "Potential", "Monitor",
    "AGENTS-HQ", "OSINT", "IOC", "IOCs", "CVE", "Dark", "Web", "Intel", "Brief", "Notes", "Actor", "Actors")}


NO_MODEL_REPORT = ("_The model wrote no report this run; the sections below are built by the platform "
                   "from the collected data._")

_STARTERS = {"same", "this", "these", "that", "those", "the", "a", "an", "multiple", "several", "new", "recent",
             "another", "both", "all", "most", "many", "some", "no", "one", "two", "three", "critical", "high",
             "medium", "low", "key", "major", "significant", "potential", "possible", "ongoing", "active",
             "increased", "continued", "further", "notable", "overall", "there", "it", "its", "their"}

_CVE_LIKE = re.compile(r"\bCVE-[0-9X]{2,}(?:-[0-9X]+)?\b", re.IGNORECASE)
_CVE_FULL = re.compile(r"\bcve-\d{4}-\d{4,7}\b")
_WORDS = re.compile(r"[a-z0-9][a-z0-9&\-]*[a-z0-9]|[a-z0-9]")


def _bullet_tokens(text: str) -> set[str]:
    """Names in a bullet: capitalised words, tickers, CVEs; the first word is skipped because a
    sentence-initial capital says nothing (lab result-011: "Same" matched the corpus)."""
    words = _TOKEN.findall(text or "")
    first = re.match(r"\W*([A-Za-z0-9][\w&\-]*)", text or "")
    toks = set()
    for k, w in enumerate(words):
        # skip the first word only when it is an ordinary sentence starter ("Same", "This"); a ticker or
        # name in that position ("SAIC: ...") is the strongest grounding token (lab result-013)
        if k == 0 and first and w == first.group(1) and w.lower() in _STARTERS:
            continue
        w = w.strip(".-").lower()
        if w and w not in _COMMON:
            toks.add(w)
    return toks


def ground_findings(analysis: str, items: list[dict]) -> tuple[str, int]:
    """Mark Key Findings bullets the collected items do not support:
      - any CVE id that is not in the items (also yearless or mangled ones such as CVE-22319, CVE-XXXX-XXXX);
      - names that appear in no item, when the bullet names no item either (lab result-014: yesterday's
        victim "SternKlinik" next to the right group); the note lists those names;
      - a bullet that names nothing from the items at all (vague findings).
    One known word no longer grounds a bullet by itself (lab audit 2026-11-28, B5): a bullet is supported when
    it names an item (item_mentioned) or, short of that, every name it uses is found in the items.
    Returns the text and the number of bullets marked."""
    corpus = " ".join(f"{i.get('title', '')} {i.get('summary', '')} {i.get('group', '')} {i.get('entity', '')} "
                      f"{i.get('victim', '')} {i.get('ticker', '')}" for i in items).lower()
    corpus_words = set(_WORDS.findall(corpus))
    corpus_cves = set(_CVE_FULL.findall(corpus))
    out, marked = [], 0
    lines = (analysis or "").splitlines()
    targets = set(_section_bullets(lines, "key findings"))
    for i, line in enumerate(lines):
        if i in targets:
            text = re.sub(r"[*`_]", "", _BULLET_PREFIX.sub("", line))
            bad_cves = [c for c in _CVE_LIKE.findall(text) if c.lower() not in corpus_cves]
            toks = _bullet_tokens(text)
            names_item = any(item_mentioned(text, it) for it in items)
            unknown = sorted(t for t in toks if t not in corpus_words and not _CVE_LIKE.fullmatch(t))
            known = [t for t in toks if t in corpus_words]
            if bad_cves:
                line = line.rstrip() + f" _(unverified: {', '.join(bad_cves)} not in the collected items)_"
                marked += 1
            elif not names_item and unknown:
                line = line.rstrip() + f" _(unverified: {', '.join(unknown[:4])} not in the collected items)_"
                marked += 1
            elif not names_item and not known:
                line = line.rstrip() + " _(names no collected item)_"
                marked += 1
        out.append(line)
    return "\n".join(out), marked

def add_counts_to_summary(analysis: str, counts: dict | None) -> str:
    """Put the platform's own count sentence first under Executive Summary, so the summary cannot
    misstate the tiers (lab result-010: "mostly medium" with 15 CRITICAL items)."""
    if not counts:
        return analysis
    lines = (analysis or "").splitlines()
    count_line = f"**{counts_sentence(counts)}**"
    for i, line in enumerate(lines):
        if _HEADING.match(line) and "executive summary" in line.lower():
            return "\n".join(lines[:i + 1] + ["", count_line] + lines[i + 1:])
    # No summary (the model left it empty and strip_empty_sections removed it): create it under the title, so
    # the counts are always stated and fill_summary can add the FINAL text below them (lab audit 2026-11-28).
    at = 1 if lines and lines[0].startswith("# ") else 0
    return "\n".join(lines[:at] + ["", "## Executive Summary", "", count_line, ""] + lines[at:])


_OHLCV_TICKER = re.compile(r"\[OHLCV\]\s+([A-Z][A-Z0-9.\-^=]{0,9})\b")
_HYPE = [(re.compile(r"\b(sharp(?:ly)?|strong(?:ly)?|significant(?:ly)?|steep(?:ly)?|dramatic(?:ally)?|huge|massive|major)\b", re.I), "small"),
         (re.compile(r"\b(plunged?|plunging|tumbled?|crashed?|collapsed?|nosedived?)\b", re.I), "fell"),
         (re.compile(r"\b(surged?|surging|soared?|skyrocketed?|rocketed?|spiked?)\b", re.I), "rose")]


def temper_moves(analysis: str, items: list[dict]) -> str:
    """In Key Findings, a bullet about a ticker whose item says "small move" may not call it sharp, strong,
    a plunge or a surge (lab result-013: "Sharp decline of 3.15%" next to the label "small move")."""
    small = set()
    for it in items:
        m = _OHLCV_TICKER.search(str(it.get("title", "")))
        if m and "small move" in str(it.get("summary", "")):
            small.add(m.group(1))
    if not small:
        return analysis
    out = []
    lines = (analysis or "").splitlines()
    targets = set(_section_bullets(lines, "key findings"))
    all_tickers = {m.group(1) for it in items for m in [_OHLCV_TICKER.search(str(it.get("title", "")))] if m}
    for i, line in enumerate(lines):
        if i in targets:
            # only the clause about that ticker is touched, never words about another ticker in the same bullet
            parts, touched, prev = _CLAUSE.split(line), set(), set()
            for k, part in enumerate(parts):
                here = {t for t in all_tickers if _names_ticker(part, t)}
                if not here and part.strip():
                    here = prev                     # "...; shares surged" continues the clause before it
                elif here:
                    prev = here
                if len(here) == 1 and here <= small:
                    new = part
                    for rx, word in _HYPE:
                        new = rx.sub(word, new)
                    if new != part:
                        parts[k], touched = new, touched | here
            if touched:
                line = "".join(parts).rstrip() + f" _(item labels {', '.join(sorted(touched))} a small move)_"
        out.append(line)
    return "\n".join(out)


_CLAUSE = re.compile(r"((?<=[;.])\s+|,\s+(?=[A-Z]{1,5}\b)|\s+(?:while|whereas|but)\s+)")


def _names_ticker(text: str, t: str) -> bool:
    """A ticker as a word; one-letter tickers (S, T) only in an unambiguous form: "T:", "(T)", "$T"."""
    if len(t) <= 1:
        return re.search(rf"(?:\$|\(){re.escape(t)}\b\)?|\b{re.escape(t)}:", text) is not None
    return re.search(rf"(?<![A-Za-z0-9.]){re.escape(t)}\b", text) is not None


# Shared name matcher (lab audit 2026-11-28 / result-016): the same entity is spelled "Standard Nuclear, Inc. (STDN)"
# in the item and "STANDARD NUCLEAR, INC./STDN/" by the model; "Brit Ltd" names the item
# "Brit Ltd / Brit Insurance (britinsurance.com)". Compare word sequences with case, punctuation and company
# suffixes removed. Used by ensure_findings, check_recommendations and tests/eval/scorecard.py.
_NAME_WORDS = re.compile(r"[a-z0-9]+")
_SUFFIX_WORDS = {"inc", "incorporated", "co", "corp", "corporation", "company", "llc", "ltd", "limited", "plc",
                 "lp", "llp", "sa", "spa", "s", "p", "a", "ag", "nv", "bv", "gmbh", "group", "holdings", "holding",
                 "the", "of", "and", "com", "net", "org", "www", "https", "http", "wa"}
_DOMAIN = re.compile(r"\b(?:https?://)?(?:www\.)?([a-z0-9][a-z0-9\-]{2,})\.[a-z]{2,}(?:\.[a-z]{2})?\b", re.I)


def _name_seq(text: str) -> list[str]:
    return [w for w in _NAME_WORDS.findall((text or "").lower()) if w not in _SUFFIX_WORDS]


def item_names(item: dict) -> list[tuple[str, ...]]:
    """Word sequences that identify an item: victim / filer (each alternative and domain), else group /
    ticker, plus CVE ids and the OHLCV ticker; title words as a last resort."""
    raw = []
    for k in ("victim", "entity"):
        v = str(item.get(k) or "").strip()
        if v and v.lower() not in ("unknown", "unknown filer"):
            raw += re.split(r"\s*(?:/|\||;|\(|\)|,(?=\s*[A-Z]{1,5}\b))\s*", v)
            raw += [m.group(1) for m in _DOMAIN.finditer(v)]
    if not raw:
        for k in ("group", "ticker"):
            v = str(item.get(k) or "").strip()
            if v and v.lower() != "unknown":
                raw.append(v)
    title = str(item.get("title") or "")
    raw += re.findall(r"\bCVE-\d{4}-\d{4,7}\b", title, re.I)
    m = _OHLCV_TICKER.search(title)
    if m:
        raw.append(m.group(1))
    names = []
    for r in raw:
        seq = tuple(_name_seq(r))
        if seq and len("".join(seq)) >= 2 and seq not in names:
            names.append(seq)
    if not names:
        names = [(t,) for t in sorted(_bullet_tokens(title)) if len(t) >= 4]
    return names


def _contains(words: list[str], seq: tuple[str, ...]) -> bool:
    n = len(seq)
    return any(tuple(words[i:i + n]) == seq for i in range(len(words) - n + 1))


def item_mentioned(text: str, item: dict) -> bool:
    """True when `text` names the item (any of item_names, as whole words, spelling-insensitive)."""
    words = _name_seq(text)
    words += [m.group(1).lower() for m in _DOMAIN.finditer(text or "")]
    return any(_contains(words, seq) for seq in item_names(item))


def ensure_findings(analysis: str, items: list[dict], limit: int = 8) -> str:
    """Every CRITICAL item must appear in Key Findings. Items no bullet names are appended by the platform
    (lab result-014: one off-target bullet used to suppress this, and all three reports missed CRITICAL items)."""
    lines = (analysis or "").splitlines()
    bullets = [lines[k].lower() for k in _section_bullets(lines, "key findings")]
    start = next((k for k, line in enumerate(lines) if _HEADING.match(line) and "key findings" in line.lower()), None)
    text = " ".join(bullets)
    critical = [i for i in items if int(i.get("score") or 0) >= 80]
    if not critical and not bullets:
        critical = [i for i in items if 60 <= int(i.get("score") or 0) < 80]
    missing = [i for i in critical if not item_mentioned(text, i)]
    if not missing:
        return analysis
    note = ("_Platform: CRITICAL items the findings above do not mention:_" if bullets
            else "_The model wrote no findings; the most important items from the data:_")
    add = ["", note, ""] + [f"- **{_md_escape(_clean(i.get('title'), 160))}**" for i in missing[:limit]]
    if start is None:
        block = ["## Key Findings"] + add
        for k, line in enumerate(lines):
            m = _HEADING.match(line)
            if m and len(m.group(1)) == 2 and "executive summary" not in line.lower():
                return "\n".join(lines[:k] + block + [""] + lines[k:])
        return "\n".join(lines + [""] + block)
    end = start + 1
    while end < len(lines) and not (_HEADING.match(lines[end]) and len(_HEADING.match(lines[end]).group(1)) <= 2):
        end += 1
    return "\n".join(lines[:end] + add + [""] + lines[end:])


_CHG = re.compile(r"\(([+\-▲▼]?)\s*(\d+(?:\.\d+)?)%")
_RSI_ITEM = re.compile(r"RSI:\s*(\d+(?:\.\d+)?)")
_PRICE_ITEM = re.compile(r"\$\s?(\d[\d,]*(?:\.\d+)?)")
_PCT = re.compile(r"(?<![\w.])([+\-−]?\d+(?:\.\d+)?)\s*%")
_RSI_TXT = re.compile(r"RSI(?:\s*\(\s*\d+\s*\))?\D{0,6}?(\d+(?:\.\d+)?)", re.I)
_PRICE_TXT = re.compile(r"\$\s?(\d[\d,]*(?:\.\d+)?)|\bprice\D{0,4}(\d[\d,]*\.\d+)", re.I)
_NOT_A_CHANGE = re.compile(r"%B\s*:?\s*\d+(?:\.\d+)?\s*%?|\bBB\s*%\S*", re.I)


def _ohlcv_facts(items: list[dict]) -> dict:
    """ticker -> (signed % change or None, RSI or None, price or None) from the OHLCV item text."""
    facts = {}
    for it in items:
        m = _OHLCV_TICKER.search(str(it.get("title", "")))
        if not m:
            continue
        summ = str(it.get("summary", ""))
        chg, rsi, price = _CHG.search(summ), _RSI_ITEM.search(summ), _PRICE_ITEM.search(summ)
        sign = -1 if chg and (chg.group(1) in ("-", "▼")) else 1
        facts[m.group(1)] = (sign * float(chg.group(2)) if chg else None,
                             float(rsi.group(1)) if rsi else None,
                             float(price.group(1).replace(",", "")) if price else None)
    return facts


def _ticker_segments(line: str, tickers) -> dict:
    """Each ticker's part of a bullet: from its name to the next ticker named, so figures of one ticker are
    not checked against another (lab audit: swapped figures in multi-ticker bullets)."""
    pos = sorted((m.start(), t) for t in tickers for m in [re.search(rf"\b{re.escape(t)}\b", line)] if m)
    return {t: line[s:(pos[k + 1][0] if k + 1 < len(pos) else len(line))] for k, (s, t) in enumerate(pos)}


def check_numbers(analysis: str, items: list[dict]) -> str:
    """For each ticker in a Key Findings bullet, compare the % change (with its sign when the bullet gives
    one), RSI and price stated in that ticker's part of the bullet with the item. A figure the item does not
    support gets the item's real numbers appended (lab results 014/016: META -0.3% vs +6.64%; NVDA $392.85
    vs $150.49)."""
    facts = _ohlcv_facts(items)
    if not facts:
        return analysis
    out = []
    lines = (analysis or "").splitlines()
    targets = set(_section_bullets(lines, "key findings"))
    for i, line in enumerate(lines):
        if i in targets:
            _, wrong = figure_mismatches(line, facts)
            if wrong:
                line = line.rstrip() + f" _(item data: {'; '.join(wrong)})_"
        out.append(line)
    return "\n".join(out)


def figure_mismatches(line: str, facts: dict) -> tuple[int, list[str]]:
    """(figures checked, item-data notes for the tickers whose stated % / RSI / price the item does not
    support). Shared by check_numbers and tests/eval/scorecard.py."""
    checked, wrong = 0, []
    for t, seg in _ticker_segments(line, facts).items():
        chg, rsi, price = facts[t]
        clean = _NOT_A_CHANGE.sub(" ", seg)
        pcts = [(x[0] if x[0] in "+-−" else "", abs(float(x.replace("−", "-")))) for x in _PCT.findall(clean)]
        rsis = [float(x) for x in _RSI_TXT.findall(clean)]
        prices = [float((a or b).replace(",", "")) for a, b in _PRICE_TXT.findall(clean)]
        bad = False
        if pcts and chg is not None:
            checked += 1
            bad |= not any(abs(val - abs(chg)) <= 0.06 and (sign == "" or (sign == "+") == (chg >= 0))
                           for sign, val in pcts)
        if rsis and rsi is not None:
            checked += 1
            bad |= not any(abs(r - rsi) <= 1 for r in rsis)
        if prices and price is not None:
            checked += 1
            bad |= not any(abs(p - price) <= max(0.01 * price, 0.02) for p in prices)
        if bad:
            parts = [f"{t} {chg:+.2f}%" if chg is not None else t]
            if rsi is not None:
                parts.append(f"RSI {rsi:.0f}")
            if price is not None:
                parts.append(f"price ${price:,.2f}")
            wrong.append(", ".join(parts))
    return checked, wrong


_AGENT_REF = re.compile(r"\bAgent[-\s]?0?(\d{1,2})\b", re.I)


_ACTIVE_AGENTS = {"2", "02", "5", "05"}
_THIRD_PARTY_WORDS = re.compile(r"\b(victims?|8-?k|filings?|filers?|sec)\b", re.I)


def _third_party_target(line: str, items: list[dict] | None) -> str | None:
    """The third party an active-agent recommendation points at, if any: a victim / filer / company named in
    the items, or a generic victim / filing reference."""
    for it in items or []:
        if (it.get("victim") or it.get("entity") or it.get("track") in ("ohlcv", "sec")) and item_mentioned(line, it):
            name = it.get("victim") or it.get("entity") or it.get("ticker") or _clean(it.get("title"), 60)
            return str(name)
    m = _THIRD_PARTY_WORDS.search(line)
    return m.group(0) if m else None


def check_recommendations(analysis: str, items: list[dict] | None = None) -> str:
    """Platform Recommendations are actions for an agent.
    - A bullet that sends Agent-02 / Agent-05 (active scanning, red team) at a third party from the items is
      removed: those agents act only on targets the operator is authorised to test (lab results 015/016:
      "Recommend Agent-02 to investigate ... Brit Ltd / Brit Insurance", a ransomware victim). A prompt
      rule alone did not hold when the context was cut, so this is enforced in code.
    - A bullet that names no agent (or gives investment advice) is marked (lab result-014)."""
    out = []
    lines = (analysis or "").splitlines()
    targets = set(_section_bullets(lines, "recommendation"))
    for i, line in enumerate(lines):
        if i in targets:
            agents = {m.group(1) for m in _AGENT_REF.finditer(line)}
            target = _third_party_target(line, items) if agents & _ACTIVE_AGENTS else None
            if target:
                indent = _BULLET_PREFIX.match(line).group(0)
                line = (f"{indent}_Platform removed a recommendation that sent an active agent (Agent-02/05) at "
                        f"a third party ({_md_escape(_clean(target, 60))}). Agent-02/05 act only on targets the "
                        f"operator is authorised to test; use Agent-01 (passive OSINT) instead._")
            elif not agents:
                line = line.rstrip() + " _(names no agent: not a platform action)_"
        out.append(line)
    return "\n".join(out)
