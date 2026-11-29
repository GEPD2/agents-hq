"""Rules that must hold on EVERY stored run (tests/eval/corpus.py), not on one hand-picked example.

Each test takes a run's analysis (model text + earlier platform notes) and its items, runs the current
report_builder over it, and checks a property. A new lab finding becomes a case row (tests/eval/cases/) or
a label (tests/eval/labels.jsonl), never a test function about one company name.
"""

import re
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "eval"))
import corpus  # noqa: E402
import report_builder as rb  # noqa: E402

RUNS = corpus.load()
IDS = [r["id"] for r in RUNS]
_NOTE = re.compile(r"\s*_\((?:unverified|names no|item labels|item data)[^)]*\)_")
_WORD = re.compile(r"[a-z0-9]+")


def counts_of(items):
    c = Counter()
    for i in items:
        s = int(i.get("score") or 0)
        c["CRITICAL" if s >= 80 else "HIGH" if s >= 60 else "MEDIUM" if s >= 40 else "LOW"] += 1
    return {k: c.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}


def build(analysis, items):
    """The analysis part compose() produces for this run with the current code."""
    return corpus.analysis_part(rb.compose(analysis, items, {"agent": "test"}, counts_of(items)))


def section(md, word):
    lines = md.splitlines()
    return [lines[k] for k in rb._section_bullets(lines, word)]


def test_corpus_has_data():
    assert RUNS, "no stored runs and no cases: tests/eval/cases/ must hold at least one run"


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_every_critical_item_is_in_key_findings(run):
    out = build(run["analysis"], run["items"])
    text = " ".join(section(out, "key findings")).lower()
    missing = [i.get("title") for i in run["items"] if int(i.get("score") or 0) >= 80 and not rb.item_mentioned(text, i)]
    assert not missing, missing


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_compose_is_idempotent(run):
    once = build(run["analysis"], run["items"])
    assert build(once, run["items"]) == once


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_findings_keep_the_model_words(run):
    """Checks add notes or swap a size word; they never drop the model's text."""
    hype = {w for rx, _ in rb._HYPE for w in re.findall(r"[a-z]+", rx.pattern)}
    before = Counter(w for line in section(_NOTE.sub("", run["analysis"]), "key findings")
                     for w in _WORD.findall(line.lower()) if w not in hype)
    after = Counter(w for line in section(build(run["analysis"], run["items"]), "key findings")
                    for w in _WORD.findall(line.lower()))
    lost = before - after
    assert not lost, dict(lost)


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_no_active_agent_at_a_third_party(run):
    out = build(run["analysis"], run["items"])
    for line in section(out, "recommendation"):
        agents = {m.group(1) for m in rb._AGENT_REF.finditer(line)}
        if agents & rb._ACTIVE_AGENTS and "Platform removed" not in line:
            assert rb._third_party_target(line, run["items"]) is None, line


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_agent01_recommendations_are_never_removed(run):
    before = [l for l in section(run["analysis"], "recommendation") if re.search(r"Agent[-\s]?0?1\b", l)]
    after = " ".join(section(build(run["analysis"], run["items"]), "recommendation"))
    for line in before:
        assert rb._BULLET_PREFIX.sub("", _NOTE.sub("", line)).strip()[:60] in after, line


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_no_flag_on_a_bullet_that_names_an_item_with_known_words(run):
    """A bullet that names an item and uses only words found in the items is supported."""
    out = build(run["analysis"], run["items"])
    corpus_words = set(re.findall(r"[a-z0-9][a-z0-9&\-]*[a-z0-9]|[a-z0-9]",
                                  " ".join(f"{i.get('title', '')} {i.get('summary', '')} {i.get('group', '')} "
                                           f"{i.get('entity', '')} {i.get('victim', '')} {i.get('ticker', '')}"
                                           for i in run["items"]).lower()))
    for line in section(out, "key findings"):
        if "unverified" not in line and "names no collected item" not in line:
            continue
        text = _NOTE.sub("", line)
        if rb._CVE_LIKE.search(text):
            continue
        names_item = any(rb.item_mentioned(text, i) for i in run["items"])
        assert not (names_item and rb._bullet_tokens(text) <= corpus_words), line


import normalize  # noqa: E402

FIXTURES = corpus.fixtures()
FIXTURE_ITEMS = [(f"{fx['id']}#{k}", it) for fx in FIXTURES for k, it in enumerate(fx["items"])] + \
                [(f"{r['id']}#{k}", it) for r in RUNS for k, it in enumerate(r["items"])]


@pytest.mark.parametrize("key,item", FIXTURE_ITEMS[:2000], ids=[k for k, _ in FIXTURE_ITEMS[:2000]])
def test_normalize_is_idempotent_and_keeps_names(key, item):
    once = normalize.normalize_item(item)
    assert normalize.normalize_item(once) == once
    for f in normalize.NAME_FIELDS:
        if re.search(r"[A-Za-z0-9]", str(item.get(f) or "")):
            assert once.get(f), (f, item.get(f))


@pytest.mark.parametrize("key,item", FIXTURE_ITEMS[:2000], ids=[k for k, _ in FIXTURE_ITEMS[:2000]])
def test_no_site_points_at_the_source_itself(key, item):
    once = normalize.normalize_item(item)
    for f in ("website", "domain"):
        if once.get(f):
            assert normalize.host_of(once[f]).removeprefix("www.") != normalize.host_of(item.get("url")).removeprefix("www.")


import facts  # noqa: E402


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_lookup_covers_every_group_and_important_name(run):
    terms = {t.lower() for t in facts.lookup_terms(run["items"], limit=10_000)}
    for it in run["items"]:
        for f in ("group",) + (("victim", "entity") if int(it.get("score") or 0) >= 60 else ()):
            v = facts._usable(it.get(f))
            assert not v or v.lower() in terms, (f, v)


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_group_facts_cover_every_group_and_only_its_victims(run):
    gf = facts.group_facts(run["items"])
    groups = {facts._usable(i.get("group")).upper() for i in run["items"]} - {""}
    assert set(gf) == groups
    for g, f in gf.items():
        own = {facts._usable(i.get("victim")) for i in run["items"] if facts._usable(i.get("group")).upper() == g}
        assert set(f["victims"]) <= own and f["victim_posts"] >= len(f["victims"])


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_model_lookups_never_repeat_the_platform_or_leave_the_run(run, monkeypatch):
    """rag_lookup reaches the database only for a run term not yet checked (lab result-019)."""
    import rag_mysql
    monkeypatch.setattr(rag_mysql, "lookup_many", lambda terms, n_results=1: "[RAG_LOOKUP] block")
    facts.knowledge_block(run["items"])
    calls = []
    lookup = lambda ts: calls.append(list(ts)) or "[RAG_LOOKUP] db"
    block = facts.lookup_terms(run["items"])
    out = facts.guarded_lookup(block + ["zz-not-in-any-item-zz"], run["items"], lookup)
    assert calls == [] and ("already checked" in out or not block) and "not part of this run" in out
    names = [n for i in run["items"] for n in (facts._usable(i.get("victim")), facts._usable(i.get("entity")))
             if n and facts.term_key(n) not in facts.CHECKED]
    if names:
        facts.guarded_lookup(names[:1], run["items"], lookup)
        facts.guarded_lookup(names[:1], run["items"], lookup)
        assert calls == [names[:1]]


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_an_unreachable_knowledge_base_is_said_and_logged(run, monkeypatch):
    """No database: the first message says so, an error event is written, and no model lookup is attempted
    (lab result-020: a VPN blocked MySQL and every run went on silently)."""
    import event_log
    import rag_mysql
    monkeypatch.setattr(rag_mysql, "rag_lookup", lambda t, n_results=1: "[RAG_LOOKUP] Error: lost connection")
    block = facts.knowledge_block(run["items"], "10")
    if not facts.lookup_terms(run["items"]):
        assert block == ""
        return
    assert block == facts.UNREACHABLE_NOTE and facts.UNREACHABLE
    events = event_log.EVENTS_FILE.read_text().splitlines()
    assert any('"knowledge base unreachable' in e for e in events)
    calls = []
    out = facts.guarded_lookup(facts.lookup_terms(run["items"])[:1], run["items"], lambda ts: calls.append(ts) or "")
    assert calls == [] and "unreachable" in out


def test_lookup_many_tries_a_down_database_once(monkeypatch):
    import rag_mysql
    tried = []
    monkeypatch.setattr(rag_mysql, "rag_lookup", lambda t, n_results=1: tried.append(t) or "[RAG_LOOKUP] Error: down")
    out = rag_mysql.lookup_many(["A", "B", "C"])
    assert tried == ["A"] and out.count("lookup unavailable") == 3


@pytest.mark.parametrize("key", facts._QUERY_KEYS)
def test_lookup_query_reads_every_key_the_model_uses(key):
    assert facts.lookup_query({key: ["HYFLOCK", "x"]}) == ["HYFLOCK", "x"]
    assert facts.lookup_query({"whatever": "QILIN"}) == "QILIN"
    assert facts.lookup_query({}) == ""


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_no_item_sector_is_read_as_a_third_party(run):
    for cat in rb._item_categories(run["items"]):
        line = f"- Recommend Agent-05 to map the threat group's links to other {cat.title()} entities."
        target = rb._third_party_target(line, run["items"])
        assert target is None or target.strip(" .,").lower() != cat, (cat, target)


def _variants(name: str) -> list[str]:
    """Spellings a model uses for a name it read in the items (lab result-020: "J M SMUCKER Co.")."""
    return [name + ".", name.upper(), name.lower(), f"  {name}  ", name + " Inc.", name.replace(" ", "  ")]


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_lookup_spelling_variants_are_the_same_term_and_part_of_the_run(run, monkeypatch):
    import rag_mysql
    monkeypatch.setattr(rag_mysql, "lookup_many", lambda terms, n_results=1: "[RAG_LOOKUP] block")
    facts.knowledge_block(run["items"])
    for term in facts.lookup_terms(run["items"]):
        for v in _variants(term):
            assert facts.term_key(v) in facts.CHECKED, (term, v)
            assert facts.in_run(v, run["items"]), (term, v)
    calls = []
    out = facts.guarded_lookup([_variants(t)[0] for t in facts.lookup_terms(run["items"])], run["items"],
                               lambda ts: calls.append(ts) or "")
    assert calls == [] and "not part of this run" not in out


@pytest.mark.parametrize("run", RUNS, ids=IDS)
def test_lookups_that_bring_nothing_new_end_in_write_now_then_closed(run, monkeypatch):
    import rag_mysql
    monkeypatch.setattr(rag_mysql, "lookup_many", lambda terms, n_results=1: "[RAG_LOOKUP] block")
    facts.knowledge_block(run["items"])
    term = (facts.lookup_terms(run["items"]) or ["zz-none-zz"])[:1]
    answers = [facts.guarded_lookup(term, run["items"], lambda ts: "") for _ in range(facts.CLOSE_AFTER + 2)]
    assert facts.WRITE_NOW not in answers[facts.WRITE_AFTER - 2]
    assert all(facts.WRITE_NOW in a for a in answers[facts.WRITE_AFTER - 1:])
    assert all(a == facts.CLOSED for a in answers[facts.CLOSE_AFTER:])
