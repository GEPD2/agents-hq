"""The whole ReAct loop of Agent-10 with a fake LLM, down to the report file (lab audit 2026-11-28, B10):
file_write -> compose -> write_report -> fill_summary, and the platform-built report when the model writes none."""

import json

import agent_10_darkweb as agent10

ITEMS = [{"title": "[RANSOMWARE] QILIN → Acme Hospital (DE)", "score": 92, "victim": "Acme Hospital", "group": "QILIN",
          "source": "ransomware.live", "url": "https://example.invalid/1", "summary": "Hospital listed on leak site"},
         {"title": "[PASTE] combo list mentions acme.example", "score": 40, "source": "paste", "url": "https://example.invalid/2",
          "summary": "credentials"}]


def _run(monkeypatch, tmp_path, replies):
    sent = []

    def fake_llm(messages, stream=True):
        sent.append([dict(m) for m in messages])
        return replies.pop(0) if replies else "FINAL: done"

    monkeypatch.setattr(agent10, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(agent10, "LAST_REPORT", None)
    monkeypatch.setattr(agent10, "ollama_call", fake_llm)
    monkeypatch.setattr(agent10, "tool_rag_lookup", lambda q: "[RAG_LOOKUP] 1 names checked: no earlier notes")
    monkeypatch.setattr(agent10, "agent_model", lambda *a: "fake:1")
    agent10.PRIORITY_COUNTS.clear()
    agent10.PRIORITY_COUNTS.update(CRITICAL=1, HIGH=0, MEDIUM=1, LOW=0)
    agent10.CURRENT_ITEMS[:] = ITEMS
    out = agent10.analyze_with_llm(ITEMS, 24, False)
    reports = sorted(tmp_path.glob("DARKWEB_*.md"))
    return out, reports, sent


def test_model_report_is_composed_and_summary_filled(monkeypatch, tmp_path):
    content = "# Brief\\n\\n## Executive Summary\\n\\n## Key Findings\\n\\n- Acme Hospital listed by QILIN.\\n"
    replies = ['THOUGHT: check\nACTION: rag_lookup\nPARAMS: {"query": ["QILIN"]}',
               'ACTION: file_write\nPARAMS: ' + json.dumps({"filename": "DARKWEB_test.md", "content": content}),
               "FINAL: One CRITICAL hospital victim of QILIN."]
    out, reports, _ = _run(monkeypatch, tmp_path, replies)
    text = reports[0].read_text()
    assert len(reports) == 1 and "## Run Metadata" in text
    assert "**This run scored" in text and "One CRITICAL hospital victim of QILIN." in text
    assert "Acme Hospital listed by QILIN." in text and "unverified" not in text
    assert "agents-hq priority: CRITICAL=1" in text


def test_platform_report_when_model_only_says_final(monkeypatch, tmp_path):
    out, reports, _ = _run(monkeypatch, tmp_path, ["ACTION: FINAL", "ACTION: FINAL"])
    assert len(reports) == 1 and reports[0].name.endswith("_auto.md")
    text = reports[0].read_text()
    assert "built by the platform" in text and "Acme Hospital" in text and "## Run Metadata" in text


def test_platform_report_at_the_iteration_limit(monkeypatch, tmp_path):
    loop = ['ACTION: rag_lookup\nPARAMS: {"query": "q%d"}' % k for k in range(agent10.MAX_ITERATIONS + 2)]
    out, reports, sent = _run(monkeypatch, tmp_path, loop)
    assert len(reports) == 1 and "built by the platform" in reports[0].read_text()
    assert len(sent) == agent10.MAX_ITERATIONS
    assert sent[-1][1]["content"] == sent[0][1]["content"]          # the items message is never compacted


def test_platform_records_every_group_and_puts_lookups_in_the_first_message(monkeypatch, tmp_path):
    import rag_mysql
    recorded, looked = [], []
    monkeypatch.setattr(rag_mysql, "record_actor_facts", lambda n, f, c: recorded.append((n, f["victims"])) or "ok")
    monkeypatch.setattr(rag_mysql, "lookup_many", lambda terms, n_results=1: looked.append(terms) or
                        "[RAG_LOOKUP] 2 names checked:\n- QILIN: no earlier notes (not a sign that it is new)")
    monkeypatch.setattr(rag_mysql, "set_threat_actor_techniques", lambda *a: True)
    out, reports, sent = _run(monkeypatch, tmp_path, ["ACTION: FINAL", "ACTION: FINAL"])
    assert looked and "QILIN" in looked[0] and "Acme Hospital" in looked[0]
    assert "already checked by the platform" in sent[0][1]["content"]
    agent10._finalize_report(None, {}, [])
    assert recorded == [("QILIN", ["Acme Hospital"])]


def test_replay_records_no_facts(monkeypatch, tmp_path):
    import rag_mysql
    import replay
    monkeypatch.setattr(rag_mysql, "record_actor_facts", lambda *a: (_ for _ in ()).throw(AssertionError("wrote")))
    monkeypatch.setattr(replay, "ACTIVE", True)
    monkeypatch.setattr(agent10, "LAST_REPORT", None)
    agent10.CURRENT_ITEMS[:] = ITEMS
    agent10._finalize_report(None, {}, [])


def test_a_model_that_repeats_lookups_is_sent_to_file_write(monkeypatch, tmp_path):
    """Recorded shape of result-020 (rag_lookup 9 times, 12 iterations): with the real guarded tool the
    model is told to write after WRITE_AFTER repeats, and a model that obeys reaches file_write in time."""
    import facts
    import rag_mysql
    monkeypatch.setattr(rag_mysql, "lookup_many", lambda terms, n_results=1: "[RAG_LOOKUP] block")
    monkeypatch.setattr(rag_mysql, "rag_lookup", lambda t, n_results=1: "[RAG_LOOKUP] Not in knowledge base")
    content = "# Brief\\n\\n## Key Findings\\n\\n- Acme Hospital listed by QILIN.\\n"
    write = 'ACTION: file_write\nPARAMS: ' + json.dumps({"filename": "DARKWEB_t.md", "content": content})
    sent, steps = [], []

    def model(messages, stream=True):
        sent.append(1)
        last = messages[-1]["content"]
        if facts.WRITE_NOW in last and not steps:
            steps.append("write")
            return write
        if steps:
            return "FINAL: done"
        return 'ACTION: rag_lookup\nPARAMS: {"names": ["QILIN."]}'

    monkeypatch.setattr(agent10, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(agent10, "LAST_REPORT", None)
    monkeypatch.setattr(agent10, "ollama_call", model)
    monkeypatch.setattr(agent10, "agent_model", lambda *a: "fake:1")
    agent10.CURRENT_ITEMS[:] = ITEMS
    agent10.analyze_with_llm(ITEMS, 24, False)
    assert steps == ["write"] and len(sent) <= facts.WRITE_AFTER + 3
    assert [p.name for p in tmp_path.glob("DARKWEB_*.md")] and not list(tmp_path.glob("*_auto.md"))
