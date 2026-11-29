import pytest

import react_guard

TRANSCRIPT = """THOUGHT: look up the group
ACTION: rag_lookup
PARAMS: {"query": "lockbit"}
OBSERVATION: The query did not return any results.
THOUGHT: write it
ACTION: update_threat_actor
PARAMS: {"name": "LockBit", "data": "made up"}
OBSERVATION: ok
FINAL: done"""


def test_imagined_transcript_is_cut_at_first_observation():
    step = react_guard.first_step(TRANSCRIPT)
    assert "rag_lookup" in step and "update_threat_actor" not in step and "FINAL" not in step


def test_final_after_action_is_not_final():
    assert not react_guard.is_final("ACTION: rag_lookup\nPARAMS: {}\nFINAL: x")
    assert react_guard.is_final("THOUGHT: all done\nFINAL: summary")
    assert not react_guard.is_final("THOUGHT: still working")


def test_report_written_only_on_successful_file_write():
    assert react_guard.report_written("file_write", "[FILE_WRITE] Written: /r/DARKWEB_x.md")
    assert not react_guard.report_written("file_write", "[FILE_WRITE] Refused: escapes")
    assert not react_guard.report_written("rag_ingest", "Written somewhere")


def test_stop_sequences_cover_observation():
    assert any("OBSERVATION" in s for s in react_guard.STOP)


TOOLS10 = ("extract_iocs", "rag_lookup", "rag_ingest", "update_threat_actor", "file_write")


@pytest.mark.parametrize("written", [
    "file_write", "FILE_WRITE", "File_Write", "file-write", "File-Write", "fileWrite", "FileWrite",
    "filewrite", "file.write", "FILE__WRITE",
])
def test_canonical_tool_ignores_case_and_separators(written):
    assert react_guard.canonical_tool(written, TOOLS10) == "file_write"


def test_canonical_tool_unknown_and_empty():
    assert react_guard.canonical_tool("delete_everything", TOOLS10) is None
    assert react_guard.canonical_tool("", TOOLS10) is None
    assert react_guard.canonical_tool(None, TOOLS10) is None
    # a prefix is not a match
    assert react_guard.canonical_tool("file", TOOLS10) is None


def test_unknown_tool_lists_valid_names():
    msg = react_guard.unknown_tool("FOO", TOOLS10)
    assert msg.startswith("[DISPATCH] Unknown tool: FOO")
    assert all(t in msg for t in TOOLS10)


@pytest.mark.parametrize("line,expected", [
    ("ACTION: FILE_WRITE", "file_write"),           # lab result-007: every call was uppercase
    ("ACTION: RAG_INGEST", "rag_ingest"),
    ("ACTION: Update_Threat_Actor", "update_threat_actor"),
    ("action: file-write", "file_write"),
    ("ACTION: `rag_lookup`", "rag_lookup"),
    ('ACTION: "extractIocs"', "extract_iocs"),
    ("**ACTION:** **RAG_LOOKUP**", "rag_lookup"),   # markdown bold around label and name
])
def test_parse_action_maps_to_canonical_name(line, expected):
    name, params = react_guard.parse_action(f"THOUGHT: x\n{line}\nPARAMS: {{\"query\": \"q\"}}", TOOLS10)
    if expected is None:
        assert name is None or name not in TOOLS10
    else:
        assert name == expected and params == {"query": "q"}


def test_parse_action_keeps_unknown_name_as_written():
    name, _ = react_guard.parse_action("ACTION: SHELL_EXEC\nPARAMS: {}", TOOLS10)
    assert name == "SHELL_EXEC"


def test_parse_action_without_action_and_with_broken_json():
    assert react_guard.parse_action("THOUGHT: nothing to do", TOOLS10) == (None, None)
    name, params = react_guard.parse_action('ACTION: FILE_WRITE\nPARAMS: {"filename": "a.md", "content": "x" oops}', TOOLS10)
    assert name == "file_write" and params == {"filename": "a.md", "content": "x"}


def test_canonical_name_counts_as_report_written():
    name, _ = react_guard.parse_action("ACTION: FILE_WRITE\nPARAMS: {}", TOOLS10)
    assert react_guard.report_written(name, "[FILE_WRITE] Written: /r/DARKWEB_x.md")


def test_bold_action_before_final_is_not_final():
    assert not react_guard.is_final("**ACTION:** **FILE_WRITE**\nPARAMS: {}\nFINAL: done")


@pytest.mark.parametrize("reply", [
    "THOUGHT: report is written\nACTION: FINAL\nPARAMS: {}",
    "ACTION: EXIT",
    "ACTION: Final_Answer\nPARAMS: {\"answer\": \"x\"}",
    "ACTION: done",
    "**ACTION:** **FINISH**",
])
def test_finish_word_in_action_slot_is_final(reply):
    assert react_guard.is_final(reply)


def test_real_tool_action_is_not_final():
    assert not react_guard.is_final("ACTION: file_write\nPARAMS: {}")
    assert not react_guard.is_final("ACTION: finalize_report\nPARAMS: {}")   # not a finish word


def test_near_limit_fires_once_without_report():
    hits = [i for i in range(1, 15) if react_guard.near_limit(i, 14, False)]
    assert hits == [12]
    assert not react_guard.near_limit(12, 14, True)


def test_reaction_label_is_not_an_action():
    # lab result-011: "**Market Reaction:** This could be ..." was dispatched as tool "This"
    text = "**Market Reaction:** This could be part of broader volatility.\nTHOUGHT: write it"
    assert react_guard.parse_action(text, TOOLS10) == (None, None)
    assert react_guard.parse_action("Interaction: file_write", TOOLS10) == (None, None)


def test_empty_action_line_does_not_take_the_next_line():
    name, _ = react_guard.parse_action("ACTION:\nThis report is complete.", TOOLS10)
    assert name is None


@pytest.mark.parametrize("reply", ["ACTION: None\nPARAMS: {}", "ACTION: null", "ACTION: No_Action", "ACTION: NOOP"])
def test_no_action_words_are_final(reply):
    assert react_guard.is_final(reply)


def test_nested_params_are_parsed_whole():
    reply = """THOUGHT: profile all
ACTION: update_threat_actor
PARAMS: {"profiles": [{"name": "Qilin", "data": "3 victims {energy}"}, {"name": "LockBit", "data": "1 victim"}]}
"""
    name, params = react_guard.parse_action(reply, ["update_threat_actor", "file_write"])
    assert name == "update_threat_actor"
    assert [p["name"] for p in params["profiles"]] == ["Qilin", "LockBit"]
    assert params["profiles"][0]["data"] == "3 victims {energy}"


def test_list_query_is_parsed():
    reply = """ACTION: RAG_LOOKUP
PARAMS: {"query": ["Qilin", "Akira"]}"""
    name, params = react_guard.parse_action(reply, ["rag_lookup"])
    assert name == "rag_lookup" and params["query"] == ["Qilin", "Akira"]


def test_observation_inside_report_text_is_not_a_step():
    # lab audit 2026-11-28: "- Observation: ..." inside file_write content emptied the report
    reply = 'ACTION: file_write\nPARAMS: {"filename": "x.md", "content": "## Key Findings\\n- Observation: Acme was hit"}'
    name, params = react_guard.parse_action(react_guard.first_step(reply), ("file_write",))
    assert name == "file_write" and "Observation: Acme was hit" in params["content"]


def test_line_start_observation_is_still_cut():
    reply = "ACTION: rag_lookup\nPARAMS: {}\n  Observation: invented\nFINAL: x"
    assert react_guard.first_step(reply) == "ACTION: rag_lookup\nPARAMS: {}\n"


def test_compact_history_keeps_system_items_and_last_steps():
    big = '"content": "' + "x" * 5000 + '"'
    msgs = [{"role": "system", "content": "S" * 3000}, {"role": "user", "content": "I" * 6000},
            {"role": "assistant", "content": f"ACTION: rag_ingest\nPARAMS: {{{big}}}"},
            {"role": "user", "content": "OBSERVATION: " + "o" * 4000},
            {"role": "assistant", "content": f"ACTION: file_write\nPARAMS: {{{big}}}"},
            {"role": "user", "content": "OBSERVATION: written"}]
    react_guard.compact_history(msgs)
    assert len(msgs[0]["content"]) == 3000 and len(msgs[1]["content"]) == 6000      # system + items whole
    assert "[5000 chars, already sent]" in msgs[2]["content"] and "ACTION: rag_ingest" in msgs[2]["content"]
    assert msgs[3]["content"].endswith("observation omitted]") and len(msgs[3]["content"]) < 1400
    assert len(msgs[4]["content"]) > 5000                                            # last two steps whole
    once = [m["content"] for m in msgs]
    react_guard.compact_history(msgs)
    assert [m["content"] for m in msgs] == once                                      # idempotent
    assert all(set(m) == {"role", "content"} for m in msgs)                          # nothing extra to Ollama
