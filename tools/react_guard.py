"""
Keeps the THOUGHT / ACTION / PARAMS / FINAL loop of agents 07-10 honest.

A strong local model can write a whole imagined transcript in one reply: several ACTIONs, invented
OBSERVATIONs and a FINAL at the end. Before this guard the loop saw "FINAL:" and stopped, so no tool ran
and no report was written (lab result-004). The guard:
  STOP         Ollama stop sequences: generation ends where the model starts inventing an observation
  first_step   cuts a reply at its first OBSERVATION, in case a stop sequence was missed
  is_final     FINAL counts only when no ACTION comes before it in the reply
  NUDGE        sent once when FINAL arrives before the report was written
  parse_action ACTION + PARAMS of a reply, with the tool name mapped onto the agent's own tool list

Tool names are matched loosely (canonical_tool): models write FILE_WRITE, File_Write, file-write,
fileWrite or `file_write` for the same tool (lab result-007: every uppercase call was refused).
Case and every non-alphanumeric character are ignored, so all of these resolve to "file_write".
"""

import json
import re

STOP = ["\nOBSERVATION", "OBSERVATION:"]
NUDGE = ("You have not written the report yet. Call file_write with the full Markdown report now, "
         "as one ACTION. Emit FINAL only after the OBSERVATION confirms it was written.")

# Only an OBSERVATION label at the start of a line (spaces allowed) is an invented step. Report text such as
# "- Observation: Acme was hit" inside PARAMS must not cut the reply (lab audit 2026-11-28: it emptied file_write).
_OBS = re.compile(r"(?m)^[ \t]*OBSERVATION[ \t]*:", re.IGNORECASE)
# The tool name after ACTION:, optionally wrapped in backticks, quotes or bold markers (**ACTION:** **x**). Hyphens and
# dots are kept so "file-write" is read whole; canonical_tool() then normalises it. \b keeps
# "**Market Reaction:** This" from parsing as tool "This", and the name must be on the ACTION line
# (lab result-011).
ACTION_NAME = re.compile(r"\bACTION[ \t]*:[ \t`*\"']*([A-Za-z][\w.\-]*)", re.IGNORECASE)
_PARAMS = re.compile(r"PARAMS\s*:\s*(\{.*?\})", re.DOTALL | re.IGNORECASE)
_KV = re.compile(r'"(\w+)"\s*:\s*"([^"]*)"')
_NOT_ALNUM = re.compile(r"[^a-z0-9]")


def tool_key(name) -> str:
    """Comparison key for a tool name: lowercase, letters and digits only."""
    return _NOT_ALNUM.sub("", str(name or "").lower())


def canonical_tool(name, known) -> str | None:
    """The entry of `known` that `name` means (FILE_WRITE, file-write, fileWrite -> file_write), or None."""
    key = tool_key(name)
    if not key:
        return None
    for tool in known:
        if tool_key(tool) == key:
            return tool
    return None


def unknown_tool(name, known) -> str:
    """Observation for an unknown tool. Lists the valid names so the model can correct itself."""
    return f"[DISPATCH] Unknown tool: {name}. Valid tools: {', '.join(known)}"


def parse_action(text: str, known) -> tuple[str | None, dict | None]:
    """ACTION name and PARAMS dict of a reply. A name that matches a known tool loosely is returned
    in its canonical spelling; an unknown one is returned as written, for unknown_tool()."""
    action_m = ACTION_NAME.search(text or "")
    if not action_m:
        return None, None
    raw = action_m.group(1).strip().strip(".-")
    tool_name = canonical_tool(raw, known) or raw
    params = {}
    blob = _params_object(text)
    if blob:
        try:
            parsed = json.loads(blob)
            params = parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            for m in _KV.finditer(blob):
                params[m.group(1)] = m.group(2)
    return tool_name, params


_PARAMS_START = re.compile(r"PARAMS\s*:\s*(?=\{)", re.IGNORECASE)


def _params_object(text: str) -> str | None:
    """The JSON object after PARAMS:, up to its matching brace. Nested lists and objects (batched
    calls such as {"profiles": [{"name": ...}, ...]}) are kept whole; braces inside strings are ignored."""
    m = _PARAMS_START.search(text or "")
    if not m:
        return None
    depth, in_str, esc = 0, False, False
    for i in range(m.end(), len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[m.end():i + 1]
    fallback = _PARAMS.search(text)          # unbalanced: old behaviour
    return fallback.group(1) if fallback else None


def first_step(text: str) -> str:
    m = _OBS.search(text or "")
    return text[:m.start()] if m else (text or "")


# "ACTION: FINAL", "ACTION: EXIT", "ACTION: done" ... : the model ending the loop through the ACTION slot
# (lab result-007b: Agent-08 alternated file_write and ACTION: FINAL / EXIT until it was stopped).
FINISH_ACTIONS = frozenset({"final", "finalanswer", "finish", "finished", "done", "exit", "end", "stop",
                            "complete", "completed", "none", "null", "noaction", "noop"})


def is_final(text: str) -> bool:
    """FINAL counts only when no tool ACTION comes before it. An ACTION that names a finish word
    (any case or separator) is a FINAL too."""
    text = text or ""
    a = ACTION_NAME.search(text)
    if a and tool_key(a.group(1)) in FINISH_ACTIONS:
        return True
    f = text.find("FINAL:")
    if f == -1:
        return False
    return a is None or a.start() > f


def report_written(tool_name: str | None, observation: str) -> bool:
    return tool_name == "file_write" and "Written" in (observation or "")


WRITE_NOW = ("Only two steps are left. Stop analysing items one by one: call file_write now with the full "
             "Markdown report (Executive Summary, Key Findings, Platform Recommendations), then FINAL.")


def near_limit(iteration: int, max_iterations: int, report_done: bool) -> bool:
    """True once, two steps before the limit, when no report exists yet (lab result-009: agents 08 and 09
    spent every iteration on one item each and never wrote the report)."""
    return not report_done and iteration == max_iterations - 2


COMPACT_CHARS = 1200
_BIG_PARAMS = re.compile(r'("(?:content|text|data)"\s*:\s*")((?:[^"\\]|\\.){%d,})(")' % COMPACT_CHARS)


def compact_history(messages: list[dict], protect_first: int = 2, keep_last: int = 2,
                    limit: int = COMPACT_CHARS) -> list[dict]:
    """Shrink old steps in place so the prompt stays inside the context window (lab audit 2026-11-28, A2:
    Agent-08 sent its full brief twice, rag_ingest then file_write, and passed 12288 tokens by step 5;
    Ollama then drops the oldest messages, the items first). The system prompt and the items message
    (protect_first) and the last steps (keep_last) are never touched. In older assistant replies a long
    "content" / "text" / "data" string is replaced by its size; older observations are cut to `limit`."""
    end = len(messages) - keep_last
    for k in range(protect_first, max(protect_first, end)):
        msg = messages[k]
        text = msg.get("content") or ""
        if len(text) <= limit or text.endswith(" omitted]"):       # short, or already compacted
            continue
        if msg.get("role") == "assistant":
            text = _BIG_PARAMS.sub(lambda m: f'{m.group(1)}[{len(m.group(2))} chars, already sent]{m.group(3)}', text)
            if len(text) > 4 * limit:
                text = text[:limit] + f"\n[... {len(text) - limit} chars of an earlier step omitted]"
            elif text != msg["content"]:
                text += "\n[report text of this step omitted]"
        else:
            text = text[:limit] + f"\n[... {len(text) - limit} chars of an earlier observation omitted]"
        msg["content"] = text
    return messages
