import pytest

from safe_write import safe_report_path, write_report


@pytest.mark.parametrize("name", ["../evidence/custody.jsonl", "/etc/passwd", "..\\..\\x.md", ".hidden", "a/b/../../c.md"])
def test_traversal_is_flattened_into_reports_dir(tmp_path, name):
    p = safe_report_path(tmp_path, name, "DARKWEB_")
    assert p.parent == tmp_path.resolve()
    assert p.name.startswith("DARKWEB_")
    assert p.suffix in (".md", ".txt")


def test_prefix_and_extension_forced(tmp_path):
    assert safe_report_path(tmp_path, "report", "INTEL_").name == "INTEL_report.md"
    assert safe_report_path(tmp_path, "INTEL_x.txt", "INTEL_").name == "INTEL_x.txt"
    assert safe_report_path(tmp_path, "x.html", "INTEL_").name == "INTEL_x.html.md"


def test_write_report(tmp_path):
    p = write_report(tmp_path, "DARKWEB_1.md", "hello", "DARKWEB_")
    assert p.read_text() == "hello"


def test_json_escaped_content_is_unescaped(tmp_path):
    p = write_report(tmp_path, "DARKWEB_x.md", "# Brief\\n\\n## Run\\n- a \\\"quoted\\\" item", "DARKWEB_")
    text = p.read_text()
    assert text.splitlines()[:3] == ["# Brief", "", "## Run"] and '"quoted"' in text


def test_real_newlines_are_left_alone(tmp_path):
    body = "# Brief\nline with a literal \\n inside code\n"
    assert write_report(tmp_path, "DARKWEB_y.md", body, "DARKWEB_").read_text() == body


def test_priority_comment_appended(tmp_path):
    p = write_report(tmp_path, "INTEL_z.md", "# r\n", "INTEL_", priority={"CRITICAL": 4, "MEDIUM": 2})
    assert p.read_text().rstrip().endswith("<!-- agents-hq priority: CRITICAL=4 HIGH=0 MEDIUM=2 LOW=0 -->")


def test_prompt_templates_have_no_mangled_headings():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for f in root.glob("agent_*/*.py"):
        bad = [l for l in f.read_text().splitlines() if re.match(r"^\s*# #+ ", l)]
        assert not bad, (f.name, bad[:2])


def test_mixed_real_and_literal_newlines(tmp_path):
    body = "# Brief\n## Summary\\nLine one.\\n\\n## Findings\\n- a\\n- b"
    text = write_report(tmp_path, "INTEL_m.md", body, "INTEL_").read_text()
    assert "\\n" not in text and "## Findings\n- a\n- b" in text


def test_composed_report_is_not_unescaped_twice(tmp_path):
    from safe_write import write_report
    body = "# R\n\n## Items\n\n- paste: `printf(\"a\\nb\\nc\\nd\")`\n"
    p = write_report(tmp_path, "x.md", body, "R_", unescape=False)
    assert 'printf("a\\nb\\nc\\nd")' in p.read_text()
