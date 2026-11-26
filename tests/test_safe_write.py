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
