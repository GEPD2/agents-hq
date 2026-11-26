import json

import pytest

import attack_map

INDEX = {
    "attack_version": "test",
    "tactics": {"impact": {"id": "TA0040", "name": "Impact"}},
    "techniques": {
        "T1486": {"name": "Data Encrypted for Impact", "tactics": ["impact"]},
        "T1190": {"name": "Exploit Public-Facing Application", "tactics": ["initial-access"]},
        "T1567": {"name": "Exfiltration Over Web Service", "tactics": ["exfiltration"]},
        "T1041": {"name": "Exfiltration Over C2 Channel", "tactics": ["exfiltration"]},
    },
    "actors": [
        {"id": "S9999", "kind": "software", "name": "LockBit 3.0", "aliases": ["LockBit Black"], "techniques": ["T1486"]},
        {"id": "G0007", "kind": "group", "name": "APT28", "aliases": [], "techniques": ["T1190"]},
    ],
}


@pytest.fixture(autouse=True)
def index(monkeypatch, tmp_path):
    f = tmp_path / "attack-index.json"
    f.write_text(json.dumps(INDEX))
    monkeypatch.setattr(attack_map, "INDEX_FILE", f)
    monkeypatch.setattr(attack_map, "_index", None)
    monkeypatch.setattr(attack_map, "_lookup", None)
    monkeypatch.setattr(attack_map, "_bare", None)


def test_group_alias_and_version_match():
    assert [a["id"] for a in attack_map.match_actor("lockbit3")] == ["S9999"]
    assert [a["id"] for a in attack_map.match_actor("LockBit Black")] == ["S9999"]
    assert attack_map.match_actor("APT29") == []
    assert [a["id"] for a in attack_map.match_actor("apt28")] == ["G0007"]


def test_leak_site_spellings():
    idx = dict(INDEX)
    idx["actors"] = INDEX["actors"] + [{"id": "S0611", "kind": "software", "name": "Clop", "aliases": [], "techniques": ["T1486"]}]
    attack_map.INDEX_FILE.write_text(json.dumps(idx))
    attack_map._index = attack_map._lookup = attack_map._bare = None
    assert [a["id"] for a in attack_map.match_actor("Cl0p")] == ["S0611"]
    assert [a["id"] for a in attack_map.match_actor("LockBit3")] == ["S9999"]
    assert [a["id"] for a in attack_map.match_actor("lockbit")] == ["S9999"]
    assert attack_map.match_actor("apt") == []


def test_map_items_sources():
    maps = attack_map.map_items([{"group": "LockBit3", "title": "new victim, data leak", "track": "ransomware"}])
    by = {(m["technique_id"], m["source"]) for m in maps}
    assert ("T1486", "attack-software") in by
    assert ("T1567", "keyword") in by


def test_llm_ids_validated():
    ok, bad = attack_map.validate_llm_ids("uses T1486 and T9999.123")
    assert [m["technique_id"] for m in ok] == ["T1486"]
    assert bad == ["T9999.123"]


def test_missing_index_is_safe(monkeypatch, tmp_path):
    monkeypatch.setattr(attack_map, "INDEX_FILE", tmp_path / "none.json")
    monkeypatch.setattr(attack_map, "_index", None)
    assert attack_map.map_items([{"group": "x"}]) == []
    assert "not installed" in attack_map.section_markdown([])
