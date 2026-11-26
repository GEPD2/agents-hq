import json

import build_attack_index


def ref(eid):
    return [{"source_name": "mitre-attack", "external_id": eid}]


def test_build_minimal_bundle(tmp_path):
    bundle = {"objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "99.0"},
        {"type": "x-mitre-tactic", "x_mitre_shortname": "impact", "name": "Impact", "external_references": ref("TA0040")},
        {"type": "attack-pattern", "id": "ap1", "name": "Data Encrypted for Impact", "external_references": ref("T1486"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "impact"}]},
        {"type": "attack-pattern", "id": "ap2", "name": "Old", "external_references": ref("T0001"), "revoked": True},
        {"type": "malware", "id": "m1", "name": "LockBit 3.0", "x_mitre_aliases": ["LockBit 3.0", "LockBit Black"],
         "external_references": ref("S9999")},
        {"type": "intrusion-set", "id": "g1", "name": "Idle", "external_references": ref("G9999")},
        {"type": "relationship", "relationship_type": "uses", "source_ref": "m1", "target_ref": "ap1"},
        {"type": "relationship", "relationship_type": "uses", "source_ref": "m1", "target_ref": "ap2"},
    ]}
    src = tmp_path / "enterprise-attack.json"
    src.write_text(json.dumps(bundle))
    idx = build_attack_index.build(src)
    assert idx["attack_version"] == "99.0"
    assert set(idx["techniques"]) == {"T1486"}
    assert idx["techniques"]["T1486"]["tactics"] == ["impact"]
    assert [a["id"] for a in idx["actors"]] == ["S9999"]
    assert idx["actors"][0]["aliases"] == ["LockBit Black"]
    assert idx["actors"][0]["techniques"] == ["T1486"]
    assert len(idx["source_sha256"]) == 64
