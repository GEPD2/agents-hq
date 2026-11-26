#!/usr/bin/env python3
"""
Build data/attack/attack-index.json from the MITRE ATT&CK Enterprise STIX bundle.

    python3 tools/build_attack_index.py data/attack/enterprise-attack.json

Keeps only what the mapper needs (a few MB instead of the full bundle):
  tactics     shortname -> {id, name}
  techniques  T-id -> {name, tactics}
  actors      groups (G-id) and software (S-id) with aliases and the techniques they use
Revoked and deprecated objects are dropped. Stdlib only.
"""

import hashlib
import json
import sys
from pathlib import Path


def ext_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def alive(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build(bundle_path: Path) -> dict:
    raw = bundle_path.read_bytes()
    objects = json.loads(raw).get("objects", [])

    version = None
    tactics, techniques, actors_by_ref, tech_by_ref = {}, {}, {}, {}
    for o in objects:
        t = o.get("type")
        if t == "x-mitre-collection":
            version = o.get("x_mitre_version") or version
        if not alive(o):
            continue
        if t == "x-mitre-tactic":
            tactics[o.get("x_mitre_shortname")] = {"id": ext_id(o), "name": o.get("name")}
        elif t == "attack-pattern":
            tid = ext_id(o)
            if tid:
                techniques[tid] = {
                    "name": o.get("name"),
                    "tactics": sorted({p["phase_name"] for p in o.get("kill_chain_phases", [])
                                       if p.get("kill_chain_name") == "mitre-attack"}),
                }
                tech_by_ref[o["id"]] = tid
        elif t in ("intrusion-set", "malware", "tool"):
            aid = ext_id(o)
            if aid:
                aliases = o.get("aliases") or o.get("x_mitre_aliases") or []
                actors_by_ref[o["id"]] = {
                    "id": aid,
                    "kind": "group" if t == "intrusion-set" else "software",
                    "name": o.get("name"),
                    "aliases": sorted({a for a in aliases if a and a != o.get("name")}),
                    "techniques": set(),
                }

    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and alive(o):
            actor = actors_by_ref.get(o.get("source_ref"))
            tid = tech_by_ref.get(o.get("target_ref"))
            if actor and tid:
                actor["techniques"].add(tid)

    actors = []
    for a in actors_by_ref.values():
        if a["techniques"]:
            a["techniques"] = sorted(a["techniques"])
            actors.append(a)
    actors.sort(key=lambda a: a["id"])

    return {
        "attack_version": version,
        "source_file": bundle_path.name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "actors": actors,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    src = Path(argv[1])
    out = src.parent / "attack-index.json"
    index = build(src)
    out.write_text(json.dumps(index, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"ATT&CK {index['attack_version']}: {len(index['techniques'])} techniques, "
          f"{len(index['actors'])} groups/software -> {out} ({out.stat().st_size // 1024} KB)")
    print(f"source sha256 {index['source_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
