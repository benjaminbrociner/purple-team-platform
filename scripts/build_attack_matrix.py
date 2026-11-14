#!/usr/bin/env python3
"""Builds docs/attack_matrix.json from MITRE's official ATT&CK Enterprise STIX bundle.

    curl -sL -o /tmp/enterprise-attack.json \\
        https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
    .venv/bin/python -I scripts/build_attack_matrix.py /tmp/enterprise-attack.json docs/attack_matrix.json

Keeps: tactics in kill-chain order (with MITRE's one-line goal, "The adversary is trying
to ..."), and every non-revoked, non-deprecated technique / sub-technique with its tactics
and platforms. Used by the ATT&CK coverage map and the Offensive HUD.
"""

import json
import re
import sys


def ext_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def first_sentence(text):
    text = re.sub(r"\s+", " ", (text or "").strip())
    m = re.match(r"(.+?\.)(\s|$)", text)
    return m.group(1) if m else text


def main(src, dst):
    with open(src) as f:
        objects = json.load(f)["objects"]
    by_id = {o["id"]: o for o in objects}

    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactics = []
    for ref in matrix["tactic_refs"]:
        t = by_id[ref]
        tactics.append({"id": ext_id(t), "shortname": t["x_mitre_shortname"], "name": t["name"],
                        "goal": first_sentence(t.get("description"))})

    techniques = []
    for o in objects:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = ext_id(o)
        if not tid:
            continue
        techniques.append({
            "id": tid,
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
            "is_sub": bool(o.get("x_mitre_is_subtechnique")),
            "parent": tid.split(".")[0] if "." in tid else None,
        })

    with open(dst, "w") as f:
        json.dump({"tactics": tactics, "techniques": sorted(techniques, key=lambda t: t["id"])}, f)
    tops = sum(1 for t in techniques if not t["is_sub"])
    print(f"{len(tactics)} tactics, {tops} techniques, {len(techniques) - tops} sub-techniques -> {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
