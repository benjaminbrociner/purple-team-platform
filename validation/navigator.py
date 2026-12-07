"""Export detection coverage as an ATT&CK Navigator layer (the standard interchange format).

    .venv/bin/python -m validation.navigator                 # writes data/validation/attack_layer.json
    GET http://127.0.0.1:8082/api/navigator-layer            # same, as a download

Open the file at https://mitre-attack.github.io/attack-navigator/ ("Open Existing Layer" ->
"Upload from local"). Every technique the lab has emulated is coloured by its latest
validation result: detected (green), accepted risk / kept undetected (amber), missed (red).
Techniques never emulated are left blank, so the layer shows what was TESTED, not claims.
"""

import json
import os
import sys
from datetime import datetime, timezone

REPORT_PATH = "data/validation/gap_report.json"
OUT_PATH = "data/validation/attack_layer.json"

COLORS = {"detected": "#31a354", "accepted": "#fdae61", "missed": "#e34a33"}
SCORES = {"detected": 100, "accepted": 50, "missed": 0}


def _status(r):
    if r.get("kept_undetected"):
        return "accepted"
    return "detected" if r.get("detected") else "missed"


def _comment(r, status):
    if status == "detected":
        ev = r.get("evidence") or {}
        rule = ev.get("rule_name") or ev.get("rule") or r.get("expected_detection") or "sensor alert"
        delay = ev.get("delay_seconds")
        return f"Detected: {rule}" + (f" ({delay}s after execution)" if delay is not None else "")
    if status == "accepted":
        return "Accepted risk (kept undetected): " + (r["kept_undetected"].get("reason") or "")
    return "Missed: " + (r.get("diagnosis") or "no alert after the latest run")


def build_layer(report: dict, generated_at: str = None) -> dict:
    results = list(report.get("results") or []) + list(report.get("kept") or [])
    seen, techniques, parents = set(), [], set()
    counts = {"detected": 0, "accepted": 0, "missed": 0}
    from offensive.command_generator import matrix_id
    for r in results:
        tid = r.get("technique_id")
        tid = matrix_id(tid) if tid else tid      # current ATT&CK id (e.g. T1562.001 -> T1685)
        if not tid or tid in seen:
            continue
        seen.add(tid)
        status = _status(r)
        counts[status] += 1
        if "." in tid:
            parents.add(tid.split(".")[0])
        techniques.append({
            "techniqueID": tid,
            "score": SCORES[status],
            "color": COLORS[status],
            "comment": _comment(r, status),
            "enabled": True,
            "metadata": [m for m in (
                {"name": "Result", "value": status},
                {"name": "Tactic", "value": r.get("tactic") or ""},
                {"name": "Runs", "value": f"{r.get('detected_runs', 0)}/{r.get('executions', 0)} detected"},
                {"name": "Last run", "value": (r.get("last_executed") or "")[:19].replace("T", " ") + " UTC"},
            ) if m["value"]],
            "showSubtechniques": False,
        })
    # Expand parents so emulated sub-techniques are visible without clicking.
    for p in sorted(parents - seen):
        techniques.append({"techniqueID": p, "enabled": True, "showSubtechniques": True})
    for t in techniques:
        if t["techniqueID"] in parents:
            t["showSubtechniques"] = True

    tested = counts["detected"] + counts["missed"]
    pct = round(100 * counts["detected"] / tested, 1) if tested else 0.0
    when = generated_at or report.get("generated_at") or datetime.now(timezone.utc).isoformat()
    return {
        "name": f"Purple team coverage {when[:10]}",
        "versions": {"attack": "18", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (f"Latest validation run {when[:19].replace('T', ' ')} UTC: {counts['detected']}/{tested} "
                        f"emulated techniques detected ({pct}%), {counts['accepted']} accepted risk. "
                        f"Only emulated techniques are scored."),
        "sorting": 3,                      # sort by score, descending
        "layout": {"layout": "side", "showID": True, "showName": True, "aggregateFunction": "average"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": [COLORS["missed"], COLORS["accepted"], COLORS["detected"]], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": f"Detected ({counts['detected']})", "color": COLORS["detected"]},
            {"label": f"Accepted risk ({counts['accepted']})", "color": COLORS["accepted"]},
            {"label": f"Missed ({counts['missed']})", "color": COLORS["missed"]},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def load_report(path=REPORT_PATH):
    with open(path) as f:
        return json.load(f)


def main(argv=None):
    layer = build_layer(load_report())
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w") as f:
        json.dump(layer, f, indent=2)
    print(f"{layer['description']}\nwritten to {OUT_PATH} — open it in https://mitre-attack.github.io/attack-navigator/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
