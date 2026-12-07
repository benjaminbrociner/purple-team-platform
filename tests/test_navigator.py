"""ATT&CK Navigator layer export: only emulated techniques are scored, by their latest result."""

import json

from validation.navigator import COLORS, build_layer

REPORT = {
    "generated_at": "2026-11-15T20:35:44+00:00",
    "results": [
        {"technique_id": "T1003.008", "tactic": "Credential Access", "detected": True, "executions": 2,
         "detected_runs": 2, "last_executed": "2026-11-15T19:55:56+00:00",
         "evidence": {"rule_name": "Credential access rule", "delay_seconds": 0.7}},
        {"technique_id": "T1046", "tactic": "Discovery", "detected": False, "executions": 1, "detected_runs": 0,
         "diagnosis": "Rule gap: no deployed rule fires."},
    ],
    "kept": [
        {"technique_id": "T1049", "tactic": "Discovery", "detected": False,
         "kept_undetected": {"reason": "Negative control"}},
    ],
}


def by_id(layer):
    return {t["techniqueID"]: t for t in layer["techniques"]}


def test_layer_has_the_navigator_envelope():
    layer = build_layer(REPORT)
    assert layer["domain"] == "enterprise-attack"
    assert set(layer["versions"]) == {"attack", "navigator", "layer"}
    json.dumps(layer)   # serializable


def test_each_result_is_scored_and_coloured():
    t = by_id(build_layer(REPORT))
    assert (t["T1003.008"]["score"], t["T1003.008"]["color"]) == (100, COLORS["detected"])
    assert (t["T1046"]["score"], t["T1046"]["color"]) == (0, COLORS["missed"])
    assert (t["T1049"]["score"], t["T1049"]["color"]) == (50, COLORS["accepted"])


def test_comments_explain_the_result():
    t = by_id(build_layer(REPORT))
    assert "Credential access rule" in t["T1003.008"]["comment"] and "0.7s" in t["T1003.008"]["comment"]
    assert t["T1046"]["comment"].startswith("Missed: Rule gap")
    assert "Negative control" in t["T1049"]["comment"]


def test_parents_of_emulated_subtechniques_are_expanded_but_unscored():
    t = by_id(build_layer(REPORT))
    assert t["T1003"]["showSubtechniques"] is True and "score" not in t["T1003"]


def test_description_counts_only_tested_techniques():
    layer = build_layer(REPORT)
    assert "1/2 emulated techniques detected (50.0%), 1 accepted risk" in layer["description"]


def test_no_duplicate_techniques():
    ids = [t["techniqueID"] for t in build_layer(REPORT)["techniques"]]
    assert len(ids) == len(set(ids))


def test_renumbered_techniques_use_the_current_attack_id():
    report = {"results": [{"technique_id": "T1562.001", "detected": True, "executions": 1, "detected_runs": 1}]}
    assert "T1685" in by_id(build_layer(report))


def test_every_catalog_technique_is_in_the_bundled_attack_matrix():
    """Otherwise it never shows on the coverage map (docs/attack-map.html) or in Navigator."""
    from pathlib import Path
    from offensive.command_generator import TECHNIQUES, matrix_id
    matrix = json.loads((Path(__file__).resolve().parent.parent / "docs/attack_matrix.json").read_text())
    known = {t["id"] for t in matrix["techniques"]}
    assert [t["id"] for t in TECHNIQUES if matrix_id(t["id"]) not in known] == []
