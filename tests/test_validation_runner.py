from datetime import datetime, timedelta, timezone

from validation.runner import correlate, split_rule_output, validate_wazuh_xml, technique_matches

T0 = datetime(2026, 11, 14, 10, 0, tzinfo=timezone.utc)


def execution(tech, at):
    return {"technique_id": tech, "executed_at": at.isoformat()}


def test_alert_inside_window_counts_as_detected():
    results = correlate([execution("T1110", T0)],
                        [(T0 + timedelta(seconds=30), "T1110", "Wazuh", "sshd: brute force")])
    assert results[0]["detected"] is True
    assert results[0]["evidence"]["delay_seconds"] == 30.0


def test_old_alert_from_previous_run_does_not_count():
    results = correlate([execution("T1110", T0)],
                        [(T0 - timedelta(days=3), "T1110", "Wazuh", "old alert")])
    assert results[0]["detected"] is False


def test_alert_after_window_does_not_count():
    results = correlate([execution("T1046", T0)],
                        [(T0 + timedelta(minutes=30), "T1046", "Suricata", "scan")])
    assert results[0]["detected"] is False


def test_parent_technique_matches_subtechnique():
    assert technique_matches("T1059", "T1059.001")
    assert technique_matches("T1059.001", "T1059")
    assert not technique_matches("T1003", "T1003001")
    assert not technique_matches("T1059", "T1110")


def test_split_rule_output_separates_sigma_and_wazuh():
    text = """```yaml
title: Test
logsource:
  product: linux
detection:
  sel:
    a: b
  condition: sel
level: high
```
---
<group name="local,">
  <rule id="100200" level="10"><description>x</description></rule>
</group>"""
    sigma, xml = split_rule_output(text)
    assert sigma.startswith("title: Test") and "---" not in sigma
    assert xml.startswith("<group")
    assert validate_wazuh_xml(xml)[0] is True
    assert validate_wazuh_xml("<group><rule></group>")[0] is False


def test_latest_run_decides_detected_state():
    # First run detected, second (later) run missed -> currently NOT detected, rate 1/2
    runs = [execution("T1046", T0), execution("T1046", T0 + timedelta(hours=1))]
    alerts = [(T0 + timedelta(seconds=5), "T1046", "Wazuh", "Network scanner executed")]
    r = correlate(runs, alerts)[0]
    assert r["detected"] is False
    assert (r["executions"], r["detected_runs"]) == (2, 1)
    assert r["evidence"]["rule_name"] == "Network scanner executed"   # latest evidence still shown


def test_renumber_rules_maps_ids_and_references():
    from validation.runner import renumber_rules
    xml = '<group name="x,"><rule id="100200" level="5"><if_sid>80792</if_sid></rule>' \
          '<rule id="100201" level="10"><if_sid>100200</if_sid></rule></group>'
    out, ids = renumber_rules(xml)
    assert ids == ["100500", "100501"]
    assert '<rule id="100501" level="10"><if_sid>100500</if_sid>' in out
    assert "<if_sid>80792</if_sid>" in out          # built-in parents untouched


def test_drafts_may_not_overwrite_builtin_rules():
    ok, msg = validate_wazuh_xml('<group name="x,"><rule id="5710" level="0" overwrite="yes"/></group>')
    assert ok is False and "overwrite" in msg


def test_reasoning_blocks_are_stripped():
    sigma, xml = split_rule_output("<think>let me think</think>title: X\n---\n<group name=\"a,\"><rule id=\"1\"/></group>")
    assert sigma == "title: X" and xml.startswith("<group")


def test_keep_undetected_decisions_round_trip(tmp_path, monkeypatch):
    from validation import decisions
    monkeypatch.setattr(decisions, "DECISIONS_FILE", tmp_path / "gap_decisions.yml")
    assert decisions.load() == {}
    decisions.keep_undetected("T1049", "noisy, accepted risk")
    assert decisions.kept_undetected() == {"T1049"}
    assert decisions.load()["T1049"]["reason"] == "noisy, accepted risk"
    assert decisions.clear("T1049") is True and decisions.load() == {}
    assert decisions.clear("T1049") is False
