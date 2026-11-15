"""Correlation (alerts -> incidents) and simulation attribution (validation.auto_triage).

Attribution decides which detections auto-triage may close, so its edges are safety
properties: a detection is "ours" only if the offensive engine ran the same technique
0-60s before it, and a local command carrying a login session is never ours.
"""

from datetime import datetime, timedelta, timezone

import pytest

from defensive import correlation
from defensive.buffer import AlertBuffer
from defensive.correlation import build_incidents

LOCAL = correlation.LOCAL_AGENT
NO_SESSION = "4294967295"          # auid of a process with no login session (systemd service)
T0 = datetime.now(timezone.utc) - timedelta(hours=2)


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "platform.db")
    return path, AlertBuffer(db_path=path)


def _at(seconds):
    return (T0 + timedelta(seconds=seconds)).isoformat()


def wazuh(buf, aid, seconds, tech, uid="1000", auid=NO_SESSION, agent=LOCAL, severity="medium"):
    buf.save_raw_alert({
        "type": "RAW_ALERT", "alert_id": aid, "received_at": _at(seconds), "severity": severity,
        "source": "Wazuh", "rule_name": f"detection {tech}", "mitre_techniques": [tech] if tech else [],
        "payload": {"agent": {"name": agent},
                    "data": {"audit": {"uid": uid, "auid": auid, "execve": {"a0": "x"}}}},
    })


def suricata(buf, aid, seconds, tech, src="203.0.113.9", dst="192.168.1.50"):
    buf.save_raw_alert({
        "type": "RAW_ALERT", "alert_id": aid, "received_at": _at(seconds), "severity": "high",
        "source": "Suricata", "rule_name": f"net {tech}", "mitre_techniques": [tech],
        "payload": {"src_ip": src, "dest_ip": dst, "alert": {"signature_id": 1000001}},
    })


def executed(buf, seconds, tech):
    """An offensive-engine provenance record (what tail_host_events stores)."""
    buf.save_raw_alert({
        "type": "RAW_ALERT", "alert_id": f"offensive-{tech}-{seconds}", "received_at": _at(seconds),
        "severity": "info", "source": "offensive-engine", "rule_name": f"Attack simulation executed ({tech})",
        "mitre_techniques": [tech], "payload": {"command": "...", "exit_code": 0},
    })


def incidents(path, gap=10):
    return build_incidents(db_path=path, hours=24, gap_minutes=gap)


def members(path):
    return {m["alert_id"]: m for i in incidents(path) for m in i["members"]}


# ---- grouping -------------------------------------------------------------------

def test_same_actor_close_in_time_is_one_incident(db):
    path, buf = db
    for n, s in enumerate((0, 60, 300)):
        wazuh(buf, f"a{n}", s, "T1082")
    (inc,) = incidents(path)
    assert inc["alert_count"] == 3


def test_quiet_gap_starts_a_new_incident(db):
    path, buf = db
    wazuh(buf, "a", 0, "T1082")
    wazuh(buf, "b", 11 * 60, "T1082")          # 11 min of quiet > 10 min gap
    assert len(incidents(path)) == 2
    assert len(incidents(path, gap=15)) == 1


def test_host_and_network_actors_are_separate_incidents(db):
    path, buf = db
    wazuh(buf, "host", 0, "T1082")
    suricata(buf, "net", 5, "T1046")
    kinds = sorted(i["actor_kind"] for i in incidents(path))
    assert kinds == ["host", "network"]


def test_network_actor_is_the_external_party(db):
    path, buf = db
    suricata(buf, "in", 0, "T1046", src="203.0.113.9", dst="192.168.1.50")
    suricata(buf, "out", 5, "T1046", src="192.168.1.50", dst="203.0.113.9")
    (inc,) = incidents(path)                   # both directions = the same outside actor
    assert inc["actor"] == "network · 203.0.113.9"


def test_kill_chain_is_in_attack_order(db):
    path, buf = db
    wazuh(buf, "c", 0, "T1005")                # Collection
    wazuh(buf, "d", 10, "T1082")               # Discovery
    wazuh(buf, "e", 20, "T1059.004")           # Execution
    (inc,) = incidents(path)
    assert inc["tactics"] == ["Execution", "Discovery", "Collection"]


def test_suppressed_alerts_and_engine_records_are_not_members(db):
    path, buf = db
    wazuh(buf, "real", 0, "T1082")
    buf.save_raw_alert({"alert_id": "hidden", "received_at": _at(5), "source": "Wazuh",
                        "rule_name": "noise", "mitre_techniques": [], "payload": {}}, suppressed_by="x")
    executed(buf, 1, "T1082")
    assert set(members(path)) == {"real"}


def test_worst_severity_and_triage_rollup(db):
    path, buf = db
    wazuh(buf, "a", 0, "T1082", severity="low")
    wazuh(buf, "b", 5, "T1082", severity="critical")
    buf.update_triage("a", "false_positive", "")
    (inc,) = incidents(path)
    assert inc["severity"] == "critical"
    assert inc["triage"] == {"false_positive": 1, "new": 1}
    assert inc["new_alert_ids"] == ["b"]       # what bulk actions touch by default
    assert inc["open_count"] == 1 and not inc["resolved"]


# ---- attribution (what auto-triage may close) ------------------------------------

def test_detection_seconds_after_execution_is_a_simulation(db):
    path, buf = db
    executed(buf, 0, "T1082")
    wazuh(buf, "det", 2, "T1082")
    assert members(path)["det"]["simulated"] is True


@pytest.mark.parametrize("offset", [-30, 61, 300])
def test_detection_outside_the_window_is_not(db, offset):
    path, buf = db
    executed(buf, 1000, "T1082")
    wazuh(buf, "det", 1000 + offset, "T1082")
    assert members(path)["det"]["simulated"] is False


def test_same_time_but_different_technique_is_not(db):
    path, buf = db
    executed(buf, 0, "T1082")
    wazuh(buf, "det", 2, "T1057")
    assert members(path)["det"]["simulated"] is False


@pytest.mark.parametrize("ran,detected", [("T1059.006", "T1059"), ("T1059", "T1059.006")])
def test_parent_and_sub_technique_match_both_ways(db, ran, detected):
    path, buf = db
    executed(buf, 0, ran)
    wazuh(buf, "det", 2, detected)
    assert members(path)["det"]["simulated"] is True


def test_local_command_with_a_login_session_is_never_a_simulation(db):
    # e.g. `id -u` from a shell's /etc/profile right after a T1033 run: same technique,
    # inside the window, but the engine (a systemd service) never has a login session.
    path, buf = db
    executed(buf, 0, "T1033")
    wazuh(buf, "det", 2, "T1033", auid="1000")
    assert members(path)["det"]["simulated"] is False


def test_remote_target_with_a_login_session_can_be_a_simulation(db):
    # On a VM the engine arrives over SSH, which does set a login session there.
    path, buf = db
    executed(buf, 0, "T1033")
    wazuh(buf, "det", 2, "T1033", auid="1001", agent="ws01")
    assert members(path)["det"]["simulated"] is True


def test_untagged_detections_are_never_simulations(db):
    path, buf = db
    executed(buf, 0, "T1082")
    wazuh(buf, "det", 2, None)
    assert members(path)["det"]["simulated"] is False


def test_auto_triage_never_touches_alerts_an_analyst_already_triaged(db):
    path, buf = db
    executed(buf, 0, "T1082")
    for aid, s in (("a", 1), ("b", 2), ("c", 3)):
        wazuh(buf, aid, s, "T1082")
    buf.update_triage("b", "true_positive", "looked at it")
    buf.update_triage("c", "investigating", "")
    (inc,) = incidents(path)
    assert inc["sim_new_alert_ids"] == ["a"]


def test_fully_vs_partly_simulated(db):
    path, buf = db
    executed(buf, 0, "T1082")
    wazuh(buf, "ours", 2, "T1082")
    (inc,) = incidents(path)
    assert inc["attribution"]["simulated"] and not inc["attribution"]["partial"]

    wazuh(buf, "theirs", 30, "T1057")          # same session, nothing ran T1057
    (inc,) = incidents(path)
    a = inc["attribution"]
    assert (a["matched"], a["tagged"], a["simulated"], a["partial"]) == (1, 2, False, True)
