"""Entity extraction and the pivot view (defensive/entities.py)."""

from datetime import datetime, timedelta, timezone

import pytest

from defensive import entities
from defensive.buffer import AlertBuffer
from defensive.entities import entity_view, extract, search

NOW = datetime.now(timezone.utc) - timedelta(hours=1)


@pytest.fixture(autouse=True)
def fixed_accounts(monkeypatch):
    """uid -> name without depending on this machine's /etc/passwd."""
    monkeypatch.setattr(entities, "_user_cache", {"0": "root", "1000": "analyst"})


def wazuh_env(argv, uid="1000", auid="1000", command=None, exe=None, techs=("T1570",), agent="lab-host", **data):
    return {"source": "Wazuh", "mitre_techniques": list(techs),
            "payload": {"agent": {"name": agent},
                        "data": {"audit": {"uid": uid, "auid": auid, "command": command or argv[0],
                                           "exe": exe or f"/usr/bin/{argv[0]}",
                                           "execve": {f"a{i}": a for i, a in enumerate(argv)}}, **data}}}


def test_audit_alert_yields_who_what_where():
    ents = extract(wazuh_env(["scp", "-o", "BatchMode=yes", "/tmp/tool", "purple_user@10.0.0.5:/tmp/"]))
    assert ("user", "analyst") in ents and ("process", "scp") in ents and ("host", "lab-host") in ents
    assert ("technique", "T1570") in ents
    assert ("file", "/tmp/tool") in ents
    assert ("ip", "10.0.0.5") in ents
    assert ("commandline", "scp -o BatchMode=yes /tmp/tool purple_user@10.0.0.5:/tmp/") in ents


def test_login_user_behind_sudo_is_its_own_pivot():
    ents = extract(wazuh_env(["cat", "/etc/shadow"], uid="0", auid="1000"))
    assert ("user", "root") in ents and ("user", "analyst") in ents


def test_service_without_login_session_has_no_login_user():
    ents = extract(wazuh_env(["uname", "-a"], auid="4294967295"))
    assert [v for t, v in ents if t == "user"] == ["analyst"]


def test_invoked_name_is_the_process_not_the_interpreter():
    ents = extract(wazuh_env(["/usr/bin/python3", "/usr/sbin/ufw", "disable"], command="ufw", exe="/usr/bin/python3.14"))
    assert ("process", "ufw") in ents


def test_boring_paths_and_the_binary_itself_are_not_file_pivots():
    ents = extract(wazuh_env(["/usr/bin/cat", "/dev/null", "/etc/passwd"], exe="/usr/bin/cat"))
    files = [v for t, v in ents if t == "file"]
    assert files == ["/etc/passwd"]


def test_urls_give_domains_and_ips():
    ents = extract(wazuh_env(["curl", "-s", "http://evil.example/c2/poll", "http://10.1.2.3/x"]))
    assert ("domain", "evil.example") in ents and ("ip", "10.1.2.3") in ents
    assert ("domain", "10.1.2.3") not in ents


def test_sudo_style_user_names_are_normalised():
    env = {"source": "Wazuh", "payload": {"data": {"srcuser": "analyst", "dstuser": "root(uid=0)"}}}
    assert ("user", "root") in extract(env)


def test_suricata_alert_yields_ips_and_domains():
    env = {"source": "Suricata", "mitre_techniques": ["T1071.001"],
           "payload": {"src_ip": "192.168.1.50", "dest_ip": "203.0.113.9", "http": {"hostname": "c2.example"},
                       "dns": {"queries": [{"rrname": "exfil.example"}]}, "tls": {"sni": "cdn.example"}}}
    ents = extract(env)
    for e in [("ip", "192.168.1.50"), ("ip", "203.0.113.9"), ("domain", "c2.example"),
              ("domain", "exfil.example"), ("domain", "cdn.example"), ("technique", "T1071.001")]:
        assert e in ents


def test_no_duplicates():
    ents = extract(wazuh_env(["cp", "/etc/passwd", "/etc/passwd"]))
    assert len(ents) == len(set(ents))


# ---- the pivot view over a database -------------------------------------------------

@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "platform.db")
    entities._cache.clear()
    return path, AlertBuffer(db_path=path)


def store(buf, aid, seconds, env, severity="medium"):
    buf.save_raw_alert({"type": "RAW_ALERT", "alert_id": aid, "received_at": (NOW + timedelta(seconds=seconds)).isoformat(),
                        "severity": severity, "source": env["source"], "rule_name": f"rule {aid}",
                        "mitre_techniques": env.get("mitre_techniques", []), "payload": env["payload"]})


def test_view_collects_timeline_related_and_incidents(db):
    path, buf = db
    store(buf, "a1", 0, wazuh_env(["scp", "/tmp/tool", "u@10.0.0.5:/tmp/"]))
    store(buf, "a2", 30, wazuh_env(["cat", "/etc/shadow"], techs=("T1003.008",)))
    store(buf, "a3", 60, wazuh_env(["scp", "/tmp/other", "u@10.0.0.6:/tmp/"]), severity="high")
    v = entity_view("process", "scp", db_path=path, hours=24)
    assert v["alert_count"] == 2
    assert [a["alert_id"] for a in v["timeline"]] == ["a1", "a3"]          # oldest first
    related_ips = {r["value"] for r in v["related"]["ip"]}
    assert related_ips == {"10.0.0.5", "10.0.0.6"}
    assert "process" not in v["related"] or all(r["value"] != "scp" for r in v["related"]["process"])
    assert len(v["incidents"]) == 1 and v["incidents"][0]["involved"] == 2 and v["incidents"][0]["alert_count"] == 3


def test_unknown_entity_is_empty_not_an_error(db):
    path, buf = db
    store(buf, "a1", 0, wazuh_env(["uname", "-a"], techs=("T1082",)))
    assert entity_view("ip", "198.51.100.1", db_path=path, hours=24)["alert_count"] == 0


def test_view_sees_new_alerts_and_triage_changes(db):
    path, buf = db
    store(buf, "a1", 0, wazuh_env(["uname", "-a"], techs=("T1082",)))
    assert entity_view("process", "uname", db_path=path, hours=24)["alert_count"] == 1
    store(buf, "a2", 10, wazuh_env(["uname", "-r"], techs=("T1082",)))
    assert entity_view("process", "uname", db_path=path, hours=24)["alert_count"] == 2   # cache invalidated
    buf.update_triage("a1", "true_positive", "")
    v = entity_view("process", "uname", db_path=path, hours=24)
    assert v["triage"] == {"true_positive": 1, "new": 1}


def test_search_ranks_by_how_often_seen(db):
    path, buf = db
    for n in range(3):
        store(buf, f"s{n}", n, wazuh_env(["curl", f"http://10.0.0.{n}/x"], techs=("T1105",)))
    hits = search("10.0.0", db_path=path, hours=24)
    assert {h["value"] for h in hits if h["type"] == "ip"} == {"10.0.0.0", "10.0.0.1", "10.0.0.2"}
    assert search("x", db_path=path) == []          # too short to search
