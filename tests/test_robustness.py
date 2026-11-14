"""Regression tests for the fixes from the 2026-11-14 code review."""

import asyncio
import json

import pytest

from common.wazuh_api import WazuhAPIError, WazuhNotFound, WazuhUnreachable


# ------------------------------------------------------------------ deploy safety (fake Wazuh API)

class FakeAPI:
    def __init__(self, files, unreachable_on=(), fail_put_after=None):
        self.files = dict(files)            # manager rule files
        self.unreachable_on = set(unreachable_on)
        self.puts = 0
        self.fail_put_after = fail_put_after
        self.restarted = False

    def _check(self, op):
        if op in self.unreachable_on:
            raise WazuhUnreachable(f"{op}: connection refused")

    def request(self, method, path, *a, **kw):
        self._check("request")
        return {"data": {"affected_items": [{"filename": n} for n in self.files if n.startswith("purple_draft_")]}}

    def get_rule_file(self, name):
        self._check("get")
        if name not in self.files:
            raise WazuhNotFound(name)
        return self.files[name]

    def put_rule_file(self, name, xml):
        self._check("put")
        self.puts += 1
        if self.fail_put_after is not None and self.puts > self.fail_put_after:
            raise WazuhUnreachable("put: connection refused")
        self.files[name] = xml

    def delete_rule_file(self, name):
        self._check("delete")
        if name not in self.files:
            raise WazuhNotFound(name)
        del self.files[name]

    def restart_manager(self):
        self.restarted = True
        return True


@pytest.fixture
def rule_files(tmp_path, monkeypatch):
    import validation.wazuh_deploy as wd
    local, adopted = tmp_path / "local_rules.xml", tmp_path / "adopted_rules.xml"
    local.write_text('<group name="x,"><rule id="100200" level="3"><description>new</description></rule></group>')
    monkeypatch.setattr(wd, "RULE_FILES", {"local_rules.xml": local, "purple_adopted_rules.xml": adopted})
    monkeypatch.setattr(wd, "ROOT", tmp_path)
    return wd


def test_unreachable_wazuh_changes_nothing(rule_files):
    api = FakeAPI({"local_rules.xml": "OLD"}, unreachable_on={"get"})
    assert rule_files.deploy(api, log=lambda m: None) is False
    assert api.files == {"local_rules.xml": "OLD"} and api.puts == 0


def test_failed_tests_restore_previous_files(rule_files, monkeypatch):
    monkeypatch.setattr(rule_files, "run_tests", lambda api, log=print: False)
    api = FakeAPI({"local_rules.xml": "OLD"})
    assert rule_files.deploy(api, log=lambda m: None) is False
    assert api.files == {"local_rules.xml": "OLD"} and not api.restarted


def test_missing_file_is_restored_as_missing_not_as_error_text(rule_files, monkeypatch):
    # purple_adopted_rules.xml doesn't exist on the manager: rollback must not upload anything for it
    rule_files.RULE_FILES["purple_adopted_rules.xml"].write_text(
        '<group name="a,"><rule id="100300" level="5"><description>d</description></rule></group>')
    monkeypatch.setattr(rule_files, "run_tests", lambda api, log=print: False)
    api = FakeAPI({"local_rules.xml": "OLD"})
    rule_files.deploy(api, log=lambda m: None)
    assert api.files == {"local_rules.xml": "OLD"}


def test_stale_draft_removed_before_deploy(rule_files, monkeypatch):
    monkeypatch.setattr(rule_files, "run_tests", lambda api, log=print: True)
    api = FakeAPI({"local_rules.xml": "OLD", "purple_draft_t1049.xml": "<group/>"})
    assert rule_files.deploy(api, log=lambda m: None) is True
    assert "purple_draft_t1049.xml" not in api.files and api.restarted


def test_unconfirmed_restart_keeps_both_sides_consistent(rule_files, monkeypatch):
    monkeypatch.setattr(rule_files, "run_tests", lambda api, log=print: True)
    api = FakeAPI({"local_rules.xml": "OLD"})
    api.restart_manager = lambda: False          # restart not confirmed in time
    assert rule_files.deploy(api, log=lambda m: None) is True
    assert api.files["local_rules.xml"] != "OLD"  # tested rules stay uploaded


# ------------------------------------------------------------------ decisions file

def test_unreadable_decisions_file_uses_last_good_copy(tmp_path, monkeypatch):
    from validation import decisions
    monkeypatch.setattr(decisions, "DECISIONS_FILE", tmp_path / "gap_decisions.yml")
    decisions.keep_undetected("T1049", "noise")
    assert "T1049" in decisions.load()
    (tmp_path / "gap_decisions.yml").write_text("decisions: [unclosed")
    assert "T1049" in decisions.load()                 # last good copy, no crash
    entry = {"decision": "keep_undetected", "reason": "r", "decided_at": "2026-01-01 00:00 UTC"}
    decisions.put("T1082", entry)
    assert decisions.load()["T1082"] == entry           # restored exactly (same date)


# ------------------------------------------------------------------ triage notes + alert buffer

@pytest.fixture
def buffer(tmp_path):
    from defensive.buffer import AlertBuffer
    b = AlertBuffer(db_path=str(tmp_path / "t.db"), max_queue_size=1)
    for i in (1, 2):
        b.save_raw_alert({"alert_id": f"A{i}", "received_at": "2026-11-14T10:00:00+00:00", "source": "Wazuh"})
    return b


def test_bulk_triage_with_empty_note_keeps_existing_notes(buffer):
    buffer.update_triage("A1", "investigating", "checked the parent process")
    out = buffer.update_triage("A1", "closed", "", keep_existing_notes=True)
    assert out["triage_notes"] == "checked the parent process"
    assert buffer.update_triage("A2", "closed", "", keep_existing_notes=False)["triage_notes"] == ""


def test_full_ai_queue_marks_alert_dropped_not_pending(buffer):
    async def go():
        await buffer.ingest_alert(json.dumps({"alert_id": "Q1", "received_at": "2026-11-14T10:00:00+00:00"}))
        await buffer.ingest_alert(json.dumps({"alert_id": "Q2", "received_at": "2026-11-14T10:00:00+00:00"}))
    asyncio.run(go())
    with buffer._connect() as conn:
        status = dict(conn.execute("SELECT alert_id, ai_status FROM alerts WHERE alert_id LIKE 'Q%'").fetchall())
    assert status == {"Q1": "pending", "Q2": "dropped"}
    assert buffer.has_alert("Q1") and not buffer.has_alert("nope")


# ------------------------------------------------------------------ host check, IDs, Suricata MITRE

def test_host_header_check_blocks_dns_rebinding():
    from common.web import host_allowed
    assert host_allowed("127.0.0.1:8081") and host_allowed("localhost:8082") and host_allowed("[::1]:8081")
    assert not host_allowed("attacker.example:8081") and not host_allowed("127.0.0.1.evil.com:8081")


def test_stable_alert_ids_and_suricata_mitre():
    from defensive.connectors import normalize_alert
    waz = {"id": "1794658944.1010750", "rule": {"level": 5, "description": "x", "mitre": {"id": ["T1046"]}}}
    assert normalize_alert(waz, "Wazuh")["alert_id"] == "Wazuh-1794658944.1010750"
    sur = {"timestamp": "t", "flow_id": 7, "alert": {"signature_id": 1, "signature": "s",
           "metadata": {"mitre_technique_id": ["T1573"]}}}
    a, b = normalize_alert(sur, "Suricata"), normalize_alert(sur, "Suricata")
    assert a["alert_id"] == b["alert_id"] and a["mitre_techniques"] == ["T1573"]


# ------------------------------------------------------------------ tailer resumes after a restart

def test_follow_file_resumes_from_saved_offset(tmp_path, monkeypatch):
    import defensive.connectors as c
    monkeypatch.setattr(c, "OFFSETS_FILE", str(tmp_path / "offsets.json"))
    monkeypatch.setattr(c, "_offsets", None)
    log = tmp_path / "events.log"
    log.write_text("old-1\n")

    async def read(n):
        out, gen = [], c.follow_file(str(log), poll=0.01)
        async for line in gen:
            out.append(line.strip())
            if len(out) == n:
                break
        await gen.aclose()
        return out

    async def first_run():
        gen = c.follow_file(str(log), poll=0.01)
        task = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0.05)
        with open(log, "a") as f:
            f.write("new-1\n")
        line = await task
        await gen.aclose()
        c._remember_offset(str(log), log.stat().st_ino, log.stat().st_size, force=True)
        return line.strip()

    assert asyncio.run(first_run()) == "new-1"      # started at the end: old-1 skipped
    with open(log, "a") as f:                       # written while "the server was down"
        f.write("while-down\n")
    monkeypatch.setattr(c, "_offsets", None)         # fresh process: offsets come from disk
    assert asyncio.run(read(1)) == ["while-down"]


def test_wazuh_id_migration_keeps_the_original_row(tmp_path):
    import sqlite3
    from defensive.buffer import AlertBuffer
    db = tmp_path / "m.db"
    b = AlertBuffer(db_path=str(db))
    payload = {"id": "111.222", "rule": {"id": "100200"}}
    b.save_raw_alert({"alert_id": "Wazuh-abc123", "received_at": "2026-11-14T09:00:00+00:00", "source": "Wazuh", "payload": payload})
    b.update_triage("Wazuh-abc123", "false_positive", "analyst notes")
    b.save_raw_alert({"alert_id": "Wazuh-111.222", "received_at": "2026-11-14T12:00:00+00:00", "source": "Wazuh", "payload": payload})
    b._conn.close()
    b2 = AlertBuffer(db_path=str(db))                 # migration runs on startup
    rows = b2._connect().execute("SELECT alert_id, triage_status, triage_notes, raw_payload FROM alerts").fetchall()
    assert len(rows) == 1
    assert (rows[0]["alert_id"], rows[0]["triage_status"], rows[0]["triage_notes"]) == ("Wazuh-111.222", "false_positive", "analyst notes")
    assert json.loads(rows[0]["raw_payload"])["alert_id"] == "Wazuh-111.222"
