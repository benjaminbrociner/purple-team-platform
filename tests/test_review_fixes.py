"""Regression tests: triage message validation, incident-report argv order, LLM draft checks,
and the generated HUD stylesheet."""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


# ---- defensive WebSocket: TRIAGE_UPDATE validation ---------------------------------

@pytest.mark.parametrize("msg", [
    {"status": "closed", "alert_ids": "abc"},           # a string would be iterated per character
    {"status": "closed", "alert_ids": 5},               # not iterable
    {"status": "closed", "alert_ids": [{"x": 1}]},      # not ids
    {"status": "closed", "alert_ids": []},
    {"status": "bogus", "alert_ids": ["a1"]},
    {"status": "closed", "alert_ids": ["a"] * 1001},    # over the bulk cap
])
def test_malformed_triage_updates_are_rejected(msg):
    from defensive.server import parse_triage_update
    assert parse_triage_update(msg) is None


def test_valid_triage_update_is_normalised():
    from defensive.server import parse_triage_update
    assert parse_triage_update({"status": "closed", "alert_ids": ["a1", 7], "notes": "n" * 9000}) == \
        (["a1", "7"], "closed", "n" * 5000)
    assert parse_triage_update({"status": "new", "alert_id": "a9"}) == (["a9"], "new", "")


async def test_handler_survives_non_object_messages(monkeypatch):
    import defensive.server as srv

    sent = []

    class FakeWS:
        def __init__(self, incoming):
            self.incoming = incoming

        async def send(self, data):
            sent.append(json.loads(data))

        def __aiter__(self):
            return self._gen()

        async def _gen(self):
            for m in self.incoming:
                yield m

    class Buffer:
        def get_stats(self): return {"type": "STATS"}
        def get_recent_network_state(self): return []
        def get_history(self): return []

    monkeypatch.setattr(srv, "alert_buffer", Buffer())
    await srv.handler(FakeWS(["[1, 2]", "42", '"text"', json.dumps({"type": "TRIAGE_UPDATE", "alert_ids": 3,
                                                                        "status": "closed"})]))
    assert {"type": "ERROR", "message": "Invalid TRIAGE_UPDATE"} in sent


# ---- incident report: command line in argument order ------------------------------

def test_incident_report_keeps_argv_order_past_ten_arguments(tmp_path, monkeypatch):
    import validation.incident_report as ir
    argv = [f"arg{i}" for i in range(12)]
    alert = {"alert_id": "Wazuh-1.1", "mitre_techniques": ["T1082"],
             "payload": {"rule": {"id": "100200", "level": 3},
                         "data": {"audit": {"exe": "/usr/bin/x", "execve": {f"a{i}": a for i, a in enumerate(argv)}}}}}
    db = tmp_path / "platform.db"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE alerts (alert_id TEXT, received_at TEXT, severity TEXT, source TEXT, rule_name TEXT, "
                     "raw_payload TEXT, ai_summary TEXT, ai_confidence REAL, ai_status TEXT, suppressed_by TEXT, "
                     "ai_verdict TEXT, triage_status TEXT, triage_notes TEXT, triage_updated_at TEXT)")
        conn.execute("INSERT INTO alerts (alert_id, received_at, severity, source, rule_name, raw_payload) "
                     "VALUES ('Wazuh-1.1', '2026-01-01T00:00:00+00:00', 'low', 'Wazuh', 'r', ?)", (json.dumps(alert),))
    monkeypatch.setattr(ir, "DB_PATH", str(db))
    md = ir.build("Wazuh-1.1", include_execution=False)
    assert "`" + " ".join(argv) + "`" in md


# ---- LLM rule drafts: only alerting detection rules pass ------------------------------

GOOD = ('<group name="local,purple_draft,"><rule id="100500" level="7"><if_sid>80792</if_sid>'
        '<field name="audit.exe" type="pcre2">/ss$</field><description>x</description>'
        '<mitre><id>T1049</id></mitre></rule></group>')


def test_a_plain_detection_rule_is_accepted():
    from validation.runner import validate_wazuh_xml
    assert validate_wazuh_xml(GOOD)[0]


@pytest.mark.parametrize("bad,why", [
    (GOOD.replace('level="7"', 'level="0"'), "level 0"),
    (GOOD.replace('level="7"', 'level="7" noalert="1"'), "noalert"),
    (GOOD.replace('level="7"', 'level="7" overwrite="yes"'), "overwrite"),
    (GOOD.replace("<description>x</description>", "<options>no_log</options><description>x</description>"), "options"),
    (GOOD.replace("<description>x</description>", "<list field=\"x\">etc/lists/x</list>"), "list"),
    ("<group><rule level=\"7\"></rule></group>", "no id"),
    ("<group><rule id=\"1\" level=\"7\">", "malformed"),
])
def test_drafts_that_silence_or_reconfigure_are_rejected(bad, why):
    from validation.runner import validate_wazuh_xml
    ok, _ = validate_wazuh_xml(bad)
    assert not ok, why


def test_a_level_zero_draft_never_counts_as_firing():
    from validation import runner

    class FakeAPI:
        last_messages = []

        def put_rule_file(self, *a): pass
        def delete_rule_file(self, *a): pass
        def end_logtest_session(self, *a): pass

        def logtest(self, event):
            hit = "/ss" in event or 'a0="ss"' in event
            return ({"id": "100500", "level": "0", "mitre": {"id": ["T1049"]}} if hit else {}), "tok"

    # validate_wazuh_xml would refuse this draft; bypass it to check the logtest verdict on its own.
    orig = runner.validate_wazuh_xml
    try:
        runner.validate_wazuh_xml = lambda xml: (True, "")
        result = runner.test_wazuh_draft(FakeAPI(), "T1049", GOOD.replace('level="7"', 'level="0"'), [["ss", "-tan"]])
    finally:
        runner.validate_wazuh_xml = orig
    assert result["status"] != "fires"


# ---- generated stylesheet ------------------------------------------------------------

def test_hud_css_is_up_to_date():
    r = subprocess.run([sys.executable, str(ROOT / "scripts/build_hud_css.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr or r.stdout


def test_pages_load_no_third_party_scripts():
    for page in (ROOT / "docs").glob("*.html"):
        html = page.read_text()
        assert "cdn.tailwindcss.com" not in html and 'src="http' not in html, page.name
        assert 'href="hud.css"' in html and 'src="hud.js"' in html, page.name
