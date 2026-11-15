"""Cases: the investigation record an analyst escalates incidents into (TheHive / DFIR-IRIS style).

A case links the alerts of one or more incidents and carries what the investigation
produces: observables (auto-extracted from the alerts; flag the real IOCs), a checklist
generated from the ATT&CK tactics involved, a timeline of notes and decisions, and a
verdict with a written summary. `report()` renders it as a Markdown case report.

Stored in data/defensive/platform.db (tables case_*). Alert triage stays on the alerts;
closing a case can triage its alerts in one go (the UI sends that over the WebSocket).

    .venv/bin/python -m defensive.cases                 # list cases
    .venv/bin/python -m defensive.cases CASE-0001       # print the case report
"""

import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone

from defensive.correlation import SEVERITY_RANK, TACTIC_ORDER, build_incidents
from defensive.entities import extract

DB_PATH = "data/defensive/platform.db"
STATUSES = ("open", "in_progress", "closed")
VERDICTS = ("true_positive", "false_positive", "benign", "inconclusive")
VERDICT_LABEL = {"true_positive": "True positive", "false_positive": "False positive",
                 "benign": "Benign (expected activity)", "inconclusive": "Inconclusive"}
OBSERVABLE_TYPES = ("user", "process", "commandline", "file", "ip", "domain", "host")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY, title TEXT, status TEXT, severity TEXT, verdict TEXT, summary TEXT,
    source_incidents TEXT, created_at TEXT, updated_at TEXT, closed_at TEXT);
CREATE TABLE IF NOT EXISTS case_alerts (case_id TEXT, alert_id TEXT, added_at TEXT, PRIMARY KEY (case_id, alert_id));
CREATE TABLE IF NOT EXISTS case_observables (case_id TEXT, type TEXT, value TEXT, ioc INTEGER DEFAULT 0, note TEXT,
    first_seen TEXT, last_seen TEXT, count INTEGER, PRIMARY KEY (case_id, type, value));
CREATE TABLE IF NOT EXISTS case_tasks (case_id TEXT, task_id INTEGER, title TEXT, detail TEXT, tactic TEXT,
    done INTEGER DEFAULT 0, done_at TEXT, PRIMARY KEY (case_id, task_id));
CREATE TABLE IF NOT EXISTS case_events (case_id TEXT, at TEXT, kind TEXT, text TEXT);
CREATE INDEX IF NOT EXISTS idx_case_events ON case_events(case_id, at);
"""

# What to establish for each tactic present: the analyst's questions, not tool steps.
PLAYBOOK = {
    "Reconnaissance": ["Identify what was scanned or queried, and from where",
                       "Check what the target exposed (open ports, answering services)"],
    "Resource Development": ["Find where the tool or payload was built or staged; preserve it (hash, copy)"],
    "Initial Access": ["Determine the entry point: account, exposed service or exploit",
                       "Check authentication logs for that account around the first alert"],
    "Execution": ["Review the full command lines and their parent processes",
                  "Decode any encoded or obfuscated payloads"],
    "Persistence": ["List what was added (cron job, startup file, service, account)",
                    "Remove or disable the persistence and confirm it is gone"],
    "Privilege Escalation": ["Confirm whether elevation succeeded (did anything run as root?)",
                             "Identify the vector (sudo, setuid binary, preload, exploit)"],
    "Stealth": ["Find what was hidden, deleted or altered (files, logs, timestamps)"],
    "Defense Impairment": ["Check the sensors are healthy again: auditd, Wazuh agent, firewall",
                           "Note the blind window: what could have happened while a control was down"],
    "Credential Access": ["Identify which credentials or secret files were read",
                          "Rotate any credentials that may be exposed"],
    "Discovery": ["Scope what the actor learned (accounts, processes, network, security tools)"],
    "Lateral Movement": ["Identify the target hosts and accounts used",
                         "Check those hosts for follow-on activity"],
    "Collection": ["Identify the data gathered and where it was staged"],
    "Command and Control": ["Identify the remote endpoint and protocol; block it",
                            "Hunt for the same endpoint elsewhere"],
    "Exfiltration": ["Determine what left the host, how much, and to where"],
    "Impact": ["Assess the damage (files destroyed or encrypted, services stopped)",
               "Start recovery and preserve evidence first"],
}
CLOSING_TASKS = ["Decide the verdict: true positive, false positive, or benign (expected activity)",
                 "Write the case summary: what happened, impact, what was done"]


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect(db_path):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def _event(conn, case_id, kind, text):
    now = _now()
    conn.execute("INSERT INTO case_events VALUES (?, ?, ?, ?)", (case_id, now, kind, text))
    conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))


def _next_id(conn):
    row = conn.execute("SELECT MAX(CAST(SUBSTR(case_id, 6) AS INTEGER)) FROM cases").fetchone()
    return f"CASE-{(row[0] or 0) + 1:04d}"


def _tasks_for(incidents, catalog):
    tactics = sorted({t for i in incidents for t in i["tactics"]}, key=TACTIC_ORDER.index)
    tasks = [(f"{tac}: {step}", "", tac) for tac in tactics for step in PLAYBOOK.get(tac, [])]
    techs = Counter()
    for i in incidents:
        for t in i["techniques"]:
            techs[t["id"]] += t["count"]
    for tid, _ in techs.most_common(6):             # the most frequent techniques get a specific check
        info = catalog.get(tid) or catalog.get(tid.split(".")[0]) or {}
        if info:
            tasks.append((f"{tid} {info.get('name', '')}: confirm what it did here",
                          f"Expected telemetry: {info.get('telemetry', '-')}. Detection: {info.get('detection', '-')}",
                          info.get("tactic")))
    tasks += [(t, "", None) for t in CLOSING_TASKS]
    return tasks


def _observables(conn, alert_ids):
    obs = {}
    q = ",".join("?" * len(alert_ids))
    for at, raw in conn.execute(f"SELECT received_at, raw_payload FROM alerts WHERE alert_id IN ({q})", alert_ids):
        try:
            env = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            continue
        for t, v in extract(env):
            if t not in OBSERVABLE_TYPES:
                continue
            o = obs.setdefault((t, v), {"first": at, "last": at, "count": 0})
            o["first"], o["last"] = min(o["first"], at), max(o["last"], at)
            o["count"] += 1
    return obs


def create_from_incidents(incident_ids, db_path=DB_PATH, hours=168, gap=10, title=None):
    """Open a case from one or more incidents. Re-escalating the same incident set returns the existing case."""
    try:
        from offensive.command_generator import CATALOG
    except Exception:
        CATALOG = {}
    wanted = set(incident_ids)
    incidents = [i for i in build_incidents(db_path=db_path, hours=hours, gap_minutes=gap) if i["id"] in wanted]
    if not incidents:
        raise KeyError(f"incident(s) not found: {', '.join(sorted(wanted))}")
    source = ",".join(sorted(i["id"] for i in incidents))
    with closing(_connect(db_path)) as conn, conn:
        existing = conn.execute("SELECT case_id FROM cases WHERE source_incidents = ?", (source,)).fetchone()
        if existing:
            return existing[0], False
        case_id = _next_id(conn)
        alert_ids = sorted({a for i in incidents for a in i["alert_ids"]})
        severity = max((i["severity"] for i in incidents), key=lambda s: SEVERITY_RANK.get(s, 0))
        tactics = sorted({t for i in incidents for t in i["tactics"]}, key=TACTIC_ORDER.index)
        actors = sorted({i["actor"] for i in incidents})
        chain = " → ".join(tactics[:3]) + (" …" if len(tactics) > 3 else "") if tactics else "Unclassified activity"
        title = title or f"{chain} by {actors[0]}" + (f" (+{len(actors) - 1} more)" if len(actors) > 1 else "")
        now = _now()
        conn.execute("INSERT INTO cases VALUES (?, ?, 'open', ?, NULL, '', ?, ?, ?, NULL)",
                     (case_id, title, severity, source, now, now))
        conn.executemany("INSERT INTO case_alerts VALUES (?, ?, ?)", [(case_id, a, now) for a in alert_ids])
        conn.executemany("INSERT INTO case_observables VALUES (?, ?, ?, 0, '', ?, ?, ?)",
                         [(case_id, t, v, o["first"], o["last"], o["count"])
                          for (t, v), o in _observables(conn, alert_ids).items()])
        conn.executemany("INSERT INTO case_tasks VALUES (?, ?, ?, ?, ?, 0, NULL)",
                         [(case_id, n, t, d, tac) for n, (t, d, tac) in enumerate(_tasks_for(incidents, CATALOG), 1)])
        _event(conn, case_id, "created",
               f"Opened from {', '.join(i['id'] for i in incidents)}: {len(alert_ids)} alerts, severity {severity}.")
    return case_id, True


def _get_row(conn, case_id):
    row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if not row:
        raise KeyError(f"no case {case_id}")
    return row


def update(case_id, db_path=DB_PATH, **fields):
    """Change title / status / severity / verdict / summary; each change is logged on the timeline."""
    allowed = {"title", "status", "severity", "verdict", "summary"}
    with closing(_connect(db_path)) as conn, conn:
        row = _get_row(conn, case_id)
        for k, v in fields.items():
            if k not in allowed or v is None or v == row[k]:
                continue
            if k == "status" and v not in STATUSES:
                raise ValueError(f"status must be one of {STATUSES}")
            if k == "verdict" and v not in VERDICTS:
                raise ValueError(f"verdict must be one of {VERDICTS}")
            if k == "severity" and v not in SEVERITY_RANK:
                raise ValueError("unknown severity")
            if k == "status" and v == "closed" and not (fields.get("verdict") or row["verdict"]):
                raise ValueError("set a verdict before closing the case")
            conn.execute(f"UPDATE cases SET {k} = ? WHERE case_id = ?", (str(v)[:20000], case_id))
            if k == "status":
                conn.execute("UPDATE cases SET closed_at = ? WHERE case_id = ?", (_now() if v == "closed" else None, case_id))
            text = {"status": f"Status: {row['status']} → {v}",
                    "verdict": f"Verdict: {VERDICT_LABEL.get(v, v)}",
                    "severity": f"Severity: {row['severity']} → {v}",
                    "title": f"Renamed to “{v}”", "summary": "Summary updated"}[k]
            _event(conn, case_id, k, text)


def add_note(case_id, text, db_path=DB_PATH):
    text = (text or "").strip()
    if not text:
        raise ValueError("empty note")
    with closing(_connect(db_path)) as conn, conn:
        _get_row(conn, case_id)
        _event(conn, case_id, "note", text[:10000])


def set_task(case_id, task_id, done, db_path=DB_PATH):
    with closing(_connect(db_path)) as conn, conn:
        t = conn.execute("SELECT title, done FROM case_tasks WHERE case_id = ? AND task_id = ?", (case_id, task_id)).fetchone()
        if not t:
            raise KeyError(f"no task {task_id} in {case_id}")
        if bool(t["done"]) == bool(done):
            return
        conn.execute("UPDATE case_tasks SET done = ?, done_at = ? WHERE case_id = ? AND task_id = ?",
                     (1 if done else 0, _now() if done else None, case_id, task_id))
        _event(conn, case_id, "task", f"{'Done' if done else 'Reopened'}: {t['title']}")


def set_observable(case_id, otype, value, ioc, note=None, db_path=DB_PATH):
    with closing(_connect(db_path)) as conn, conn:
        o = conn.execute("SELECT ioc, note FROM case_observables WHERE case_id = ? AND type = ? AND value = ?",
                         (case_id, otype, value)).fetchone()
        if not o:
            raise KeyError("observable not in case")
        conn.execute("UPDATE case_observables SET ioc = ?, note = ? WHERE case_id = ? AND type = ? AND value = ?",
                     (1 if ioc else 0, o["note"] if note is None else note[:2000], case_id, otype, value))
        if bool(o["ioc"]) != bool(ioc):
            _event(conn, case_id, "ioc", f"{'Flagged as IOC' if ioc else 'Unflagged'}: {otype} {value}")


def get(case_id, db_path=DB_PATH):
    with closing(_connect(db_path)) as conn:
        row = dict(_get_row(conn, case_id))
        alerts = [dict(r) for r in conn.execute(
            "SELECT a.alert_id, a.received_at AS at, a.source, a.rule_name, a.severity, "
            "COALESCE(a.triage_status,'new') AS triage_status, a.raw_payload FROM case_alerts c "
            "JOIN alerts a ON a.alert_id = c.alert_id WHERE c.case_id = ? ORDER BY a.received_at", (case_id,))]
        observables = [dict(r) for r in conn.execute(
            "SELECT type, value, ioc, note, first_seen, last_seen, count FROM case_observables WHERE case_id = ? "
            "ORDER BY ioc DESC, count DESC", (case_id,))]
        tasks = [dict(r) for r in conn.execute("SELECT * FROM case_tasks WHERE case_id = ? ORDER BY task_id", (case_id,))]
        events = [dict(r) for r in conn.execute("SELECT at, kind, text FROM case_events WHERE case_id = ? ORDER BY at, rowid", (case_id,))]
    techniques = Counter()
    for a in alerts:
        try:
            a["techniques"] = json.loads(a.pop("raw_payload")).get("mitre_techniques") or []
        except (TypeError, json.JSONDecodeError):
            a["techniques"] = []
        techniques.update(a["techniques"])
    try:
        from offensive.command_generator import CATALOG
    except Exception:
        CATALOG = {}
    tech_list = [{"id": t, "count": n, "name": (CATALOG.get(t) or CATALOG.get(t.split(".")[0]) or {}).get("name", t),
                  "tactic": (CATALOG.get(t) or CATALOG.get(t.split(".")[0]) or {}).get("tactic")}
                 for t, n in techniques.most_common()]
    row.update({
        "alerts": alerts, "observables": observables, "tasks": tasks, "events": events,
        "techniques": tech_list,
        "tactics": sorted({t["tactic"] for t in tech_list if t["tactic"]}, key=TACTIC_ORDER.index),
        "triage": dict(Counter(a["triage_status"] for a in alerts)),
        "open_alert_ids": [a["alert_id"] for a in alerts if a["triage_status"] in ("new", "investigating")],
        "progress": {"done": sum(t["done"] for t in tasks), "total": len(tasks)},
        "window": {"start": alerts[0]["at"] if alerts else None, "end": alerts[-1]["at"] if alerts else None},
    })
    return row


def list_cases(status=None, db_path=DB_PATH):
    q = ("SELECT c.*, (SELECT COUNT(*) FROM case_alerts x WHERE x.case_id = c.case_id) AS alert_count, "
         "(SELECT COUNT(*) FROM case_tasks t WHERE t.case_id = c.case_id) AS tasks_total, "
         "(SELECT COUNT(*) FROM case_tasks t WHERE t.case_id = c.case_id AND t.done) AS tasks_done, "
         "(SELECT COUNT(*) FROM case_observables o WHERE o.case_id = c.case_id AND o.ioc) AS iocs FROM cases c")
    with closing(_connect(db_path)) as conn:
        rows = [dict(r) for r in (conn.execute(q + " WHERE c.status = ? ORDER BY c.updated_at DESC", (status,))
                                  if status else conn.execute(q + " ORDER BY c.updated_at DESC"))]
    return rows


def report(case_id, db_path=DB_PATH) -> str:
    c = get(case_id, db_path)
    fmt = lambda s: (s or "")[:19].replace("T", " ") + " UTC" if s else "-"
    iocs = [o for o in c["observables"] if o["ioc"]]
    md = [
        f"# {c['case_id']}: {c['title']}",
        "",
        f"**Status:** {c['status'].replace('_', ' ')}  |  **Severity:** {c['severity']}  |  "
        f"**Verdict:** {VERDICT_LABEL.get(c['verdict'], 'not decided')}",
        f"**Opened:** {fmt(c['created_at'])}  |  **Closed:** {fmt(c['closed_at'])}  |  "
        f"**Source incidents:** {c['source_incidents']}",
        "",
        "## Summary",
        c["summary"] or "_No summary written yet._",
        "",
        "## Scope",
        f"- {len(c['alerts'])} alerts from {fmt(c['window']['start'])} to {fmt(c['window']['end'])}",
        f"- Kill chain: {' → '.join(c['tactics']) or 'no ATT&CK tactic'}",
        f"- Alert triage: " + (", ".join(f"{k.replace('_', ' ')} {v}" for k, v in sorted(c["triage"].items())) or "-"),
        "",
        "## Indicators of compromise",
    ]
    md += [f"- **{o['type']}** `{o['value']}`" + (f": {o['note']}" if o["note"] else "") for o in iocs] or ["_None flagged._"]
    md += ["", "## ATT&CK techniques"]
    md += [f"- [{t['id']}](https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/) {t['name']} "
           f"({t['tactic'] or '-'}), {t['count']} alert(s)" for t in c["techniques"]] or ["_None._"]
    md += ["", f"## Investigation checklist ({c['progress']['done']}/{c['progress']['total']} done)"]
    md += [f"- [{'x' if t['done'] else ' '}] {t['title']}" for t in c["tasks"]]
    md += ["", "## Timeline"]
    timeline = [(e["at"], f"{e['kind'].upper()}: {e['text']}") for e in c["events"]] + \
               [(a["at"], f"ALERT [{a['severity']}] {a['rule_name']} ({', '.join(a['techniques']) or '-'}) "
                          f"- {a['triage_status'].replace('_', ' ')}") for a in c["alerts"]]
    md += [f"- `{fmt(at)}` {text}" for at, text in sorted(timeline)[:400]]
    md += ["", "## Other observables"]
    md += [f"- {o['type']} `{o['value']}` ({o['count']}x)" for o in c["observables"] if not o["ioc"]][:60] or ["_None._"]
    return "\n".join(md) + "\n"


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(report(sys.argv[1]))
    else:
        for c in list_cases():
            print(f"{c['case_id']}  [{c['status']:11}] {c['severity']:8} {c['alert_count']:4} alerts  "
                  f"tasks {c['tasks_done']}/{c['tasks_total']}  {c['title']}")
