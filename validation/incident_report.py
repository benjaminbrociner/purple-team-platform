"""Generate a SOC-style incident write-up for a detected technique, from real evidence.

    .venv/bin/python -m validation.incident_report T1046
    .venv/bin/python -m validation.incident_report Wazuh-1794659290.1018863   # by alert id

Pulls the attack context from the technique catalog and the real evidence from
data/defensive/platform.db (the detection alert, the offensive-engine run that triggered
it, and any analyst triage), and writes a Markdown report to data/validation/reports/.
This is the artifact a SOC analyst produces after triaging an alert.
"""

import json
import os
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone

DB_PATH = "data/defensive/platform.db"
OUT_DIR = "data/validation/reports"
DETECTION_SOURCES = ("Wazuh", "Wazuh EDR", "Suricata")

SEVERITY_BY_LEVEL = [(12, "Critical"), (8, "High"), (5, "Medium"), (1, "Low"), (0, "Informational")]


def _rows(query, params=()):
    if not os.path.exists(DB_PATH):
        return []
    with closing(sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(query, params).fetchall()


def severity(level) -> str:
    level = int(level or 0)
    return next(name for threshold, name in SEVERITY_BY_LEVEL if level >= threshold)


def _matches(alert_techs, technique_id):
    for t in alert_techs or []:
        if t == technique_id or t.startswith(technique_id + ".") or technique_id.startswith(t + "."):
            return True
    return False


def find_detection(key: str):
    """key is a technique id (latest detection) or an exact alert id. Returns the alert row dict."""
    if key.startswith(("Wazuh", "Suricata")):
        rows = _rows("SELECT * FROM alerts WHERE alert_id = ?", (key,))
        return dict(rows[0]) if rows else None
    placeholders = ",".join("?" * len(DETECTION_SOURCES))
    for row in _rows(f"SELECT * FROM alerts WHERE source IN ({placeholders}) AND suppressed_by IS NULL "
                     f"ORDER BY received_at DESC LIMIT 2000", DETECTION_SOURCES):
        try:
            if _matches(json.loads(row["raw_payload"]).get("mitre_techniques"), key):
                return dict(row)
        except (TypeError, json.JSONDecodeError):
            continue
    return None


def find_execution(technique_id: str, before_iso: str):
    """The offensive-engine run of this technique just before the detection."""
    best = None
    for row in _rows("SELECT raw_payload FROM alerts WHERE source='offensive-engine' ORDER BY received_at"):
        try:
            p = json.loads(row["raw_payload"]).get("payload", {})
            msg = json.loads(row["raw_payload"])
        except (TypeError, json.JSONDecodeError):
            continue
        techs = msg.get("mitre_techniques") or []
        if technique_id in techs and (msg.get("received_at") or "") <= before_iso:
            best = {"command": p.get("command"), "at": msg.get("received_at")}
    return best


def build(key: str, include_execution: bool = True) -> str:
    try:
        from offensive.command_generator import CATALOG
    except Exception:
        CATALOG = {}

    alert = find_detection(key)
    if not alert:
        return f"No stored detection found for {key!r}. Run the technique and the gap analysis first."

    payload = json.loads(alert["raw_payload"])
    inner = payload.get("payload", {})
    rule = inner.get("rule", {})
    techs = payload.get("mitre_techniques") or []
    tech_id = techs[0] if techs else key
    info = CATALOG.get(tech_id) or CATALOG.get(tech_id.split(".")[0], {})
    lvl = rule.get("level", alert["severity"])
    ago = severity(lvl) if str(lvl).isdigit() else (alert["severity"] or "unknown").title()
    execu = find_execution(tech_id, alert["received_at"]) if include_execution else None

    au = inner.get("data", {}).get("audit", {})
    ev = []
    if alert["source"].startswith("Wazuh") and au:
        from defensive.entities import argv_of
        argv = " ".join(argv_of(au))       # a0, a1, ... a10 in numeric order
        ev = [("Process", au.get("exe")), ("Command line", argv or "(args not decoded)"),
              ("User", f"uid {au.get('uid')} / euid {au.get('euid')} / auid {au.get('auid')}"),
              ("Working dir", au.get("cwd")), ("PID / PPID", f"{au.get('pid')} / {au.get('ppid')}")]
    elif alert["source"] == "Suricata":
        p = inner
        ev = [("Signature", f"{p.get('alert', {}).get('signature')} (SID {p.get('alert', {}).get('signature_id')})"),
              ("Flow", f"{p.get('src_ip')}:{p.get('src_port')} -> {p.get('dest_ip')}:{p.get('dest_port')} {p.get('proto')}")]
    ev = [(k, v) for k, v in ev if v]

    triage = {"new": "Not yet triaged", "investigating": "Under investigation",
              "true_positive": "True positive", "false_positive": "False positive",
              "closed": "Closed"}.get(alert["triage_status"] or "new", alert["triage_status"])

    md = [
        f"# Incident Report — {tech_id} {info.get('name', '')}".rstrip(),
        f"\n**Severity:** {ago}  |  **Status:** {triage}  |  **Alert ID:** `{alert['alert_id']}`",
        f"**Detected:** {alert['received_at']}  |  **Source:** {alert['source']}  |  **Report generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "\n## 1. Summary",
        f"A **{ago.lower()}**-severity alert fired for MITRE ATT&CK technique **{tech_id} "
        f"({info.get('name', 'unknown')})**, tactic *{info.get('tactic', 'unknown')}*. "
        f"{info.get('description', '')}",
        "\n## 2. Timeline",
    ]
    if execu:
        md.append(f"- `{execu['at']}` — technique executed on the host: `{execu['command']}`")
    delay = ""
    if execu and execu.get("at"):
        try:
            delay = f" (+{round((datetime.fromisoformat(alert['received_at']) - datetime.fromisoformat(execu['at'])).total_seconds(), 1)}s after execution)"
        except ValueError:
            pass
    md += [
        f"- `{alert['received_at']}` — {alert['source']} rule {rule.get('id', '?')} raised the alert{delay}",
        "\n## 3. Detection",
        f"- **Rule:** {rule.get('id', '?')} (level {lvl}) — {alert['rule_name']}",
        f"- **Sensor:** {alert['source']}" + (" (host process telemetry via auditd)" if alert['source'].startswith('Wazuh') else " (network IDS)"),
        f"- **Expected for this technique:** {info.get('detection', 'n/a')}",
        "\n## 4. Evidence",
    ]
    md += [f"- **{k}:** `{v}`" for k, v in ev] or ["- No structured evidence fields for this source."]
    md += [
        "\n## 5. AI triage (second opinion)",
        f"- **Verdict:** {inner.get('verdict') or alert['ai_verdict'] or 'n/a'}  |  **Confidence:** "
        f"{round(100 * (alert['ai_confidence'] or 0))}%",
        f"- {alert['ai_summary'] or 'No AI summary.'}",
        "\n## 6. Analyst assessment",
        f"- **Verdict:** {triage}",
        f"- **Notes:** {alert['triage_notes'] or '_(add your investigation notes and verdict here)_'}",
        "\n## 7. MITRE ATT&CK",
        f"- Technique: [{tech_id} {info.get('name', '')}](https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/)".rstrip(),
        f"- Tactic: {info.get('tactic', 'unknown')}",
        "\n## 8. Recommendation",
        "- If **true positive**: contain the host, hunt for related activity (same user/time window), "
        "and check whether later kill-chain stages followed.",
        "- If **false positive**: record why in the notes and tune the rule (rules/wazuh/local_rules.xml "
        "or rules/suppressions.yml) so it doesn't recur.",
        "",
    ]
    return "\n".join(md)


def main(key: str):
    report = build(key)
    os.makedirs(OUT_DIR, exist_ok=True)
    safe = key.replace(".", "_").replace("/", "_")
    path = os.path.join(OUT_DIR, f"incident_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md")
    with open(path, "w") as f:
        f.write(report)
    print(report)
    print(f"\n[written to {path}]")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m validation.incident_report <technique_id | alert_id>")
    main(sys.argv[1])
