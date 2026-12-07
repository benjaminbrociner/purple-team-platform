"""Correlate raw alerts into incidents (attack sessions) for the SOC incident view.

Triaging 1200 raw alerts one by one is how real SOCs burn out. An analyst thinks in
*incidents*: a burst of related activity by one actor. This module groups the stored,
non-suppressed detections into incidents so you triage the session, not each alert.

An incident = alerts that share an actor and sit close together in time:
  - actor: network alerts (Suricata) group by the external IP in the flow; host alerts
    (Wazuh/EDR) group by the acting login user (auid, else uid) on the host.
  - session: within one actor, a new incident starts whenever the quiet gap between
    consecutive alerts exceeds GAP_MINUTES.
The incident's "kill chain" is the set of ATT&CK tactics it spans, in ATT&CK order — so
a recon→collection→exfil burst reads as one story.

CLI:  .venv/bin/python -m defensive.correlation [hours] [gap_minutes]
"""

import hashlib
import json
import socket
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

DB_PATH = "data/defensive/platform.db"
GAP_MINUTES = 10
WINDOW_HOURS = 168

# ATT&CK tactic order (Enterprise, recent v18), so a kill chain reads left to right.
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Stealth", "Defense Impairment",
    "Credential Access", "Discovery", "Lateral Movement", "Collection",
    "Command and Control", "Exfiltration", "Impact",
]
_TACTIC_RANK = {t: i for i, t in enumerate(TACTIC_ORDER)}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, None: 0, "": 0}
_PRIVATE_PREFIXES = ("127.", "10.", "192.168.", "169.254.", "::1")

# Attribution by PROVENANCE: a detection counts as a simulation only when the offensive
# engine executed the SAME technique shortly BEFORE it (data/offensive/execution_log.json
# -> 'offensive-engine' records). Signature alone is never enough: your own admin commands,
# shell start-up and a real attacker using T1057 all look the same — none of them has a
# matching execution, so they stay in the queue. Measured lag on this host is bimodal:
# median 1.6s, ~70% within 30s, then a flat tail of coincidences, so 60s keeps causation
# and drops coincidence.
ATTR_WINDOW_S = 60
LOCAL_AGENT = socket.gethostname()   # the Wazuh agent on this host is named after its hostname


def _catalog():
    try:
        from offensive.command_generator import CATALOG
        return CATALOG
    except Exception:
        return {}


def _tactic_for(technique_id, catalog):
    info = catalog.get(technique_id) or catalog.get((technique_id or "").split(".")[0])
    return (info or {}).get("tactic"), (info or {}).get("name")


def _is_private(ip: str) -> bool:
    if not ip:
        return True
    if ip.startswith(_PRIVATE_PREFIXES):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (ValueError, IndexError):
            return False
    return False


def _actor_of(source, payload):
    """Returns (kind, key, label) identifying the actor behind an alert."""
    if source == "Suricata":
        src, dst = payload.get("src_ip"), payload.get("dest_ip")
        # the "other party" = whichever end isn't us; if both local, use src.
        ip = dst if (_is_private(src) and not _is_private(dst)) else src
        ip = ip or dst or "unknown"
        return "network", f"net:{ip}", f"network · {ip}"
    au = (payload.get("data") or {}).get("audit") or {}
    auid, uid = str(au.get("auid") or ""), str(au.get("uid") or "")
    actor = auid if auid and auid not in ("", "unset", "4294967295") else (uid or "system")
    host = ((payload.get("agent") or {}).get("name")) or "localhost"
    who = f"uid {actor}" if actor != "system" else "system"
    return "host", f"host:{host}:{actor}", f"host · {host} · {who}"


def _actor_entity(actor_key):
    """The pivot (entities.py) for an incident's actor: the external IP, or the login user."""
    kind, _, rest = actor_key.partition(":")
    if kind == "net":
        return {"type": "ip", "value": rest}
    host, _, actor = rest.partition(":")
    if actor in ("", "system"):
        return {"type": "host", "value": host}
    from defensive.entities import username
    return {"type": "user", "value": username(actor)}


def _parse_time(s):
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return None


def _load_executions(db_path, since_iso):
    """technique id -> sorted execution datetimes, from offensive-engine records.

    Indexed under both the exact id and its base id, so T1059.006 and T1059 match
    either way (a sub-technique execution attributes a parent-tagged detection and
    vice versa)."""
    idx = {}
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        for row in conn.execute("SELECT received_at, raw_payload FROM alerts "
                                "WHERE source='offensive-engine' AND received_at >= ?", (since_iso,)):
            try:
                env = json.loads(row[1])
            except (TypeError, json.JSONDecodeError):
                continue
            dt = _parse_time(env.get("received_at") or row[0])
            if not dt:
                continue
            for t in (env.get("mitre_techniques") or []):
                for key in {t, t.split(".")[0]}:
                    idx.setdefault(key, []).append(dt)
    for k in idx:
        idx[k].sort()
    return idx


def _is_simulated(member, exec_index, window_s=ATTR_WINDOW_S):
    """True if the offensive engine ran this detection's technique 0..window_s before it."""
    if not member.get("techniques") or not member.get("dt"):
        return False
    # The local offensive engine runs as a systemd service, so its commands have no login
    # session (auid unset). A local command WITH one came from you, your editor or a shell
    # start-up script, even if it's the same technique a second later (measured: this
    # removes exactly the coincidental `id -u` / `uname` matches). Remote targets are
    # reached over SSH, which does set a login session there, so only apply this locally.
    if member.get("agent") == LOCAL_AGENT and member.get("auid") not in ("", "None", "4294967295", "unset"):
        return False
    for t in member["techniques"]:
        for key in {t, t.split(".")[0]}:
            for te in exec_index.get(key, ()):
                if -5 <= (member["dt"] - te).total_seconds() <= window_s:   # -5s: clock jitter
                    return True
    return False


def _attribution(members):
    """Incident-level summary of the per-detection provenance flags."""
    tagged = [m for m in members if m.get("techniques")]
    matched = sum(1 for m in tagged if m["simulated"])
    return {"matched": matched, "tagged": len(tagged), "window_s": ATTR_WINDOW_S,
            "simulated": bool(tagged) and matched == len(tagged),   # every tagged detection proven
            "partial": 0 < matched < len(tagged)}


def _load(db_path, since_iso):
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(
            "SELECT alert_id, received_at, source, rule_name, severity, "
            "COALESCE(triage_status,'new') triage_status, raw_payload FROM alerts "
            "WHERE suppressed_by IS NULL AND source != 'offensive-engine' AND received_at >= ? "
            "ORDER BY received_at ASC", (since_iso,)).fetchall()


def _enrich(row, catalog):
    try:
        env = json.loads(row["raw_payload"])
    except (TypeError, json.JSONDecodeError):
        env = {}
    payload = env.get("payload") or {}
    techs = env.get("mitre_techniques") or []
    kind, key, label = _actor_of(row["source"], payload)
    tactic, _ = _tactic_for(techs[0], catalog) if techs else (None, None)
    return {
        "alert_id": row["alert_id"], "at": row["received_at"], "dt": _parse_time(row["received_at"]),
        "source": row["source"], "rule_name": row["rule_name"], "severity": (row["severity"] or "info"),
        "triage_status": row["triage_status"], "techniques": techs, "primary_tactic": tactic,
        "actor_kind": kind, "actor_key": key, "actor_label": label,
        "agent": (payload.get("agent") or {}).get("name"),
        "auid": str(((payload.get("data") or {}).get("audit") or {}).get("auid") or ""),
    }


def _incident(actor_label, actor_kind, members, catalog, exec_index):
    members = sorted(members, key=lambda m: m["dt"] or datetime.min.replace(tzinfo=timezone.utc))
    for m in members:
        m["simulated"] = _is_simulated(m, exec_index)
    start, end = members[0]["dt"], members[-1]["dt"]
    tech_counts, tactics, triage, sources = {}, {}, {}, {}
    for m in members:
        triage[m["triage_status"]] = triage.get(m["triage_status"], 0) + 1
        sources[m["source"]] = sources.get(m["source"], 0) + 1
        for t in m["techniques"]:
            tac, name = _tactic_for(t, catalog)
            d = tech_counts.setdefault(t, {"id": t, "name": name or t, "tactic": tac, "count": 0})
            d["count"] += 1
            if tac:
                tactics[tac] = tactics.get(tac, 0) + 1
    ordered_tactics = sorted(tactics, key=lambda t: _TACTIC_RANK.get(t, 99))
    techniques = sorted(tech_counts.values(),
                        key=lambda d: (_TACTIC_RANK.get(d["tactic"], 99), d["id"]))
    worst = max(members, key=lambda m: SEVERITY_RANK.get(m["severity"], 0))["severity"]
    open_n = triage.get("new", 0) + triage.get("investigating", 0)
    sig = f"{members[0]['actor_key']}|{start.isoformat() if start else '?'}"
    return {
        "id": "INC-" + hashlib.sha1(sig.encode()).hexdigest()[:8],
        "actor": actor_label, "actor_kind": actor_kind,
        "actor_entity": _actor_entity(members[0]["actor_key"]),
        "start": members[0]["at"], "end": members[-1]["at"],
        "duration_s": int((end - start).total_seconds()) if start and end else 0,
        "alert_count": len(members), "severity": worst,
        "open_count": open_n, "resolved": open_n == 0,
        "tactics": ordered_tactics, "techniques": techniques,
        "sources": sources, "triage": triage,
        "attribution": _attribution(members),
        "alert_ids": [m["alert_id"] for m in members],
        # Untriaged alerts: what a bulk action touches by default, so it never
        # overwrites a decision an analyst already made.
        "new_alert_ids": [m["alert_id"] for m in members if m["triage_status"] == "new"],
        # What auto-triage may close: detections PROVEN to be our own simulation that
        # nobody has triaged yet. Analyst decisions (investigating/TP/FP) are never touched.
        "sim_new_alert_ids": [m["alert_id"] for m in members
                              if m["simulated"] and m["triage_status"] == "new"],
        "members": [{k: m[k] for k in ("alert_id", "at", "source", "rule_name", "severity",
                                       "triage_status", "techniques", "simulated")} for m in members],
    }


def build_incidents(db_path=DB_PATH, hours=WINDOW_HOURS, gap_minutes=GAP_MINUTES):
    catalog = _catalog()
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    exec_index = _load_executions(db_path, since)
    enriched = [_enrich(r, catalog) for r in _load(db_path, since)]
    by_actor = {}
    for e in enriched:
        if e["dt"] is None:
            continue
        by_actor.setdefault((e["actor_key"], e["actor_label"], e["actor_kind"]), []).append(e)

    incidents = []
    gap = timedelta(minutes=gap_minutes)
    for (_key, label, kind), evs in by_actor.items():
        evs.sort(key=lambda m: m["dt"])
        session, last = [], None
        for e in evs:
            if last and e["dt"] - last > gap:
                incidents.append(_incident(label, kind, session, catalog, exec_index))
                session = []
            session.append(e)
            last = e["dt"]
        if session:
            incidents.append(_incident(label, kind, session, catalog, exec_index))

    # Most urgent first: open before resolved, then worst severity, then most recent.
    # (stable sort: order by recency first, then by the priority key.)
    incidents.sort(key=lambda i: i["end"] or "", reverse=True)
    incidents.sort(key=lambda i: (i["resolved"], -SEVERITY_RANK.get(i["severity"], 0)))
    return incidents


if __name__ == "__main__":
    import sys
    hours = int(sys.argv[1]) if len(sys.argv) > 1 else WINDOW_HOURS
    gap = int(sys.argv[2]) if len(sys.argv) > 2 else GAP_MINUTES
    incs = build_incidents(hours=hours, gap_minutes=gap)
    print(f"{len(incs)} incidents (last {hours}h, gap {gap}m):\n")
    sims = sum(1 for i in incs if i["attribution"]["simulated"])
    closable = sum(len(i["sim_new_alert_ids"]) for i in incs)
    print(f"({sims} fully simulated incidents; {closable} untriaged detections proven to be "
          f"simulations — see python -m validation.auto_triage)\n")
    for i in incs[:40]:
        chain = " → ".join(i["tactics"]) or "(no ATT&CK tactic)"
        state = "OPEN" if not i["resolved"] else "resolved"
        a = i["attribution"]
        tag = f" SIM {a['matched']}/{a['tagged']}" if a["matched"] else ""
        print(f"  {i['id']}  [{i['severity']:8}] {state:8}{tag}  {i['actor']}")
        print(f"      {i['alert_count']:3} alerts over {i['duration_s']//60}m · {i['start'][:19]}")
        print(f"      kill chain: {chain}")
