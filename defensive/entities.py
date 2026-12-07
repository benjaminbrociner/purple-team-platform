"""Entities (who / what / where) in alerts, and the pivot view built on them.

An analyst's core move is the pivot: from one suspicious thing (a user, a process, an IP,
a file, a command line) to everything else it touched. This module defines, in one place,
which entities an alert involves, and answers "show me everything about X":
its timeline, the incidents it appears in, the ATT&CK techniques around it and the
entities that co-occur with it (the next pivots).

    .venv/bin/python -m defensive.entities user "$USER"
    .venv/bin/python -m defensive.entities ip 203.0.113.9
"""

import json
import pwd
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone

DB_PATH = "data/defensive/platform.db"
TYPES = ("user", "process", "commandline", "file", "ip", "domain", "host", "technique")
NO_SESSION = {"", "None", "4294967295", "unset", "-1"}

_IP_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_URL_HOST_RE = re.compile(r"\b(?:https?|ftp)://([A-Za-z0-9.-]+)")
_PATH_RE = re.compile(r"^(?:/|~/)[^\s]*[^\s/]$")
_UID_SUFFIX = re.compile(r"\(uid=\d+\)$")
_BORING_FILES = {"/dev/null", "/dev/zero", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty"}
_user_cache = {}


def username(uid) -> str:
    """The local account name for a uid ('root' for 0); 'uid N' if the account doesn't exist here."""
    uid = str(uid)
    if uid not in _user_cache:
        try:
            _user_cache[uid] = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ValueError):
            _user_cache[uid] = f"uid {uid}"
    return _user_cache[uid]


def argv_of(audit: dict) -> list:
    ex = audit.get("execve") or {}
    keys = sorted((k for k in ex if k[1:].isdigit()), key=lambda k: int(k[1:]))
    return [str(ex[k]) for k in keys]


def extract(env: dict) -> list:
    """[(type, value), ...] for one stored alert envelope (deduplicated, order kept)."""
    out = []

    def add(t, v):
        if v in (None, ""):
            return
        v = str(v)
        if t == "user":
            v = _UID_SUFFIX.sub("", v)          # sudo/su logs say "root(uid=0)"
        out.append((t, v))

    p = env.get("payload") or {}
    for t in env.get("mitre_techniques") or []:
        add("technique", t)

    if env.get("source") == "Suricata":
        add("ip", p.get("src_ip"))
        add("ip", p.get("dest_ip"))
        add("domain", (p.get("http") or {}).get("hostname"))
        add("domain", (p.get("tls") or {}).get("sni"))
        dns = p.get("dns") or {}
        add("domain", dns.get("rrname"))
        for q in dns.get("queries") or []:
            add("domain", (q or {}).get("rrname"))
    else:
        add("host", (p.get("agent") or {}).get("name"))
        d = p.get("data") or {}
        au = d.get("audit") or {}
        if au:
            if str(au.get("uid", "")) not in NO_SESSION:
                add("user", username(au["uid"]))
            if str(au.get("auid", "")) not in NO_SESSION:
                add("user", username(au["auid"]))          # the login user behind sudo/su
            add("process", au.get("command") or (au.get("exe") or "").rsplit("/", 1)[-1])
            argv = argv_of(au)
            if argv:
                add("commandline", " ".join(argv)[:300])
                exe = au.get("exe") or ""
                for a in argv[1:]:
                    if _PATH_RE.match(a) and a not in _BORING_FILES and a != exe:
                        add("file", a)
                    for ip in _IP_RE.findall(a):
                        add("ip", ip)
                    for host in _URL_HOST_RE.findall(a):
                        if not _IP_RE.fullmatch(host):
                            add("domain", host)
        add("user", d.get("srcuser"))
        add("user", d.get("dstuser"))
        add("ip", d.get("srcip"))
        if d.get("command") and not au:
            add("commandline", str(d["command"])[:300])
    return list(dict.fromkeys(out))


# ---- the pivot index --------------------------------------------------------------

_cache = {}


def _index(db_path, hours, include_suppressed):
    """alerts (summaries + entities) in the window, and entity -> alert positions.

    Cached until the alerts table changes (new alert, triage update)."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    sup = "" if include_suppressed else "AND suppressed_by IS NULL"
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        sig = conn.execute(f"SELECT COUNT(*), MAX(received_at), MAX(triage_updated_at) FROM alerts "
                           f"WHERE received_at >= ? AND source != 'offensive-engine' {sup}", (since[:16],)).fetchone()
        key = (db_path, hours, include_suppressed)
        if key in _cache and _cache[key][0] == sig:
            return _cache[key][1], _cache[key][2]
        rows = conn.execute(
            f"SELECT alert_id, received_at, source, rule_name, severity, COALESCE(triage_status,'new'), "
            f"suppressed_by, raw_payload FROM alerts WHERE received_at >= ? AND source != 'offensive-engine' {sup} "
            f"ORDER BY received_at", (since,)).fetchall()
    alerts, by_entity = [], defaultdict(list)
    for aid, at, src, name, sev, tri, suppressed, raw in rows:
        try:
            env = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            continue
        ents = extract(env)
        alerts.append({"alert_id": aid, "at": at, "source": src, "rule_name": name, "severity": sev or "info",
                       "triage_status": tri, "suppressed": bool(suppressed),
                       "techniques": env.get("mitre_techniques") or [], "entities": ents})
        for e in ents:
            by_entity[e].append(len(alerts) - 1)
    _cache[(db_path, hours, include_suppressed)] = (sig, alerts, by_entity)
    return alerts, by_entity


def alert_entities(alert_id, db_path=DB_PATH):
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        row = conn.execute("SELECT raw_payload FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    return [{"type": t, "value": v} for t, v in extract(json.loads(row[0]))] if row else None


def search(q, db_path=DB_PATH, hours=168, limit=20):
    q = (q or "").strip().lower()
    if len(q) < 2:
        return []
    _, by_entity = _index(db_path, hours, False)
    hits = [(t, v, len(ix)) for (t, v), ix in by_entity.items() if q in v.lower()]
    hits.sort(key=lambda h: (-h[2], h[0], h[1]))
    return [{"type": t, "value": v, "count": n} for t, v, n in hits[:limit]]


def entity_view(etype, value, db_path=DB_PATH, hours=168, include_suppressed=False, timeline_limit=300):
    alerts, by_entity = _index(db_path, hours, include_suppressed)
    idx = by_entity.get((etype, value), [])
    mine = [alerts[i] for i in idx]
    view = {"type": etype, "value": value, "hours": hours, "alert_count": len(mine)}
    if not mine:
        return view
    try:
        from offensive.command_generator import CATALOG
    except Exception:
        CATALOG = {}
    tech = Counter(t for a in mine for t in a["techniques"])
    related = defaultdict(Counter)
    for a in mine:
        for t, v in a["entities"]:
            if (t, v) != (etype, value):
                related[t][v] += 1
    ids = {a["alert_id"] for a in mine}
    from defensive.correlation import TACTIC_ORDER, build_incidents
    incidents = [{k: i[k] for k in ("id", "actor", "start", "end", "alert_count", "severity", "tactics", "resolved")}
                 | {"involved": len(ids & set(i["alert_ids"]))}
                 for i in build_incidents(db_path=db_path, hours=hours) if ids & set(i["alert_ids"])]
    techniques = []
    for t, n in tech.most_common():
        info = CATALOG.get(t) or CATALOG.get(t.split(".")[0]) or {}
        techniques.append({"id": t, "name": info.get("name", t), "tactic": info.get("tactic"), "count": n})
    rank = {t: i for i, t in enumerate(TACTIC_ORDER)}
    view.update({
        "first_seen": mine[0]["at"], "last_seen": mine[-1]["at"],
        "sources": dict(Counter(a["source"] for a in mine)),
        "severities": dict(Counter(a["severity"] for a in mine)),
        "triage": dict(Counter(a["triage_status"] for a in mine)),
        "techniques": techniques,
        "tactics": sorted({t["tactic"] for t in techniques if t["tactic"]}, key=lambda t: rank.get(t, 99)),
        "incidents": incidents,
        "related": {t: [{"value": v, "count": n} for v, n in c.most_common(8)]
                    for t, c in sorted(related.items(), key=lambda kv: TYPES.index(kv[0]))},
        "timeline": mine[-timeline_limit:],
        "timeline_truncated": len(mine) > timeline_limit,
    })
    return view


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in TYPES:
        sys.exit(f"usage: python -m defensive.entities <{'|'.join(TYPES)}> <value>")
    v = entity_view(sys.argv[1], sys.argv[2])
    print(f"{v['type']} {v['value']}: {v['alert_count']} alerts in {v['hours']}h")
    if v["alert_count"]:
        print(f"  first {v['first_seen'][:19]}  last {v['last_seen'][:19]}  sources {v['sources']}")
        print(f"  kill chain: {' -> '.join(v['tactics']) or '-'}")
        print(f"  incidents: {', '.join(i['id'] for i in v['incidents']) or '-'}")
        for t, items in v["related"].items():
            print(f"  related {t:11} " + ", ".join(f"{i['value'][:40]} ({i['count']})" for i in items[:5]))
