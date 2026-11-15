"""Suppression engine for the SOC dashboard (see rules/suppressions.yml).

Run as a module to see what the current list would hide among stored alerts:

    .venv/bin/python -m defensive.suppression
"""

import json
import logging
import os
import re
import sqlite3
from contextlib import closing
from collections import Counter

import yaml

logger = logging.getLogger(__name__)

SUPPRESSIONS_FILE = "rules/suppressions.yml"


def _get(obj, dotted: str):
    for part in dotted.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


class Suppressor:
    def __init__(self, path: str = SUPPRESSIONS_FILE):
        self.path = path
        self._mtime = None
        self.entries = []
        self.reload_if_changed()

    def reload_if_changed(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            self.entries, self._mtime = [], None
            return
        if mtime == self._mtime:
            return
        try:
            with open(self.path) as f:
                data = yaml.safe_load(f) or {}
            entries = []
            for e in data.get("suppressions", []) or []:
                entries.append({
                    "id": str(e["id"]),
                    "source": e.get("source"),
                    "signature_ids": {int(x) for x in e.get("signature_ids", []) or []},
                    "rule_ids": {str(x) for x in e.get("rule_ids", []) or []},
                    "match": {k: re.compile(str(v)) for k, v in (e.get("match") or {}).items()},
                    "match_any": {k: re.compile(str(v)) for k, v in (e.get("match_any") or {}).items()},
                    "reason": " ".join(str(e.get("reason", "")).split()),
                })
            self.entries, self._mtime = entries, mtime
            logger.info(f"Loaded {len(entries)} suppression entries from {self.path}")
        except Exception as ex:
            # Keep the previous list if the file is mid-edit or invalid.
            logger.error(f"Could not load {self.path}: {ex}; keeping previous list")
            self._mtime = mtime

    def match(self, alert: dict):
        """Returns the matching entry (dict) or None."""
        self.reload_if_changed()
        for e in self.entries:
            if e["source"] and alert.get("source") != e["source"]:
                continue
            if e["signature_ids"]:
                sid = _get(alert, "payload.alert.signature_id")
                if sid is None or int(sid) not in e["signature_ids"]:
                    continue
            if e["rule_ids"] and str(_get(alert, "payload.rule.id")) not in e["rule_ids"]:
                continue
            if any(not rx.search(str(_get(alert, k) if _get(alert, k) is not None else "")) for k, rx in e["match"].items()):
                continue
            if e["match_any"] and not any(rx.search(str(_get(alert, k) if _get(alert, k) is not None else ""))
                                          for k, rx in e["match_any"].items()):
                continue
            return e
        return None


def impact_report(db_path: str = "data/defensive/platform.db"):
    s = Suppressor()
    hits, total, kept = Counter(), 0, Counter()
    with closing(sqlite3.connect(db_path)) as conn:
        for (raw,) in conn.execute("SELECT raw_payload FROM alerts"):
            try:
                alert = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue
            total += 1
            e = s.match(alert)
            if e:
                hits[e["id"]] += 1
            else:
                kept[(alert.get("source"), alert.get("rule_name", "")[:70])] += 1
    print(f"{len(s.entries)} suppression entries, {total} stored alerts\n")
    for e in s.entries:
        print(f"  {hits[e['id']]:6}  {e['id']}")
    print(f"\n  {sum(hits.values())} suppressed, {total - sum(hits.values())} still visible. Top visible:")
    for (src, name), n in kept.most_common(10):
        print(f"  {n:6}  {src:16} {name}")


# Fields worth scoping a suppression on, per source, in priority order.
_SCOPE_FIELDS = {
    "Suricata": ["payload.dest_port", "payload.dest_ip", "payload.http.hostname", "payload.dns.rrname"],
    "Wazuh": ["payload.data.audit.exe", "payload.data.audit.key", "payload.full_log"],
}


def _ident(alert):
    """(source, id, name) that groups like-for-like alerts."""
    src = alert.get("source")
    p = alert.get("payload", {})
    if src == "Suricata":
        return src, _get(p, "alert.signature_id"), (_get(p, "alert.signature") or "")[:60]
    return src, _get(p, "rule.id"), (_get(p, "rule.description") or alert.get("rule_name") or "")[:60]


def propose(db_path: str = "data/defensive/platform.db", min_count: int = 20):
    """Suggest suppression candidates from what's STILL VISIBLE, with a ready YAML stub.

    The key judgement a SOC analyst makes: a cluster carrying a MITRE technique tag is
    almost always a *real detection* (leave it — or correlate it), while a high-volume
    cluster with no technique tag is usually benign background worth suppressing. This
    flags both and pre-scopes a stub to the most common field value, so you only have to
    confirm the cause and narrow it further. It never writes anything.
    """
    try:
        from offensive.command_generator import CATALOG
    except Exception:
        CATALOG = {}
    s = Suppressor()
    clusters, fields, mitre = Counter(), {}, {}
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        for (raw,) in conn.execute("SELECT raw_payload FROM alerts "
                                   "WHERE suppressed_by IS NULL AND source != 'offensive-engine'"):
            try:
                alert = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue
            if s.match(alert):            # already covered by an existing entry
                continue
            key = _ident(alert)
            clusters[key] += 1
            mt = alert.get("mitre_techniques") or []
            if any(m in CATALOG or m.split(".")[0] in CATALOG for m in mt):
                mitre[key] = mt[0] if mt else "?"
            fb = fields.setdefault(key, {f: Counter() for f in _SCOPE_FIELDS.get(alert.get("source"), [])})
            for f in fb:
                v = _get(alert, f)
                if v not in (None, ""):
                    fb[f][str(v)[:80]] += 1

    print(f"Suppression candidates (visible clusters >= {min_count}, not already covered):\n")
    for (src, ident, name), n in clusters.most_common():
        if n < min_count:
            break
        tag = mitre.get((src, ident, name))
        flag = f"REAL DETECTION ({tag}) — keep/correlate, do NOT suppress" if tag else "no MITRE tag — likely benign noise"
        print(f"  x{n:<5} [{src} {ident}] {name}\n           {flag}")
        if tag:
            print()
            continue
        # Build a scoped stub from the most common value of the best-populated field.
        id_key, id_list = ("signature_ids", "rule_ids") if src == "Suricata" else ("rule_ids", "signature_ids")
        best = [(f, c.most_common(1)[0]) for f, c in fields[(src, ident, name)].items() if c]
        best.sort(key=lambda x: -x[1][1])
        print(f"           stub:")
        print(f"             - id: CHANGE-ME-describe-the-cause")
        print(f"               source: {src}")
        print(f"               {id_key}: [{ident}]")
        if best:
            f, (val, fn) = best[0]
            print(f"               match:")
            print(f"                 {f}: '{re.escape(val)}'   # seen on {fn}/{n}")
        print(f"               reason: >")
        print(f"                 WHY this is benign (process/host/user) + evidence + count. Added <date>.\n")


if __name__ == "__main__":
    import sys
    if "--propose" in sys.argv:
        propose()
    else:
        impact_report()
