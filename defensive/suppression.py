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


if __name__ == "__main__":
    impact_report()
