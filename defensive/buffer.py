import asyncio
import sqlite3
import json
import logging
from pathlib import Path
from datetime import datetime, timezone, timedelta

logger = logging.getLogger(__name__)

TRIAGE_STATUSES = ("new", "investigating", "true_positive", "false_positive", "closed")

# Columns added after the first version of the schema (migrated in place).
NEW_COLUMNS = {
    "suppressed_by": "TEXT",
    "ai_verdict": "TEXT",
    "triage_status": "TEXT DEFAULT 'new'",
    "triage_notes": "TEXT",
    "triage_updated_at": "TEXT",
}


def _iso_hours_ago(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


class AlertBuffer:
    def __init__(self, db_path="data/defensive/platform.db", max_queue_size=1000):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.queue = asyncio.Queue(maxsize=max_queue_size)
        self._conn = None
        self._init_db()

    def _connect(self):
        """Returns the process-wide connection.

        One long-lived connection instead of one per call: `with sqlite3.connect(...)` only
        commits, it does NOT close, and the leaked handles exhausted the 1024 file-descriptor
        limit after ~20 minutes ("Too many open files"). All callers run on the asyncio
        thread, so sharing one connection is safe. Use it as `with self._connect() as conn:`
        to get commit/rollback around each block.
        """
        if self._conn is None:
            self._conn = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")   # readers (validation engine) don't block writers
            self._conn.execute("PRAGMA synchronous=NORMAL")
        return self._conn

    def _init_db(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY, received_at TEXT, severity TEXT,
                    source TEXT, rule_name TEXT, raw_payload TEXT,
                    ai_summary TEXT, ai_confidence REAL, ai_status TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_state (
                    value TEXT PRIMARY KEY, type TEXT, last_seen TEXT
                )
            """)
            existing = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
            for col, decl in NEW_COLUMNS.items():
                if col not in existing:
                    conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {decl}")
                    logger.info(f"DB migration: added alerts.{col}")
            conn.execute("UPDATE alerts SET triage_status='new' WHERE triage_status IS NULL")
            # Backfill the AI verdict for alerts triaged before it was stored separately
            # (the AI client maps BENIGN_FALSE_POSITIVE -> "benign", TRUE_POSITIVE -> "success").
            conn.execute("UPDATE alerts SET ai_verdict='BENIGN_FALSE_POSITIVE' WHERE ai_verdict IS NULL AND ai_status='benign'")
            conn.execute("UPDATE alerts SET ai_verdict='TRUE_POSITIVE' WHERE ai_verdict IS NULL AND ai_status='success'")
            self._migrate_wazuh_ids(conn)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_received ON alerts(received_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_suppressed ON alerts(suppressed_by)")
            conn.commit()

    @staticmethod
    def _migrate_wazuh_ids(conn):
        """Gives every Wazuh alert its stable ID ("Wazuh-<wazuh event id>") and removes duplicates.

        Older versions stored random IDs, so re-reading recent alerts after a restart could store
        them twice. Per Wazuh event, the EARLIEST row is kept: it carries the analyst's triage
        and the AI result. Idempotent: does nothing once every row has its stable ID.
        """
        rows = conn.execute("SELECT alert_id, received_at, raw_payload FROM alerts WHERE source = 'Wazuh'").fetchall()
        groups = {}
        for alert_id, received_at, raw in rows:
            try:
                msg = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue
            event_id = (msg.get("payload") or {}).get("id")
            if event_id:
                groups.setdefault(str(event_id), []).append((received_at or "", alert_id, msg))
        renamed = removed = 0
        for event_id, items in groups.items():
            stable = f"Wazuh-{event_id}"
            if len(items) == 1 and items[0][1] == stable:
                continue
            items.sort(key=lambda x: x[0])
            keep_ts, keep_id, keep_msg = items[0]
            for _, dup_id, _ in items[1:]:
                conn.execute("DELETE FROM alerts WHERE alert_id = ?", (dup_id,))
                removed += 1
            if keep_id != stable:
                keep_msg["alert_id"] = stable
                conn.execute("UPDATE alerts SET alert_id = ?, raw_payload = ? WHERE alert_id = ?",
                             (stable, json.dumps(keep_msg), keep_id))
                renamed += 1
        if renamed or removed:
            logger.info(f"Wazuh alert ID migration: {renamed} given stable IDs, {removed} duplicates removed")

    # ---------------------------------------------------------------- writes

    def save_network_state(self, state_type: str, value: str):
        now = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as conn:
                conn.execute("""
                    INSERT INTO network_state (value, type, last_seen) VALUES (?, ?, ?)
                    ON CONFLICT(value) DO UPDATE SET last_seen=excluded.last_seen
                """, (value, state_type, now))
        except Exception as e:
            logger.error(f"DB Network State Error: {e}")

    def save_raw_alert(self, alert_data: dict, suppressed_by: str = None):
        try:
            with self._connect() as conn:
                conn.execute("""
                    INSERT OR IGNORE INTO alerts
                    (alert_id, received_at, severity, source, rule_name, raw_payload, ai_status,
                     suppressed_by, triage_status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'new')
                """, (
                    alert_data["alert_id"], alert_data.get("received_at", ""),
                    alert_data.get("severity", "info"), alert_data.get("source", "unknown"),
                    alert_data.get("rule_name", "Unknown Alert"), json.dumps(alert_data),
                    "suppressed" if suppressed_by else "pending", suppressed_by,
                ))
        except Exception as e:
            logger.error(f"DB Insert Error: {e}")

    def update_enrichment(self, delta_data: dict):
        try:
            with self._connect() as conn:
                conn.execute("""
                    UPDATE alerts SET ai_summary = ?, ai_confidence = ?, ai_status = ?, ai_verdict = ?
                    WHERE alert_id = ?
                """, (
                    delta_data.get("summary", ""), delta_data.get("confidence", 0.0),
                    delta_data.get("ai_status", "unknown"), delta_data.get("verdict"),
                    delta_data.get("alert_id"),
                ))
        except Exception as e:
            logger.error(f"DB Update Error: {e}")

    def update_triage(self, alert_id: str, status: str, notes: str, keep_existing_notes: bool = False):
        if status not in TRIAGE_STATUSES:
            raise ValueError(f"invalid status {status!r}")
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            if keep_existing_notes and not notes:
                # Bulk triage with an empty note: keep each alert's own notes.
                cur = conn.execute("""
                    UPDATE alerts SET triage_status = ?, triage_updated_at = ? WHERE alert_id = ?
                """, (status, now, alert_id))
            else:
                cur = conn.execute("""
                    UPDATE alerts SET triage_status = ?, triage_notes = ?, triage_updated_at = ?
                    WHERE alert_id = ?
                """, (status, notes, now, alert_id))
            if cur.rowcount == 0:
                raise KeyError(alert_id)
            row = conn.execute("SELECT triage_notes FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return {"alert_id": alert_id, "triage_status": status, "triage_notes": row["triage_notes"], "triage_updated_at": now}

    def apply_suppressions(self, suppressor) -> int:
        """Marks stored alerts that match the current suppression list (only unmarked ones)."""
        changed = 0
        with self._connect() as conn:
            rows = conn.execute("SELECT alert_id, raw_payload FROM alerts WHERE suppressed_by IS NULL").fetchall()
            for row in rows:
                try:
                    entry = suppressor.match(json.loads(row["raw_payload"]))
                except (TypeError, json.JSONDecodeError):
                    continue
                if entry:
                    conn.execute("UPDATE alerts SET suppressed_by = ? WHERE alert_id = ?", (entry["id"], row["alert_id"]))
                    changed += 1
        return changed

    def has_alert(self, alert_id: str) -> bool:
        with self._connect() as conn:
            return conn.execute("SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone() is not None

    async def ingest_alert(self, alert_json: str):
        try:
            alert_data = json.loads(alert_json)
        except json.JSONDecodeError:
            return
        self.save_raw_alert(alert_data)
        try:
            self.queue.put_nowait(alert_data)
        except asyncio.QueueFull:
            # Say so instead of leaving it "pending" forever (LM Studio is falling behind).
            logger.warning("AI triage queue full; marking alert as dropped")
            self.update_enrichment({"alert_id": alert_data.get("alert_id"), "ai_status": "dropped",
                                    "confidence": 0.0, "summary": "Not triaged: the AI queue was full."})

    def pending_for_requeue(self, hours: float = 6, limit: int = 200) -> list:
        """Alerts stored but never triaged (e.g. queued when the server stopped)."""
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT raw_payload FROM alerts
                WHERE ai_status = 'pending' AND suppressed_by IS NULL AND received_at >= ?
                ORDER BY received_at DESC LIMIT ?""", (_iso_hours_ago(hours), limit)).fetchall()
        out = []
        for row in rows:
            try:
                out.append(json.loads(row["raw_payload"]))
            except (TypeError, json.JSONDecodeError):
                pass
        return out

    # ---------------------------------------------------------------- reads

    @staticmethod
    def row_to_message(row) -> dict:
        """Stored alert -> RAW_ALERT message, including AI and triage state."""
        msg = json.loads(row["raw_payload"])
        msg.update({
            "type": "RAW_ALERT",
            "suppressed_by": row["suppressed_by"],
            "ai_status": row["ai_status"],
            "ai_summary": row["ai_summary"],
            "ai_confidence": row["ai_confidence"],
            "ai_verdict": row["ai_verdict"],
            "triage_status": row["triage_status"] or "new",
            "triage_notes": row["triage_notes"],
            "triage_updated_at": row["triage_updated_at"],
        })
        return msg

    def get_history(self, visible_limit=400, suppressed_limit=100):
        with self._connect() as conn:
            visible = conn.execute(
                "SELECT * FROM alerts WHERE suppressed_by IS NULL ORDER BY received_at DESC LIMIT ?",
                (visible_limit,)).fetchall()
            suppressed = conn.execute(
                "SELECT * FROM alerts WHERE suppressed_by IS NOT NULL ORDER BY received_at DESC LIMIT ?",
                (suppressed_limit,)).fetchall()
        rows = sorted(list(visible) + list(suppressed), key=lambda r: r["received_at"] or "")
        return [self.row_to_message(r) for r in rows]

    def get_recent_network_state(self):
        with self._connect() as conn:
            return conn.execute(
                "SELECT type, value FROM network_state WHERE last_seen >= ?", (_iso_hours_ago(24),)).fetchall()

    def get_stats(self) -> dict:
        since = _iso_hours_ago(24)
        with self._connect() as conn:
            sev = {r[0]: r[1] for r in conn.execute("""
                SELECT severity, COUNT(*) FROM alerts
                WHERE received_at >= ? AND suppressed_by IS NULL AND source != 'offensive-engine'
                GROUP BY severity""", (since,))}
            suppressed_24h = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE received_at >= ? AND suppressed_by IS NOT NULL",
                (since,)).fetchone()[0]
            triage = {r[0]: r[1] for r in conn.execute("""
                SELECT triage_status, COUNT(*) FROM alerts
                WHERE suppressed_by IS NULL AND source != 'offensive-engine' GROUP BY triage_status""")}
            # AI accuracy: compare the analyst's final verdict with the AI's verdict
            agree = total = 0
            for status, verdict in conn.execute("""
                    SELECT triage_status, ai_verdict FROM alerts
                    WHERE triage_status IN ('true_positive', 'false_positive')
                      AND ai_verdict IN ('TRUE_POSITIVE', 'BENIGN_FALSE_POSITIVE')"""):
                total += 1
                agree += (status == "true_positive") == (verdict == "TRUE_POSITIVE")
        return {
            "type": "STATS",
            "window_hours": 24,
            "severity_24h": sev,
            "suppressed_24h": suppressed_24h,
            "triage": triage,
            "ai_agreement": {"agree": agree, "total": total},
        }

    def cleanup_old_alerts(self, retention_days=30):
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM alerts WHERE received_at < ?", (_iso_hours_ago(24 * retention_days),))
                conn.execute("DELETE FROM network_state WHERE last_seen < ?", (_iso_hours_ago(24),))
        except Exception as e:
            logger.error(f"DB Cleanup Error: {e}")
