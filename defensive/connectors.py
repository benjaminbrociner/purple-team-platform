"""Log connectors: turn sensor output into normalized RAW_ALERT events.

Sources:
  - Suricata eve.json          (network IDS alerts + DNS/flow metadata)
  - Zeek dns.log / conn.log    (network metadata only, never alerts)
  - Wazuh manager alerts.json  (read live from the Docker container)
  - data/wazuh_logs/alerts.json (manual test injection, same format as Wazuh)
  - data/offensive/execution_log.json (records of attacks the offensive engine ran)
"""

import asyncio
import hashlib
import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone

from defensive.suppression import Suppressor

logger = logging.getLogger(__name__)

WAZUH_CONTAINER = os.getenv("WAZUH_CONTAINER", "single-node-wazuh.manager-1")
WAZUH_ALERTS_PATH = "/var/ossec/logs/alerts/alerts.json"

suppressor = Suppressor()  # rules/suppressions.yml, reloaded automatically when edited


# --------------------------------------------------------------------------
# Line sources
# --------------------------------------------------------------------------

# Read positions survive restarts, so lines written while the server was down are not lost.
OFFSETS_FILE = "data/defensive/tail_offsets.json"
_offsets = None
_offsets_saved_at = 0.0


def _load_offsets() -> dict:
    global _offsets
    if _offsets is None:
        try:
            with open(OFFSETS_FILE) as f:
                _offsets = json.load(f)
        except (OSError, json.JSONDecodeError):
            _offsets = {}
    return _offsets


def _remember_offset(path: str, inode: int, offset: int, force: bool = False):
    """Records where we are in `path`; written to disk at most every 2 seconds."""
    global _offsets_saved_at
    _load_offsets()[path] = {"inode": inode, "offset": offset}
    now = time.monotonic()
    if not force and now - _offsets_saved_at < 2:
        return
    _offsets_saved_at = now
    tmp = OFFSETS_FILE + ".tmp"
    try:
        os.makedirs(os.path.dirname(OFFSETS_FILE), exist_ok=True)
        with open(tmp, "w") as f:
            json.dump(_offsets, f)
        os.replace(tmp, OFFSETS_FILE)
    except OSError as e:
        logger.warning(f"Could not save tail offsets: {e}")


async def follow_file(path: str, poll: float = 0.5):
    """Yield new lines appended to `path`, like `tail -F`, resuming after restarts.

    - Starting position: the saved offset if it's the same file (inode) and still valid;
      otherwise the end of the file if it already existed (don't re-ingest old history),
      or the beginning if the file only appeared after we started waiting for it.
    - If it gets rotated (new inode) or truncated, reopen and read from the start.
    - Binary mode, so positions are real byte offsets (text-mode tell() is an opaque cookie).
    """
    existed_at_start = os.path.exists(path)
    first_open = True
    while True:
        if not os.path.exists(path):
            await asyncio.sleep(2)
            continue
        try:
            f = open(path, "rb")
        except OSError as e:
            logger.warning(f"Cannot open {path}: {e}; retrying in 10s")
            await asyncio.sleep(10)
            continue

        with f:
            st = os.fstat(f.fileno())
            inode = st.st_ino
            if first_open:
                saved = _load_offsets().get(path)
                if saved and saved.get("inode") == inode and 0 <= saved.get("offset", -1) <= st.st_size:
                    f.seek(saved["offset"])
                    logger.info(f"Tailing {path} (resuming at byte {saved['offset']} of {st.st_size})")
                elif existed_at_start:
                    f.seek(0, os.SEEK_END)
                    logger.info(f"Tailing {path} (from the end)")
                else:
                    logger.info(f"Tailing {path} (new file, from the start)")
                first_open = False
            else:
                logger.info(f"Tailing {path} (reopened, from the start)")
            partial = b""
            burst = 0
            while True:
                chunk = f.readline()
                if chunk:
                    partial += chunk
                    if partial.endswith(b"\n"):
                        yield partial.decode("utf-8", errors="replace")
                        partial = b""
                        _remember_offset(path, inode, f.tell())
                    burst += 1
                    if burst % 200 == 0:
                        await asyncio.sleep(0)  # let other tasks run during bursts
                    continue
                await asyncio.sleep(poll)
                try:
                    st = os.stat(path)
                except FileNotFoundError:
                    break  # rotated away; wait for the new file
                if st.st_ino != inode or st.st_size < f.tell():
                    logger.info(f"{path} was rotated/truncated; reopening")
                    _remember_offset(path, st.st_ino, 0, force=True)
                    break
                if not partial:
                    _remember_offset(path, inode, f.tell())


async def follow_command(argv: list, name: str):
    """Yield stdout lines from a long-running command, restarting it if it exits."""
    while True:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            logger.info(f"{name}: started `{' '.join(argv)}`")
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                yield line.decode(errors="replace")
            err = (await proc.stderr.read()).decode(errors="replace").strip()
            await proc.wait()
            logger.warning(f"{name}: command exited ({proc.returncode}) {err[:200]}; retrying in 10s")
        except Exception as e:
            logger.warning(f"{name}: {e}; retrying in 10s")
        await asyncio.sleep(10)


# --------------------------------------------------------------------------
# Normalization
# --------------------------------------------------------------------------

def suricata_severity(event: dict) -> str:
    # Suricata: 1 = high, 2 = medium, 3 = low
    return {1: "high", 2: "medium", 3: "low"}.get(event.get("alert", {}).get("severity"), "info")


def wazuh_severity(event: dict) -> str:
    level = event.get("rule", {}).get("level", 0)
    try:
        level = int(level)
    except (TypeError, ValueError):
        level = 0
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    if level >= 3:
        return "low"
    return "info"


def normalize_alert(event: dict, source_name: str) -> dict:
    rule = event.get("rule", {})
    if source_name == "Suricata":
        severity = suricata_severity(event)
        rule_name = event.get("alert", {}).get("signature", "Suricata Alert")
    else:
        severity = wazuh_severity(event)
        rule_name = rule.get("description", "Security Alert")

    if source_name == "Suricata":
        # Suricata carries MITRE IDs in the ET rule metadata, not in a Wazuh-style rule block.
        mitre = event.get("alert", {}).get("metadata", {}).get("mitre_technique_id", []) or []
    else:
        mitre_ids = rule.get("mitre", {}).get("id", []) if isinstance(rule.get("mitre"), dict) else []
        mitre = [t if isinstance(t, str) else t.get("technique_id", "") for t in mitre_ids]

    # Stable IDs let us re-read recent lines after a restart without storing duplicates.
    if source_name == "Suricata":
        key = f"{event.get('timestamp')}|{event.get('flow_id')}|{event.get('alert', {}).get('signature_id')}"
        alert_id = f"Suricata-{hashlib.sha1(key.encode()).hexdigest()[:16]}"
    elif event.get("id"):
        alert_id = f"{source_name}-{event['id']}"          # Wazuh's own unique alert id
    else:
        alert_id = f"{source_name}-{uuid.uuid4().hex[:8]}"  # e.g. manual test injections

    return {
        "type": "RAW_ALERT",
        "alert_id": alert_id,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "severity": severity,
        "source": source_name,
        "rule_name": rule_name,
        "mitre_techniques": [t for t in mitre if t],
        "payload": event,
    }


async def broadcast(pipeline, message: dict):
    payload_str = json.dumps(message)
    for client in list(getattr(pipeline, "websocket_clients", [])):
        asyncio.create_task(client.send(payload_str))
    return payload_str


_recently_seen: dict = {}
NETWORK_DEDUP_SECONDS = 300


def _is_new(value: str) -> bool:
    """True if we haven't recorded this domain/IP in the last few minutes.

    Zeek conn.log can produce thousands of lines a minute; without this every
    line would cause a DB write and a WebSocket message.
    """
    now = time.monotonic()
    last = _recently_seen.get(value)
    if last is not None and now - last < NETWORK_DEDUP_SECONDS:
        return False
    if len(_recently_seen) > 50000:
        _recently_seen.clear()
    _recently_seen[value] = now
    return True


async def broadcast_network_state(pipeline, domain=None, ip=None):
    """Streams passive network activity to the HUD (no AI) and saves 24h history."""
    meta = {"type": "NETWORK_STATE"}
    if domain and _is_new(domain):
        meta["domain"] = domain
        pipeline.buffer.save_network_state("domain", domain)
    if ip and ip not in ("127.0.0.1", "0.0.0.0", "::1", "Unknown", "-") and _is_new(ip):
        meta["ip"] = ip
        pipeline.buffer.save_network_state("ip", ip)
    if len(meta) > 1:
        await broadcast(pipeline, meta)


async def handle_event(event: dict, source_name: str, pipeline):
    # 1. Network metadata (domains / IPs)
    if source_name == "Suricata":
        if "dns" in event:
            await broadcast_network_state(pipeline, domain=event["dns"].get("rrname"))
        if event.get("event_type") == "flow":
            await broadcast_network_state(pipeline, ip=event.get("dest_ip"))
    elif source_name == "Zeek-DNS":
        await broadcast_network_state(pipeline, domain=event.get("query"))
    elif source_name == "Zeek-Conn":
        await broadcast_network_state(pipeline, ip=event.get("id.resp_h"))

    # 2. Security alerts (Zeek is metadata only; Suricata only for event_type=alert)
    if source_name.startswith("Zeek"):
        return
    if source_name == "Suricata" and event.get("event_type") != "alert":
        return

    alert = normalize_alert(event, source_name)
    if pipeline.buffer.has_alert(alert["alert_id"]):
        return   # already stored (re-read after a restart)
    alert["triage_status"] = "new"
    entry = suppressor.match(alert)
    if entry:
        # Keep the evidence, skip AI triage; the dashboard hides it unless "Show suppressed" is on.
        alert["suppressed_by"] = entry["id"]
        alert["ai_status"] = "suppressed"
        await broadcast(pipeline, alert)
        pipeline.buffer.save_raw_alert(alert, suppressed_by=entry["id"])
        return
    payload_str = await broadcast(pipeline, alert)
    await pipeline.buffer.ingest_alert(payload_str)


async def _consume(lines, source_name: str, pipeline):
    async for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue  # Zeek header lines, partial writes, etc.
        try:
            await handle_event(event, source_name, pipeline)
        except Exception as e:
            logger.error(f"{source_name}: failed to process event: {e}")


# --------------------------------------------------------------------------
# Public connector tasks
# --------------------------------------------------------------------------

async def tail_json_log(file_path: str, source_name: str, pipeline):
    await _consume(follow_file(file_path), source_name, pipeline)


async def tail_wazuh_container(pipeline, container: str = WAZUH_CONTAINER):
    """Reads the Wazuh manager's alerts.json directly from the container.

    Replaces the old `nohup docker exec ... tail -F > data/wazuh_logs/alerts.json`
    bridge, which stopped after every reboot.
    """
    # Re-read the last 500 alerts on every (re)start: anything written while we weren't
    # reading is picked up, and already-stored alerts are skipped by their Wazuh id.
    argv = ["docker", "exec", container, "tail", "-n", "500", "-F", WAZUH_ALERTS_PATH]
    await _consume(follow_command(argv, "Wazuh"), "Wazuh", pipeline)


async def tail_host_events(pipeline, exec_log: str = "data/offensive/execution_log.json"):
    """Shows attacks run by the offensive engine on the dashboard.

    These are NOT detections; they record that an attack was simulated, so you can
    line them up with whatever the sensors caught. The validation engine ignores them.
    """
    async for line in follow_file(exec_log):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        tech = record.get("technique_id", "unknown")
        alert = {
            "type": "RAW_ALERT",
            "alert_id": f"offensive-{uuid.uuid4().hex[:8]}",
            "received_at": datetime.now(timezone.utc).isoformat(),
            "severity": "info",
            "source": "offensive-engine",
            "rule_name": f"Attack simulation executed ({tech})",
            "mitre_techniques": [tech],
            "payload": {"command": record.get("command"), "exit_code": record.get("exit_code")},
        }
        await broadcast(pipeline, alert)
        pipeline.buffer.save_raw_alert(alert)  # stored for the timeline, not sent to AI triage
        pipeline.buffer.update_enrichment({
            "alert_id": alert["alert_id"], "ai_status": "skipped", "confidence": 0.0,
            "summary": "Simulation record from the offensive engine (not a detection).",
        })
        await broadcast(pipeline, {
            "type": "ENRICHMENT_DELTA", "alert_id": alert["alert_id"], "ai_status": "skipped",
            "confidence": 0.0, "summary": "Simulation record from the offensive engine (not a detection).",
        })
