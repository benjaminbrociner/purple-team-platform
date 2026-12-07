"""Defensive SOC server: WebSocket feed for the SOC dashboard (ws://127.0.0.1:8765).

Server -> dashboard messages:
  STATS             24h counts, triage counts, AI agreement (on connect and every 15s)
  NETWORK_STATE     domains/IPs seen in the last 24h
  RAW_ALERT         an alert (history on connect, then live), incl. AI + triage state
  ENRICHMENT_DELTA  AI triage result for an alert
  TRIAGE_DELTA      an analyst changed an alert's status/notes

Dashboard -> server messages:
  TRIAGE_UPDATE     {"alert_ids": [...], "status": "...", "notes": "..."}

Clients connect with the per-install API token: ws://127.0.0.1:8765/?token=<token>
(common/auth.py). Browsers can't set headers on a WebSocket, hence the query string.
"""

import asyncio
import json
import logging
from http import HTTPStatus
from urllib.parse import parse_qs, urlsplit

import websockets

from common.ai_client import AIClient
from common.auth import load_or_create_token, token_matches, token_path
from defensive.buffer import AlertBuffer, TRIAGE_STATUSES
from defensive.connectors import tail_json_log, tail_host_events, tail_wazuh_container, suppressor
from defensive.enrichment_pipeline import EnrichmentPipeline

logger = logging.getLogger(__name__)

HOST, PORT = "127.0.0.1", 8765
# Browsers don't apply CORS to WebSockets, so check the Origin header: only the HUD pages
# (and non-browser clients, which send no Origin) may connect.
ALLOWED_ORIGINS = ["http://127.0.0.1:8080", "http://localhost:8080", None]
MAX_NOTES = 5000
MAX_BULK = 1000

connected_clients = set()
pipeline = None
alert_buffer = None     # AlertBuffer, created in main()
api_token = None


def check_token(connection, request):
    """websockets process_request hook: refuse the handshake without the API token."""
    supplied = (parse_qs(urlsplit(request.path).query).get("token") or [""])[0]
    if not token_matches(supplied, api_token):
        return connection.respond(HTTPStatus.UNAUTHORIZED, "Missing or wrong API token\n")
    return None


def parse_triage_update(msg: dict):
    """(alert_ids, status, notes) from a TRIAGE_UPDATE, or None if it's malformed."""
    status = msg.get("status")
    alert_ids = msg.get("alert_ids")
    if alert_ids is None and msg.get("alert_id") is not None:
        alert_ids = [msg["alert_id"]]
    if (status not in TRIAGE_STATUSES or not isinstance(alert_ids, list) or not alert_ids
            or len(alert_ids) > MAX_BULK or not all(isinstance(a, (str, int)) for a in alert_ids)):
        return None
    return [str(a) for a in alert_ids], status, str(msg.get("notes") or "")[:MAX_NOTES]


async def send_all(message: dict):
    data = json.dumps(message)
    for client in list(connected_clients):
        try:
            await client.send(data)
        except websockets.exceptions.ConnectionClosed:
            pass


async def handle_triage(websocket, msg: dict):
    parsed = parse_triage_update(msg)
    if parsed is None:
        await websocket.send(json.dumps({"type": "ERROR", "message": "Invalid TRIAGE_UPDATE"}))
        return
    alert_ids, status, notes = parsed
    updated = []
    bulk = len(alert_ids) > 1
    for alert_id in alert_ids:
        try:
            updated.append(alert_buffer.update_triage(alert_id, status, notes, keep_existing_notes=bulk))
        except KeyError:
            continue
    for u in updated:
        await send_all({"type": "TRIAGE_DELTA", **u})
    await send_all(alert_buffer.get_stats())


async def handler(websocket):
    connected_clients.add(websocket)
    logger.info(f"Client connected. Total clients: {len(connected_clients)}")
    try:
        await websocket.send(json.dumps(alert_buffer.get_stats()))
        for row in alert_buffer.get_recent_network_state():
            meta = {"type": "NETWORK_STATE", row["type"]: row["value"]}
            await websocket.send(json.dumps(meta))
        for msg in alert_buffer.get_history():
            await websocket.send(json.dumps(msg))
        await websocket.send(json.dumps({"type": "HISTORY_DONE"}))
    except websockets.exceptions.ConnectionClosed:
        connected_clients.discard(websocket)
        return
    except Exception as e:
        logger.error(f"History load error: {e}")

    try:
        async for raw in websocket:
            try:
                msg = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(msg, dict) and msg.get("type") == "TRIAGE_UPDATE":
                await handle_triage(websocket, msg)
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        connected_clients.discard(websocket)


async def ai_worker():
    while True:
        try:
            alert_data = await alert_buffer.queue.get()
            await pipeline.process_enrichment(json.dumps(alert_data))
            alert_buffer.queue.task_done()
        except Exception as e:
            logger.error(f"AI Worker Error: {e}")
            await asyncio.sleep(0.5)


async def stats_worker():
    while True:
        await asyncio.sleep(15)
        if connected_clients:
            try:
                await send_all(alert_buffer.get_stats())
            except Exception as e:
                logger.error(f"Stats error: {e}")


async def retention_worker():
    """Runs daily to purge old records from the SQLite database."""
    while True:
        alert_buffer.cleanup_old_alerts(retention_days=30)
        await asyncio.sleep(86400)


async def main():
    global pipeline, alert_buffer, api_token

    api_token = load_or_create_token()
    logger.info(f"API token: {token_path()} (the HUD asks for it once)")
    alert_buffer = AlertBuffer()
    pipeline = EnrichmentPipeline(ai_client=AIClient(), websocket_clients=connected_clients)
    pipeline.buffer = alert_buffer

    # Alerts that were waiting for AI triage when the server last stopped
    requeued = 0
    for alert in alert_buffer.pending_for_requeue():
        try:
            alert_buffer.queue.put_nowait(alert)
            requeued += 1
        except asyncio.QueueFull:
            break
    if requeued:
        logger.info(f"Re-queued {requeued} alert(s) still waiting for AI triage")

    marked = alert_buffer.apply_suppressions(suppressor)
    if marked:
        logger.info(f"Applied suppression list to {marked} stored alerts")

    # Alert sources
    asyncio.create_task(tail_json_log("/var/log/suricata/eve.json", "Suricata", pipeline))
    asyncio.create_task(tail_wazuh_container(pipeline))
    asyncio.create_task(tail_json_log("data/wazuh_logs/alerts.json", "Wazuh", pipeline))  # manual test injection
    asyncio.create_task(tail_host_events(pipeline))

    # Passive network metadata
    asyncio.create_task(tail_json_log("/opt/zeek/logs/current/dns.log", "Zeek-DNS", pipeline))
    asyncio.create_task(tail_json_log("/opt/zeek/logs/current/conn.log", "Zeek-Conn", pipeline))

    for _ in range(4):
        asyncio.create_task(ai_worker())
    asyncio.create_task(stats_worker())
    asyncio.create_task(retention_worker())

    logger.info(f"Starting Defensive Server on ws://{HOST}:{PORT}")
    async with websockets.serve(handler, HOST, PORT, origins=ALLOWED_ORIGINS, max_size=2**20,
                                process_request=check_token):
        await asyncio.Future()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    asyncio.run(main())
