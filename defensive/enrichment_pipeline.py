import asyncio
import json
import logging
from datetime import datetime, timezone
from websockets.exceptions import ConnectionClosed

logger = logging.getLogger(__name__)

class EnrichmentPipeline:
    def __init__(self, ai_client, telemetry, websocket_clients):
        self.ai_client = ai_client
        self.telemetry = telemetry
        self.websocket_clients = websocket_clients
        # Increased to 120 seconds to allow the 27B model to finish its reasoning chain
        self.ai_timeout = 120.0

    async def _broadcast(self, payload: dict):
        if not self.websocket_clients:
            return
        message = json.dumps(payload)
        tasks = [asyncio.create_task(client.send(message)) for client in self.websocket_clients]
        for task in asyncio.as_completed(tasks):
            try:
                await task
            except ConnectionClosed:
                pass

    async def broadcast_raw(self, payload_json: str) -> bool:
        try:
            raw_data = json.loads(payload_json)
            alert_id = raw_data.get("alert_id", f"local-{datetime.now().timestamp()}")
            
            envelope = {
                "type": "RAW_ALERT",
                "schema_version": 1,
                "alert_id": alert_id,
                "received_at": datetime.now(timezone.utc).isoformat(),
                "severity": raw_data.get("severity", "info"),
                "source": raw_data.get("agent_name", raw_data.get("source", "unknown")),
                "rule_name": raw_data.get("rule_name", "Unknown Rule"),
                "summary": "Pending AI triage...",
                "mitre_techniques": [t.get("technique_id") for t in raw_data.get("mitre_attack", [])] if "mitre_attack" in raw_data else [],
                "payload": raw_data
            }
            await self._broadcast(envelope)
            return True
        except Exception as e:
            logger.error(f"Failed to broadcast raw alert: {e}")
            return False

    async def process_enrichment(self, payload_json: str) -> None:
        raw_data = json.loads(payload_json)
        alert_id = raw_data.get("alert_id", "unknown")
        start_time = datetime.now()
        
        status, summary, confidence = "fallback", "AI enrichment unavailable. Raw alert logged.", 0.3
        verdict = None
        
        try:
            if self.ai_client:
                response = await asyncio.wait_for(self.ai_client.enrich(raw_data), timeout=self.ai_timeout)
                summary = response.get("summary", summary)
                # Use the status the AI client reports ("success", "benign" or "error").
                # Previously this was forced to "success", so failed triage showed as enriched.
                status = response.get("ai_status", "success")
                verdict = response.get("verdict") if response.get("verdict") in ("TRUE_POSITIVE", "BENIGN_FALSE_POSITIVE") else None
                try:
                    confidence = float(response.get("confidence", 0.8))
                except (TypeError, ValueError):
                    confidence = 0.0
            else:
                await asyncio.sleep(0.5)
                status = "unavailable"
        except asyncio.TimeoutError:
            # Dynamic string so we know exactly what timeout was hit
            status, summary = "timeout", f"AI triage timed out (>{self.ai_timeout}s)."
        except Exception as e:
            status, summary = "error", f"Enrichment pipeline error: {str(e)}"
        
        elapsed_ms = int((datetime.now() - start_time).total_seconds() * 1000)
        
        delta = {
            "type": "ENRICHMENT_DELTA",
            "schema_version": 1,
            "alert_id": alert_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary,
            "confidence": confidence,
            "ai_status": status,
            "verdict": verdict,
            "elapsed_ms": elapsed_ms
        }
        if hasattr(self, "buffer") and self.buffer:
            self.buffer.update_enrichment(delta)
        await self._broadcast(delta)
