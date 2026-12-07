"""AI triage of stored alerts: asks the local LLM for a verdict and pushes the result."""

import asyncio
import json
import logging
from datetime import datetime, timezone

from websockets.exceptions import ConnectionClosed

logger = logging.getLogger(__name__)


class EnrichmentPipeline:
    def __init__(self, ai_client, websocket_clients):
        self.ai_client = ai_client
        self.websocket_clients = websocket_clients
        self.buffer = None
        self.ai_timeout = 120.0     # local models can take a while on long alerts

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
                status = response.get("ai_status", "success")      # "success", "benign" or "error"
                verdict = response.get("verdict") if response.get("verdict") in ("TRUE_POSITIVE", "BENIGN_FALSE_POSITIVE") else None
                try:
                    confidence = float(response.get("confidence", 0.8))
                except (TypeError, ValueError):
                    confidence = 0.0
            else:
                status = "unavailable"
        except asyncio.TimeoutError:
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
            "elapsed_ms": elapsed_ms,
        }
        if self.buffer:
            self.buffer.update_enrichment(delta)
        await self._broadcast(delta)
