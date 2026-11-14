import aiohttp
import json
import logging
import re
from common.config import AI_MODEL, AI_BASE_URL

logger = logging.getLogger(__name__)

class AIClient:
    def __init__(self, base_url=AI_BASE_URL, model=AI_MODEL):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.headers = {"Content-Type": "application/json"}

    async def enrich(self, raw_alert: dict) -> dict:
        prompt = (
            "You are a Tier 2 SOC triage analyst.\n"
            f"Analyze this live system alert:\n{json.dumps(raw_alert)}\n\n"
            "Determine if this is malicious (TRUE_POSITIVE) or normal noise (BENIGN_FALSE_POSITIVE).\n"
            "Respond ONLY with a valid JSON object in this exact schema with no extra commentary:\n"
            '{"verdict": "TRUE_POSITIVE or BENIGN_FALSE_POSITIVE", "summary": "<Two technical sentences>", "confidence": 0.85}'
        )
        
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a cybersecurity automation assistant. You always respond in raw JSON."},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.1,
            "max_tokens": 512
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(f"{self.base_url}/chat/completions", headers=self.headers, json=payload) as resp:
                    resp.raise_for_status()
                    data = await resp.json()
                    content = data["choices"][0]["message"].get("content", "").strip()
                    match = re.search(r"\{.*\}", content, re.DOTALL)
                    parsed = json.loads(match.group(0)) if match else json.loads(content)
                    parsed["ai_status"] = "benign" if parsed.get("verdict") == "BENIGN_FALSE_POSITIVE" else "success"
                    return parsed
        except Exception as e:
            reason = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            logger.warning(f"AI triage failed: {reason}")
            return {"verdict": "ERROR", "summary": f"AI triage failed ({reason[:160]}). Is LM Studio running on {self.base_url}?", "confidence": 0.0, "ai_status": "error"}
