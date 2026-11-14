import pytest
import json
from common.ai_client import AIClient
from defensive.enrichment_pipeline import EnrichmentPipeline
from validation.rule_validator import RuleValidator

@pytest.mark.asyncio
async def test_enrichment_fallback_when_offline():
    """Verify defensive pipeline emits a fallback delta if AI is unreachable."""
    client = AIClient(base_url="http://127.0.0.1:9999/v1") # non-existent port
    received_deltas = []
    
    class MockWS:
        async def send(self, msg):
            received_deltas.append(json.loads(msg))
            
    pipeline = EnrichmentPipeline(ai_client=client, telemetry=None, websocket_clients=[MockWS()])
    pipeline.ai_timeout = 0.5
    
    test_alert = json.dumps({"alert_id": "test-fallback-01", "rule_name": "Test Alert"})
    await pipeline.process_enrichment(test_alert)
    
    assert len(received_deltas) == 1
    assert received_deltas[0]["type"] == "ENRICHMENT_DELTA"
    assert received_deltas[0]["ai_status"] in ["error", "timeout", "fallback"]
    assert received_deltas[0]["confidence"] <= 0.5

def test_sigma_rule_validator():
    """Verify Sigma validator enforces mandatory fields and detection condition."""
    valid_rule = """
title: Test Detection
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection
level: medium
"""
    is_valid, msg = RuleValidator.validate_sigma_yaml(valid_rule)
    assert is_valid is True
