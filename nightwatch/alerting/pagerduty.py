import logging
import httpx
import asyncio

class PagerDutyAlert:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("PagerDutyAlert")
        self.routing_key = config.get('routing_key')
        self.enabled = config.get('enabled', False)

    async def send(self, alert_data):
        if not self.enabled or not self.routing_key:
            return

        payload = {
            "routing_key": self.routing_key,
            "event_action": "trigger",
            "payload": {
                "summary": alert_data.description,
                "source": "nightwatch",
                "severity": "critical" if alert_data.severity == "high" else "warning",
                "custom_details": {
                    "detector": alert_data.detector,
                    "anomaly_score": alert_data.anomaly_score
                }
            }
        }

        try:
            async with httpx.AsyncClient() as client:
                await client.post("https://events.pagerduty.com/v2/enqueue", json=payload)
        except Exception as e:
            self.logger.error(f"Failed to send PagerDuty alert: {e}")
