import logging
import httpx
import asyncio

class SlackAlert:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("SlackAlert")
        self.webhook_url = config.get('webhook_url')
        self.enabled = config.get('enabled', False)

    async def send(self, alert_data):
        if not self.enabled or not self.webhook_url:
            return

        payload = {
            "text": f"🚨 *NIGHTWATCH ALERT* 🚨\n*Detector:* {alert_data.detector}\n*Severity:* {alert_data.severity}\n*Description:* {alert_data.description}\n*Score:* {alert_data.anomaly_score:.4f}"
        }

        try:
            async with httpx.AsyncClient() as client:
                await client.post(self.webhook_url, json=payload)
        except Exception as e:
            self.logger.error(f"Failed to send Slack alert: {e}")
