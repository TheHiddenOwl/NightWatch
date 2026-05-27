import logging
import smtplib
from email.mime.text import MIMEText

class EmailAlert:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger("EmailAlert")
        self.enabled = config.get('enabled', False)

    async def send(self, alert_data):
        if not self.enabled:
            return

        msg = MIMEText(f"Detector: {alert_data.detector}\nSeverity: {alert_data.severity}\nDescription: {alert_data.description}\nScore: {alert_data.anomaly_score}")
        msg['Subject'] = f"NIGHTWATCH ALERT: {alert_data.detector}"
        msg['From'] = self.config.get('from')
        msg['To'] = ", ".join(self.config.get('to', []))

        try:
            # Run blocking SMTP in a thread if needed, but for stub this is fine
            # with smtplib.SMTP(self.config.get('smtp_host'), self.config.get('smtp_port')) as server:
            #    server.send_message(msg)
            self.logger.info(f"Stub: Email sent to {msg['To']}")
        except Exception as e:
            self.logger.error(f"Failed to send Email alert: {e}")
