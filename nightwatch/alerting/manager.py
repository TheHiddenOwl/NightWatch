import logging
import asyncio
from nightwatch.store.db import Alert
from nightwatch.alerting.slack import SlackAlert
from nightwatch.alerting.pagerduty import PagerDutyAlert
from nightwatch.alerting.email import EmailAlert

class AlertManager:
    def __init__(self, db_manager, config):
        self.db_manager = db_manager
        self.config = config
        self.logger = logging.getLogger("AlertManager")

        self.slack = SlackAlert(config['alerting'].get('slack', {}))
        self.pagerduty = PagerDutyAlert(config['alerting'].get('pagerduty', {}))
        self.email = EmailAlert(config['alerting'].get('email', {}))

    async def run(self):
        self.logger.info("AlertManager started.")
        while True:
            await self.check_new_alerts()
            await asyncio.sleep(10) # Check every 10s

    async def check_new_alerts(self):
        session = self.db_manager.get_session()
        try:
            # Find alerts that haven't been notified and aren't suppressed
            new_alerts = session.query(Alert).filter_by(notified=False, suppressed=False).all()

            for alert in new_alerts:
                self.logger.info(f"Dispatching alert: {alert.description}")

                # Dispatch to all enabled channels
                await asyncio.gather(
                    self.slack.send(alert),
                    self.pagerduty.send(alert),
                    self.email.send(alert)
                )

                alert.notified = True
                session.commit()
        except Exception as e:
            self.logger.error(f"Error in AlertManager: {e}")
            session.rollback()
        finally:
            session.close()
