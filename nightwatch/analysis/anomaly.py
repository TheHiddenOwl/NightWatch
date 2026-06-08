import logging
import pandas as pd
from datetime import datetime
from nightwatch.store.db import Alert

class AnomalyDetector:
    def __init__(self, db_manager, baseline_engine, config):
        self.db_manager = db_manager
        self.baseline_engine = baseline_engine
        self.config = config
        self.logger = logging.getLogger("AnomalyDetector")
        self.threshold = config['analysis'].get('anomaly_threshold', 0.75)

    def score_event(self, event_data, event_id, correlation_id=None):
        if event_data['source'] != 'packet':
            return None # Focus on packet volume for now

        source_ip = event_data.get('source_ip')
        hour = event_data['timestamp'].hour

        model = self.baseline_engine.get_active_model(source_ip, hour)
        if not model:
            return None

        # Prepare features
        features = pd.DataFrame([{
            'bytes_out': event_data.get('bytes_out', 0),
            'day_of_week': event_data['timestamp'].weekday()
        }])

        # IsolationForest decision_function returns lower values for anomalies
        # We'll normalize or just use the raw score
        score = model.decision_function(features)[0]

        # In sklearn, decision_function returns values where more negative is more anomalous.
        # Values are roughly in range [-0.5, 0.5].
        # We'll map it to [0, 1] where 1 is most anomalous.
        # Typical threshold for anomaly is decision_function < 0.
        anomaly_score = 0.5 - score

        if score < 0 or anomaly_score > self.threshold:
            self._create_alert(event_data, event_id, anomaly_score, correlation_id)

        return anomaly_score

    def _create_alert(self, event_data, event_id, score, correlation_id=None):
        session = self.db_manager.get_session()
        try:
            alert = Alert(
                timestamp=datetime.utcnow(),
                event_id=event_id,
                anomaly_score=score,
                detector="isolation_forest",
                severity="medium" if score < 0.9 else "high",
                description=f"Anomalous packet volume detected from {event_data['source_ip']}",
                correlation_id=correlation_id,
                suppressed=self.config['nightwatch'].get('learning_mode', True)
            )
            session.add(alert)
            session.commit()
            self.logger.warning(f"Anomaly detected! Score: {score:.4f}", extra={
                "src": event_data.get('source_ip'),
                "dst": event_data.get('dest_ip'),
                "score": score
            })
        except Exception as e:
            self.logger.error(f"Failed to save alert: {e}")
            session.rollback()
        finally:
            session.close()
