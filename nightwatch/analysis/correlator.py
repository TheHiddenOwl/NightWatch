import logging
import hashlib
from datetime import datetime, timedelta
from nightwatch.store.db import Alert, Event

class EventCorrelator:
    def __init__(self, db_manager, config):
        self.db_manager = db_manager
        self.config = config
        self.logger = logging.getLogger("EventCorrelator")

    def get_correlation_id(self, event_data):
        # Hash of (normalized_source_ip + 1hr_time_bucket)
        src = event_data.get('source_ip', 'unknown')
        # Normalize local IPs to a single host identity for correlation
        if src in ['127.0.0.1', 'localhost', None, 'unknown']:
            src = '192.168.1.5' # In a real scenario, this would be the actual host IP

        ts = event_data.get('timestamp', datetime.utcnow())
        hour_bucket = ts.strftime("%Y-%m-%d-%H")

        key = f"{src}|{hour_bucket}".encode()
        return hashlib.sha256(key).hexdigest()

    def correlate(self, event_data, event_id):
        correlation_id = self.get_correlation_id(event_data)

        # 1. DNS Entropy check
        if event_data['source'] == 'dns':
            entropy = event_data.get('dns_entropy', 0)
            threshold = self.config['analysis'].get('dns_entropy_threshold', 3.5)
            if entropy > threshold:
                self._create_alert(event_id, entropy, "dns_tunnel", "high",
                                  f"High entropy DNS query: {event_data.get('dns_query')}",
                                  correlation_id)

        # 2. Off-hours process (auditd)
        if event_data['source'] == 'audit':
            hour = event_data['timestamp'].hour
            if hour < 6 or hour > 20: # 8pm to 6am
                self._create_alert(event_id, 1.0, "off_hours_proc", "medium",
                                  f"Off-hours process activity: {event_data.get('process_name')}",
                                  correlation_id)

        # 3. Cross-source correlation (high value)
        # Delay cross-source check slightly to allow the alert from the current event
        # (if any) to be committed by the caller/anomaly detector.
        # However, the current event_processor commits BEFORE calling correlate.
        self._check_cross_source(event_data, correlation_id)

    def _check_cross_source(self, event_data, correlation_id):
        session = self.db_manager.get_session()
        try:
            # Get the timestamp of the current event to define the window
            ts = event_data.get('timestamp', datetime.utcnow())

            # Check for alerts with same correlation_id
            # In mock mode, Alert.timestamp might be 'now', while Event.timestamp is from the past.
            # Let's check alerts for the same correlation_id regardless of their own alert timestamp,
            # as correlation_id already includes the hour bucket.
            other_alerts = session.query(Alert).filter(
                Alert.correlation_id == correlation_id
            ).all()

            detectors = set(a.detector for a in other_alerts)
            if len(detectors) >= 2:
                # Escalate!
                self.logger.warning(f"CRITICAL: Cross-source correlation detected for {correlation_id[:8]}! Detectors: {detectors}")
                # Create a correlated alert if one doesn't exist for this correlation_id
                existing = session.query(Alert).filter_by(detector="cross_source", correlation_id=correlation_id).first()
                if not existing:
                    self._create_alert(None, 1.0, "cross_source", "critical",
                                      f"Multiple indicators for same host: {detectors}",
                                      correlation_id)
        finally:
            session.close()

    def _create_alert(self, event_id, score, detector, severity, description, correlation_id):
        session = self.db_manager.get_session()
        try:
            alert = Alert(
                timestamp=datetime.utcnow(),
                event_id=event_id,
                anomaly_score=score,
                detector=detector,
                severity=severity,
                description=description,
                correlation_id=correlation_id,
                suppressed=self.config['nightwatch'].get('learning_mode', True)
            )
            session.add(alert)
            session.commit()
            self.logger.warning(f"Correlation alert [{correlation_id[:8]}]: {detector} - {description}")
        except Exception as e:
            self.logger.error(f"Failed to save correlation alert: {e}")
            session.rollback()
        finally:
            session.close()
