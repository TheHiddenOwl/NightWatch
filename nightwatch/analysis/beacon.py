import logging
from datetime import datetime, timedelta
from nightwatch.store.db import Event, Alert

class BeaconDetector:
    def __init__(self, db_manager, config):
        self.db_manager = db_manager
        self.config = config
        self.logger = logging.getLogger("BeaconDetector")
        self.tolerance = config['analysis'].get('beacon_interval_tolerance', 30)
        self.min_occurrences = 5

    def check_beaconing(self, event_data, event_id, correlation_id):
        if event_data['source'] != 'packet':
            return

        source_ip = event_data.get('source_ip')
        dest_ip = event_data.get('dest_ip')

        if not source_ip or not dest_ip:
            return

        session = self.db_manager.get_session()
        try:
            # Look for recent events between the same host pair
            # We look back 1 hour
            one_hour_ago = event_data['timestamp'] - timedelta(hours=1)
            recent_events = session.query(Event).filter(
                Event.source_ip == source_ip,
                Event.dest_ip == dest_ip,
                Event.timestamp >= one_hour_ago,
                Event.timestamp < event_data['timestamp']
            ).order_by(Event.timestamp.desc()).limit(10).all()

            if len(recent_events) < self.min_occurrences:
                return

            intervals = []
            for i in range(len(recent_events) - 1):
                diff = (recent_events[i].timestamp - recent_events[i+1].timestamp).total_seconds()
                intervals.append(diff)

            # Check if intervals are consistent
            if not intervals:
                return

            avg_interval = sum(intervals) / len(intervals)
            is_consistent = all(abs(i - avg_interval) < self.tolerance for i in intervals)

            if is_consistent and avg_interval > 5: # Avoid extremely high frequency noise
                self._create_alert(event_id, 0.9, source_ip, dest_ip, avg_interval, correlation_id)

        finally:
            session.close()

    def _create_alert(self, event_id, score, source_ip, dest_ip, interval, correlation_id):
        session = self.db_manager.get_session()
        try:
            # Check if we already alerted for this beacon recently to avoid spam
            existing = session.query(Alert).filter(
                Alert.detector == "beacon_detector",
                Alert.correlation_id == correlation_id,
                Alert.timestamp >= datetime.utcnow() - timedelta(minutes=15)
            ).first()

            if existing:
                return

            alert = Alert(
                timestamp=datetime.utcnow(),
                event_id=event_id,
                anomaly_score=score,
                detector="beacon_detector",
                severity="medium",
                description=f"Potential beaconing detected: {source_ip} -> {dest_ip} every {interval:.1f}s",
                correlation_id=correlation_id,
                suppressed=self.config['nightwatch'].get('learning_mode', True)
            )
            session.add(alert)
            session.commit()
            self.logger.warning(f"Beaconing detected! {source_ip} -> {dest_ip} (Interval: {interval:.1f}s)")
        except Exception as e:
            self.logger.error(f"Failed to save beacon alert: {e}")
            session.rollback()
        finally:
            session.close()
