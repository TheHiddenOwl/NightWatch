import json
import io
import logging
from datetime import datetime, timedelta
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from nightwatch.store.db import Event, Baseline

class BaselineEngine:
    def __init__(self, db_manager):
        self.db_manager = db_manager
        self.logger = logging.getLogger("BaselineEngine")

    def train_models(self):
        self.logger.info("Starting baseline model training...")
        session = self.db_manager.get_session()
        try:
            # Get all events from the last 7 days
            # Since this is a mock environment, let's use the max timestamp in the DB as "now"
            max_ts = session.query(Event.timestamp).order_by(Event.timestamp.desc()).first()
            if not max_ts:
                self.logger.warning("No events found for training.")
                return

            now = max_ts[0]
            seven_days_ago = now - timedelta(days=7)
            events = session.query(Event).filter(Event.timestamp >= seven_days_ago).all()

            if not events:
                self.logger.warning("No events found for training.")
                return

            df = pd.DataFrame([{
                'timestamp': e.timestamp,
                'source': e.source,
                'source_ip': e.source_ip,
                'dest_ip': e.dest_ip,
                'dest_port': e.dest_port,
                'bytes_out': e.bytes_out if e.bytes_out else 0,
                'hour': e.timestamp.hour,
                'day_of_week': e.timestamp.weekday()
            } for e in events])

            trained_count = 0
            # Train per source_ip + hour_of_day
            for (source_ip, hour), group in df.groupby(['source_ip', 'hour']):
                if len(group) < 10: # Minimum samples
                    self.logger.debug(f"Not enough samples for {source_ip} at hour {hour}: {len(group)}")
                    continue

                self.logger.debug(f"Training model for {source_ip} at hour {hour}")

                # Features for IsolationForest
                features = group[['bytes_out', 'day_of_week']]
                model = IsolationForest(contamination=0.05, random_state=42)
                model.fit(features)

                # Serialize and save
                buf = io.BytesIO()
                joblib.dump(model, buf)
                model_blob = buf.getvalue()
                scope = f"host::{source_ip}::hour::{hour:02d}"

                # Deactivate old baseline for this scope
                session.query(Baseline).filter_by(scope=scope).update({"is_active": False})

                baseline = Baseline(
                    scope=scope,
                    feature_set=json.dumps(['bytes_out', 'day_of_week']),
                    model_state=model_blob,
                    sample_count=len(group),
                    is_active=True
                )
                session.add(baseline)
                trained_count += 1

            session.commit()
            self.logger.info(f"Baseline training complete. Trained {trained_count} models.")
        except Exception as e:
            self.logger.error(f"Error during training: {e}")
            session.rollback()
        finally:
            session.close()

    def get_active_model(self, source_ip, hour):
        session = self.db_manager.get_session()
        try:
            scope = f"host::{source_ip}::hour::{hour:02d}"
            baseline = session.query(Baseline).filter_by(scope=scope, is_active=True).first()
            if baseline:
                buf = io.BytesIO(baseline.model_state)
                return joblib.load(buf)
            return None
        finally:
            session.close()
