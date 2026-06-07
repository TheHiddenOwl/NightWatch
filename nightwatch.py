import asyncio
import argparse
import yaml
import logging
import sys
import os
from nightwatch.logging_config import setup_logging
from nightwatch.store.db import DBManager, Event
from nightwatch.collectors.packet import PacketCollector
from nightwatch.collectors.audit import AuditCollector
from nightwatch.collectors.dns import DNSCollector
from nightwatch.analysis.baseline import BaselineEngine
from nightwatch.analysis.anomaly import AnomalyDetector
from nightwatch.analysis.correlator import EventCorrelator
from nightwatch.analysis.beacon import BeaconDetector
from nightwatch.alerting.manager import AlertManager

async def event_processor(queue, db_manager, anomaly_detector, correlator, beacon_detector):
    logger = logging.getLogger("EventProcessor")
    while True:
        event_data = await queue.get()

        session = db_manager.get_session()
        try:
            correlation_id = correlator.get_correlation_id(event_data)
            event = Event(
                timestamp=event_data.get('timestamp'),
                source=event_data.get('source'),
                source_ip=event_data.get('source_ip'),
                dest_ip=event_data.get('dest_ip'),
                dest_port=event_data.get('dest_port'),
                protocol=event_data.get('protocol'),
                bytes_out=event_data.get('bytes_out'),
                process_name=event_data.get('process_name'),
                process_id=event_data.get('process_id'),
                dns_query=event_data.get('dns_query'),
                dns_entropy=event_data.get('dns_entropy'),
                raw=event_data.get('raw')
            )
            session.add(event)
            session.commit()

            # Run analysis
            anomaly_detector.score_event(event_data, event.id, correlation_id)
            beacon_detector.check_beaconing(event_data, event.id, correlation_id)
            correlator.correlate(event_data, event.id)

        except Exception as e:
            logger.error(f"Failed to save event: {e}")
            session.rollback()
        finally:
            session.close()

        queue.task_done()

async def main_loop(config, db_manager, args):
    logger = logging.getLogger("NightWatch")
    logger.info("Starting NightWatch daemon...")

    if config['nightwatch'].get('learning_mode') or args.learning_mode:
        logger.info("Learning mode enabled. External alerts will be suppressed.")

    # Shared event queue
    event_queue = asyncio.Queue()

    # Initialize analysis engine
    baseline_engine = BaselineEngine(db_manager)
    anomaly_detector = AnomalyDetector(db_manager, baseline_engine, config)
    correlator = EventCorrelator(db_manager, config)
    beacon_detector = BeaconDetector(db_manager, config)

    # Initialize alert manager
    alert_manager = AlertManager(db_manager, config)

    # Trigger initial training in mock mode if needed
    # Wait, in mock mode we might need to populate some data first if it's a fresh DB
    # For now, let's keep it as is, but tools/generate_synthetic_data.py should be run before.

    # Initialize collectors
    collectors = []
    if config['collectors']['packet']['enabled']:
        collectors.append(PacketCollector(config, event_queue))
    if config['collectors']['audit']['enabled']:
        collectors.append(AuditCollector(config, event_queue))
    if config['collectors']['dns']['enabled']:
        collectors.append(DNSCollector(config, event_queue))

    # Start event processor
    processor_task = asyncio.create_task(event_processor(event_queue, db_manager, anomaly_detector, correlator, beacon_detector))

    # Start alert manager
    alert_task = asyncio.create_task(alert_manager.run())

    # Start collectors
    logger.info("Initializing collectors...")
    collector_tasks = [asyncio.create_task(c.run()) for c in collectors]

    try:
        # We need to make sure we don't block forever if one collector finishes but others don't
        if config['nightwatch']['mode'] == "mock" and not config['collectors']['mock'].get('loop', False):
            await asyncio.gather(*collector_tasks)
            await event_queue.join()
            logger.info("All mock events processed.")
            # Give alert manager a moment to process any final alerts
            await asyncio.sleep(2)
        else:
            # Live mode or looping mock
            await asyncio.gather(*collector_tasks)
    except (asyncio.CancelledError, KeyboardInterrupt):
        logger.info("Shutdown signal received.")
    finally:
        logger.info("Cleaning up tasks...")
        for task in collector_tasks:
            task.cancel()
        processor_task.cancel()
        alert_task.cancel()

        # Wait for all tasks to cancel
        await asyncio.gather(*collector_tasks, processor_task, alert_task, return_exceptions=True)
        logger.info("Shutdown complete.")

def parse_args():
    parser = argparse.ArgumentParser(description="NIGHTWATCH - Behavioral IDS")
    parser.add_argument("--config", default="config.yaml", help="Path to config file")
    parser.add_argument("--foreground", action="store_true", help="Run in foreground")
    parser.add_argument("--learning-mode", action="store_true", help="Enable learning mode")
    parser.add_argument("--mode", choices=["live", "mock"], help="Override mode in config")
    parser.add_argument("--init-db", action="store_true", help="Initialize the database")
    parser.add_argument("--db-status", action="store_true", help="Print database status")
    parser.add_argument("--review-learning-alerts", action="store_true", help="Print alerts from learning mode")
    parser.add_argument("--replay-mode", choices=["real-time", "fast"], help="Override replay mode")
    parser.add_argument("--replay-speed", type=float, help="Override replay speed")
    return parser.parse_args()

def load_config(config_path):
    with open(config_path, 'r') as f:
        return yaml.safe_load(f)

if __name__ == "__main__":
    args = parse_args()
    config = load_config(args.config)

    # Overrides
    if args.mode:
        config['nightwatch']['mode'] = args.mode

    log_level = getattr(logging, config['nightwatch'].get('log_level', 'INFO'))
    log_file = config['nightwatch'].get('log_file')

    setup_logging(log_level=log_level, log_file=log_file, foreground=args.foreground)
    logger = logging.getLogger("NightWatch")

    db_path = config['store']['db_path']
    db_manager = DBManager(db_path)

    if args.init_db:
        db_manager.initialize()
        logger.info(f"Database initialized at {db_path}")
        sys.exit(0)

    if args.db_status:
        if not os.path.exists(db_path):
            print(f"Database file {db_path} does not exist.")
        else:
            status = db_manager.get_status()
            print(yaml.dump(status))
        sys.exit(0)

    if args.review_learning_alerts:
        session = db_manager.get_session()
        try:
            from nightwatch.store.db import Alert
            alerts = session.query(Alert).filter_by(suppressed=True).all()
            print(f"--- Learning Mode Alerts ({len(alerts)}) ---")
            for a in alerts:
                print(f"[{a.timestamp}] {a.severity.upper()} | {a.detector} | {a.description} (Correlation: {a.correlation_id[:8]})")
        finally:
            session.close()
        sys.exit(0)

    # Auto-initialize DB on startup
    db_manager.initialize()

    try:
        asyncio.run(main_loop(config, db_manager, args))
    except KeyboardInterrupt:
        pass
