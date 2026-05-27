import pytest
import os
import yaml
import asyncio
from nightwatch.store.db import DBManager, Event

@pytest.fixture
def config():
    return {
        'nightwatch': {'mode': 'mock', 'log_level': 'INFO', 'learning_mode': True},
        'store': {'db_path': 'test_nightwatch.db'},
        'collectors': {
            'packet': {'enabled': False},
            'audit': {'enabled': False},
            'dns': {'enabled': False}
        },
        'analysis': {'anomaly_threshold': 0.75, 'dns_entropy_threshold': 3.5},
        'alerting': {
            'slack': {'enabled': False},
            'pagerduty': {'enabled': False},
            'email': {'enabled': False}
        }
    }

@pytest.fixture
def db_manager(config):
    db_path = config['store']['db_path']
    if os.path.exists(db_path):
        os.remove(db_path)
    db = DBManager(db_path)
    db.initialize()
    yield db
    if os.path.exists(db_path):
        os.remove(db_path)

def test_db_init(db_manager):
    status = db_manager.get_status()
    assert status['schema_version'] == '1'
    assert status['event_count'] == 0

def test_event_insertion(db_manager):
    session = db_manager.get_session()
    from datetime import datetime
    event = Event(timestamp=datetime.utcnow(), source="test")
    session.add(event)
    session.commit()
    assert db_manager.get_status()['event_count'] == 1
