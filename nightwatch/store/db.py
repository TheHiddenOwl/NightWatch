import json
from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Float, Boolean, ForeignKey, Text, BLOB
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship

Base = declarative_base()

class Event(Base):
    __tablename__ = 'events'
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    source = Column(String)  # "packet"|"audit"|"dns"
    source_ip = Column(String, index=True)
    dest_ip = Column(String, index=True)
    dest_port = Column(Integer)
    protocol = Column(String)
    bytes_out = Column(Integer)
    process_name = Column(String)
    process_id = Column(Integer)
    dns_query = Column(String)
    dns_entropy = Column(Float)
    raw = Column(Text)  # JSON blob

class Baseline(Base):
    __tablename__ = 'baselines'
    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    scope = Column(String)  # e.g. "host::192.168.1.5::hour::03"
    feature_set = Column(Text)  # JSON: feature names
    model_state = Column(BLOB)
    sample_count = Column(Integer)
    is_active = Column(Boolean, default=True)

class Alert(Base):
    __tablename__ = 'alerts'
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, index=True)
    event_id = Column(Integer, ForeignKey('events.id'))
    anomaly_score = Column(Float)
    detector = Column(String)
    severity = Column(String)
    description = Column(Text)
    correlation_id = Column(String, index=True)
    notified = Column(Boolean, default=False)
    suppressed = Column(Boolean, default=False)

    event = relationship("Event")

class Meta(Base):
    __tablename__ = 'meta'
    key = Column(String, primary_key=True)
    value = Column(String)

class DBManager:
    SCHEMA_VERSION = "1"

    def __init__(self, db_path):
        self.db_path = db_path
        self.engine = create_engine(f"sqlite:///{db_path}")
        self.Session = sessionmaker(bind=self.engine)

    def initialize(self):
        Base.metadata.create_all(self.engine)

        session = self.Session()
        try:
            version_meta = session.query(Meta).filter_by(key="schema_version").first()
            if not version_meta:
                version_meta = Meta(key="schema_version", value=self.SCHEMA_VERSION)
                session.add(version_meta)
                session.commit()
            elif version_meta.value != self.SCHEMA_VERSION:
                # In a real app, we'd handle migrations here
                pass
        finally:
            session.close()

    def get_session(self):
        return self.Session()

    def get_status(self):
        session = self.Session()
        try:
            status = {
                "schema_version": session.query(Meta).filter_by(key="schema_version").first().value,
                "event_count": session.query(Event).count(),
                "baseline_count": session.query(Baseline).count(),
                "alert_count": session.query(Alert).count(),
            }
            return status
        finally:
            session.close()
