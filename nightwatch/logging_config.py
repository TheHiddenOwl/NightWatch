import sys
import json
import logging
import datetime
import os

class JSONFormatter(logging.Formatter):
    def format(self, record):
        log_record = {
            "ts": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "component": record.name,
            "msg": record.getMessage(),
        }
        if hasattr(record, 'extra'):
            log_record.update(record.extra)
        # Add common attributes if they exist
        for attr in ['src', 'dst', 'bytes', 'port']:
            if hasattr(record, attr):
                log_record[attr] = getattr(record, attr)

        return json.dumps(log_record)

class HumanFormatter(logging.Formatter):
    def format(self, record):
        ts = self.formatTime(record, self.datefmt)
        msg = f"{ts} [{record.levelname}] [{record.name}] {record.getMessage()}"

        # Append extra info if available
        extra_info = []
        for attr in ['src', 'dst', 'bytes', 'port']:
            if hasattr(record, attr):
                extra_info.append(f"{attr}={getattr(record, attr)}")

        if extra_info:
            msg += " " + " ".join(extra_info)

        return msg

def setup_logging(log_level=logging.INFO, log_file=None, foreground=True):
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    # Clear existing handlers
    root_logger.handlers = []

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    if foreground and sys.stdout.isatty():
        console_handler.setFormatter(HumanFormatter(datefmt="%Y-%m-%d %H:%M:%S"))
    else:
        console_handler.setFormatter(JSONFormatter(datefmt="%Y-%m-%dT%H:%M:%SZ"))
    root_logger.addHandler(console_handler)

    # File handler
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(JSONFormatter(datefmt="%Y-%m-%dT%H:%M:%SZ"))
        root_logger.addHandler(file_handler)

    return root_logger
