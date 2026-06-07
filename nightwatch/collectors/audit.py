import asyncio
import os
import re
import datetime
from nightwatch.collectors.base import BaseCollector

class AuditCollector(BaseCollector):
    def __init__(self, config, queue, loop=None):
        super().__init__("AuditCollector", config, queue, loop)
        self.mode = config['nightwatch']['mode']
        self.audit_config = config['collectors']['audit']
        self.mock_config = config['collectors'].get('mock', {})

    async def run(self):
        log_path = self.audit_config['log_path'] if self.mode == "live" else self.audit_config['sample_log']
        self.logger.info(f"Starting audit collector on {log_path} ({self.mode} mode)")

        if not os.path.exists(log_path):
            self.logger.error(f"Audit log {log_path} not found")
            return

        async for line in self._tail_file(log_path):
            self._process_line(line)

    async def _tail_file(self, path):
        with open(path, 'r') as f:
            if self.mode == "live":
                # Go to end of file
                f.seek(0, os.SEEK_END)

            while True:
                line = f.readline()
                if not line:
                    if self.mode == "mock":
                        break
                    await asyncio.sleep(0.1)
                    continue
                yield line

    def _process_line(self, line):
        # type=SYSCALL msg=audit(1748372760.123:123): ... comm="curl" exe="/usr/bin/curl"
        # type=SOCKADDR msg=audit(1748372760.123:123): saddr=...

        # This is a simplified parser. Real auditd parsing is complex.
        msg_match = re.search(r'msg=audit\((\d+\.\d+):', line)
        if not msg_match:
            return

        timestamp = datetime.datetime.fromtimestamp(float(msg_match.group(1)))

        if "type=SYSCALL" in line:
            comm_match = re.search(r'comm="([^"]+)"', line)
            exe_match = re.search(r'exe="([^"]+)"', line)
            # Use \b to match exact word "pid="
            pid_match = re.search(r'\bpid=(\d+)', line)

            event = {
                "timestamp": timestamp,
                "source": "audit",
                "source_ip": "127.0.0.1", # Local audit logs are from the host itself
                "process_name": comm_match.group(1) if comm_match else None,
                "process_id": int(pid_match.group(1)) if pid_match else None,
                "raw": line.strip()
            }
            self.emit(event)
        elif "type=SOCKADDR" in line:
            # We would correlate this via the audit message ID
            pass
