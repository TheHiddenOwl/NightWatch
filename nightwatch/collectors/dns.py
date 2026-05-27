import asyncio
import os
import re
import datetime
import math
from nightwatch.collectors.base import BaseCollector

class DNSCollector(BaseCollector):
    def __init__(self, config, queue, loop=None):
        super().__init__("DNSCollector", config, queue, loop)
        self.mode = config['nightwatch']['mode']
        self.dns_config = config['collectors']['dns']

    async def run(self):
        log_path = self.dns_config['log_path'] if self.mode == "live" else self.dns_config['sample_log']
        self.logger.info(f"Starting DNS collector on {log_path} ({self.mode} mode)")

        if not os.path.exists(log_path):
            self.logger.error(f"DNS log {log_path} not found")
            return

        async for line in self._tail_file(log_path):
            self._process_line(line)

    async def _tail_file(self, path):
        with open(path, 'r') as f:
            if self.mode == "live":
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
        # May 27 03:14:22 dnsmasq[123]: query[A] example.com from 127.0.0.1
        match = re.search(r'query\[A\] (\S+) from (\S+)', line)
        if match:
            domain = match.group(1)
            src_ip = match.group(2)

            # Use current year as dnsmasq logs don't have it
            now = datetime.datetime.now()
            ts_str = line[:15]
            try:
                dt = datetime.datetime.strptime(ts_str, "%b %d %H:%M:%S")
                timestamp = dt.replace(year=now.year)
            except ValueError:
                timestamp = now

            event = {
                "timestamp": timestamp,
                "source": "dns",
                "source_ip": src_ip,
                "dns_query": domain,
                "dns_entropy": self._calculate_entropy(domain),
                "raw": line.strip()
            }
            self.emit(event)

    def _calculate_entropy(self, text):
        if not text:
            return 0
        prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
        return entropy
