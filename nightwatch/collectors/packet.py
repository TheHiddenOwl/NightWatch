import asyncio
from scapy.all import sniff, PcapReader, IP, TCP, UDP
from nightwatch.collectors.base import BaseCollector
import datetime
import logging
import concurrent.futures

class PacketCollector(BaseCollector):
    def __init__(self, config, queue, loop=None):
        super().__init__("PacketCollector", config, queue, loop)
        self.mode = config['nightwatch']['mode']
        self.packet_config = config['collectors']['packet']
        self.mock_config = config['collectors'].get('mock', {})

    async def run(self):
        if self.mode == "live":
            await self._run_live()
        else:
            await self._run_mock()

    async def _run_live(self):
        self.logger.info(f"Starting live capture on {self.packet_config['interface']}")
        # Use run_in_executor for the blocking Scapy sniff
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self._sniff_packets)

    def _sniff_packets(self):
        sniff(iface=self.packet_config['interface'], prn=self._process_packet, store=0)

    async def _run_mock(self):
        pcap_path = self.packet_config['sample_pcap']
        self.logger.info(f"Starting mock capture from {pcap_path}")

        replay_mode = self.mock_config.get('replay_mode', 'fast')
        replay_speed = self.mock_config.get('replay_speed', 1.0)
        loop_pcap = self.mock_config.get('loop', False)

        while True:
            with PcapReader(pcap_path) as pcap_reader:
                last_ts = None
                for pkt in pcap_reader:
                    if replay_mode == 'real-time' and last_ts is not None:
                        delta = (pkt.time - last_ts) / replay_speed
                        if delta > 0:
                            await asyncio.sleep(delta)

                    self._process_packet(pkt)
                    last_ts = pkt.time

            if not loop_pcap:
                break
            self.logger.info("PCAP replay finished, looping...")

    def _process_packet(self, pkt):
        if not pkt.haslayer(IP):
            return

        ts = float(pkt.time)
        event = {
            "timestamp": datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).replace(tzinfo=None),
            "source": "packet",
            "source_ip": pkt[IP].src,
            "dest_ip": pkt[IP].dst,
            "protocol": self._get_protocol(pkt),
            "bytes_out": len(pkt),
            "dest_port": self._get_port(pkt),
            "raw": str(pkt.summary())
        }
        self.emit(event)

    def _get_protocol(self, pkt):
        if pkt.haslayer(TCP): return "TCP"
        if pkt.haslayer(UDP): return "UDP"
        return "OTHER"

    def _get_port(self, pkt):
        if pkt.haslayer(TCP): return pkt[TCP].dport
        if pkt.haslayer(UDP): return pkt[UDP].dport
        return None
