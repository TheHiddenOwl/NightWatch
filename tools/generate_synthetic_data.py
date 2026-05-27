import os
import time
import datetime
import random
from scapy.all import wrpcap, Ether, IP, TCP, UDP
from faker import Faker

fake = Faker()

def generate_packet_data(path, count=1000):
    packets = []
    start_time = datetime.datetime.now() - datetime.timedelta(days=7)

    # Normal traffic
    for i in range(count):
        ts = start_time + datetime.timedelta(seconds=i * 10)
        pkt = Ether()/IP(src="192.168.1.5", dst=fake.ipv4_public())/TCP(sport=random.randint(1024, 65535), dport=443)
        pkt.time = ts.timestamp()
        packets.append(pkt)

    # Beaconing
    beacon_dst = "1.2.3.4"
    for i in range(20):
        ts = start_time + datetime.timedelta(minutes=i * 5)
        pkt = Ether()/IP(src="192.168.1.5", dst=beacon_dst)/TCP(sport=random.randint(1024, 65535), dport=443)
        pkt.time = ts.timestamp()
        packets.append(pkt)

    wrpcap(path, packets)
    print(f"Generated {len(packets)} packets to {path}")

def generate_audit_log(path, count=100):
    with open(path, 'w') as f:
        start_time = datetime.datetime.now() - datetime.timedelta(days=7)
        for i in range(count):
            ts = start_time + datetime.timedelta(hours=i)
            # Simplified audit log format
            f.write(f"type=SYSCALL msg=audit({ts.timestamp()}:123): arch=c000003e syscall=42 success=yes exit=0 a0=3 a1=7f9a8c000b20 a2=10 a3=7f9a8c000b20 items=0 ppid=1234 pid=5678 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=(none) ses=1 comm=\"curl\" exe=\"/usr/bin/curl\" key=(null)\n")
            f.write(f"type=SOCKADDR msg=audit({ts.timestamp()}:123): saddr=020001bb010203040000000000000000\n")

def generate_dns_log(path, count=100):
    with open(path, 'w') as f:
        start_time = datetime.datetime.now() - datetime.timedelta(days=7)
        for i in range(count):
            ts = start_time + datetime.timedelta(minutes=i * 15)
            domain = fake.domain_name()
            f.write(f"{ts.strftime('%b %d %H:%M:%S')} dnsmasq[123]: query[A] {domain} from 127.0.0.1\n")
            f.write(f"{ts.strftime('%b %d %H:%M:%S')} dnsmasq[123]: reply {domain} is 1.2.3.4\n")

        # High entropy DNS (tunneling)
        for i in range(10):
            ts = start_time + datetime.timedelta(minutes=i)
            sub = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=50))
            f.write(f"{ts.strftime('%b %d %H:%M:%S')} dnsmasq[123]: query[A] {sub}.evil.com from 127.0.0.1\n")

if __name__ == "__main__":
    os.makedirs("sample_data", exist_ok=True)
    generate_packet_data("sample_data/traffic.pcap")
    generate_audit_log("sample_data/audit.log")
    generate_dns_log("sample_data/dnsmasq.log")
