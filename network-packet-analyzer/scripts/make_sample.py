"""Membuat sample_data/lab-sintetis.pcap.

Semua paket dirakit di sini, tidak ada yang ditangkap dari jaringan nyata. Alamat
berasal dari blok dokumentasi (RFC 5737 dan RFC 3849). Hasilnya selalu sama
karena waktu dan nilai acaknya tetap.
"""

import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.layers.ntp import NTP
from scapy.packet import Raw
from scapy.utils import wrpcap

CLIENT, CLIENT2, ROUTER = "192.0.2.10", "192.0.2.11", "192.0.2.1"
WEB, SECURE, SCANNER = "198.51.100.20", "203.0.113.30", "192.0.2.66"
MACS = {CLIENT: "02:00:00:00:00:10", CLIENT2: "02:00:00:00:00:11", ROUTER: "02:00:00:00:00:01", SCANNER: "02:00:00:00:00:66"}
SITES = ["lab.example", "www.example.com", "cdn.example.net", "salah-ketik.invalid"]


class Builder:
    def __init__(self):
        self.rng = random.Random(42)
        self.now = 1_767_225_600.0  # 2026-01-01 00:00:00 UTC
        self.packets = []

    def add(self, packet, gap=0.02):
        self.now += self.rng.uniform(gap * 0.4, gap * 1.6)
        packet = Ether(bytes(packet))
        packet.time = self.now
        self.packets.append(packet)

    def ether(self, src, dst):
        return Ether(src=MACS.get(src, MACS[ROUTER]), dst=MACS.get(dst, MACS[ROUTER]))

    def ip(self, src, dst):
        return self.ether(src, dst) / IP(src=src, dst=dst, id=self.rng.randrange(65536), ttl=64)

    def arp(self, src, dst):
        self.add(Ether(src=MACS[src], dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=MACS[src], psrc=src, pdst=dst))
        self.add(self.ether(dst, src) / ARP(op=2, hwsrc=MACS[dst], psrc=dst, hwdst=MACS[src], pdst=src))

    def dns(self, client, name):
        port, ident = self.rng.randrange(49152, 65535), self.rng.randrange(65536)
        question = DNSQR(qname=name)
        self.add(self.ip(client, ROUTER) / UDP(sport=port, dport=53) / DNS(id=ident, rd=1, qd=question))
        missing = name.endswith(".invalid")
        answer = {} if missing else {"an": DNSRR(rrname=name, ttl=300, rdata=WEB)}
        self.add(self.ip(ROUTER, client) / UDP(sport=53, dport=port) / DNS(id=ident, qr=1, ra=1, rcode=3 if missing else 0, qd=question, **answer))

    def ping(self, src, dst, count):
        for seq in range(count):
            self.add(self.ip(src, dst) / ICMP(type=8, id=7, seq=seq) / Raw(b"\x00" * 32), 0.3)
            self.add(self.ip(dst, src) / ICMP(type=0, id=7, seq=seq) / Raw(b"\x00" * 32), 0.01)

    def tcp(self, client, server, port, exchange):
        """Handshake, pertukaran data [(dari_klien, bytes)], lalu penutupan."""
        sport = self.rng.randrange(49152, 65535)
        seq = {True: self.rng.randrange(2**31), False: self.rng.randrange(2**31)}

        def send(from_client, flags, data=b""):
            src, dst = (client, server) if from_client else (server, client)
            sp, dp = (sport, port) if from_client else (port, sport)
            ack = seq[not from_client] if "A" in flags else 0
            packet = self.ip(src, dst) / TCP(sport=sp, dport=dp, flags=flags, seq=seq[from_client], ack=ack, window=64240)
            self.add(packet / Raw(data) if data else packet)
            seq[from_client] += len(data) + ("S" in flags or "F" in flags)

        send(True, "S"), send(False, "SA"), send(True, "A")
        for from_client, data in exchange:
            send(from_client, "PA", data)
            send(not from_client, "A")
        send(True, "FA"), send(False, "FA"), send(True, "A")

    def scan(self, src, dst, ports):
        for port in ports:
            self.add(self.ip(src, dst) / TCP(sport=51000, dport=port, flags="S", seq=1000, window=1024), 0.015)
            self.add(self.ip(dst, src) / TCP(sport=port, dport=51000, flags="RA", ack=1001, window=0), 0.005)


def record(kind, body, version=3):
    return bytes([kind, 3, version]) + len(body).to_bytes(2, "big") + body


def build() -> list:
    lab = Builder()
    hello = record(22, b"\x01" + b"\x00" * 220, 1)
    server_hello = record(22, b"\x02" + b"\x00" * 110)
    lab.arp(CLIENT, ROUTER)
    lab.arp(CLIENT2, ROUTER)
    for turn in range(14):
        client = CLIENT if turn % 3 else CLIENT2
        lab.dns(client, SITES[turn % len(SITES)])
        page = f"GET /halaman/{turn}?sesi=contoh HTTP/1.1\r\nHost: lab.example\r\n\r\n".encode()
        lab.tcp(client, WEB, 80, [(True, page), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n" + b"x" * 900)])
        data = [(False, record(23, b"\x00" * lab.rng.randrange(200, 1380))) for _ in range(lab.rng.randrange(3, 12))]
        lab.tcp(client, SECURE, 443, [(True, hello), (False, server_hello), (True, record(23, b"\x00" * 90)), *data])
        if turn % 4 == 0:
            lab.ping(client, ROUTER, 3)
        lab.now += lab.rng.uniform(0.5, 3)
    lab.add(lab.ip(CLIENT, ROUTER) / UDP(sport=123, dport=123) / NTP())
    for seq in range(3):
        lab.add(lab.ether(CLIENT, ROUTER) / IPv6(src="2001:db8::10", dst="2001:db8::1") / ICMPv6EchoRequest(seq=seq))
        lab.add(lab.ether(ROUTER, CLIENT) / IPv6(src="2001:db8::1", dst="2001:db8::10") / ICMPv6EchoReply(seq=seq))
    lab.scan(SCANNER, CLIENT, range(20, 60))
    lab.tcp(CLIENT2, "198.51.100.22", 22, [(False, b"SSH-2.0-contoh\r\n"), (True, b"SSH-2.0-klien\r\n")])
    return lab.packets


if __name__ == "__main__":
    target = Path(__file__).resolve().parent.parent / "sample_data" / "lab-sintetis.pcap"
    packets = build()
    wrpcap(str(target), packets)
    print(f"{len(packets)} paket ditulis ke {target}")
