import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Raw

from app.parsers.packet_parser import parse_packet

ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
V4 = IP(src="192.0.2.1", dst="198.51.100.2")
CLIENT_HELLO = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"


def parse(packet):
    return parse_packet(Ether(bytes(packet)), 1)


@pytest.mark.parametrize("packet,protocol,transport", [
    (ETHER / V4 / TCP(sport=50000, dport=80, flags="S"), "TCP", "TCP"),
    (ETHER / V4 / TCP(sport=50000, dport=8080) / Raw(b"GET /a HTTP/1.1\r\n\r\n"), "HTTP", "TCP"),
    (ETHER / V4 / TCP(sport=50000, dport=9999) / Raw(CLIENT_HELLO), "TLS", "TCP"),
    (ETHER / V4 / TCP(sport=50000, dport=443) / Raw(b"bukan tls"), "TCP", "TCP"),
    (ETHER / V4 / TCP(sport=22, dport=50000) / Raw(b"SSH-2.0-x\r\n"), "SSH", "TCP"),
    (ETHER / V4 / UDP(sport=50000, dport=53) / DNS(qd=DNSQR(qname="a.example")), "DNS", "UDP"),
    (ETHER / V4 / UDP(sport=50000, dport=443) / Raw(b"\xc0\x00\x00\x00\x01"), "QUIC", "UDP"),
    (ETHER / V4 / UDP(sport=50000, dport=40000) / Raw(b"x"), "UDP", "UDP"),
    (ETHER / V4 / ICMP(type=8), "ICMP", "ICMP"),
    (ETHER / Dot1Q(vlan=7) / V4 / TCP(), "TCP", "TCP"),
    (ETHER / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(dport=80), "TCP", "TCP"),
    (ETHER / ARP(psrc="192.0.2.1", pdst="192.0.2.2"), "ARP", None),
    (Ether(src=ETHER.src, dst=ETHER.dst, type=0x88CC) / Raw(b"x"), "Ethernet", None),
    (ETHER / IP(src="192.0.2.1", dst="192.0.2.2", proto=89) / Raw(b"x" * 20), "OSPF", None),
])
def test_protocol_detection(packet, protocol, transport):
    row = parse(packet)
    assert (row["protocol"], row["transport"]) == (protocol, transport)


def test_core_metadata():
    row = parse(ETHER / V4 / TCP(sport=50000, dport=80, flags="SA"))
    assert (row["src_ip"], row["dst_ip"], row["src_port"], row["dst_port"]) == ("192.0.2.1", "198.51.100.2", 50000, 80)
    assert (row["src_mac"], row["dst_mac"], row["length"]) == (ETHER.src, ETHER.dst, 54)
    assert row["info"].startswith("[SYN, ACK]")
    assert [layer["name"] for layer in row["details"]] == ["Ethernet", "IPv4", "TCP"]


def test_payload_and_query_string_never_leak():
    body = b"POST /login?token=RAHASIA HTTP/1.1\r\nAuthorization: Basic RAHASIA\r\n\r\npassword=RAHASIA"
    row = parse(ETHER / V4 / TCP(dport=80) / Raw(body))
    assert row["info"] == "POST /login" and "RAHASIA" not in str(row)
    assert "RAHASIA" not in str(parse(ETHER / V4 / UDP(dport=40000) / Raw(b"RAHASIA")))


def test_icmp_error_keeps_outer_addresses():
    quoted = IP(src="203.0.113.9", dst="203.0.113.8") / UDP(sport=1, dport=2)
    row = parse(ETHER / V4 / ICMP(type=3, code=3) / quoted)
    assert row["src_ip"] == "192.0.2.1" and row["src_port"] is None and row["protocol"] == "ICMP"


def test_later_fragment_has_no_ports():
    row = parse(ETHER / IP(src="192.0.2.1", dst="192.0.2.2", frag=100, proto=17) / Raw(b"\x00" * 40))
    assert row["src_port"] is None and row["info"] == "Fragmen, offset 800"
