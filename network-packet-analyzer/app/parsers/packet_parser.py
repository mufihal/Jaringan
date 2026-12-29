"""Mengubah satu paket Scapy menjadi metadata yang seragam.

Payload aplikasi tidak pernah dikembalikan. Beberapa byte awalnya hanya dilihat
untuk mengenali protokol, lewat `original` (byte asli dari file) agar Scapy tidak
merakit ulang paketnya. Dari HTTP hanya diambil metode, path tanpa query
string, dan kode status, karena query string dapat memuat token.
"""

import re

from scapy.layers.dns import DNS, dnsqtypes
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet

HTTP_REQUEST = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) (\S+) HTTP/1\.[01]")
HTTP_RESPONSE = re.compile(rb"^HTTP/1\.[01] (\d{3})")
TLS_RECORDS = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data"}
TLS_HANDSHAKES = {1: "Client Hello", 2: "Server Hello", 11: "Certificate"}
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}
ICMPV6_TYPES = {
    1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo request", 129: "Echo reply",
    133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
    136: "Neighbor advertisement", 143: "Multicast listener report",
}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
IP_PROTOCOLS = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 132: "SCTP"}
IPV6_EXTENSIONS = {0, 43, 44, 60}
TCP_FLAGS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}
# UDP tanpa tanda pengenal yang murah diperiksa: dikenali dari port bakunya.
UDP_PORTS = {67: "DHCP", 68: "DHCP", 123: "NTP", 161: "SNMP", 162: "SNMP", 546: "DHCPv6", 547: "DHCPv6", 1900: "SSDP"}


def _printable(raw: bytes, limit: int = 120) -> str:
    text = "".join(c if c.isprintable() else "?" for c in raw.decode("utf-8", "replace"))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _dns(message: DNS) -> tuple[str, dict]:
    name, kind = "", ""
    question = message.qd
    if question:
        first = question[0] if isinstance(question, list) else question
        if hasattr(first, "qname"):
            name = _printable(bytes(first.qname)).rstrip(".")
            kind = dnsqtypes.get(first.qtype, str(first.qtype))
    if message.qr:
        rcode = DNS_RCODES.get(message.rcode, f"rcode {message.rcode}")
        info = f"Respons {kind} {name}: {rcode}, {message.ancount or 0} jawaban"
    else:
        info = f"Kueri {kind} {name}"
    return " ".join(info.split()), {"ID": message.id, "Nama": name, "Tipe": kind, "Arah": "respons" if message.qr else "kueri"}


def _tcp_application(data: bytes) -> tuple[str, str] | None:
    """Kenali protokol di atas TCP dari byte awalnya, bukan dari nomor port."""
    if match := HTTP_REQUEST.match(data[:2048]):
        path = match.group(2).split(b"?")[0].split(b"#")[0]
        if match.group(1) == b"CONNECT" or b"@" in path:
            path = path.rsplit(b"@")[-1]
        return "HTTP", f"{match.group(1).decode()} {_printable(path)}"
    if match := HTTP_RESPONSE.match(data[:32]):
        return "HTTP", f"Respons {match.group(1).decode()}"
    if len(data) >= 5 and data[0] in TLS_RECORDS and data[1] == 3 and data[2] <= 4:
        name = TLS_RECORDS[data[0]]
        if data[0] == 22 and len(data) > 5:
            name = TLS_HANDSHAKES.get(data[5], "Handshake")
        return "TLS", name
    if data.startswith(b"SSH-"):
        return "SSH", "Pertukaran versi"
    return None


def parse_packet(packet: Packet, number: int) -> dict:
    row = {
        "number": number, "timestamp": float(packet.time), "length": int(packet.wirelen or len(packet)),
        "src_mac": None, "dst_mac": None, "src_ip": None, "dst_ip": None, "src_port": None, "dst_port": None,
        "transport": None, "protocol": "Lainnya", "info": "",
    }
    layers = []

    if ether := packet.getlayer(Ether):
        row["src_mac"], row["dst_mac"] = ether.src, ether.dst
        row["protocol"] = "Ethernet"
        row["info"] = f"EtherType 0x{ether.type:04x}"
        layers.append({"name": "Ethernet", "fields": {"MAC sumber": ether.src, "MAC tujuan": ether.dst, "EtherType": f"0x{ether.type:04x}"}})
    if vlan := packet.getlayer(Dot1Q):
        layers.append({"name": "VLAN 802.1Q", "fields": {"VLAN ID": vlan.vlan, "Prioritas": vlan.prio}})

    if arp := packet.getlayer(ARP):
        row.update(protocol="ARP", src_ip=arp.psrc or None, dst_ip=arp.pdst or None)
        row["info"] = (f"{arp.psrc} ada di {arp.hwsrc}" if arp.op == 2 else f"Siapa pemilik {arp.pdst}? Beri tahu {arp.psrc}")
        layers.append({"name": "ARP", "fields": {"Operasi": "balasan" if arp.op == 2 else "permintaan", "IP pengirim": arp.psrc, "MAC pengirim": arp.hwsrc, "IP target": arp.pdst}})
        return row | {"details": layers}

    # Hanya lapisan IP terluar yang dipakai; paket yang dikutip di dalam pesan
    # kesalahan ICMP bukan alamat pengirim sebenarnya.
    if (ip := packet.getlayer(IP)) and not _inside(packet, IP, IPv6):
        row.update(src_ip=ip.src, dst_ip=ip.dst, protocol="IPv4")
        fragment = {"Offset fragmen": ip.frag * 8, "More fragments": bool(ip.flags.MF)} if ip.frag or ip.flags.MF else {}
        row["info"] = f"Fragmen, offset {ip.frag * 8}" if fragment else f"Protokol IP {ip.proto}"
        layers.append({"name": "IPv4", "fields": {"IP sumber": ip.src, "IP tujuan": ip.dst, "TTL": ip.ttl, "ID": ip.id, "Protokol": ip.proto, "Panjang": ip.len, **fragment}})
        next_layer, proto = ip.payload, ip.proto
    elif ip := packet.getlayer(IPv6):
        row.update(src_ip=ip.src, dst_ip=ip.dst, protocol="IPv6")
        layers.append({"name": "IPv6", "fields": {"IP sumber": ip.src, "IP tujuan": ip.dst, "Hop limit": ip.hlim, "Next header": ip.nh, "Panjang payload": ip.plen}})
        next_layer, proto = ip.payload, ip.nh
        while proto in IPV6_EXTENSIONS and hasattr(next_layer, "nh"):
            next_layer, proto = next_layer.payload, next_layer.nh
        row["info"] = f"Next header {proto}"
    else:
        return row | {"details": layers}

    if isinstance(next_layer, TCP):
        _parse_tcp(next_layer, row, layers)
    elif isinstance(next_layer, UDP):
        _parse_udp(next_layer, row, layers)
    elif isinstance(next_layer, ICMP):
        name = ICMP_TYPES.get(next_layer.type, f"Tipe {next_layer.type}")
        row.update(transport="ICMP", protocol="ICMP", info=name)
        layers.append({"name": "ICMP", "fields": {"Tipe": next_layer.type, "Kode": next_layer.code, "Arti": name}})
    elif proto == 58:
        raw = next_layer.original[:2]
        kind = raw[0] if raw else -1
        name = ICMPV6_TYPES.get(kind, f"Tipe {kind}")
        row.update(transport="ICMPv6", protocol="ICMPv6", info=name)
        layers.append({"name": "ICMPv6", "fields": {"Tipe": kind, "Kode": raw[1] if len(raw) > 1 else None, "Arti": name}})
    elif proto in IP_PROTOCOLS:
        row.update(protocol=IP_PROTOCOLS[proto], info=f"Protokol IP {proto}")
    return row | {"details": layers}


def _inside(packet: Packet, inner: type, outer: type) -> bool:
    """True bila `inner` muncul setelah `outer`, misalnya IPv4 di dalam terowongan IPv6."""
    layer = packet
    while layer:
        if isinstance(layer, outer):
            return True
        if isinstance(layer, inner):
            return False
        layer = layer.payload
    return False


def _parse_tcp(tcp: TCP, row: dict, layers: list) -> None:
    letters = str(tcp.flags)
    flags = ", ".join(TCP_FLAGS.get(c, c) for c in letters) or "tanpa flag"
    row.update(transport="TCP", protocol="TCP", src_port=tcp.sport, dst_port=tcp.dport)
    data = tcp.payload.original
    row["info"] = f"[{flags}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window}"
    layers.append({"name": "TCP", "fields": {"Port sumber": tcp.sport, "Port tujuan": tcp.dport, "Flag": flags, "Seq": tcp.seq, "Ack": tcp.ack, "Window": tcp.window}})
    if isinstance(tcp.payload, DNS):
        row["protocol"] = "DNS"
        row["info"], fields = _dns(tcp.payload)
        layers.append({"name": "DNS", "fields": fields})
    elif found := _tcp_application(data):
        row["protocol"], row["info"] = found
        layers.append({"name": found[0], "fields": {"Ringkasan": found[1]}})


def _parse_udp(udp: UDP, row: dict, layers: list) -> None:
    row.update(transport="UDP", protocol="UDP", src_port=udp.sport, dst_port=udp.dport, info=f"Panjang UDP {udp.len}")
    layers.append({"name": "UDP", "fields": {"Port sumber": udp.sport, "Port tujuan": udp.dport, "Panjang": udp.len}})
    ports = (udp.sport, udp.dport)
    dns = udp.getlayer(DNS)
    if dns is not None:
        row["protocol"] = "mDNS" if 5353 in ports else "DNS"
        row["info"], fields = _dns(dns)
        layers.append({"name": row["protocol"], "fields": fields})
        return
    data = udp.payload.original
    if 443 in ports and data and data[0] & 0xC0 == 0xC0:
        row.update(protocol="QUIC", info="Paket long header")
    else:
        for port in ports:
            if port in UDP_PORTS:
                row.update(protocol=UDP_PORTS[port], info=f"{UDP_PORTS[port]} (dikenali dari port {port})")
                break
        else:
            return
    layers.append({"name": row["protocol"], "fields": {"Ringkasan": row["info"]}})
