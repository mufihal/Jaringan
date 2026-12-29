"""Membaca file capture secara bertahap dengan batas jumlah paket dan waktu."""

import logging
import time
from collections.abc import Callable, Iterator

# Pemuatan lapisan l2/inet mendaftarkan jenis link-layer yang dikenal pembaca PCAP.
import scapy.layers.inet  # noqa: F401
import scapy.layers.inet6  # noqa: F401
import scapy.layers.l2  # noqa: F401
from scapy.error import Scapy_Exception
from scapy.utils import PcapReader

from app.parsers.packet_parser import parse_packet

log = logging.getLogger(__name__)
PCAP_MAGICS = {b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


class CaptureError(ValueError):
    """File tidak dapat dianalisis; pesannya aman ditampilkan."""


def detect_format(header: bytes) -> str:
    if not header:
        raise CaptureError("File kosong.")
    if header[:4] in PCAP_MAGICS:
        return "pcap"
    if header[:4] == PCAPNG_MAGIC:
        return "pcapng"
    raise CaptureError("Isi file bukan PCAP atau PCAPNG.")


def read_packets(path: str, max_packets: int, max_seconds: float, on_stop: Callable[[str], None]) -> Iterator[dict]:
    """Hasilkan metadata paket. `on_stop` dipanggil bila berhenti sebelum akhir file."""
    deadline = time.monotonic() + max_seconds
    try:
        reader = PcapReader(path)
    except (Scapy_Exception, EOFError, OSError, ValueError):
        raise CaptureError("Header file rusak sehingga capture tidak dapat dibuka.") from None
    with reader:
        number = 0
        while True:
            if time.monotonic() > deadline:
                return on_stop(f"Dihentikan setelah batas waktu {max_seconds:g} detik.")
            try:
                packet = reader.read_packet()
            except EOFError:
                break
            except Exception:
                log.info("Capture rusak setelah paket %s", number, exc_info=True)
                return on_stop(f"File rusak setelah paket ke-{number}; sisanya tidak terbaca.")
            if number >= max_packets:
                return on_stop(f"Hanya {max_packets} paket pertama yang dianalisis.")
            number += 1
            yield parse_packet(packet, number)
