"""Mesin probe: ICMP lewat perintah ping sistem, atau waktu koneksi TCP.

Keamanan: ping dijalankan sebagai daftar argumen tanpa shell, dan yang diberikan
kepadanya adalah alamat IP hasil resolusi DNS, bukan teks dari pengguna.
"""

import math
import platform
import re
import socket
import subprocess
import time
from dataclasses import dataclass

SYSTEM = platform.system()
# Cocok untuk "time=12ms", "time<1ms", "waktu=12ms", dan "time=0.045 ms".
LATENCY = re.compile(r"([=<])\s*(\d+(?:[.,]\d+)?)\s*ms", re.IGNORECASE)


class ProbeUnavailable(Exception):
    """Probe tidak dapat dijalankan, jadi status host tidak diketahui."""


@dataclass(frozen=True)
class ProbeResult:
    status: str
    latency_ms: float | None
    sent: int
    received: int
    packet_loss: float | None
    error: str | None


def resolve(address: str) -> str:
    """Ubah hostname menjadi IP; IPv4 didahulukan."""
    try:
        found = socket.getaddrinfo(address, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise ProbeUnavailable("Hostname tidak dapat diterjemahkan ke alamat IP (DNS).") from None
    found.sort(key=lambda item: item[0] != socket.AF_INET)
    return found[0][4][0]


def ping_command(ip: str, timeout: float, system: str = SYSTEM) -> list[str]:
    if system == "Windows":
        return ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    if system == "Darwin":
        return ["ping", "-n", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    return ["ping", "-n", "-c", "1", "-W", str(max(1, math.ceil(timeout))), ip]


def parse_ping(output: str, ip: str) -> float | None:
    """Ambil latency dari baris balasan; None bila tidak ada balasan.

    Exit code tidak dipakai karena Windows mengembalikan 0 untuk "Destination host
    unreachable". Balasan IPv4 selalu memuat TTL dalam semua bahasa Windows. Balasan
    IPv6 di Windows tidak memuatnya, jadi di sana cukup baris pertama berisi waktu.
    """
    for line in output.splitlines():
        match = LATENCY.search(line)
        if match and ("ttl" in line.lower() or ":" in ip):
            value = float(match.group(2).replace(",", "."))
            # "<1ms" berarti di bawah resolusi ping Windows; dicatat 0,5 ms.
            return value / 2 if match.group(1) == "<" else value
    return None


def icmp_probe(ip: str, timeout: float) -> float | None:
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if SYSTEM == "Windows" else {}
    try:
        done = subprocess.run(
            ping_command(ip, timeout),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout + 5,
            check=False,
            **options,
        )
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        raise ProbeUnavailable("Perintah ping tidak tersedia. Gunakan metode TCP.") from None
    return parse_ping(done.stdout.decode(errors="replace"), ip)


def tcp_probe(ip: str, port: int, timeout: float) -> float | None:
    started = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return (time.perf_counter() - started) * 1000
    except OSError:
        return None


def summarize(samples: list[float | None], no_reply: str = "Tidak ada balasan.") -> ProbeResult:
    """Ringkas satu siklus: None berarti probe tidak dijawab."""
    replies = [sample for sample in samples if sample is not None]
    sent, received = len(samples), len(replies)
    return ProbeResult(
        status="online" if replies else "offline",
        latency_ms=round(sum(replies) / received, 2) if replies else None,
        sent=sent,
        received=received,
        packet_loss=round(100 * (sent - received) / sent, 1),
        error=None if replies else no_reply,
    )


def probe_host(host: dict, probes: int, timeout: float) -> ProbeResult:
    try:
        ip = resolve(host["address"])
        if host["method"] == "tcp":
            samples = [tcp_probe(ip, host["port"], timeout) for _ in range(probes)]
            message = f"Port TCP {host['port']} tidak menerima koneksi dalam {timeout:g} detik."
        else:
            samples = [icmp_probe(ip, timeout) for _ in range(probes)]
            message = "Tidak ada balasan ICMP. Host mati, atau firewall memblokir ping."
        return summarize(samples, message)
    except ProbeUnavailable as problem:
        return ProbeResult("unknown", None, 0, 0, None, str(problem))
