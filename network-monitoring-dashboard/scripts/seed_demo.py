"""Mengisi database dengan riwayat simulasi 24 jam untuk demo dan screenshot.

Semua alamat berasal dari blok dokumentasi RFC 5737, bukan perangkat nyata.
Pola data tetap karena memakai seed acak yang tetap.
"""

import random
from datetime import datetime, timedelta, timezone

from app.models.database import connect, init_db, to_iso
from app.services import alert_service, host_service

STEP_MINUTES = 5
STEPS = 24 * 60 // STEP_MINUTES
# nama, alamat, deskripsi, metode, port, ambang ms, latency dasar, peluang loss, gangguan (langkah terakhir ke-)
DEVICES = [
    ("Router utama", "192.0.2.1", "Gateway lab lantai 1", "icmp", None, 50, 2, 0.00, []),
    ("Access point lab", "192.0.2.12", "Wi-Fi ruang praktikum", "icmp", None, 60, 9, 0.05, [(150, 144)]),
    ("Server web lab", "192.0.2.20", "Nginx", "tcp", 443, 80, 18, 0.01, [(92, 80)]),
    ("Server DNS", "198.51.100.53", "Resolver internal", "tcp", 53, 40, 12, 0.00, []),
    ("NAS cadangan", "192.0.2.40", "Cadangan mingguan", "icmp", None, None, 4, 0.02, [(9, -1)]),
    ("Situs cabang", "203.0.113.10", "Tautan WAN", "icmp", None, 120, 64, 0.08, []),
]


def seed(path: str) -> None:
    rng = random.Random(7)
    init_db(path)
    now = datetime.now(timezone.utc)
    with connect(path) as conn:
        for name, address, description, method, port, limit, base, loss, outages in DEVICES:
            host = host_service.create_host(conn, {
                "name": name, "address": address, "description": description, "method": method,
                "port": port, "latency_threshold_ms": limit, "interval_seconds": 300,
            })
            for remaining in range(STEPS, -1, -1):
                down = any(start >= remaining > end for start, end in outages)
                received = 0 if down else sum(rng.random() >= loss for _ in range(4)) or 1
                latency = None if down else round(base * rng.uniform(0.85, 1.3) + rng.expovariate(1 / (base * 0.12)), 2)
                if name == "Situs cabang" and 100 >= remaining > 84 and latency:
                    latency = round(latency * 2.2, 2)
                alert_service.record_result(conn, host, {
                    "checked_at": to_iso(now - timedelta(minutes=remaining * STEP_MINUTES)),
                    "status": "offline" if down else "online",
                    "latency_ms": latency,
                    "probes_sent": 4,
                    "probes_received": received,
                    "packet_loss": 25.0 * (4 - received),
                    "error_message": "Tidak ada balasan (simulasi)." if down else None,
                })
