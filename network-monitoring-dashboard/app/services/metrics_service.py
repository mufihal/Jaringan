"""Agregasi metrik untuk dashboard, grafik, dan ekspor."""

import sqlite3

from app.models.database import ago_iso
from app.services.host_service import list_hosts

# Rentang waktu: (jumlah jam, lebar bucket dalam detik).
RANGES = {"1h": (1, 60), "6h": (6, 180), "24h": (24, 600), "7d": (168, 3600)}
STRIP_LENGTH = 40


def host_statuses(conn: sqlite3.Connection) -> list[dict]:
    """Nama dan status terakhir tiap host, untuk berpindah host di halaman detail."""
    return [
        dict(row)
        for row in conn.execute(
            """SELECT id, name, CASE WHEN enabled THEN COALESCE((SELECT status FROM probe_results WHERE host_id = hosts.id
                        ORDER BY checked_at DESC, id DESC LIMIT 1), 'unknown') ELSE 'unknown' END AS status
               FROM hosts ORDER BY name COLLATE NOCASE, id"""
        )
    ]


def offline_since(conn: sqlite3.Connection, host_id: int) -> str | None:
    """Waktu pemeriksaan offline pertama sejak host terakhir kali online."""
    return conn.execute(
        """SELECT MIN(checked_at) FROM probe_results
           WHERE host_id = :id AND status = 'offline' AND checked_at > COALESCE(
               (SELECT MAX(checked_at) FROM probe_results WHERE host_id = :id AND status = 'online'), '')""",
        {"id": host_id},
    ).fetchone()[0]


def network_day(conn: sqlite3.Connection) -> dict:
    """Gabungan semua host selama 24 jam: tren latency per 30 menit, uptime, dan rasio probe dijawab."""
    since = ago_iso(hours=24)
    totals = conn.execute(
        """SELECT 100.0 * SUM(status = 'online') / NULLIF(SUM(status != 'unknown'), 0) AS uptime,
                  100.0 * SUM(probes_received) / NULLIF(SUM(probes_sent), 0) AS replies
           FROM probe_results WHERE checked_at >= ?""",
        (since,),
    ).fetchone()
    trend = conn.execute(
        """SELECT (CAST(strftime('%s', checked_at) AS INTEGER) / 1800) * 1800 AS t, AVG(latency_ms) AS latency_ms
           FROM probe_results WHERE checked_at >= ? GROUP BY t ORDER BY t""",
        (since,),
    )
    return dict(totals) | {"trend": [dict(row) for row in trend]}


def overview(conn: sqlite3.Connection) -> dict:
    """Ringkasan semua host: status terakhir, rata-rata 24 jam, dan pita riwayat."""
    averages = {
        row["host_id"]: row
        for row in conn.execute(
            """SELECT host_id, AVG(latency_ms) AS avg_latency,
                      100.0 * SUM(status = 'online') / NULLIF(SUM(status != 'unknown'), 0) AS uptime
               FROM probe_results WHERE checked_at >= ? GROUP BY host_id""",
            (ago_iso(hours=24),),
        )
    }
    hosts = []
    for host in list_hosts(conn):
        recent = [
            dict(row)
            for row in conn.execute(
                """SELECT checked_at, status, latency_ms, packet_loss, error_message FROM probe_results
                   WHERE host_id = ? ORDER BY checked_at DESC, id DESC LIMIT ?""",
                (host["id"], STRIP_LENGTH),
            )
        ]
        average = averages.get(host["id"])
        last = recent[0] if recent else None
        # Host yang dijeda tidak dipantau, jadi status lamanya tidak lagi berlaku.
        status = last["status"] if last and host["enabled"] else "unknown"
        hosts.append(
            host
            | {
                "status": status,
                "offline_since": offline_since(conn, host["id"]) if status == "offline" else None,
                "last": last,
                "avg_latency_24h": average["avg_latency"] if average else None,
                "uptime_24h": average["uptime"] if average else None,
                "recent": recent[::-1],
            }
        )
    current = [h["last"]["latency_ms"] for h in hosts if h["status"] == "online"]
    counts = {name: sum(h["status"] == name for h in hosts) for name in ("online", "offline", "unknown")}
    return {
        "summary": {
            "total": len(hosts),
            **counts,
            "avg_latency_ms": round(sum(current) / len(current), 2) if current else None,
            "unacknowledged": conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged_at IS NULL"
            ).fetchone()[0],
        },
        "day": network_day(conn),
        "hosts": hosts,
    }


def history(conn: sqlite3.Connection, host_id: int, range_name: str) -> dict:
    """Riwayat satu host dalam bucket waktu berukuran sama, untuk grafik."""
    hours, bucket = RANGES[range_name]
    since = ago_iso(hours=hours)
    points = conn.execute(
        """SELECT (CAST(strftime('%s', checked_at) AS INTEGER) / :bucket) * :bucket AS t,
                  AVG(latency_ms) AS latency_ms,
                  100.0 * (SUM(probes_sent) - SUM(probes_received)) / NULLIF(SUM(probes_sent), 0) AS packet_loss,
                  100.0 * SUM(status = 'online') / NULLIF(SUM(status != 'unknown'), 0) AS uptime,
                  COUNT(*) AS checks
           FROM probe_results WHERE host_id = :host AND checked_at >= :since
           GROUP BY t ORDER BY t""",
        {"bucket": bucket, "host": host_id, "since": since},
    ).fetchall()
    totals = conn.execute(
        """SELECT COUNT(*) AS checks, AVG(latency_ms) AS avg_latency, MIN(latency_ms) AS min_latency,
                  MAX(latency_ms) AS max_latency,
                  100.0 * (SUM(probes_sent) - SUM(probes_received)) / NULLIF(SUM(probes_sent), 0) AS packet_loss,
                  100.0 * SUM(status = 'online') / NULLIF(SUM(status != 'unknown'), 0) AS uptime
           FROM probe_results WHERE host_id = ? AND checked_at >= ?""",
        (host_id, since),
    ).fetchone()
    last = conn.execute(
        "SELECT status, latency_ms, checked_at, error_message FROM probe_results WHERE host_id = ? ORDER BY checked_at DESC, id DESC LIMIT 1",
        (host_id,),
    ).fetchone()
    return {
        "last": dict(last) if last else None,
        "offline_since": offline_since(conn, host_id) if last and last["status"] == "offline" else None,
        "range": range_name,
        "bucket_seconds": bucket,
        "totals": dict(totals),
        "points": [dict(point) for point in points],
    }


def export_rows(conn: sqlite3.Connection, range_name: str):
    """Ringkasan per host untuk laporan CSV."""
    hours, _ = RANGES[range_name]
    return conn.execute(
        """SELECT h.name, h.address, h.method, h.port, COUNT(r.id) AS checks,
                  ROUND(100.0 * SUM(r.status = 'online') / NULLIF(SUM(r.status != 'unknown'), 0), 2) AS uptime_percent,
                  ROUND(AVG(r.latency_ms), 2) AS avg_latency_ms, ROUND(MIN(r.latency_ms), 2) AS min_latency_ms,
                  ROUND(MAX(r.latency_ms), 2) AS max_latency_ms,
                  ROUND(100.0 * (SUM(r.probes_sent) - SUM(r.probes_received))
                        / NULLIF(SUM(r.probes_sent), 0), 2) AS packet_loss_percent,
                  MAX(r.checked_at) AS last_checked_at
           FROM hosts h LEFT JOIN probe_results r ON r.host_id = h.id AND r.checked_at >= ?
           GROUP BY h.id ORDER BY h.name COLLATE NOCASE""",
        (ago_iso(hours=hours),),
    ).fetchall()
