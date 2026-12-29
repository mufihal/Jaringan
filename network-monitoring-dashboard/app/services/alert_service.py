"""Membuat dan mengelola peringatan dalam aplikasi."""

import sqlite3

from app.models.database import now_iso


def evaluate(host: dict, previous: list[dict], current: dict) -> list[tuple[str, str, str]]:
    """Bandingkan hasil terbaru dengan riwayat (terbaru lebih dulu).

    Mengembalikan (event_type, message, severity). Peringatan hanya dibuat saat
    keadaan berubah, bukan pada setiap pemeriksaan yang gagal.
    """
    events = []
    if current["status"] == "unknown":
        return events
    last = next((row for row in previous if row["status"] != "unknown"), None)

    if current["status"] == "offline" and (last is None or last["status"] == "online"):
        events.append(("host_offline", f"{host['name']} offline. {current['error_message']}", "critical"))
    elif current["status"] == "online" and last and last["status"] == "offline":
        events.append(("host_online", f"{host['name']} kembali online.", "info"))

    limit = host["latency_threshold_ms"]
    if limit and current["latency_ms"] is not None and current["latency_ms"] > limit:
        was_high = last and last["latency_ms"] is not None and last["latency_ms"] > limit
        if not was_high:
            events.append((
                "latency_high",
                f"Latency {host['name']} {current['latency_ms']:.0f} ms, melewati ambang {limit:.0f} ms.",
                "warning",
            ))
    return events


def record_result(conn: sqlite3.Connection, host: dict, result: dict) -> None:
    """Simpan hasil probe beserta peringatan yang ditimbulkannya."""
    previous = [
        dict(row)
        for row in conn.execute(
            """SELECT status, latency_ms FROM probe_results
               WHERE host_id = ? AND status != 'unknown' ORDER BY checked_at DESC, id DESC LIMIT 1""",
            (host["id"],),
        )
    ]
    conn.execute(
        """INSERT INTO probe_results (host_id, checked_at, status, latency_ms, probes_sent,
                                      probes_received, packet_loss, error_message)
           VALUES (:host_id, :checked_at, :status, :latency_ms, :probes_sent,
                   :probes_received, :packet_loss, :error_message)""",
        result | {"host_id": host["id"]},
    )
    for event_type, message, severity in evaluate(host, previous, result):
        conn.execute(
            "INSERT INTO alerts (host_id, event_type, message, severity, created_at) VALUES (?, ?, ?, ?, ?)",
            (host["id"], event_type, message, severity, result["checked_at"]),
        )


def list_alerts(conn: sqlite3.Connection, host_id: int | None = None, limit: int = 50) -> list[dict]:
    where, params = ("WHERE a.host_id = ?", [host_id]) if host_id else ("", [])
    rows = conn.execute(
        f"""SELECT a.*, h.name AS host_name FROM alerts a JOIN hosts h ON h.id = a.host_id
            {where} ORDER BY a.created_at DESC, a.id DESC LIMIT ?""",
        [*params, limit],
    )
    return [dict(row) for row in rows]


def acknowledge(conn: sqlite3.Connection, alert_id: int) -> bool:
    return conn.execute(
        "UPDATE alerts SET acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ?", (now_iso(), alert_id)
    ).rowcount > 0


def acknowledge_all(conn: sqlite3.Connection) -> int:
    return conn.execute(
        "UPDATE alerts SET acknowledged_at = ? WHERE acknowledged_at IS NULL", (now_iso(),)
    ).rowcount
