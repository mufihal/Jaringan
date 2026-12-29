"""Statistik trafik dan indikator sederhana."""

import math

TOP = 8
TIMELINE_BUCKETS = 60
PORT_SPREAD_THRESHOLD = 20


def finalize(conn, session_id: int) -> None:
    """Hitung agregat sesi satu kali setelah semua paket tersimpan."""
    conn.execute(
        """UPDATE capture_sessions SET
             packet_count = (SELECT COUNT(*) FROM packets WHERE session_id = :id),
             total_bytes = (SELECT COALESCE(SUM(length), 0) FROM packets WHERE session_id = :id),
             started_at = (SELECT MIN(timestamp) FROM packets WHERE session_id = :id),
             ended_at = (SELECT MAX(timestamp) FROM packets WHERE session_id = :id)
           WHERE id = :id""",
        {"id": session_id},
    )
    conn.execute(
        """INSERT INTO protocol_stats (session_id, protocol, packet_count, total_bytes)
           SELECT session_id, protocol, COUNT(*), SUM(length) FROM packets
           WHERE session_id = ? GROUP BY protocol""",
        (session_id,),
    )


def _rows(conn, sql: str, params) -> list[dict]:
    return [dict(row) for row in conn.execute(sql, params)]


def _nice_width(seconds: float) -> float:
    """Lebar bucket bulat (1, 2, atau 5 kali pangkat 10) supaya sumbu waktu mudah dibaca."""
    if seconds <= 0:
        return 1.0
    raw = seconds / TIMELINE_BUCKETS
    base = 10 ** math.floor(math.log10(raw))
    return next(base * step for step in (1, 2, 5, 10) if base * step >= raw)


def summarize(conn, session: dict) -> dict:
    """Statistik seluruh sesi."""
    sid = session["id"]
    start = session["started_at"] or 0
    duration = (session["ended_at"] or 0) - start
    width = _nice_width(duration)
    buckets: dict[int, dict] = {}
    for row in _rows(
        conn,
        """SELECT CAST((timestamp - ?) / ? AS INTEGER) AS bucket, protocol, COUNT(*) AS packets, SUM(length) AS bytes
           FROM packets WHERE session_id = ? GROUP BY bucket, protocol""",
        (start, width, sid),
    ):
        entry = buckets.setdefault(row["bucket"], {"packets": 0, "bytes": 0, "protocols": {}})
        entry["packets"] += row["packets"]
        entry["bytes"] += row["bytes"]
        entry["protocols"][row["protocol"]] = row["packets"]
    empty = {"packets": 0, "bytes": 0, "protocols": {}}
    timeline = [{"offset": round(i * width, 6), **buckets.get(i, empty)} for i in range(max(buckets, default=-1) + 1)]
    return {
        "duration": duration,
        "protocols": _rows(conn, "SELECT protocol, packet_count, total_bytes FROM protocol_stats WHERE session_id = ? ORDER BY packet_count DESC, protocol", (sid,)),
        "top_ips": _rows(
            conn,
            """SELECT ip, SUM(sent) AS sent_packets, SUM(1 - sent) AS received_packets, SUM(length) AS bytes FROM (
                 SELECT src_ip AS ip, 1 AS sent, length FROM packets WHERE session_id = :id AND src_ip IS NOT NULL
                 UNION ALL
                 SELECT dst_ip, 0, length FROM packets WHERE session_id = :id AND dst_ip IS NOT NULL
               ) GROUP BY ip ORDER BY bytes DESC, ip LIMIT :top""",
            {"id": sid, "top": TOP},
        ),
        # Port layanan diperkirakan sebagai port yang lebih kecil dalam satu percakapan.
        "top_ports": _rows(
            conn,
            """SELECT MIN(src_port, dst_port) AS port, transport, COUNT(*) AS packets, SUM(length) AS bytes
               FROM packets WHERE session_id = ? AND src_port IS NOT NULL
               GROUP BY 1, 2 ORDER BY packets DESC, port LIMIT ?""",
            (sid, TOP),
        ),
        "timeline": timeline,
        "bucket_seconds": width,
        "indicators": port_spread(conn, sid),
    }


def port_spread(conn, session_id: int) -> list[dict]:
    """Satu sumber mencoba membuka banyak port pada satu tujuan: pola khas port scan.

    Hanya paket SYN pembuka koneksi yang dihitung, sehingga balasan server ke
    banyak port klien tidak memicu indikator ini.
    """
    return _rows(
        conn,
        """SELECT src_ip, dst_ip, COUNT(DISTINCT dst_port) AS ports FROM packets
           WHERE session_id = ? AND transport = 'TCP' AND info LIKE '[SYN]%'
           GROUP BY src_ip, dst_ip HAVING ports >= ? ORDER BY ports DESC LIMIT 10""",
        (session_id, PORT_SPREAD_THRESHOLD),
    )
