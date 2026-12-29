"""Validasi dan CRUD host."""

import ipaddress
import re
import sqlite3

from app.models.database import now_iso

HOSTNAME_LABEL = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
MIN_INTERVAL, MAX_INTERVAL = 10, 86_400


class ValidationError(ValueError):
    """Masukan pengguna tidak sah; pesannya aman ditampilkan."""


def validate_address(raw: object) -> str:
    address = str(raw or "").strip()
    if not address:
        raise ValidationError("Alamat wajib diisi.")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        pass
    else:
        if ip.is_multicast or ip.is_unspecified or address == "255.255.255.255":
            raise ValidationError("Alamat multicast, broadcast, atau 0.0.0.0 tidak dapat dipantau.")
        return str(ip)

    hostname = address.rstrip(".")
    labels = hostname.split(".")
    if len(hostname) > 253 or not all(HOSTNAME_LABEL.match(label) for label in labels):
        raise ValidationError("Alamat harus berupa IP atau hostname, misalnya 192.168.1.1 atau router.lan.")
    if labels[-1].isdigit():
        # Seluruhnya angka tetapi bukan IP sah, misalnya 192.168.1.999.
        raise ValidationError("Alamat IP tidak valid.")
    return hostname.lower()


def _integer(value: object, label: str, low: int, high: int) -> int:
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(str(value))
    except ValueError:
        raise ValidationError(f"{label} harus berupa bilangan bulat.") from None
    if not low <= number <= high:
        raise ValidationError(f"{label} harus antara {low} dan {high}.")
    return number


def validate_host(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValidationError("Data host tidak valid.")
    name = str(data.get("name") or "").strip()
    if not 1 <= len(name) <= 80:
        raise ValidationError("Nama perangkat wajib diisi, maksimal 80 karakter.")
    description = str(data.get("description") or "").strip()
    if len(description) > 300:
        raise ValidationError("Deskripsi maksimal 300 karakter.")
    method = data.get("method") or "icmp"
    if method not in ("icmp", "tcp"):
        raise ValidationError("Metode probe harus icmp atau tcp.")
    port = _integer(data.get("port"), "Port TCP", 1, 65_535) if method == "tcp" else None
    threshold = data.get("latency_threshold_ms")
    if threshold in (None, ""):
        threshold = None
    else:
        threshold = _integer(threshold, "Ambang latency", 1, 60_000)
    interval = data.get("interval_seconds")
    return {
        "name": name,
        "address": validate_address(data.get("address")),
        "description": description,
        "method": method,
        "port": port,
        "interval_seconds": _integer(60 if interval is None else interval, "Interval", MIN_INTERVAL, MAX_INTERVAL),
        "latency_threshold_ms": threshold,
        "enabled": 1 if data.get("enabled", True) else 0,
    }


def list_hosts(conn: sqlite3.Connection) -> list[dict]:
    return [dict(row) for row in conn.execute("SELECT * FROM hosts ORDER BY name COLLATE NOCASE, id")]


def get_host(conn: sqlite3.Connection, host_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    return dict(row) if row else None


def create_host(conn: sqlite3.Connection, data: object) -> dict:
    host = validate_host(data) | {"created_at": now_iso()}
    cursor = conn.execute(
        """INSERT INTO hosts (name, address, description, method, port, interval_seconds,
                              latency_threshold_ms, enabled, created_at)
           VALUES (:name, :address, :description, :method, :port, :interval_seconds,
                   :latency_threshold_ms, :enabled, :created_at)""",
        host,
    )
    return get_host(conn, cursor.lastrowid)


def update_host(conn: sqlite3.Connection, host_id: int, data: object) -> dict | None:
    conn.execute(
        """UPDATE hosts SET name = :name, address = :address, description = :description,
                  method = :method, port = :port, interval_seconds = :interval_seconds,
                  latency_threshold_ms = :latency_threshold_ms, enabled = :enabled
           WHERE id = :id""",
        validate_host(data) | {"id": host_id},
    )
    return get_host(conn, host_id)


def delete_host(conn: sqlite3.Connection, host_id: int) -> bool:
    return conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,)).rowcount > 0
