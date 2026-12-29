"""Skema dan koneksi SQLite.

Semua waktu disimpan sebagai teks UTC ISO 8601 (mis. 2026-01-31T08:00:00Z),
sehingga urutan abjad sama dengan urutan waktu.
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT 'icmp' CHECK (method IN ('icmp', 'tcp')),
    port INTEGER,
    interval_seconds INTEGER NOT NULL DEFAULT 60,
    latency_threshold_ms REAL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    checked_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('online', 'offline', 'unknown')),
    latency_ms REAL,
    probes_sent INTEGER NOT NULL,
    probes_received INTEGER NOT NULL,
    packet_loss REAL,
    error_message TEXT
);
CREATE INDEX IF NOT EXISTS idx_results_host_time ON probe_results (host_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_results_time ON probe_results (checked_at);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    created_at TEXT NOT NULL,
    acknowledged_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts (created_at);
"""


def to_iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return to_iso(datetime.now(timezone.utc))


def ago_iso(**delta) -> str:
    return to_iso(datetime.now(timezone.utc) - timedelta(**delta))


@contextmanager
def connect(path: str):
    """Koneksi pendek per operasi: commit bila sukses, rollback bila gagal."""
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with connect(path) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
