"""Skema dan koneksi SQLite. Body respons target tidak pernah disimpan."""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.rules.catalog import RULES

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (url, authorized_by)
);
CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES scan_targets(id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'done', 'failed')),
    tool_version TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    lab_mode INTEGER NOT NULL,
    message TEXT,
    context TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity_default TEXT NOT NULL,
    reference_url TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL REFERENCES rules(rule_id),
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pass', 'not_present', 'misconfigured', 'not_applicable', 'could_not_verify')),
    severity TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low', 'info')),
    evidence TEXT NOT NULL,
    impact TEXT NOT NULL,
    recommendation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        conn.executescript(SCHEMA)
        conn.executemany(
            """INSERT INTO rules (rule_id, title, description, severity_default, reference_url)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (rule_id) DO UPDATE SET title = excluded.title, description = excluded.description,
                 severity_default = excluded.severity_default, reference_url = excluded.reference_url""",
            [(r.rule_id, r.title, r.description, r.severity, r.reference_url) for r in RULES.values()],
        )
