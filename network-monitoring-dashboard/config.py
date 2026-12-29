"""Konfigurasi aplikasi, dibaca dari variabel lingkungan atau file .env."""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    HOST = os.getenv("HOST") or "127.0.0.1"
    PORT = int(os.getenv("PORT") or 5000)
    DATABASE_PATH = os.getenv("DATABASE_PATH") or str(BASE_DIR / "instance" / "monitor.db")
    PROBES_PER_CYCLE = int(os.getenv("PROBES_PER_CYCLE") or 4)
    PROBE_TIMEOUT_SECONDS = float(os.getenv("PROBE_TIMEOUT_SECONDS") or 1)
    RETENTION_DAYS = int(os.getenv("RETENTION_DAYS") or 30)
    SCHEDULER_ENABLED = True
    MAX_CONTENT_LENGTH = 64 * 1024
    TRUSTED_HOSTS = ["localhost", "127.0.0.1", "[::1]"]
