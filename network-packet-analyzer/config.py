"""Konfigurasi aplikasi, dibaca dari variabel lingkungan atau file .env."""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    HOST = os.getenv("HOST") or "127.0.0.1"
    PORT = int(os.getenv("PORT") or 5001)
    DATABASE_PATH = os.getenv("DATABASE_PATH") or str(BASE_DIR / "instance" / "analyzer.db")
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB") or 25)
    MAX_PACKETS = int(os.getenv("MAX_PACKETS") or 100_000)
    MAX_PARSE_SECONDS = float(os.getenv("MAX_PARSE_SECONDS") or 120)
    SAMPLE_FILE = str(BASE_DIR / "sample_data" / "lab-sintetis.pcap")
    TRUSTED_HOSTS = ["localhost", "127.0.0.1", "[::1]"]
