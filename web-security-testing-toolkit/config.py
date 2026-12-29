"""Konfigurasi aplikasi, dibaca dari variabel lingkungan atau file .env."""

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    HOST = os.getenv("HOST") or "127.0.0.1"
    PORT = int(os.getenv("PORT") or 5002)
    DATABASE_PATH = os.getenv("DATABASE_PATH") or str(BASE_DIR / "instance" / "toolkit.db")
    LAB_MODE = os.getenv("LAB_MODE") == "1"
    CA_FILE = os.getenv("CA_FILE") or None
    REQUEST_TIMEOUT_SECONDS = float(os.getenv("REQUEST_TIMEOUT_SECONDS") or 8)
    MAX_REDIRECTS = int(os.getenv("MAX_REDIRECTS") or 5)
    MAX_CONTENT_LENGTH = 64 * 1024
    TRUSTED_HOSTS = ["localhost", "127.0.0.1", "[::1]"]
