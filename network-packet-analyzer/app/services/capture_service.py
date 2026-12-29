"""Siklus hidup sesi: simpan unggahan sementara, proses di latar, hapus file mentah."""

import json
import logging
import os
import tempfile
import threading
from itertools import islice
from pathlib import PurePath
from typing import BinaryIO

from app.models.database import connect, now_iso
from app.services import statistics_service
from app.services.parser_service import CaptureError, detect_format, read_packets

log = logging.getLogger(__name__)
EXTENSIONS = {".pcap", ".pcapng", ".cap"}
CHUNK = 1024 * 1024
COLUMNS = ("number", "timestamp", "src_mac", "dst_mac", "src_ip", "dst_ip", "src_port", "dst_port",
           "transport", "protocol", "length", "info", "details")
INSERT = f"INSERT INTO packets (session_id, {', '.join(COLUMNS)}) VALUES (:session_id, {', '.join(':' + c for c in COLUMNS)})"
# Parsing memakai CPU penuh, jadi hanya satu file yang diproses pada satu waktu.
_one_at_a_time = threading.Lock()


def save_upload(stream: BinaryIO, filename: str, max_bytes: int) -> tuple[str, str, int]:
    """Validasi lalu tulis ke file sementara. Mengembalikan (path, nama tampilan, ukuran)."""
    name = PurePath((filename or "").replace("\\", "/")).name[:120]
    if PurePath(name).suffix.lower() not in EXTENSIONS:
        raise CaptureError("Ekstensi file harus .pcap, .pcapng, atau .cap.")
    handle, path = tempfile.mkstemp(prefix="npa-", suffix=".capture")
    size = 0
    try:
        with os.fdopen(handle, "wb") as out:
            while chunk := stream.read(CHUNK):
                if not size:
                    detect_format(chunk[:4])
                size += len(chunk)
                if size > max_bytes:
                    raise CaptureError(f"File melebihi batas {max_bytes // (1024 * 1024)} MB.")
                out.write(chunk)
        if not size:
            detect_format(b"")
    except BaseException:
        os.unlink(path)
        raise
    return path, name, size


def start_session(db_path: str, path: str, filename: str, size: int, limits: dict, wait: bool = False) -> int:
    with connect(db_path) as conn:
        session_id = conn.execute(
            "INSERT INTO capture_sessions (filename, file_size, created_at, status) VALUES (?, ?, ?, 'processing')",
            (filename, size, now_iso()),
        ).lastrowid
    worker = threading.Thread(target=process, args=(db_path, session_id, path, limits), daemon=True)
    worker.start()
    if wait:
        worker.join()
    return session_id


def process(db_path: str, session_id: int, path: str, limits: dict) -> None:
    """Parse file, simpan metadata dan statistik, lalu hapus file mentahnya."""
    stopped: list[str] = []
    try:
        with _one_at_a_time:
            rows = read_packets(path, limits["max_packets"], limits["max_seconds"], stopped.append)
            while chunk := list(islice(rows, 2000)):
                with connect(db_path) as conn:
                    conn.executemany(INSERT, (r | {"session_id": session_id, "details": json.dumps(r["details"], default=str)} for r in chunk))
                    conn.execute("UPDATE capture_sessions SET packet_count = packet_count + ? WHERE id = ?", (len(chunk), session_id))
        with connect(db_path) as conn:
            statistics_service.finalize(conn, session_id)
            count = conn.execute("SELECT packet_count FROM capture_sessions WHERE id = ?", (session_id,)).fetchone()
            if count is None:
                return  # sesi dihapus saat diproses
            if not count[0]:
                raise CaptureError(stopped[0] if stopped else "File valid, tetapi tidak berisi paket.")
            conn.execute("UPDATE capture_sessions SET status = ?, message = ? WHERE id = ?",
                         ("partial" if stopped else "done", stopped[0] if stopped else None, session_id))
    except CaptureError as problem:
        _fail(db_path, session_id, str(problem))
    except Exception:
        log.exception("Sesi %s gagal diproses", session_id)
        _fail(db_path, session_id, "Pemrosesan gagal. Lihat log di terminal.")
    finally:
        os.unlink(path)


def _fail(db_path: str, session_id: int, message: str) -> None:
    with connect(db_path) as conn:
        conn.execute("UPDATE capture_sessions SET status = 'failed', message = ? WHERE id = ?", (message, session_id))


def recover_interrupted(db_path: str) -> None:
    """Sesi yang masih diproses saat aplikasi ditutup tidak akan pernah selesai."""
    with connect(db_path) as conn:
        conn.execute("UPDATE capture_sessions SET status = 'failed', message = 'Aplikasi ditutup sebelum pemrosesan selesai.' "
                     "WHERE status = 'processing'")


def list_sessions(conn) -> list[dict]:
    return [dict(row) for row in conn.execute("SELECT * FROM capture_sessions ORDER BY id DESC")]


def get_session(conn, session_id: int) -> dict | None:
    row = conn.execute("SELECT * FROM capture_sessions WHERE id = ?", (session_id,)).fetchone()
    return dict(row) if row else None


def delete_session(conn, session_id: int) -> bool:
    return conn.execute("DELETE FROM capture_sessions WHERE id = ?", (session_id,)).rowcount > 0
