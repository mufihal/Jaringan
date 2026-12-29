"""Background worker yang menjalankan probe sesuai interval tiap host."""

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app.models.database import ago_iso, connect, now_iso
from app.services import alert_service, host_service, probe_service

log = logging.getLogger(__name__)
PURGE_EVERY_SECONDS = 3600


class Scheduler:
    def __init__(self, db_path: str, probes: int, timeout: float, retention_days: int, workers: int = 8):
        self.db_path = db_path
        self.probes = probes
        self.timeout = timeout
        self.retention_days = retention_days
        self._workers = workers
        self._pool: ThreadPoolExecutor | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._running: set[int] = set()
        self._last_started: dict[int, float] = {}
        self._last_purge = float("-inf")

    @property
    def active(self) -> bool:
        return self._pool is not None

    def start(self) -> None:
        self._pool = ThreadPoolExecutor(self._workers, thread_name_prefix="probe")
        threading.Thread(target=self._loop, name="scheduler", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)

    def check_now(self, host: dict) -> bool:
        """Antrekan satu pemeriksaan; False bila host itu sedang diperiksa."""
        with self._lock:
            if host["id"] in self._running:
                return False
            self._running.add(host["id"])
            self._last_started[host["id"]] = time.monotonic()
        try:
            self._pool.submit(self._run, host)
        except RuntimeError:  # aplikasi sedang ditutup
            self._running.discard(host["id"])
            return False
        return True

    def is_due(self, host: dict, now: float) -> bool:
        last = self._last_started.get(host["id"])
        return bool(host["enabled"]) and (last is None or now - last >= host["interval_seconds"])

    def run_check(self, host: dict) -> None:
        """Probe satu host lalu simpan hasilnya."""
        result = probe_service.probe_host(host, self.probes, self.timeout)
        with connect(self.db_path) as conn:
            if host_service.get_host(conn, host["id"]) is None:
                return  # dihapus saat probe berlangsung
            alert_service.record_result(conn, host, {
                "checked_at": now_iso(),
                "status": result.status,
                "latency_ms": result.latency_ms,
                "probes_sent": result.sent,
                "probes_received": result.received,
                "packet_loss": result.packet_loss,
                "error_message": result.error,
            })

    def _run(self, host: dict) -> None:
        try:
            self.run_check(host)
        except Exception:
            log.exception("Pemeriksaan host %s gagal", host["id"])
        finally:
            with self._lock:
                self._running.discard(host["id"])

    def _loop(self) -> None:
        while not self._stop.wait(1):
            try:
                self._tick()
            except Exception:
                log.exception("Siklus scheduler gagal; dicoba lagi")

    def _tick(self) -> None:
        now = time.monotonic()
        with connect(self.db_path) as conn:
            hosts = host_service.list_hosts(conn)
            if now - self._last_purge >= PURGE_EVERY_SECONDS:
                self._last_purge = now
                limit = ago_iso(days=self.retention_days)
                conn.execute("DELETE FROM probe_results WHERE checked_at < ?", (limit,))
                conn.execute("DELETE FROM alerts WHERE created_at < ?", (limit,))
        for host in hosts:
            if self.is_due(host, now):
                self.check_now(host)
