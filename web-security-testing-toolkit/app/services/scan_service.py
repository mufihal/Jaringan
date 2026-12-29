"""Menjalankan pemeriksaan di latar dan menyimpan temuannya."""

import json
import logging
import threading

from app.models.database import connect, now_iso
from app.rules.catalog import RULES_VERSION
from app.rules.engine import PROBLEMS, to_finding
from app.services import cookie_analyzer, header_analyzer, http_checker, tls_checker
from app.services.http_checker import FetchError, Policy
from app.services.target_validation import Target, TargetError, parse_target, resolve
from app.version import TOOL_VERSION

log = logging.getLogger(__name__)
MAX_CONCURRENT = 2
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
STATUS_ORDER = {"not_present": 0, "misconfigured": 0, "could_not_verify": 1, "pass": 2, "not_applicable": 3}


class Busy(Exception):
    pass


def run_checks(target: Target, policy: Policy) -> tuple[list[dict], dict]:
    """Seluruh pemeriksaan untuk satu target. Mengembalikan (temuan, konteks laporan)."""
    chain = http_checker.follow(target, policy)
    final = chain.last
    cookies = [value for response in chain.responses for value in response.values("Set-Cookie")]
    checks = [
        *http_checker.analyze_transport(target, chain, policy),
        *tls_checker.analyze(final.tls),
        *header_analyzer.analyze(final, chain.stopped),
        *cookie_analyzer.analyze(cookies),
    ]
    context = {
        "final_url": final.target.display_url,
        "final_status": final.status,
        "hops": [{"url": r.target.display_url, "status": r.status} for r in chain.responses],
        "stopped": chain.stopped,
        "tls": final.tls,
    }
    return [to_finding(check) for check in checks], context


def start_scan(db_path: str, data: object, policy: Policy, wait: bool = False) -> int:
    if not isinstance(data, dict):
        raise TargetError("Data pemeriksaan tidak valid.")
    authorized_by = str(data.get("authorized_by") or "").strip()
    if data.get("authorized") is not True or not 3 <= len(authorized_by) <= 200:
        raise TargetError("Konfirmasikan izin dan tulis siapa yang memberi izin, minimal 3 karakter.")
    target = parse_target(data.get("url"), policy.lab_mode)
    resolve(target, policy.lab_mode)  # tolak lebih awal; diperiksa lagi tepat sebelum koneksi
    if not _slots.acquire(blocking=False):
        raise Busy(f"Sudah ada {MAX_CONCURRENT} pemeriksaan berjalan. Tunggu sebentar lalu coba lagi.")
    try:
        with connect(db_path) as conn:
            conn.execute("INSERT OR IGNORE INTO scan_targets (url, authorized_by, created_at) VALUES (?, ?, ?)",
                         (target.display_url, authorized_by, now_iso()))
            target_id = conn.execute("SELECT id FROM scan_targets WHERE url = ? AND authorized_by = ?",
                                     (target.display_url, authorized_by)).fetchone()[0]
            scan_id = conn.execute(
                """INSERT INTO scan_runs (target_id, started_at, status, tool_version, rules_version, lab_mode)
                   VALUES (?, ?, 'running', ?, ?, ?)""",
                (target_id, now_iso(), TOOL_VERSION, RULES_VERSION, int(policy.lab_mode)),
            ).lastrowid
        worker = threading.Thread(target=_work, args=(db_path, scan_id, target, policy), daemon=True)
        worker.start()
    except BaseException:
        _slots.release()
        raise
    if wait:
        worker.join()
    return scan_id


def _work(db_path: str, scan_id: int, target: Target, policy: Policy) -> None:
    status, message, findings, context = "done", None, [], {}
    try:
        findings, context = run_checks(target, policy)
    except (FetchError, TargetError) as problem:
        status, message = "failed", str(problem)
    except Exception:
        log.exception("Pemeriksaan %s gagal", scan_id)
        status, message = "failed", "Pemeriksaan gagal. Lihat log di terminal."
    finally:
        _slots.release()
    with connect(db_path) as conn:
        conn.executemany(
            """INSERT INTO findings (scan_id, rule_id, title, status, severity, evidence, impact, recommendation)
               VALUES (:scan_id, :rule_id, :title, :status, :severity, :evidence, :impact, :recommendation)""",
            [finding | {"scan_id": scan_id} for finding in findings],
        )
        conn.execute("UPDATE scan_runs SET status = ?, message = ?, context = ?, completed_at = ? WHERE id = ?",
                     (status, message, json.dumps(context), now_iso(), scan_id))


def recover_interrupted(db_path: str) -> None:
    with connect(db_path) as conn:
        conn.execute("UPDATE scan_runs SET status = 'failed', message = 'Aplikasi ditutup sebelum pemeriksaan selesai.' "
                     "WHERE status = 'running'")


def list_scans(conn) -> list[dict]:
    marks = ", ".join("?" * len(PROBLEMS))
    rows = conn.execute(
        f"""SELECT r.id, r.started_at, r.status, r.message, t.url, t.authorized_by,
                   COUNT(f.id) FILTER (WHERE f.status IN ({marks})) AS problems
            FROM scan_runs r JOIN scan_targets t ON t.id = r.target_id LEFT JOIN findings f ON f.scan_id = r.id
            GROUP BY r.id ORDER BY r.id DESC LIMIT 100""",
        PROBLEMS,
    )
    return [dict(row) for row in rows]


def get_scan(conn, scan_id: int) -> dict | None:
    row = conn.execute(
        "SELECT r.*, t.url, t.authorized_by FROM scan_runs r JOIN scan_targets t ON t.id = r.target_id WHERE r.id = ?",
        (scan_id,),
    ).fetchone()
    if row is None:
        return None
    findings = [
        dict(f) for f in conn.execute(
            "SELECT f.*, r.reference_url FROM findings f JOIN rules r ON r.rule_id = f.rule_id WHERE scan_id = ? ORDER BY f.id", (scan_id,)
        )
    ]
    findings.sort(key=lambda f: (STATUS_ORDER[f["status"]], SEVERITY_ORDER[f["severity"]], f["id"]))
    return dict(row) | {"context": json.loads(row["context"]), "findings": findings,
                        "problems": [f for f in findings if f["status"] in PROBLEMS],
                        "others": [f for f in findings if f["status"] not in PROBLEMS]}
