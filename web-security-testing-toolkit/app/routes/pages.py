from flask import Blueprint, Response, abort, current_app, redirect, render_template, request, url_for

from app.models.database import connect
from app.rules.examples import EXAMPLES
from app.services import report_service, scan_service

bp = Blueprint("pages", __name__)

STATUS_LABELS = {
    "pass": ("", "Lolos"),
    "not_present": ("crit", "Tidak ada"),
    "misconfigured": ("warn", "Perlu diperbaiki"),
    "not_applicable": ("none", "Tidak berlaku"),
    "could_not_verify": ("none", "Tidak dapat diverifikasi"),
}
SEVERITY_LABELS = {"high": "Tinggi", "medium": "Sedang", "low": "Rendah", "info": "Info"}


GROUPS = {"Transport": ("TRANSPORT-", "TLS-"), "Header": ("HDR-",), "Cookie": ("COOKIE-",)}


def grouped(findings: list[dict]) -> dict[str, list[dict]]:
    """Semua pemeriksaan per kelompok, dalam urutan pemeriksaannya, untuk peta hasil."""
    ordered = sorted(findings, key=lambda f: f["id"])
    return {name: [f for f in ordered if f["rule_id"].startswith(prefixes)] for name, prefixes in GROUPS.items()}


def with_changes(scans: list[dict]) -> list[dict]:
    """Tambahkan `change`: selisih jumlah temuan dengan pemeriksaan selesai sebelumnya pada URL yang sama."""
    previous: dict[str, int] = {}
    for scan in reversed(scans):  # daftar datang dari yang terbaru
        scan["change"] = None
        if scan["status"] == "done":
            if scan["url"] in previous:
                scan["change"] = scan["problems"] - previous[scan["url"]]
            previous[scan["url"]] = scan["problems"]
    return scans


@bp.app_context_processor
def labels():
    return {"grouped": grouped, "examples": EXAMPLES, "status_labels": STATUS_LABELS, "severity_labels": SEVERITY_LABELS, "lab_mode": current_app.config["LAB_MODE"]}


@bp.app_template_filter("utc")
def utc(value: str | None) -> str:
    return value.replace("T", " ")[:19].rstrip("Z") + " UTC" if value else "-"


def load(scan_id: int) -> dict:
    with connect(current_app.config["DATABASE_PATH"]) as conn:
        scan = scan_service.get_scan(conn, scan_id)
    if scan is None:
        abort(404)
    return scan


@bp.get("/")
def index():
    with connect(current_app.config["DATABASE_PATH"]) as conn:
        scans = scan_service.list_scans(conn)
    return render_template("index.html", scans=with_changes(scans), lab_urls=current_app.config["LAB_URLS"])


@bp.get("/scans/<int:scan_id>")
def scan(scan_id: int):
    return render_template("scan.html", scan=load(scan_id))


@bp.get("/scans/<int:scan_id>/report")
def report(scan_id: int):
    found = load(scan_id)
    if found["status"] != "done":
        return redirect(url_for("pages.scan", scan_id=scan_id))
    response = Response(report_service.render(found), mimetype="text/html")
    response.headers["Content-Security-Policy"] = report_service.REPORT_CSP
    if "download" in request.args:
        response.headers["Content-Disposition"] = f"attachment; filename=laporan-keamanan-{scan_id}.html"
    return response
