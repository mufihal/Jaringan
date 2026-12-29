import csv
import io

from flask import Blueprint, Response, abort, current_app, jsonify, request

from app.models.database import connect
from app.services import alert_service, host_service, metrics_service

bp = Blueprint("api", __name__, url_prefix="/api")


def db():
    return connect(current_app.config["DATABASE_PATH"])


def range_argument() -> str:
    name = request.args.get("range", "24h")
    if name not in metrics_service.RANGES:
        abort(400, f"Rentang harus salah satu dari: {', '.join(metrics_service.RANGES)}.")
    return name


def require(host: dict | None) -> dict:
    if host is None:
        abort(404, "Host tidak ditemukan.")
    return host


@bp.errorhandler(host_service.ValidationError)
def invalid(error):
    return jsonify(error=str(error)), 400


@bp.get("/overview")
def overview():
    with db() as conn:
        data = metrics_service.overview(conn)
        data["alerts"] = alert_service.list_alerts(conn, limit=12)
    return jsonify(data)


@bp.post("/hosts")
def create_host():
    with db() as conn:
        host = host_service.create_host(conn, request.get_json())
    return jsonify(host), 201


@bp.put("/hosts/<int:host_id>")
def update_host(host_id: int):
    with db() as conn:
        return jsonify(require(host_service.update_host(conn, host_id, request.get_json())))


@bp.delete("/hosts/<int:host_id>")
def delete_host(host_id: int):
    with db() as conn:
        if not host_service.delete_host(conn, host_id):
            abort(404, "Host tidak ditemukan.")
    return "", 204


@bp.post("/hosts/<int:host_id>/check")
def check_host(host_id: int):
    scheduler = current_app.extensions["scheduler"]
    if not scheduler.active:
        abort(409, "Mode demo tidak mengirim probe.")
    with db() as conn:
        host = require(host_service.get_host(conn, host_id))
    return jsonify(queued=scheduler.check_now(host)), 202


@bp.get("/hosts/<int:host_id>/history")
def host_history(host_id: int):
    range_name = range_argument()
    with db() as conn:
        require(host_service.get_host(conn, host_id))
        data = metrics_service.history(conn, host_id, range_name)
        data["alerts"] = alert_service.list_alerts(conn, host_id, limit=20)
    return jsonify(data)


@bp.post("/alerts/<int:alert_id>/acknowledge")
def acknowledge(alert_id: int):
    with db() as conn:
        if not alert_service.acknowledge(conn, alert_id):
            abort(404, "Peringatan tidak ditemukan.")
    return "", 204


@bp.post("/alerts/acknowledge-all")
def acknowledge_all():
    with db() as conn:
        return jsonify(acknowledged=alert_service.acknowledge_all(conn))


def csv_safe(value):
    """Cegah spreadsheet menjalankan teks pengguna sebagai rumus."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


@bp.get("/export.csv")
def export_csv():
    range_name = range_argument()
    with db() as conn:
        rows = metrics_service.export_rows(conn, range_name)
    out = io.StringIO()
    writer = csv.writer(out)
    if rows:
        writer.writerow(rows[0].keys())
    writer.writerows([csv_safe(value) for value in row] for row in rows)
    return Response(
        "\ufeff" + out.getvalue(),  # BOM agar Excel membaca UTF-8
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=monitoring-{range_name}.csv"},
    )
