import csv
import io
import json
import os

from flask import Blueprint, Response, abort, current_app, jsonify, request

from app.models.database import connect
from app.services import capture_service, filter_service, statistics_service
from app.services.parser_service import CaptureError

bp = Blueprint("api", __name__, url_prefix="/api")
EXPORT_COLUMNS = ("number", "timestamp", "src_mac", "dst_mac", "src_ip", "dst_ip", "src_port", "dst_port",
                  "transport", "protocol", "length", "info")


def db():
    return connect(current_app.config["DATABASE_PATH"])


def require_session(conn, session_id: int, ready: bool = True) -> dict:
    session = capture_service.get_session(conn, session_id)
    if session is None:
        abort(404, "Sesi tidak ditemukan.")
    if ready and session["status"] not in ("done", "partial"):
        abort(409, session["message"] or "Sesi masih diproses.")
    return session


@bp.errorhandler(CaptureError)
@bp.errorhandler(filter_service.FilterError)
def invalid(error):
    return jsonify(error=str(error)), 400


@bp.errorhandler(413)
def too_large(error):
    return jsonify(error=f"File melebihi batas {current_app.config['MAX_UPLOAD_MB']} MB."), 413


def start(stream, filename: str) -> Response:
    config = current_app.config
    path, name, size = capture_service.save_upload(stream, filename, config["MAX_UPLOAD_MB"] * 1024 * 1024)
    limits = {"max_packets": config["MAX_PACKETS"], "max_seconds": config["MAX_PARSE_SECONDS"]}
    session_id = capture_service.start_session(config["DATABASE_PATH"], path, name, size, limits, wait=config["TESTING"])
    return jsonify(id=session_id), 202


@bp.post("/sessions")
def upload():
    file = request.files.get("file")
    if file is None or not file.filename:
        abort(400, "Pilih file capture terlebih dahulu.")
    return start(file.stream, file.filename)


@bp.post("/sessions/sample")
def sample():
    path = current_app.config["SAMPLE_FILE"]
    with open(path, "rb") as stream:
        return start(stream, os.path.basename(path))


@bp.get("/sessions")
def sessions():
    with db() as conn:
        return jsonify(capture_service.list_sessions(conn))


@bp.get("/sessions/<int:session_id>")
def session(session_id: int):
    with db() as conn:
        return jsonify(require_session(conn, session_id, ready=False))


@bp.delete("/sessions/<int:session_id>")
def delete(session_id: int):
    with db() as conn:
        if require_session(conn, session_id, ready=False)["status"] == "processing":
            abort(409, "Tunggu sampai pemrosesan selesai sebelum menghapus sesi.")
        capture_service.delete_session(conn, session_id)
    return "", 204


@bp.get("/sessions/<int:session_id>/statistics")
def statistics(session_id: int):
    with db() as conn:
        return jsonify(statistics_service.summarize(conn, require_session(conn, session_id)))


@bp.get("/sessions/<int:session_id>/packets")
def packets(session_id: int):
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(200, max(1, request.args.get("per_page", 50, type=int)))
    order = filter_service.build_order(request.args)
    with db() as conn:
        found = require_session(conn, session_id)
        where, params = filter_service.build_where(found, request.args)
        total, size = conn.execute(f"SELECT COUNT(*), COALESCE(SUM(length), 0) FROM packets WHERE {where}", params).fetchone()
        pages = max(1, -(-total // per_page))
        page = min(page, pages)
        rows = conn.execute(
            f"SELECT number, timestamp, src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, protocol, length, info "
            f"FROM packets WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
            [*params, per_page, (page - 1) * per_page],
        ).fetchall()
    return jsonify(total=total, bytes=size, page=page, pages=pages, packets=[dict(row) for row in rows])


@bp.get("/sessions/<int:session_id>/packets/<int:number>")
def packet_detail(session_id: int, number: int):
    with db() as conn:
        require_session(conn, session_id)
        row = conn.execute("SELECT * FROM packets WHERE session_id = ? AND number = ?", (session_id, number)).fetchone()
    if row is None:
        abort(404, "Paket tidak ditemukan.")
    return jsonify(dict(row) | {"details": json.loads(row["details"])})


def csv_safe(value):
    """Cegah spreadsheet menjalankan teks dari paket sebagai rumus."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


@bp.get("/sessions/<int:session_id>/export.<kind>")
def export(session_id: int, kind: str):
    if kind not in ("csv", "json"):
        abort(404, "Format ekspor harus csv atau json.")
    with db() as conn:
        found = require_session(conn, session_id)
        where, params = filter_service.build_where(found, request.args)
        rows = conn.execute(f"SELECT {', '.join(EXPORT_COLUMNS)} FROM packets WHERE {where} ORDER BY number", params).fetchall()
    if kind == "json":
        body = json.dumps({"session": found["filename"], "packets": [dict(row) for row in rows]}, ensure_ascii=False)
        mimetype = "application/json"
    else:
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(EXPORT_COLUMNS)
        writer.writerows([csv_safe(value) for value in row] for row in rows)
        body, mimetype = "\ufeff" + out.getvalue(), "text/csv"
    return Response(body, mimetype=mimetype, headers={"Content-Disposition": f"attachment; filename=sesi-{session_id}.{kind}"})
