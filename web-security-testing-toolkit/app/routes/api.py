from flask import Blueprint, abort, current_app, jsonify, request

from app.models.database import connect
from app.services import scan_service
from app.services.http_checker import Policy
from app.services.target_validation import TargetError

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.errorhandler(TargetError)
def invalid(error):
    return jsonify(error=str(error)), 400


@bp.errorhandler(scan_service.Busy)
def busy(error):
    return jsonify(error=str(error)), 429


@bp.post("/scans")
def create():
    config = current_app.config
    policy = Policy(config["LAB_MODE"], config["CA_FILE"], config["REQUEST_TIMEOUT_SECONDS"], config["MAX_REDIRECTS"])
    scan_id = scan_service.start_scan(config["DATABASE_PATH"], request.get_json(), policy, wait=config["TESTING"])
    return jsonify(id=scan_id), 202


@bp.get("/scans/<int:scan_id>")
def show(scan_id: int):
    with connect(current_app.config["DATABASE_PATH"]) as conn:
        scan = scan_service.get_scan(conn, scan_id)
    if scan is None:
        abort(404, "Pemeriksaan tidak ditemukan.")
    return jsonify(scan)
