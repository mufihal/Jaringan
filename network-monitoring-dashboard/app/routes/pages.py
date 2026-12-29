from flask import Blueprint, abort, current_app, render_template

from app.models.database import connect
from app.services import host_service, metrics_service

bp = Blueprint("pages", __name__)


@bp.app_context_processor
def shared():
    return {"demo": not current_app.extensions["scheduler"].active}


@bp.get("/")
def dashboard():
    return render_template("dashboard.html")


@bp.get("/hosts/<int:host_id>")
def host_detail(host_id: int):
    with connect(current_app.config["DATABASE_PATH"]) as conn:
        host = host_service.get_host(conn, host_id)
        hosts = metrics_service.host_statuses(conn)
    if host is None:
        abort(404)
    return render_template("host.html", host=host, hosts=hosts)
