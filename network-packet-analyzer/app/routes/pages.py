from flask import Blueprint, abort, current_app, render_template

from app.models.database import connect
from app.services import capture_service

bp = Blueprint("pages", __name__)


@bp.get("/")
def index():
    return render_template("index.html", max_mb=current_app.config["MAX_UPLOAD_MB"])


@bp.get("/sessions/<int:session_id>")
def session(session_id: int):
    with connect(current_app.config["DATABASE_PATH"]) as conn:
        found = capture_service.get_session(conn, session_id)
    if found is None:
        abort(404)
    return render_template("session.html", session=found)
