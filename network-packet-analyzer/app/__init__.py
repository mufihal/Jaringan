"""Application factory."""

from flask import Flask

from app import security
from app.models import database
from app.services import capture_service
from config import Config


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides or {})
    app.json.sort_keys = False  # urutan lapisan paket bermakna
    # Sedikit ruang ekstra untuk pembungkus multipart; ukuran file dicek lagi saat disimpan.
    app.config["MAX_CONTENT_LENGTH"] = app.config["MAX_UPLOAD_MB"] * 1024 * 1024 + 16 * 1024

    database.init_db(app.config["DATABASE_PATH"])
    capture_service.recover_interrupted(app.config["DATABASE_PATH"])
    security.init_app(app)

    from app.routes import api, pages

    app.register_blueprint(pages.bp)
    app.register_blueprint(api.bp)
    return app
