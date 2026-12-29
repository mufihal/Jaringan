"""Application factory."""

from flask import Flask

from app import security
from app.models import database
from app.services import scan_service
from config import Config


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["LAB_URLS"] = []
    app.config.update(overrides or {})

    database.init_db(app.config["DATABASE_PATH"])
    scan_service.recover_interrupted(app.config["DATABASE_PATH"])
    security.init_app(app)

    from app.routes import api, pages

    app.register_blueprint(pages.bp)
    app.register_blueprint(api.bp)
    return app
