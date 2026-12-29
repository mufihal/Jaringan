"""Application factory."""

import atexit

from flask import Flask

from app import security
from app.models import database
from app.services.scheduler import Scheduler
from config import Config


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides or {})

    database.init_db(app.config["DATABASE_PATH"])
    security.init_app(app)

    from app.routes import api, pages

    app.register_blueprint(pages.bp)
    app.register_blueprint(api.bp)

    scheduler = Scheduler(
        db_path=app.config["DATABASE_PATH"],
        probes=app.config["PROBES_PER_CYCLE"],
        timeout=app.config["PROBE_TIMEOUT_SECONDS"],
        retention_days=app.config["RETENTION_DAYS"],
    )
    app.extensions["scheduler"] = scheduler
    if app.config["SCHEDULER_ENABLED"]:
        scheduler.start()
        atexit.register(scheduler.stop)
    return app
