import pytest

from app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "test.db"),
        "SCHEDULER_ENABLED": False,
        "PROBES_PER_CYCLE": 2,
        "PROBE_TIMEOUT_SECONDS": 0.3,
    })


@pytest.fixture
def client(app):
    client = app.test_client()
    client.environ_base["HTTP_X_REQUESTED_WITH"] = "fetch"
    return client
