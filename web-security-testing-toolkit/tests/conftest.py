import pytest

from app import create_app
from lab.server import start_lab


@pytest.fixture(scope="session")
def lab(tmp_path_factory):
    lab = start_lab(tmp_path_factory.mktemp("lab"))
    yield lab
    lab.stop()


@pytest.fixture
def make_client(tmp_path, lab):
    def make(**overrides):
        app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "test.db"), "LAB_MODE": True,
                          "CA_FILE": str(lab.ca_file), "REQUEST_TIMEOUT_SECONDS": 1, **overrides})
        client = app.test_client()
        client.environ_base["HTTP_X_REQUESTED_WITH"] = "fetch"
        return client
    return make


@pytest.fixture
def client(make_client):
    return make_client()
