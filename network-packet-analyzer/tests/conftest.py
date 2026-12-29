import io

import pytest
from scapy.utils import wrpcap, wrpcapng

from app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "test.db"), "MAX_UPLOAD_MB": 1})


@pytest.fixture
def client(app):
    client = app.test_client()
    client.environ_base["HTTP_X_REQUESTED_WITH"] = "fetch"
    return client


@pytest.fixture
def capture(tmp_path):
    """Fungsi: daftar paket Scapy menjadi byte file PCAP atau PCAPNG."""
    def make(packets, ng=False):
        path = str(tmp_path / "capture")
        (wrpcapng if ng else wrpcap)(path, packets)
        with open(path, "rb") as stream:
            return stream.read()
    return make


@pytest.fixture
def upload(client):
    def send(data, name="uji.pcap"):
        return client.post("/api/sessions", data={"file": (io.BytesIO(data), name)})
    return send


@pytest.fixture
def sample(client):
    return client.post("/api/sessions/sample").json["id"]
