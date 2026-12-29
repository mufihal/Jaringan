import pytest

from app import create_app
from app.models.database import ago_iso, connect
from app.services import alert_service, host_service, metrics_service, probe_service
from app.services.probe_service import ProbeResult

HOST = {"name": "Router", "address": "192.0.2.1", "interval_seconds": 60}


@pytest.mark.parametrize("address", ["192.168.1.1", "2001:db8::1", "localhost", "router.lan", "example.com"])
def test_valid_addresses(address):
    assert host_service.validate_address(address) == address


@pytest.mark.parametrize("address", [
    "", "192.168.1.999", "0.0.0.0", "224.0.0.1", "-n", "a b", "8.8.8.8 & calc", "$(id)", "host;ls", "http://x.com", "a" * 64,
])
def test_invalid_addresses(address):
    with pytest.raises(host_service.ValidationError):
        host_service.validate_address(address)


@pytest.mark.parametrize("change", [
    {"name": ""}, {"interval_seconds": 1}, {"interval_seconds": "abc"}, {"method": "tcp"},
    {"method": "tcp", "port": 70000}, {"method": "udp"}, {"latency_threshold_ms": 0},
])
def test_invalid_host_fields(client, change):
    response = client.post("/api/hosts", json=HOST | change)
    assert response.status_code == 400 and response.json["error"]


def test_host_crud(client):
    host = client.post("/api/hosts", json=HOST).json
    assert client.put(f"/api/hosts/{host['id']}", json=HOST | {"name": "Baru"}).json["name"] == "Baru"
    assert client.get(f"/hosts/{host['id']}").status_code == 200
    assert client.delete(f"/api/hosts/{host['id']}").status_code == 204
    assert client.put(f"/api/hosts/{host['id']}", json=HOST).status_code == 404
    assert client.get(f"/hosts/{host['id']}").status_code == 404


def test_write_requires_custom_header(app):
    assert app.test_client().post("/api/hosts", json=HOST).status_code == 403


def test_foreign_host_header_is_rejected(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def store(app, host, *results):
    """Simpan hasil palsu berurutan; tiap item (status, latency)."""
    with connect(app.config["DATABASE_PATH"]) as conn:
        for index, (status, latency) in enumerate(results):
            received = {"online": 4, "offline": 0, "unknown": 0}[status]
            sent = 0 if status == "unknown" else 4
            alert_service.record_result(conn, host, {
                "checked_at": ago_iso(minutes=len(results) - index), "status": status, "latency_ms": latency,
                "probes_sent": sent, "probes_received": received,
                "packet_loss": None if not sent else 100 * (sent - received) / sent, "error_message": None,
            })
        return [a["event_type"] for a in alert_service.list_alerts(conn, host["id"])][::-1]


def test_alert_only_when_status_changes(app, client):
    host = client.post("/api/hosts", json=HOST).json
    events = store(app, host, ("online", 5), ("offline", None), ("offline", None), ("unknown", None), ("offline", None), ("online", 5))
    assert events == ["host_offline", "host_online"]


def test_latency_alert_once_per_crossing(app, client):
    host = client.post("/api/hosts", json=HOST | {"latency_threshold_ms": 50}).json
    assert store(app, host, ("online", 10), ("online", 80), ("online", 90), ("online", 10), ("online", 70)) == ["latency_high"] * 2


def test_overview_and_history_metrics(app, client):
    host = client.post("/api/hosts", json=HOST).json
    store(app, host, ("online", 10), ("online", 30), ("offline", None), ("unknown", None), ("online", 20))
    data = client.get("/api/overview").json
    assert data["summary"]["online"] == 1 and data["summary"]["avg_latency_ms"] == 20
    assert data["hosts"][0]["uptime_24h"] == 75 and data["hosts"][0]["avg_latency_24h"] == 20
    assert data["day"]["uptime"] == 75 and data["day"]["replies"] == 75 and len(data["day"]["trend"]) in (1, 2)
    assert 'class="dot "' in client.get(f"/hosts/{data['hosts'][0]['id']}").get_data(as_text=True)
    history = client.get(f"/api/hosts/{host['id']}/history?range=1h").json
    assert history["totals"]["checks"] == 5 and history["totals"]["packet_loss"] == 25
    assert sum(p["checks"] for p in history["points"]) == 5
    assert client.get(f"/api/hosts/{host['id']}/history?range=9y").status_code == 400


def test_offline_since_starts_at_first_failure_after_last_success(app, client):
    host = client.post("/api/hosts", json=HOST).json
    store(app, host, ("offline", None), ("online", 10))
    assert client.get("/api/overview").json["hosts"][0]["offline_since"] is None
    store(app, host, ("offline", None), ("unknown", None), ("offline", None))
    with connect(app.config["DATABASE_PATH"]) as conn:
        for number, (row_id,) in enumerate(conn.execute("SELECT id FROM probe_results ORDER BY id").fetchall()):
            conn.execute("UPDATE probe_results SET checked_at = ? WHERE id = ?", (ago_iso(minutes=10 - number), row_id))
        first = conn.execute("SELECT checked_at FROM probe_results ORDER BY id LIMIT 1 OFFSET 2").fetchone()[0]
    assert client.get("/api/overview").json["hosts"][0]["offline_since"] == first
    assert client.get(f"/api/hosts/{host['id']}/history?range=1h").json["offline_since"] == first


def test_history_survives_restart(app, client):
    host = client.post("/api/hosts", json=HOST).json
    store(app, host, ("online", 10))
    again = create_app({"DATABASE_PATH": app.config["DATABASE_PATH"], "SCHEDULER_ENABLED": False})
    assert again.test_client().get("/api/overview").json["hosts"][0]["last"]["latency_ms"] == 10


def test_acknowledge(app, client):
    host = client.post("/api/hosts", json=HOST).json
    store(app, host, ("offline", None))
    alert = client.get("/api/overview").json["alerts"][0]
    assert client.post(f"/api/alerts/{alert['id']}/acknowledge").status_code == 204
    assert client.get("/api/overview").json["summary"]["unacknowledged"] == 0


def test_csv_escapes_formulas(app, client):
    client.post("/api/hosts", json=HOST | {"name": "=1+1"})
    text = client.get("/api/export.csv").get_data(as_text=True)
    assert "'=1+1,192.0.2.1" in text


def test_scheduler_stores_result_and_respects_interval(app, client, monkeypatch):
    monkeypatch.setattr(probe_service, "probe_host", lambda *a: ProbeResult("online", 9.0, 2, 2, 0.0, None))
    host = client.post("/api/hosts", json=HOST).json
    scheduler = app.extensions["scheduler"]
    assert scheduler.is_due(host, 1000)
    scheduler._last_started[host["id"]] = 1000
    assert not scheduler.is_due(host, 1059) and scheduler.is_due(host, 1060)
    assert not scheduler.is_due(host | {"enabled": 0}, 5000)
    scheduler.run_check(host)
    with connect(app.config["DATABASE_PATH"]) as conn:
        assert metrics_service.overview(conn)["hosts"][0]["last"]["latency_ms"] == 9


def test_deleted_host_during_probe_is_ignored(app, client):
    host = client.post("/api/hosts", json=HOST | {"address": "127.0.0.1", "method": "tcp", "port": 1}).json
    client.delete(f"/api/hosts/{host['id']}")
    app.extensions["scheduler"].run_check(host)
    assert client.get("/api/overview").json["hosts"] == []


def test_demo_seed(tmp_path):
    from scripts.seed_demo import DEVICES, seed

    path = str(tmp_path / "demo.db")
    seed(path)
    with connect(path) as conn:
        data = metrics_service.overview(conn)
    assert data["summary"]["total"] == len(DEVICES) and data["summary"]["offline"] == 1
