import socket
import threading
import time

import pytest

from app.services import http_checker, scan_service
from app.services.http_checker import FetchError, Policy
from app.services.target_validation import Target, parse_target
from lab.server import start_lab


def scan(client, url, **extra):
    response = client.post("/api/scans", json={"url": url, "authorized": True, "authorized_by": "Lab uji"} | extra)
    assert response.status_code == 202, response.json
    return client.get(f"/api/scans/{response.json['id']}").json


def by_rule(found):
    return {f["rule_id"]: f for f in found["findings"]}


def test_secure_lab_has_no_problems(client, lab):
    found = scan(client, lab.secure_url)
    assert found["status"] == "done" and found["problems"] == []
    assert found["context"]["tls"]["issuer"] == "CN=CA Lab Lokal"
    assert by_rule(found)["TLS-VALID"]["status"] == "pass"


def test_insecure_lab_findings(client, lab):
    found = scan(client, lab.insecure_url)
    rules = by_rule(found)
    assert rules["TRANSPORT-HTTPS"]["severity"] == "high" and rules["HDR-HSTS"]["status"] == "not_applicable"
    for name in ("TRANSPORT-REDIRECT", "HDR-CSP", "HDR-NOSNIFF", "HDR-REFERRER", "HDR-FRAME", "COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE"):
        assert rules[name]["status"] == "not_present"
        assert rules[name]["evidence"] and rules[name]["impact"] and rules[name]["recommendation"]
    assert "nilai-rahasia" not in str(found)


def test_untrusted_certificate_is_reported(make_client, lab):
    rules = by_rule(scan(make_client(CA_FILE=None), lab.secure_url))
    assert rules["TLS-VALID"]["status"] == "misconfigured" and rules["HDR-CSP"]["status"] == "pass"


def test_expired_certificate(make_client, tmp_path):
    lab = start_lab(tmp_path / "lama", days=-5)
    try:
        rules = by_rule(scan(make_client(CA_FILE=str(lab.ca_file)), lab.secure_url))
    finally:
        lab.stop()
    assert "expired" in rules["TLS-VALID"]["evidence"] and rules["TLS-EXPIRY"]["severity"] == "high"


@pytest.mark.parametrize("path,reason,requests", [
    ("loop", "berputar", 2), ("internal", "di luar lingkup", 1), ("luar", "di luar lingkup", 1), ("langkah/1", "Berhenti setelah 5", 6),
])
def test_redirects_are_contained(client, lab, path, reason, requests):
    found = scan(client, lab.insecure_url + path)
    assert reason in found["context"]["stopped"] and len(found["context"]["hops"]) == requests
    assert by_rule(found)["HDR-CSP"]["status"] == "could_not_verify"


def test_redirect_to_internal_address_never_connects(monkeypatch):
    """Host yang sama berganti DNS ke alamat internal pada langkah kedua."""
    answers = iter(["93.184.215.14", "127.0.0.1"])
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, 1, 6, "", (next(answers), 80))])
    connected, peers = [], []  # peers mencegah ujung server ditutup lebih awal

    def fake_open(target, ip, policy):
        connected.append(ip)
        ours, theirs = socket.socketpair()
        peers.append(theirs)
        theirs.sendall(b"HTTP/1.1 302 Found\r\nLocation: /dua\r\n\r\n")
        return ours, None

    monkeypatch.setattr(http_checker, "_open", fake_open)
    chain = http_checker.follow(parse_target("http://jebakan.example/"), Policy())
    assert connected == ["93.184.215.14"] and "alamat internal" in chain.stopped


def test_https_redirect_check(monkeypatch, lab):
    policy = Policy(lab_mode=True, ca_file=str(lab.ca_file), timeout=1)
    origin, plain = Target("https", "situs.example", 443, "/"), Target("http", "situs.example", 80, "/")

    def chain_to(target, status=200):
        return http_checker.Chain([http_checker.Response(plain, 301, []), http_checker.Response(target, status, [])])

    def outcome(result):
        def follow(*args):
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(http_checker, "follow", follow)
        return http_checker.analyze_transport(origin, chain_to(origin), policy)[1].status

    assert outcome(chain_to(origin)) == "pass"
    assert outcome(chain_to(plain)) == "not_present"
    assert outcome(FetchError("x", "refused")) == "not_applicable"
    assert outcome(FetchError("x", "timeout")) == "could_not_verify"


def test_timeout_and_unreachable(client, lab):
    slow = scan(client, lab.insecure_url + "lambat")
    assert slow["status"] == "failed" and "tidak merespons" in slow["message"]
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    assert scan(client, f"http://localhost:{port}/")["status"] == "failed"


def test_dripping_server_is_cut_off():
    server = socket.create_server(("127.0.0.1", 0))

    def drip():
        peer, _ = server.accept()
        try:
            peer.sendall(b"HTTP/1.1 200 OK\r\nX: ")
            for _ in range(100):
                peer.sendall(b"a")
                time.sleep(0.1)
        except OSError:
            pass

    threading.Thread(target=drip, daemon=True).start()
    started = time.monotonic()
    with pytest.raises(FetchError, match="batas waktu"):
        http_checker.fetch(Target("http", "localhost", server.getsockname()[1], "/"), Policy(lab_mode=True, timeout=0.4))
    assert time.monotonic() - started < 3
    server.close()


def test_non_http_server_fails_cleanly(client):
    server = socket.create_server(("127.0.0.1", 0))

    def reply():
        peer, _ = server.accept()
        peer.sendall(b"SSH-2.0-x\r\n")
        peer.close()

    threading.Thread(target=reply, daemon=True).start()
    assert scan(client, f"http://localhost:{server.getsockname()[1]}/")["status"] == "failed"
    server.close()


@pytest.mark.parametrize("change", [{"authorized": False}, {"authorized": "true"}, {"authorized_by": ""}, {"url": "ftp://x"}, {"url": "https://tidak-ada.invalid"}])
def test_rejected_requests(client, lab, change):
    body = {"url": lab.insecure_url, "authorized": True, "authorized_by": "Lab uji"} | change
    assert client.post("/api/scans", json=body).status_code == 400


def test_local_target_needs_lab_mode(make_client):
    client = make_client(LAB_MODE=False)
    for url in ("http://localhost/", "http://127.0.0.1:8080/", "http://169.254.169.254/"):
        assert client.post("/api/scans", json={"url": url, "authorized": True, "authorized_by": "Lab uji"}).status_code == 400


def test_concurrency_limit(client, lab):
    for _ in range(scan_service.MAX_CONCURRENT):
        scan_service._slots.acquire()
    try:
        body = {"url": lab.insecure_url, "authorized": True, "authorized_by": "Lab uji"}
        assert client.post("/api/scans", json=body).status_code == 429
    finally:
        for _ in range(scan_service.MAX_CONCURRENT):
            scan_service._slots.release()


def test_report_is_standalone_and_escaped(client, lab):
    found = scan(client, lab.insecure_url, authorized_by="<script>alert(1)</script>")
    page = client.get(f"/scans/{found['id']}/report?download=1")
    text = page.get_data(as_text=True)
    assert "attachment" in page.headers["Content-Disposition"]
    assert "<script" not in text and "&lt;script&gt;" in text and "<link" not in text
    assert "Rekomendasi" in text and "Batasan" in text and "nilai-rahasia" not in text
    assert client.get(f"/scans/{found['id']}").status_code == 200 and client.get("/").status_code == 200


def test_every_check_appears_in_one_group(client, lab):
    from app.routes.pages import grouped
    from app.rules.catalog import RULES
    groups = grouped(scan(client, lab.insecure_url)["findings"])
    assert sorted(f["rule_id"] for items in groups.values() for f in items) == sorted(RULES)


def test_change_compares_with_previous_finished_scan_of_same_url():
    from app.routes.pages import with_changes
    rows = [("a", "done", 2), ("a", "failed", 0), ("b", "done", 1), ("a", "done", 5)]
    found = with_changes([{"url": u, "status": s, "problems": n} for u, s, n in rows])
    assert [row["change"] for row in found] == [-3, None, None, None]


def test_examples_belong_to_known_rules():
    from app.rules.catalog import RULES
    from app.rules.examples import EXAMPLES
    assert set(EXAMPLES) <= set(RULES)


def test_toolkit_passes_its_own_header_checks(client):
    from app.services import header_analyzer
    reply = client.get("/")
    response = http_checker.Response(Target("https", "situs.example", 443, "/"), 200, list(reply.headers))
    assert {c.rule_id for c in header_analyzer.analyze(response, None) if c.status != "pass"} == {"HDR-HSTS"}


def test_write_requires_custom_header(client):
    client.environ_base.pop("HTTP_X_REQUESTED_WITH")
    assert client.post("/api/scans", json={}).status_code == 403
