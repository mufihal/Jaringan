import csv
import glob
import io
import os
import tempfile

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

# MAC ditulis eksplisit; tanpa itu Scapy mencari MAC tujuan lewat ARP di jaringan nyata.
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def tcp(n, **fields):
    packet = ETHER / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(**({"sport": 1000, "dport": 80} | fields))
    packet.time = 1000 + n
    return packet


def session(client, response):
    assert response.status_code == 202, response.json
    return client.get(f"/api/sessions/{response.json['id']}").json


@pytest.mark.parametrize("ng", [False, True])
def test_upload_pcap_and_pcapng(client, upload, capture, ng):
    found = session(client, upload(capture([tcp(0), tcp(5)], ng), "a.pcapng" if ng else "a.pcap"))
    assert (found["status"], found["packet_count"], found["ended_at"] - found["started_at"]) == ("done", 2, 5)


@pytest.mark.parametrize("data,name,message", [
    (b"", "a.pcap", "kosong"),
    (b"MZ bukan capture", "a.pcap", "bukan PCAP"),
    (b"\xd4\xc3\xb2\xa1", "a.exe", "Ekstensi"),
])
def test_rejected_files(upload, data, name, message):
    response = upload(data, name)
    assert response.status_code == 400 and message in response.json["error"]


@pytest.mark.parametrize("size", [1024 * 1024 + 100, 3 * 1024 * 1024])
def test_file_too_large(upload, size):
    response = upload(b"\xd4\xc3\xb2\xa1" + b"\x00" * size)
    assert response.status_code in (400, 413) and "1 MB" in response.json["error"]


def test_truncated_header_fails(client, upload):
    assert session(client, upload(b"\xd4\xc3\xb2\xa1\x02"))["status"] == "failed"


def test_capture_without_packets_fails(client, upload, capture):
    found = session(client, upload(capture([tcp(0)])[:24]))
    assert found["status"] == "failed"
    assert client.get(f"/api/sessions/{found['id']}/packets").status_code == 409


def test_corrupt_tail_keeps_readable_packets(client, upload, capture):
    found = session(client, upload(capture([tcp(i) for i in range(5)])[:-10]))
    assert found["packet_count"] >= 4 and found["status"] in ("done", "partial")


def test_packet_limit(app, client, upload, capture):
    app.config["MAX_PACKETS"] = 3
    found = session(client, upload(capture([tcp(i) for i in range(5)])))
    assert (found["status"], found["packet_count"]) == ("partial", 3)


def test_time_limit(app, client, upload, capture):
    app.config["MAX_PARSE_SECONDS"] = -1
    assert "batas waktu" in session(client, upload(capture([tcp(0)])))["message"]


def test_raw_file_is_deleted(upload, capture):
    pattern = os.path.join(tempfile.gettempdir(), "npa-*.capture")
    before = set(glob.glob(pattern))
    upload(capture([tcp(0)]))
    upload(b"\xd4\xc3\xb2\xa1\x02")
    upload(b"salah")
    assert set(glob.glob(pattern)) == before


def test_many_packets(app, client, upload, capture):
    found = session(client, upload(capture([tcp(i, dport=i % 5 + 1) for i in range(5000)])))
    page = client.get(f"/api/sessions/{found['id']}/packets?page=999&per_page=100").json
    assert found["packet_count"] == 5000 and page["page"] == page["pages"] == 50


def get(client, sid, **params):
    return client.get(f"/api/sessions/{sid}/packets", query_string={"per_page": 200, **params})


def test_filters_combine(client, sample):
    everything = get(client, sample).json["total"]
    http = get(client, sample, protocol="http", dst_ip="198.51.100.20", port=80, time_from=0, time_to=15).json
    assert 0 < http["total"] < everything
    first = client.get(f"/api/sessions/{sample}").json["started_at"]
    for p in http["packets"]:
        assert p["protocol"] == "HTTP" and p["dst_ip"] == "198.51.100.20" and 80 in (p["src_port"], p["dst_port"])
        assert p["timestamp"] - first <= 15
    either = get(client, sample, ip="192.0.2.11").json["total"]
    assert either == get(client, sample, src_ip="192.0.2.11").json["total"] + get(client, sample, dst_ip="192.0.2.11").json["total"]
    assert get(client, sample, protocol="=TCP").json["total"] == 428
    assert get(client, sample, protocol="TCP").json["total"] > get(client, sample, protocol="TLS").json["total"]


@pytest.mark.parametrize("params", [
    {"port": "abc"}, {"port": "70000"}, {"src_ip": "1.2.3"}, {"time_from": "nan"}, {"sort": "id; DROP TABLE packets"},
])
def test_invalid_filters(client, sample, params):
    assert get(client, sample, **params).status_code == 400


def test_sorting(client, sample):
    lengths = [p["length"] for p in get(client, sample, sort="length", direction="desc").json["packets"]]
    assert lengths == sorted(lengths, reverse=True)


def test_statistics_match_session(client, sample):
    found = client.get(f"/api/sessions/{sample}").json
    stats = client.get(f"/api/sessions/{sample}/statistics").json
    assert sum(p["packet_count"] for p in stats["protocols"]) == found["packet_count"]
    assert sum(p["total_bytes"] for p in stats["protocols"]) == found["total_bytes"]
    assert sum(b["packets"] for b in stats["timeline"]) == found["packet_count"]
    assert [(i["src_ip"], i["ports"]) for i in stats["indicators"]] == [("192.0.2.66", 40)]


def test_server_replies_are_not_reported_as_scan(client, upload, capture):
    replies = [tcp(i, sport=443, dport=50000 + i, flags="SA") for i in range(60)]
    found = session(client, upload(capture(replies)))
    assert client.get(f"/api/sessions/{found['id']}/statistics").json["indicators"] == []


def test_export_respects_filter_and_has_no_payload(client, upload, capture):
    secret = ETHER / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(dport=40000) / Raw(b"RAHASIA")
    found = session(client, upload(capture([tcp(0), secret])))
    text = client.get(f"/api/sessions/{found['id']}/export.csv?protocol=UDP").get_data(as_text=True)
    rows = list(csv.DictReader(io.StringIO(text.lstrip("\ufeff"))))
    assert [r["protocol"] for r in rows] == ["UDP"] and "RAHASIA" not in text
    data = client.get(f"/api/sessions/{found['id']}/export.json")
    assert len(data.json["packets"]) == 2 and "RAHASIA" not in data.get_data(as_text=True)
    assert client.get(f"/api/sessions/{found['id']}/export.exe").status_code == 404


def test_packet_detail_and_delete(client, sample):
    detail = client.get(f"/api/sessions/{sample}/packets/1").json
    assert detail["details"][0]["name"] == "Ethernet"
    assert client.delete(f"/api/sessions/{sample}").status_code == 204
    assert client.get(f"/sessions/{sample}").status_code == 404


def test_write_requires_custom_header(app):
    assert app.test_client().post("/api/sessions/sample").status_code == 403
