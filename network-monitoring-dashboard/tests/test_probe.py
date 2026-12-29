import socket
import subprocess
import time

import pytest

from app.services import probe_service as probe

WINDOWS_OK = "Pinging 192.0.2.1 with 32 bytes of data:\r\nReply from 192.0.2.1: bytes=32 time=12ms TTL=57\r\n\r\nPing statistics:\r\n    Minimum = 12ms, Maximum = 12ms, Average = 12ms"
WINDOWS_FAST = "Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"
WINDOWS_INDONESIAN = "Balasan dari 192.0.2.1: byte=32 waktu=7ms TTL=57"
WINDOWS_UNREACHABLE = "Reply from 192.168.1.5: Destination host unreachable.\r\n\r\n    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),"
WINDOWS_TIMEOUT = "Request timed out."
WINDOWS_IPV6 = "Reply from 2001:db8::1: time=21ms \r\n    Minimum = 21ms, Maximum = 21ms, Average = 21ms"
LINUX_OK = "64 bytes from 192.0.2.1: icmp_seq=1 ttl=57 time=0.045 ms\nrtt min/avg/max/mdev = 0.045/0.045/0.045/0.000 ms"


@pytest.mark.parametrize("output,ip,expected", [
    (WINDOWS_OK, "192.0.2.1", 12),
    (WINDOWS_FAST, "192.168.1.1", 0.5),
    (WINDOWS_INDONESIAN, "192.0.2.1", 7),
    (WINDOWS_UNREACHABLE, "192.168.1.9", None),
    (WINDOWS_TIMEOUT, "192.0.2.1", None),
    (WINDOWS_IPV6, "2001:db8::1", 21),
    (LINUX_OK, "192.0.2.1", 0.045),
])
def test_parse_ping(output, ip, expected):
    assert probe.parse_ping(output, ip) == expected


@pytest.mark.parametrize("samples,loss,status,latency", [
    ([10.0, 20.0, 30.0, 40.0], 0, "online", 25),
    ([10.0, None, 30.0, None], 50, "online", 20),
    ([5.0, None, None], 66.7, "online", 5),
    ([None] * 4, 100, "offline", None),
])
def test_packet_loss_from_known_probe_counts(samples, loss, status, latency):
    result = probe.summarize(samples)
    assert (result.packet_loss, result.status, result.latency_ms) == (loss, status, latency)


def test_windows_command_uses_argument_list():
    assert probe.ping_command("192.0.2.1", 1.5, "Windows") == ["ping", "-n", "1", "-w", "1500", "192.0.2.1"]


def test_tcp_probe_open_and_closed_port():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        host = {"address": "localhost", "method": "tcp", "port": port}
        result = probe.probe_host(host, probes=3, timeout=1)
        assert result.status == "online" and result.received == 3 and result.latency_ms >= 0
    assert probe.probe_host(host, probes=2, timeout=0.5).status == "offline"


def test_unresolvable_hostname_is_unknown():
    result = probe.probe_host({"address": "tidak-ada.invalid", "method": "icmp"}, 2, 0.5)
    assert result.status == "unknown" and "DNS" in result.error


def test_missing_ping_is_unknown(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError
    monkeypatch.setattr(subprocess, "run", missing)
    assert probe.probe_host({"address": "127.0.0.1", "method": "icmp"}, 2, 0.5).status == "unknown"


def test_hanging_ping_counts_as_loss(monkeypatch):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired("ping", 1)
    monkeypatch.setattr(subprocess, "run", hang)
    result = probe.probe_host({"address": "127.0.0.1", "method": "icmp"}, 2, 0.5)
    assert result.status == "offline" and result.packet_loss == 100


def test_tcp_timeout_is_bounded(monkeypatch):
    def slow(address, timeout):
        time.sleep(timeout)
        raise TimeoutError
    monkeypatch.setattr(socket, "create_connection", slow)
    started = time.perf_counter()
    result = probe.probe_host({"address": "192.0.2.1", "method": "tcp", "port": 80}, 2, 0.2)
    assert result.status == "offline" and time.perf_counter() - started < 2
