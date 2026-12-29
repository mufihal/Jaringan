import socket

import pytest

from app.services import target_validation as tv


def test_parse_normalizes():
    target = tv.parse_target("https://Contoh.example:443?a=1#bagian")
    assert target.url == "https://contoh.example/?a=1" and target.display_url == "https://contoh.example/"
    assert tv.parse_target("https://bücher.example").host == "xn--bcher-kva.example"


@pytest.mark.parametrize("url", [
    "", "example.com", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "https://", "https://user:pw@example.com",
    "https://example.com:22", "https://example.com:99999", "https://exa mple.com", "https://example.com\\@evil.example",
    "https://-x.example", "https://[::1", "https://example.com/\r\nX: 1",
])
def test_rejects_invalid_urls(url):
    with pytest.raises(tv.TargetError):
        tv.parse_target(url)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1", "255.255.255.255",
    "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
])
def test_internal_addresses_blocked(ip):
    assert not tv.is_allowed_ip(ip, lab_mode=False)


def test_public_allowed_and_lab_scope():
    assert tv.is_allowed_ip("93.184.215.14", False) and tv.is_allowed_ip("2606:4700::1111", False)
    assert tv.is_allowed_ip("127.0.0.1", True) and tv.is_allowed_ip("192.168.1.1", True)
    assert not tv.is_allowed_ip("169.254.169.254", True) and not tv.is_allowed_ip("0.0.0.0", True)


@pytest.mark.parametrize("url", ["http://localhost/", "http://127.1/", "http://2130706433/", "http://0x7f.0.0.1/", "http://[::1]/"])
def test_loopback_spellings_blocked(url):
    with pytest.raises(tv.TargetError):
        tv.resolve(tv.parse_target(url))


def test_mixed_dns_answer_is_rejected(monkeypatch):
    answers = [(socket.AF_INET, 1, 6, "", (ip, 443)) for ip in ("93.184.215.14", "10.0.0.5")]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answers)
    with pytest.raises(tv.TargetError):
        tv.resolve(tv.parse_target("https://campuran.example"))


def test_scope():
    origin = tv.parse_target("https://example.com")
    assert tv.same_scope(origin, tv.parse_target("https://www.example.com/a"))
    assert not tv.same_scope(origin, tv.parse_target("https://example.com.evil.example"))
    assert not tv.same_scope(origin, tv.parse_target("https://lain.example.com"))
