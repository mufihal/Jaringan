from datetime import datetime, timezone

import pytest

from app.services import cookie_analyzer, header_analyzer, tls_checker
from app.services.http_checker import Response
from app.services.target_validation import Target


def response(headers=(), scheme="https", status=200):
    return Response(Target(scheme, "situs.example", 443, "/"), status, list(headers))


def statuses(checks):
    return {check.rule_id: check.status for check in checks}


@pytest.mark.parametrize("rule,header,value,status", [
    ("HDR-HSTS", "Strict-Transport-Security", "max-age=31536000; includeSubDomains", "pass"),
    ("HDR-HSTS", "strict-transport-security", "max-age=0", "misconfigured"),
    ("HDR-HSTS", "Strict-Transport-Security", "includeSubDomains", "misconfigured"),
    ("HDR-CSP", "Content-Security-Policy", "default-src 'self'", "pass"),
    ("HDR-CSP", "Content-Security-Policy", "script-src 'self' 'unsafe-inline'", "misconfigured"),
    ("HDR-CSP", "Content-Security-Policy", "script-src 'nonce-abc' 'unsafe-inline'", "pass"),
    ("HDR-CSP", "Content-Security-Policy", "default-src *", "misconfigured"),
    ("HDR-CSP", "Content-Security-Policy", "img-src 'self'", "misconfigured"),
    ("HDR-CSP", "Content-Security-Policy", "img-src 'self', script-src 'self'", "pass"),
    ("HDR-CSP", "Content-Security-Policy-Report-Only", "default-src 'self'", "not_present"),
    ("HDR-NOSNIFF", "X-Content-Type-Options", "nosniff", "pass"),
    ("HDR-NOSNIFF", "X-Content-Type-Options", "sniff", "misconfigured"),
    ("HDR-REFERRER", "Referrer-Policy", "no-referrer, strict-origin-when-cross-origin", "pass"),
    ("HDR-REFERRER", "Referrer-Policy", "unsafe-url", "misconfigured"),
    ("HDR-FRAME", "X-Frame-Options", "sameorigin", "pass"),
    ("HDR-FRAME", "X-Frame-Options", "ALLOW-FROM https://a.example", "misconfigured"),
    ("HDR-FRAME", "Content-Security-Policy", "frame-ancestors 'none'", "pass"),
    ("HDR-FRAME", "Content-Security-Policy", "frame-ancestors *", "misconfigured"),
])
def test_header_values(rule, header, value, status):
    assert statuses(header_analyzer.analyze(response([(header, value)]), None))[rule] == status


def test_missing_headers():
    assert set(statuses(header_analyzer.analyze(response(), None)).values()) == {"not_present"}


def test_not_applicable_and_could_not_verify():
    assert statuses(header_analyzer.analyze(response(scheme="http"), None))["HDR-HSTS"] == "not_applicable"
    json_reply = statuses(header_analyzer.analyze(response([("Content-Type", "application/json")]), None))
    assert json_reply["HDR-CSP"] == json_reply["HDR-FRAME"] == "not_applicable" and json_reply["HDR-NOSNIFF"] == "not_present"
    assert set(statuses(header_analyzer.analyze(response(status=302), "di luar lingkup")).values()) == {"could_not_verify"}


@pytest.mark.parametrize("headers,expected", [
    (["sid=x; Secure; HttpOnly; SameSite=Lax"], ("pass", "pass", "pass")),
    (["sid=x"], ("not_present", "not_present", "not_present")),
    (["sid=x; HttpOnly; SameSite=None"], ("not_present", "pass", "misconfigured")),
    (["XSRF-TOKEN=x; secure; samesite=strict"], ("pass", "pass", "pass")),
    (["sid=x", "sid=y; Secure; HttpOnly; SameSite=Strict"], ("pass", "pass", "pass")),
    ([], ("not_applicable",) * 3),
])
def test_cookies(headers, expected):
    found = statuses(cookie_analyzer.analyze(headers))
    assert tuple(found[f"COOKIE-{name}"] for name in ("SECURE", "HTTPONLY", "SAMESITE")) == expected


def test_cookie_severity_and_redaction():
    session = cookie_analyzer.analyze(["PHPSESSID=RAHASIA; Path=/"])
    assert session[0].severity == "medium" and "RAHASIA" not in str(session)
    assert cookie_analyzer.analyze(["tema=gelap"])[0].severity == "low"


@pytest.mark.parametrize("not_after,status,severity", [
    ("2026-01-01T00:00:00+00:00", "misconfigured", "high"),
    ("2026-06-10T00:00:00+00:00", "misconfigured", None),
    ("2026-12-01T00:00:00+00:00", "pass", None),
])
def test_certificate_expiry(not_after, status, severity):
    tls = {"verified": True, "error": None, "issuer": "CN=x", "not_after": not_after}
    check = tls_checker.analyze(tls, datetime(2026, 6, 1, tzinfo=timezone.utc))[1]
    assert (check.status, check.severity) == (status, severity)
