"""Evaluasi header keamanan HTTP pada respons akhir."""

import re

from app.rules.engine import COULD_NOT_VERIFY, MISCONFIGURED, NOT_APPLICABLE, NOT_PRESENT, PASS, Check
from app.services.http_checker import REDIRECTS, Response

MIN_HSTS_SECONDS = 180 * 24 * 3600
WEAK_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}
KNOWN_REFERRER = WEAK_REFERRER | {"no-referrer", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}


def _shorten(value: str, limit: int = 300) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def parse_csp(value: str) -> dict[str, list[str]]:
    """Directive pertama yang berlaku bila ada duplikat, sesuai spesifikasi CSP."""
    policy = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            policy.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return policy


def check_hsts(response: Response) -> Check:
    rule = "HDR-HSTS"
    if response.target.scheme != "https":
        return Check(rule, NOT_APPLICABLE, "Browser mengabaikan HSTS pada respons HTTP. Aktifkan HTTPS lebih dulu.")
    if response.target.is_ip:
        return Check(rule, NOT_APPLICABLE, "HSTS tidak berlaku untuk alamat IP.")
    values = response.values("Strict-Transport-Security")
    if not values:
        return Check(rule, NOT_PRESENT, "Header Strict-Transport-Security tidak ditemukan pada respons HTTPS.")
    value = values[0]  # browser hanya memproses header pertama
    match = re.search(r"(?:^|;)\s*max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    if not match:
        return Check(rule, MISCONFIGURED, f"max-age tidak ada atau tidak sah: {_shorten(value)}")
    seconds = int(match.group(1))
    if seconds < MIN_HSTS_SECONDS:
        return Check(rule, MISCONFIGURED, f"max-age hanya {seconds // 86400} hari: {_shorten(value)}", "low")
    return Check(rule, PASS, _shorten(value))


def _policies(response: Response) -> list[dict[str, list[str]]]:
    """Setiap header CSP (atau bagian yang dipisah koma) adalah kebijakan terpisah, dan semuanya berlaku."""
    parts = [part for value in response.values("Content-Security-Policy") for part in value.split(",")]
    return [policy for policy in map(parse_csp, parts) if policy]


def _script_problems(policy: dict[str, list[str]]) -> list[str]:
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return ["tidak membatasi skrip (script-src dan default-src tidak ada)"]
    problems = []
    strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    if "'unsafe-inline'" in sources and not strict:
        problems.append("skrip inline diizinkan ('unsafe-inline')")
    if "'strict-dynamic'" not in sources and any(s in ("*", "http:", "https:", "data:") for s in sources):
        problems.append("sumber skrip terlalu luas")
    return problems


def check_csp(response: Response) -> Check:
    rule = "HDR-CSP"
    policies = _policies(response)
    if not policies:
        if response.header("Content-Security-Policy-Report-Only"):
            return Check(rule, NOT_PRESENT, "Hanya ada Content-Security-Policy-Report-Only, yang melaporkan tetapi tidak memblokir.")
        return Check(rule, NOT_PRESENT, "Header Content-Security-Policy tidak ditemukan.")
    evidence = _shorten(response.header("Content-Security-Policy"))
    # Satu kebijakan yang ketat sudah cukup, karena browser menerapkan semuanya sekaligus.
    problems = min((_script_problems(policy) for policy in policies), key=len)
    if problems:
        return Check(rule, MISCONFIGURED, f"{'; '.join(problems).capitalize()}. Nilai: {evidence}")
    return Check(rule, PASS, evidence)


def check_nosniff(response: Response) -> Check:
    value = response.header("X-Content-Type-Options")
    if value is None:
        return Check("HDR-NOSNIFF", NOT_PRESENT, "Header X-Content-Type-Options tidak ditemukan.")
    good = value.split(",")[0].strip().lower() == "nosniff"
    return Check("HDR-NOSNIFF", PASS if good else MISCONFIGURED, _shorten(value))


def check_referrer(response: Response) -> Check:
    value = response.header("Referrer-Policy")
    if value is None:
        return Check("HDR-REFERRER", NOT_PRESENT, "Header Referrer-Policy tidak ditemukan.")
    # Browser memakai nilai terakhir yang dikenalnya.
    known = [v for v in (part.strip().lower() for part in value.split(",")) if v in KNOWN_REFERRER]
    good = known and known[-1] not in WEAK_REFERRER
    return Check("HDR-REFERRER", PASS if good else MISCONFIGURED, _shorten(value))


def check_frame(response: Response) -> Check:
    rule = "HDR-FRAME"
    ancestors = [p["frame-ancestors"] for p in _policies(response) if "frame-ancestors" in p]
    if ancestors:
        # frame-ancestors mengalahkan X-Frame-Options pada browser modern.
        text = "CSP frame-ancestors " + " | ".join(" ".join(a) or "(kosong)" for a in ancestors)
        open_to_all = all(any(s in ("*", "http:", "https:") for s in a) for a in ancestors)
        return Check(rule, MISCONFIGURED if open_to_all else PASS, _shorten(text))
    value = response.header("X-Frame-Options")
    if value is None:
        return Check(rule, NOT_PRESENT, "Tidak ada CSP frame-ancestors maupun X-Frame-Options.")
    options = {v.strip().upper() for v in value.split(",")}
    good = options in ({"DENY"}, {"SAMEORIGIN"})
    return Check(rule, PASS if good else MISCONFIGURED, f"X-Frame-Options: {_shorten(value)}")


def analyze(response: Response, stopped: str | None) -> list[Check]:
    if stopped or response.status in REDIRECTS:
        reason = f"Halaman akhir tidak tercapai. {stopped or 'Redirect tanpa tujuan.'}"
        return [Check(r, COULD_NOT_VERIFY, reason) for r in ("HDR-HSTS", "HDR-CSP", "HDR-NOSNIFF", "HDR-REFERRER", "HDR-FRAME")]
    checks = [check_hsts(response), check_nosniff(response), check_referrer(response)]
    kind = (response.header("Content-Type") or "text/html").split(";")[0].strip().lower()
    if kind in ("text/html", "application/xhtml+xml"):
        return [*checks, check_csp(response), check_frame(response)]
    reason = f"Respons bukan halaman HTML ({kind})."
    return [*checks, Check("HDR-CSP", NOT_APPLICABLE, reason), Check("HDR-FRAME", NOT_APPLICABLE, reason)]
