"""Evaluasi atribut cookie pada Set-Cookie. Nilai cookie tidak pernah disimpan."""

import re
from dataclasses import dataclass

from app.rules.engine import MISCONFIGURED, NOT_APPLICABLE, NOT_PRESENT, PASS, Check

SESSION_NAME = re.compile(r"sess|sid$|^sid|auth|token|jwt|login|remember", re.IGNORECASE)
# Pola double-submit CSRF memang mengharuskan cookie ini dibaca JavaScript.
CSRF_NAME = re.compile(r"csrf|xsrf", re.IGNORECASE)


@dataclass(frozen=True)
class Cookie:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None

    @property
    def is_session(self) -> bool:
        return bool(SESSION_NAME.search(self.name)) and not CSRF_NAME.search(self.name)


def parse_cookie(header: str) -> Cookie:
    pair, *attributes = header.split(";")
    found = {}
    for attribute in attributes:
        key, _, value = attribute.partition("=")
        found[key.strip().lower()] = value.strip()
    name = pair.partition("=")[0].strip() if "=" in pair else "(tanpa nama)"
    return Cookie(name[:80], "secure" in found, "httponly" in found, found.get("samesite", "").lower() or None)


def analyze(set_cookie_headers: list[str]) -> list[Check]:
    # Cookie yang sama dapat ditetapkan ulang sepanjang redirect; yang terakhir berlaku.
    cookies = list({c.name: c for c in map(parse_cookie, set_cookie_headers)}.values())
    if not cookies:
        reason = "Respons tidak menetapkan cookie."
        return [Check(rule, NOT_APPLICABLE, reason) for rule in ("COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE")]
    return [
        _check("COOKIE-SECURE", "Secure", cookies, [c for c in cookies if not c.secure]),
        _check("COOKIE-HTTPONLY", "HttpOnly", cookies, [c for c in cookies if not c.http_only and not CSRF_NAME.search(c.name)]),
        _samesite(cookies),
    ]


def _check(rule: str, attribute: str, cookies: list[Cookie], bad: list[Cookie]) -> Check:
    if not bad:
        return Check(rule, PASS, f"{len(cookies)} cookie diperiksa: {', '.join(c.name for c in cookies)}.")
    severity = "medium" if any(c.is_session for c in bad) else "low"
    names = ", ".join(c.name + (" (tampak seperti cookie sesi)" if c.is_session else "") for c in bad)
    return Check(rule, NOT_PRESENT, f"Tanpa {attribute}: {names}.", severity)


def _samesite(cookies: list[Cookie]) -> Check:
    rule = "COOKIE-SAMESITE"
    rejected = [c.name for c in cookies if c.same_site == "none" and not c.secure]
    if rejected:
        return Check(rule, MISCONFIGURED, f"SameSite=None tanpa Secure, akan ditolak browser: {', '.join(rejected)}.", "medium")
    missing = [c.name for c in cookies if c.same_site not in ("lax", "strict", "none")]
    if missing:
        return Check(rule, NOT_PRESENT, f"Tanpa SameSite yang sah: {', '.join(missing)}.")
    return Check(rule, PASS, ", ".join(f"{c.name}: {c.same_site.capitalize()}" for c in cookies))
