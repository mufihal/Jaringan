"""Koneksi TLS dan pemeriksaan sertifikat."""

import ssl
from datetime import datetime, timezone

import certifi
from cryptography import x509

from app.rules.engine import COULD_NOT_VERIFY, MISCONFIGURED, NOT_APPLICABLE, PASS, Check

EXPIRY_WARNING_DAYS = 14


def make_context(ca_file: str | None, verify: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if verify:
        # Windows baru mengunduh sebagian root CA saat dibutuhkan, jadi daftar Mozilla ikut dipakai.
        context.load_verify_locations(certifi.where())
        if ca_file:
            context.load_verify_locations(ca_file)
    else:
        # Hanya dipakai setelah verifikasi gagal, agar isi sertifikat dan header tetap dapat dilaporkan.
        # Tidak ada kredensial atau data pengguna yang dikirim lewat koneksi ini.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _name(name: x509.Name) -> str:
    return name.rfc4514_string() or "(kosong)"


def describe(sock: ssl.SSLSocket, verify_error: str | None) -> dict:
    """Ringkas sertifikat dari koneksi yang sudah terbuka."""
    info = {"verified": verify_error is None, "error": verify_error, "protocol": sock.version()}
    try:
        cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            hosts = [str(name.value) for name in names][:20]
        except x509.ExtensionNotFound:
            hosts = []
        info.update(
            subject=_name(cert.subject), issuer=_name(cert.issuer), hosts=hosts,
            not_before=cert.not_valid_before_utc.isoformat(), not_after=cert.not_valid_after_utc.isoformat(),
        )
    except (ValueError, TypeError):
        info["parse_error"] = "Isi sertifikat tidak dapat dibaca."
    return info


def analyze(tls: dict | None, now: datetime | None = None) -> list[Check]:
    if tls is None:
        reason = "Tidak ada koneksi HTTPS yang diperiksa."
        return [Check("TLS-VALID", NOT_APPLICABLE, reason), Check("TLS-EXPIRY", NOT_APPLICABLE, reason)]
    checks = []
    if tls["verified"]:
        checks.append(Check("TLS-VALID", PASS, f"Sertifikat tervalidasi. Penerbit: {tls.get('issuer', 'tidak terbaca')}."))
    else:
        checks.append(Check("TLS-VALID", MISCONFIGURED, f"Verifikasi gagal: {tls['error']}. Penerbit: {tls.get('issuer', 'tidak terbaca')}."))
    if "not_after" not in tls:
        checks.append(Check("TLS-EXPIRY", COULD_NOT_VERIFY, tls["parse_error"]))
        return checks
    expires = datetime.fromisoformat(tls["not_after"])
    days = (expires - (now or datetime.now(timezone.utc))).days
    if days < 0:
        checks.append(Check("TLS-EXPIRY", MISCONFIGURED, f"Kedaluwarsa sejak {expires:%Y-%m-%d}.", "high"))
    else:
        status = MISCONFIGURED if days < EXPIRY_WARNING_DAYS else PASS
        checks.append(Check("TLS-EXPIRY", status, f"Berlaku sampai {expires:%Y-%m-%d}, tersisa {days} hari."))
    return checks
