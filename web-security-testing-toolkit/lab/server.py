"""Dua situs latihan lokal: satu sengaja kurang aman, satu dikonfigurasi aman.

Jangan pernah membuka server ini ke jaringan; keduanya hanya mendengarkan di 127.0.0.1.
"""

import ipaddress
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from flask import Flask, redirect
from werkzeug.serving import make_server

ADDRESS = "127.0.0.1"


@dataclass
class Lab:
    insecure_url: str
    secure_url: str
    ca_file: Path
    servers: list

    def stop(self) -> None:
        for server in self.servers:
            server.shutdown()


def insecure_app() -> Flask:
    """HTTP, tanpa header keamanan, cookie tanpa atribut."""
    app = Flask("lab_kurang_aman")

    @app.get("/")
    def home():
        return "<h1>Situs latihan kurang aman</h1>", 200, [("Set-Cookie", "session_id=nilai-rahasia; Path=/"), ("Set-Cookie", "tema=gelap; Path=/")]

    @app.get("/loop")
    def loop():
        return redirect("/loop2")

    @app.get("/loop2")
    def loop2():
        return redirect("/loop")

    @app.get("/langkah/<int:n>")
    def steps(n: int):
        return redirect(f"/langkah/{n + 1}")

    @app.get("/internal")
    def internal():
        return redirect("http://169.254.169.254/latest/meta-data/")

    @app.get("/luar")
    def outside():
        return redirect("https://example.com/")

    @app.get("/lambat")
    def slow():
        time.sleep(3)
        return "terlambat"

    return app


def secure_app() -> Flask:
    """HTTPS dengan header dan cookie yang dianjurkan."""
    app = Flask("lab_aman")

    @app.get("/")
    def home():
        return "<h1>Situs latihan aman</h1>", 200, {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Set-Cookie": "__Host-session=nilai-rahasia; Path=/; Secure; HttpOnly; SameSite=Lax",
        }

    return app


def make_certificates(folder: Path, days: int = 90) -> tuple[Path, Path, Path]:
    """Buat CA lab dan sertifikat localhost. `days` negatif menghasilkan sertifikat kedaluwarsa."""
    folder.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    def issue(common_name, issuer, issuer_key, key, start, end, extensions):
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        )
        for extension, critical in extensions:
            builder = builder.add_extension(extension, critical)
        return builder.sign(issuer_key, hashes.SHA256())

    def usage(ca):
        return x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, content_commitment=False, key_encipherment=False,
                             data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False)

    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    start = now - timedelta(days=200)
    ca = issue("CA Lab Lokal", "CA Lab Lokal", ca_key, ca_key, start, now + timedelta(days=365),
               [(x509.BasicConstraints(ca=True, path_length=0), True), (usage(True), True)])
    names = x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address(ADDRESS))])
    leaf = issue("localhost", "CA Lab Lokal", ca_key, key, start, now + timedelta(days=days),
                 [(x509.BasicConstraints(ca=False, path_length=None), True), (usage(False), True), (names, False),
                  (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)])

    pem = serialization.Encoding.PEM
    ca_file, cert_file, key_file = folder / "ca.pem", folder / "localhost.pem", folder / "localhost-key.pem"
    ca_file.write_bytes(ca.public_bytes(pem))
    cert_file.write_bytes(leaf.public_bytes(pem))
    key_file.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ca_file, cert_file, key_file


def start_lab(folder: Path, insecure_port: int = 0, secure_port: int = 0, days: int = 90) -> Lab:
    """Jalankan kedua situs di thread latar. Port 0 berarti pilih port kosong."""
    ca_file, cert_file, key_file = make_certificates(Path(folder), days)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    insecure = make_server(ADDRESS, insecure_port, insecure_app(), threaded=True)
    secure = make_server(ADDRESS, secure_port, secure_app(), threaded=True, ssl_context=context)
    for server in (insecure, secure):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return Lab(f"http://localhost:{insecure.server_port}/", f"https://localhost:{secure.server_port}/", ca_file, [insecure, secure])
