"""Pengaman HTTP untuk dashboard lokal.

Dashboard tidak memiliki login, jadi hanya boleh diakses dari komputer sendiri:
- TRUSTED_HOSTS menolak header Host asing (mencegah DNS rebinding).
- Permintaan yang mengubah data wajib membawa header khusus, yang tidak dapat
  dikirim oleh formulir atau situs lain tanpa izin CORS (mencegah CSRF).
"""

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def init_app(app: Flask) -> None:
    @app.before_request
    def require_custom_header():
        if request.method not in SAFE_METHODS and request.headers.get("X-Requested-With") != "fetch":
            return jsonify(error="Permintaan ditolak: header X-Requested-With tidak ada."), 403
        return None

    @app.after_request
    def add_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException):
        if request.path.startswith("/api/"):
            return jsonify(error=error.description), error.code
        return error
