"""Contoh perbaikan yang siap disalin. Hanya untuk tampilan, tidak memengaruhi penilaian."""

_COOKIE = ("Contoh header respons", "Set-Cookie: session_id=...; Path=/; Secure; HttpOnly; SameSite=Lax")

EXAMPLES = {
    "TRANSPORT-REDIRECT": ("Contoh Nginx", "server {\n    listen 80;\n    server_name situs-anda.example;\n    return 301 https://$host$request_uri;\n}"),
    "HDR-HSTS": ("Contoh header respons", "Strict-Transport-Security: max-age=15552000"),
    "HDR-CSP": ("Contoh header respons untuk uji coba", "Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'none'"),
    "HDR-NOSNIFF": ("Contoh header respons", "X-Content-Type-Options: nosniff"),
    "HDR-REFERRER": ("Contoh header respons", "Referrer-Policy: strict-origin-when-cross-origin"),
    "HDR-FRAME": ("Contoh header respons", "Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: SAMEORIGIN"),
    "COOKIE-SECURE": _COOKIE,
    "COOKIE-HTTPONLY": _COOKIE,
    "COOKIE-SAMESITE": _COOKIE,
}
