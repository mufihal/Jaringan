"""Katalog aturan pemeriksaan. Naikkan RULES_VERSION setiap kali isinya berubah."""

from dataclasses import dataclass

RULES_VERSION = "1.0"
MDN = "https://developer.mozilla.org/docs/Web/HTTP/Reference/Headers/"
CHEATSHEET = "https://cheatsheetseries.owasp.org/cheatsheets/"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    description: str
    severity: str
    impact: str
    recommendation: str
    reference_url: str


_ALL = [
    Rule("TRANSPORT-HTTPS", "Halaman disajikan lewat HTTPS", "Respons akhir harus memakai HTTPS.", "high",
         "Isi halaman, formulir, dan cookie dapat dibaca atau diubah oleh pihak di jalur jaringan.",
         "Pasang sertifikat TLS dan sajikan seluruh situs lewat HTTPS.",
         CHEATSHEET + "Transport_Layer_Security_Cheat_Sheet.html"),
    Rule("TRANSPORT-REDIRECT", "HTTP dialihkan ke HTTPS", "Permintaan ke HTTP harus dialihkan ke HTTPS.", "medium",
         "Pengunjung yang membuka alamat http:// tetap memakai koneksi tanpa enkripsi.",
         "Alihkan semua permintaan HTTP ke alamat HTTPS yang sama dengan status 301 atau 308.",
         CHEATSHEET + "Transport_Layer_Security_Cheat_Sheet.html"),
    Rule("TLS-VALID", "Sertifikat TLS tepercaya", "Rantai kepercayaan, nama host, dan masa berlaku sertifikat harus sah.", "high",
         "Browser menampilkan peringatan, dan pengunjung tidak dapat memastikan server yang dihubungi asli.",
         "Periksa masa berlaku, nama host, dan rantai sertifikat, lalu pasang sertifikat dari CA tepercaya.",
         CHEATSHEET + "Transport_Layer_Security_Cheat_Sheet.html"),
    Rule("TLS-EXPIRY", "Sisa masa berlaku sertifikat", "Sertifikat sebaiknya masih berlaku lebih dari 14 hari.", "medium",
         "Situs akan menampilkan peringatan keamanan setelah sertifikat kedaluwarsa.",
         "Perbarui sertifikat dan aktifkan pembaruan otomatis.",
         "https://letsencrypt.org/docs/integration-guide/"),
    Rule("HDR-HSTS", "Strict-Transport-Security (HSTS)", "HSTS meminta browser selalu memakai HTTPS.", "medium",
         "Kunjungan berikutnya masih dapat dimulai lewat HTTP dan disadap sebelum dialihkan.",
         "Evaluasi HSTS dengan max-age minimal 180 hari. Pastikan semua subdomain siap HTTPS sebelum memakai includeSubDomains.",
         MDN + "Strict-Transport-Security"),
    Rule("HDR-CSP", "Content-Security-Policy", "CSP membatasi sumber skrip dan konten lain.", "low",
         "Tidak otomatis berarti rentan, tetapi tidak ada lapisan tambahan bila terjadi XSS.",
         "Susun CSP sesuai kebutuhan aplikasi. Mulai dengan Content-Security-Policy-Report-Only, lalu hindari 'unsafe-inline' untuk skrip.",
         MDN + "Content-Security-Policy"),
    Rule("HDR-NOSNIFF", "X-Content-Type-Options", "Nilai nosniff mencegah browser menebak tipe konten.", "low",
         "Browser dapat menafsirkan file sebagai skrip atau gaya yang tidak dimaksudkan.",
         "Kirim X-Content-Type-Options: nosniff pada semua respons.",
         MDN + "X-Content-Type-Options"),
    Rule("HDR-REFERRER", "Referrer-Policy", "Mengatur informasi URL yang dikirim ke situs lain.", "low",
         "Tanpa kebijakan eksplisit, situs bergantung pada bawaan browser; URL lengkap dapat bocor pada browser lama.",
         "Kirim Referrer-Policy: strict-origin-when-cross-origin atau yang lebih ketat.",
         MDN + "Referrer-Policy"),
    Rule("HDR-FRAME", "Perlindungan frame", "CSP frame-ancestors atau X-Frame-Options membatasi penyematan halaman.", "medium",
         "Halaman dapat disematkan di situs lain dan dipakai untuk clickjacking.",
         "Kirim CSP frame-ancestors 'self' atau 'none'. Tambahkan X-Frame-Options untuk browser lama.",
         CHEATSHEET + "Clickjacking_Defense_Cheat_Sheet.html"),
    Rule("COOKIE-SECURE", "Cookie memakai Secure", "Cookie hanya boleh dikirim lewat HTTPS.", "medium",
         "Cookie berpotensi terkirim melalui koneksi non-HTTPS.",
         "Tambahkan atribut Secure pada semua cookie.",
         MDN + "Set-Cookie"),
    Rule("COOKIE-HTTPONLY", "Cookie memakai HttpOnly", "Cookie sesi tidak boleh terbaca JavaScript.", "medium",
         "Cookie dapat diakses JavaScript, sehingga XSS dapat mencuri sesi.",
         "Tambahkan HttpOnly, kecuali pada cookie yang memang harus dibaca JavaScript.",
         MDN + "Set-Cookie"),
    Rule("COOKIE-SAMESITE", "Cookie memakai SameSite", "SameSite membatasi pengiriman cookie dari situs lain.", "low",
         "Perilaku bergantung pada bawaan browser, dan perlindungan terhadap CSRF berkurang.",
         "Tetapkan SameSite=Lax atau Strict. Nilai None hanya sah bersama Secure.",
         MDN + "Set-Cookie"),
]
RULES = {rule.rule_id: rule for rule in _ALL}
