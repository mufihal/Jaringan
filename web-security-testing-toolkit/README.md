# Web Security Testing Toolkit

Pemeriksa konfigurasi keamanan web yang tidak merusak: HTTPS, sertifikat TLS, header keamanan, dan cookie.

![Hasil pemeriksaan situs latihan](docs/screenshots/scan.png)

## Overview

Memeriksa konfigurasi keamanan web secara manual lambat dan mudah terlewat. Alat ini mengirim beberapa permintaan GET biasa, lalu menyusun temuan dengan bukti, dampak, prioritas, dan rekomendasi. Sasarannya adalah developer yang ingin memeriksa situsnya sendiri.

Ini bukan alat eksploitasi. Tidak ada brute force, fuzzing, atau percobaan melewati autentikasi.

## Features

- Validasi target dan pencatatan pemberi izin
- HTTPS dan pengalihan HTTP ke HTTPS
- Sertifikat: penerbit, subjek, masa berlaku, dan validitas rantai
- HSTS, CSP, X-Content-Type-Options, Referrer-Policy, dan perlindungan frame
- Secure, HttpOnly, dan SameSite pada cookie
- Peta dua belas pemeriksaan dalam satu pandangan, dengan tautan ke setiap perbaikan
- Temuan diurutkan menurut prioritas, dengan contoh konfigurasi yang dapat disalin
- Laporan HTML mandiri yang dapat diunduh atau dicetak ke PDF dari browser
- Riwayat pemeriksaan, perbandingan jumlah temuan dengan hasil sebelumnya, serta versi alat dan aturan
- Dua situs latihan lokal, satu aman dan satu kurang aman
- Tema terang dan gelap, mengikuti pengaturan sistem atau dipilih sendiri, dan tampilan yang menyesuaikan layar ponsel

Setiap pemeriksaan berakhir dengan salah satu status berikut:

| Status | Arti |
|---|---|
| Lolos (`pass`) | Sesuai anjuran |
| Tidak ada (`not_present`) | Perlindungan tidak ditemukan |
| Perlu diperbaiki (`misconfigured`) | Ada, tetapi nilainya lemah atau salah |
| Tidak berlaku (`not_applicable`) | Tidak relevan, misalnya HSTS pada HTTP |
| Tidak dapat diverifikasi (`could_not_verify`) | Tidak ada cukup bukti untuk menilai |

## Architecture

![Diagram arsitektur](docs/architecture.png)

Pemeriksaan berjalan di thread latar, paling banyak dua sekaligus. Aturan ada di `app/rules/catalog.py` dan disalin ke database saat aplikasi mulai.

| Tabel | Isi |
|---|---|
| `scan_targets` | URL dan pemberi izin |
| `scan_runs` | Waktu, status, versi alat dan aturan |
| `findings` | Hasil tiap aturan beserta bukti dan rekomendasi |
| `rules` | Katalog pemeriksaan |

### Project Structure

```text
web-security-testing-toolkit/
├── run.py              menjalankan aplikasi (--lab untuk situs latihan)
├── config.py           membaca pengaturan dari .env
├── app/
│   ├── models/         skema dan koneksi SQLite
│   ├── routes/         halaman web dan API
│   ├── rules/          katalog dan mesin aturan
│   ├── services/       validasi target, HTTP, TLS, header, cookie, dan laporan
│   ├── static/         CSS, JavaScript, ikon, dan pustaka
│   └── templates/      halaman HTML dan laporan
├── lab/                dua situs latihan lokal
├── tests/              pengujian otomatis
└── docs/               diagram dan screenshot
```

## Tech Stack

Python, Flask, SQLite, cryptography, Bootstrap 5, dan pytest. HTTP client memakai pustaka standar Python agar koneksi dapat dikunci ke IP yang sudah diperiksa.

## Requirements

- Python 3.11 atau lebih baru
- Windows 10/11, Linux, atau macOS

## Installation

Perintah berikut untuk PowerShell di Windows. Jalankan dari terminal VS Code di dalam folder `web-security-testing-toolkit`.

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python run.py --lab
```

Di Linux atau macOS, ganti `py` dengan `python3`, `.venv\Scripts\python` dengan `.venv/bin/python`, dan `copy` dengan `cp`.

Buka <http://127.0.0.1:5002>. Hentikan aplikasi dengan `Ctrl+C`.

## Configuration

Semua pengaturan bersifat opsional dan ada di file `.env`. Jalankan ulang aplikasi setelah mengubahnya.

| Variabel | Bawaan | Fungsi |
|---|---|---|
| `HOST` | `127.0.0.1` | Alamat tempat aplikasi mendengarkan |
| `PORT` | `5002` | Port web |
| `DATABASE_PATH` | `instance/toolkit.db` | Lokasi database; kosongkan untuk memakai bawaan |
| `LAB_MODE` | `0` | `1` mengizinkan target localhost dan jaringan privat |
| `CA_FILE` | kosong | File PEM berisi CA tambahan yang dipercaya |
| `REQUEST_TIMEOUT_SECONDS` | `8` | Batas waktu permintaan, dalam detik |
| `MAX_REDIRECTS` | `5` | Jumlah pengalihan yang diikuti |

## Usage

Dengan `--lab`, dua situs latihan ikut berjalan di komputer Anda:

- `http://localhost:5101/` sengaja kurang aman dan menghasilkan 9 temuan.
- `https://localhost:5102/` dikonfigurasi aman dan tidak menghasilkan temuan.

Untuk memeriksa situs publik milik sendiri, jalankan `run.py` tanpa `--lab`. Port yang didukung adalah 80, 443, 8080, dan 8443.

## API

Semua alamat di bawah `/api` dan menjawab dalam JSON, kecuali ekspor. Permintaan selain GET wajib membawa header `X-Requested-With: fetch`, untuk mencegah situs lain mengirim perintah lewat browser Anda.

| Metode | Alamat | Fungsi |
|---|---|---|
| POST | `/scans` | Mulai pemeriksaan |
| GET | `/scans/<id>` | Status dan hasil pemeriksaan |

Laporan ada di `/scans/<id>/report`. Tambahkan `?download=1` untuk mengunduhnya.

## Screenshots / Demo

[Halaman utama](docs/screenshots/index.png) dan [contoh laporan](docs/screenshots/report.png).

## Testing

```powershell
.venv\Scripts\python -m pytest
```

Yang diuji: URL tidak sah, redirect loop, timeout, sertifikat tidak tepercaya dan kedaluwarsa, redirect ke alamat internal, pergantian jawaban DNS, nilai header dan cookie, serta laporan. Semua pengujian berjalan terhadap situs latihan lokal.

## Troubleshooting

| Masalah | Solusi |
|---|---|
| `py` tidak dikenali | Pasang Python dari [python.org](https://www.python.org/downloads/), atau coba `python` sebagai pengganti `py`. |
| Port 5002 sudah dipakai | Ubah `PORT` di `.env`, lalu buka alamat dengan port baru itu. |
| Tampilan lama masih muncul setelah pembaruan | Jalankan ulang aplikasi, lalu tekan `Ctrl+F5` di browser. |
| Target localhost atau IP privat ditolak | Jalankan dengan `--lab`, atau isi `LAB_MODE=1` untuk jaringan sendiri. |
| Situs latihan tidak bisa dijalankan | Pastikan port 5101 dan 5102 tidak dipakai aplikasi lain. |

## Security & Ethics

Periksa hanya situs milik sendiri atau yang memberi izin tertulis.

Pengamanan pada alat ini sendiri:

- Alamat localhost, privat, link-local, dan khusus ditolak, kecuali loopback dan jaringan privat dalam mode lab.
- Hostname diterjemahkan satu kali per permintaan, dan koneksi dibuka ke IP yang sudah diperiksa, sehingga DNS rebinding tidak berpengaruh.
- Redirect divalidasi ulang dan hanya diikuti di host yang sama, dengan atau tanpa `www`.
- Jumlah redirect, waktu, dan pemeriksaan bersamaan dibatasi. Body respons tidak dibaca.
- Nilai cookie dan query string tidak disimpan.
- Bila sertifikat gagal diverifikasi, alat membuka ulang koneksi tanpa verifikasi hanya untuk membaca sertifikat dan header.

## Limitations

- Hanya satu halaman yang diperiksa, tanpa login dan tanpa menjalankan JavaScript.
- Hasil tanpa temuan tidak berarti situs bebas kerentanan.
- CSP hanya dinilai dari pola umum yang lemah. Versi dan cipher TLS lama tidak diuji.
- Cookie sesi dikenali dari namanya, jadi prioritasnya perlu ditinjau.
- Koneksi dibuka langsung, sehingga alat tidak bekerja di jaringan yang mewajibkan proxy.

## Roadmap

- OWASP ZAP passive scan sebagai worker terpisah
- Ekspor PDF langsung
- Perbandingan dua hasil pemeriksaan

## License

MIT, lihat [LICENSE](LICENSE). Pustaka di `app/static/vendor` memakai lisensinya masing-masing.
