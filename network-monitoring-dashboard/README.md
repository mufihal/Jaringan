# Network Monitoring Dashboard

Dashboard web untuk memantau status, latency, dan packet loss perangkat jaringan secara berkala.

![Dashboard dengan enam host simulasi](docs/screenshots/dashboard.png)

## Overview

Status banyak perangkat sulit dilihat dari satu tempat bila setiap host harus di-ping sendiri-sendiri. Aplikasi ini melakukannya secara terjadwal, menyimpan riwayatnya, dan memberi tahu saat sebuah host berhenti menjawab. Sasarannya adalah administrator jaringan kecil, lab, dan mahasiswa.

Aplikasi hanya memantau host yang Anda masukkan. Tidak ada pemindaian jaringan otomatis.

## Features

- Tambah, ubah, jeda, dan hapus host, dengan validasi IP dan hostname
- Probe berkala lewat ping (ICMP) atau koneksi TCP, dengan interval per host
- Status online, offline, atau tidak diketahui (misalnya saat DNS gagal)
- Latency terakhir dan rata-rata, packet loss, serta uptime
- Host yang offline tampil paling atas, lengkap dengan lama gangguan dan sebabnya
- Tabel host dengan pita 40 pemeriksaan terakhir, yang dapat dicari, disaring menurut status, dan diurutkan
- Grafik latency dan packet loss dengan sumbu waktu sejajar untuk 1 jam, 6 jam, 24 jam, dan 7 hari, beserta penanda masa offline dan garis ambang
- Ringkasan jaringan 24 jam: tren latency, uptime, dan probe yang dijawab
- Peringatan dalam aplikasi saat status berubah atau latency melewati ambang
- Ekspor ringkasan ke CSV
- Tema terang dan gelap, mengikuti pengaturan sistem atau dipilih sendiri, dan tampilan yang menyesuaikan layar ponsel

## Architecture

![Diagram arsitektur](docs/architecture.png)

Scheduler berjalan di thread latar dan menyerahkan probe ke beberapa worker, sehingga host yang lambat tidak menahan halaman web maupun host lain. Hasil probe dan peringatan disimpan dalam satu transaksi.

| Tabel | Isi |
|---|---|
| `hosts` | Host, metode probe, interval, dan ambang latency |
| `probe_results` | Satu baris per pemeriksaan: status, latency, jumlah probe terkirim dan dijawab |
| `alerts` | Perubahan status dan ambang yang terlampaui |

### Project Structure

```text
network-monitoring-dashboard/
├── run.py              menjalankan aplikasi (--demo untuk data simulasi)
├── config.py           membaca pengaturan dari .env
├── app/
│   ├── models/         skema dan koneksi SQLite
│   ├── routes/         halaman web dan API
│   ├── services/       probe, scheduler, peringatan, dan metrik
│   ├── static/         CSS, JavaScript, ikon, dan pustaka
│   └── templates/      halaman HTML
├── scripts/            pembuat data demo
├── tests/              pengujian otomatis
└── docs/               diagram dan screenshot
```

## Tech Stack

Python, Flask, SQLite, Bootstrap 5, Chart.js 4, dan pytest. Aset frontend disertakan, jadi dashboard berjalan tanpa internet.

## Requirements

- Python 3.11 atau lebih baru
- Windows 10/11, Linux, atau macOS

## Installation

Perintah berikut untuk PowerShell di Windows. Jalankan dari terminal VS Code di dalam folder `network-monitoring-dashboard`.

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python run.py
```

Di Linux atau macOS, ganti `py` dengan `python3`, `.venv\Scripts\python` dengan `.venv/bin/python`, dan `copy` dengan `cp`.

Buka <http://127.0.0.1:5000>. Hentikan aplikasi dengan `Ctrl+C`.

## Configuration

Semua pengaturan bersifat opsional dan ada di file `.env`. Jalankan ulang aplikasi setelah mengubahnya.

| Variabel | Bawaan | Fungsi |
|---|---|---|
| `HOST` | `127.0.0.1` | Alamat tempat aplikasi mendengarkan |
| `PORT` | `5000` | Port web |
| `DATABASE_PATH` | `instance/monitor.db` | Lokasi database; kosongkan untuk memakai bawaan |
| `PROBES_PER_CYCLE` | `4` | Jumlah probe dalam satu pemeriksaan |
| `PROBE_TIMEOUT_SECONDS` | `1` | Batas waktu tiap probe, dalam detik |
| `RETENTION_DAYS` | `30` | Riwayat yang lebih tua dari ini dihapus otomatis |

## Usage

Untuk mencoba dengan data simulasi 24 jam, tanpa mengirim probe apa pun:

```powershell
.venv\Scripts\python run.py --demo
```

Untuk pemantauan nyata, jalankan tanpa `--demo` lalu pilih **Tambah host**. Contoh awal yang aman adalah `127.0.0.1` atau alamat router Anda sendiri. Bila perangkat memblokir ping, pilih **Koneksi TCP** dan isi port layanannya, misalnya 443.

Database pemantauan ada di `instance/monitor.db`; mode demo memakai file terpisah.

## API

Semua alamat di bawah `/api` dan menjawab dalam JSON, kecuali ekspor. Permintaan selain GET wajib membawa header `X-Requested-With: fetch`, untuk mencegah situs lain mengirim perintah lewat browser Anda.

| Metode | Alamat | Fungsi |
|---|---|---|
| GET | `/overview` | Ringkasan, daftar host, dan peristiwa terbaru |
| POST | `/hosts` | Tambah host |
| PUT | `/hosts/<id>` | Ubah host |
| DELETE | `/hosts/<id>` | Hapus host beserta riwayatnya |
| POST | `/hosts/<id>/check` | Periksa sekarang |
| GET | `/hosts/<id>/history?range=24h` | Riwayat satu host |
| POST | `/alerts/<id>/acknowledge` | Tandai satu peristiwa sudah dibaca |
| POST | `/alerts/acknowledge-all` | Tandai semua sudah dibaca |
| GET | `/export.csv?range=7d` | Ekspor ringkasan |

Nilai `range` adalah `1h`, `6h`, `24h`, atau `7d`.

## Screenshots / Demo

![Detail host](docs/screenshots/host-detail.png)

![Dashboard dengan tema gelap](docs/screenshots/dashboard-gelap.png)

## Testing

```powershell
.venv\Scripts\python -m pytest
```

Yang diuji: validasi alamat, pembacaan keluaran ping Windows dan Linux, perhitungan packet loss, timeout, aturan peringatan, agregasi metrik, penyimpanan riwayat, dan API.

## Troubleshooting

| Masalah | Solusi |
|---|---|
| `py` tidak dikenali | Pasang Python dari [python.org](https://www.python.org/downloads/), atau coba `python` sebagai pengganti `py`. |
| Port 5000 sudah dipakai | Ubah `PORT` di `.env`, lalu buka alamat dengan port baru itu. |
| Tampilan lama masih muncul setelah pembaruan | Jalankan ulang aplikasi, lalu tekan `Ctrl+F5` di browser. |
| Host tampil offline padahal menyala | Perangkat mungkin memblokir ping. Ubah metode probe menjadi **Koneksi TCP**. |
| **Periksa sekarang** ditolak | Mode demo tidak mengirim probe. Jalankan tanpa `--demo`. |

## Security & Ethics

- Pantau hanya perangkat milik sendiri atau yang pemantauannya sudah diizinkan.
- Ping dijalankan tanpa shell, dan menerima IP hasil resolusi DNS, bukan teks dari pengguna.
- Dashboard tidak memiliki login. Karena itu ia hanya mendengarkan di `127.0.0.1` dan menolak header `Host` lain. Jangan mengubah `HOST` tanpa menambahkan autentikasi.

## Limitations

- Status offline tidak selalu berarti perangkat mati; firewall dapat memblokir ICMP.
- Mode ICMP membaca hasil perintah `ping` sistem, jadi angkanya sama dengan ping manual. Di Windows resolusinya 1 ms, dan `<1ms` dicatat sebagai 0,5 ms.
- Mode TCP mengukur waktu membuka koneksi, sehingga dapat sedikit berbeda dari ping.
- Pemantauan berhenti saat aplikasi ditutup. Aplikasi ini proyek pembelajaran, bukan pengganti sistem monitoring produksi.

## Roadmap

- Metrik SNMP dengan pengelolaan kredensial yang aman
- Notifikasi lewat email atau webhook
- Image Docker

## License

MIT, lihat [LICENSE](LICENSE). Pustaka di `app/static/vendor` memakai lisensinya masing-masing.
