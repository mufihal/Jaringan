# Network Packet Analyzer

Aplikasi web untuk membaca file PCAP/PCAPNG dan merangkum protokol, alamat, port, serta pola waktunya.

![Hasil analisis file contoh](docs/screenshots/session.png)

## Overview

File capture berisi ribuan paket yang sulit dipahami secara ringkas. Aplikasi ini mengubahnya menjadi metadata yang dapat disaring, diurutkan, dan diekspor. Sasarannya adalah pelajar jaringan dan siapa pun yang perlu gambaran cepat sebelum membuka Wireshark.

Hanya metadata yang disimpan. Payload tidak pernah masuk ke database.

## Features

- Unggah PCAP/PCAPNG dengan validasi ekstensi, isi, dan ukuran
- Pengenalan Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS, SSH, QUIC, DHCP, NTP, dan lainnya
- Tabel paket dengan halaman dan pengurutan. Detail tiap lapisan terbuka di sampingnya, dan panah atas atau bawah memindahkan pilihan
- Filter protokol, IP, port, dan rentang waktu yang dapat digabung
- Protokol, alamat tersibuk, dan port layanan yang dapat diklik untuk menyaring
- Grafik waktu menurut jenis protokol; klik satu batang untuk melihat paket pada rentang itu
- Ekspor CSV dan JSON sesuai filter
- Indikator sederhana untuk pola mirip port scan
- Tema terang dan gelap, mengikuti pengaturan sistem atau dipilih sendiri, dan tampilan yang menyesuaikan layar ponsel

## Architecture

![Diagram arsitektur](docs/architecture.png)

File ditulis ke folder sementara, dibaca bertahap oleh Scapy di thread latar, lalu dihapus begitu selesai, termasuk bila gagal. Jumlah paket dan lama pemrosesan dibatasi lewat `.env`.

| Tabel | Isi |
|---|---|
| `capture_sessions` | Nama file, waktu, jumlah paket, dan status |
| `packets` | Metadata paket yang sudah diseragamkan |
| `protocol_stats` | Jumlah paket dan byte per protokol |

### Project Structure

```text
network-packet-analyzer/
├── run.py              menjalankan aplikasi
├── config.py           membaca pengaturan dari .env
├── app/
│   ├── models/         skema dan koneksi SQLite
│   ├── parsers/        pengenalan protokol tiap paket
│   ├── routes/         halaman web dan API
│   ├── services/       unggahan, pemrosesan, filter, dan statistik
│   ├── static/         CSS, JavaScript, ikon, dan pustaka
│   └── templates/      halaman HTML
├── sample_data/        file PCAP contoh
├── scripts/            pembuat file contoh
├── tests/              pengujian otomatis
└── docs/               diagram dan screenshot
```

## Tech Stack

Python, Flask, Scapy, SQLite, Bootstrap 5, Chart.js 4, dan pytest. Aset frontend disertakan, jadi aplikasi berjalan tanpa internet.

## Requirements

- Python 3.11 atau lebih baru
- Windows 10/11, Linux, atau macOS
- Npcap atau Wireshark tidak diperlukan karena aplikasi hanya membaca file

## Installation

Perintah berikut untuk PowerShell di Windows. Jalankan dari terminal VS Code di dalam folder `network-packet-analyzer`.

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python run.py
```

Di Linux atau macOS, ganti `py` dengan `python3`, `.venv\Scripts\python` dengan `.venv/bin/python`, dan `copy` dengan `cp`.

Buka <http://127.0.0.1:5001>. Hentikan aplikasi dengan `Ctrl+C`.

## Configuration

Semua pengaturan bersifat opsional dan ada di file `.env`. Jalankan ulang aplikasi setelah mengubahnya.

| Variabel | Bawaan | Fungsi |
|---|---|---|
| `HOST` | `127.0.0.1` | Alamat tempat aplikasi mendengarkan |
| `PORT` | `5001` | Port web |
| `DATABASE_PATH` | `instance/analyzer.db` | Lokasi database; kosongkan untuk memakai bawaan |
| `MAX_UPLOAD_MB` | `25` | Ukuran unggahan terbesar |
| `MAX_PACKETS` | `100000` | Jumlah paket yang dianalisis per file |
| `MAX_PARSE_SECONDS` | `120` | Batas waktu pemrosesan, dalam detik |

## Usage

Pilih **Coba file contoh** untuk menganalisis [sample_data/lab-sintetis.pcap](sample_data/lab-sintetis.pcap), atau unggah capture sendiri. Klik batang grafik, protokol, alamat, atau port untuk menyaring daftar paket, dan klik sekali lagi untuk melepasnya. Klik satu baris untuk membuka detailnya, lalu tekan `Esc` untuk menutup.

File contoh seluruhnya buatan dan memakai alamat dokumentasi. Untuk membuatnya ulang:

```powershell
.venv\Scripts\python -m scripts.make_sample
```

## API

Semua alamat di bawah `/api` dan menjawab dalam JSON, kecuali ekspor. Permintaan selain GET wajib membawa header `X-Requested-With: fetch`, untuk mencegah situs lain mengirim perintah lewat browser Anda.

| Metode | Alamat | Fungsi |
|---|---|---|
| GET | `/sessions` | Daftar sesi |
| POST | `/sessions` | Unggah file pada field `file` |
| POST | `/sessions/sample` | Analisis file contoh |
| GET | `/sessions/<id>` | Status satu sesi |
| DELETE | `/sessions/<id>` | Hapus sesi |
| GET | `/sessions/<id>/statistics` | Statistik sesi |
| GET | `/sessions/<id>/packets` | Daftar paket per halaman |
| GET | `/sessions/<id>/packets/<nomor>` | Detail satu paket |
| GET | `/sessions/<id>/export.csv` | Ekspor CSV, atau `export.json` untuk JSON |

Daftar paket dan ekspor menerima filter `protocol`, `ip`, `src_ip`, `dst_ip`, `port`, `time_from`, dan `time_to`. Waktunya dalam detik sejak paket pertama. Contoh: `/api/sessions/1/packets?protocol=DNS&port=53`.

## Screenshots / Demo

![Detail paket sebagai lapisan yang saling membungkus](docs/screenshots/packet-detail.png)

Lihat juga [halaman utama](docs/screenshots/index.png).

## Testing

```powershell
.venv\Scripts\python -m pytest
```

Yang diuji: pengenalan protokol, file kosong, rusak, terlalu besar, dan bukan capture, batas paket dan waktu, gabungan filter, statistik, ekspor, serta jaminan bahwa payload tidak bocor.

Jumlah paket per protokol pada file contoh juga dibandingkan dengan TShark, dan hasilnya sama: 428 TCP, 144 TLS, 28 DNS, 28 HTTP, 24 ICMP, 6 ICMPv6, 4 ARP, 2 SSH, dan 1 NTP.

## Troubleshooting

| Masalah | Solusi |
|---|---|
| `py` tidak dikenali | Pasang Python dari [python.org](https://www.python.org/downloads/), atau coba `python` sebagai pengganti `py`. |
| Port 5001 sudah dipakai | Ubah `PORT` di `.env`, lalu buka alamat dengan port baru itu. |
| Tampilan lama masih muncul setelah pembaruan | Jalankan ulang aplikasi, lalu tekan `Ctrl+F5` di browser. |
| File ditolak karena terlalu besar | Naikkan `MAX_UPLOAD_MB`, atau potong capture di Wireshark. |
| Hanya sebagian paket yang tampil | Batas paket atau waktu tercapai. Naikkan `MAX_PACKETS` atau `MAX_PARSE_SECONDS`. |

## Security & Ethics

- Analisis hanya trafik dari jaringan sendiri atau lab yang berizin.
- Jangan mengunggah capture asli ke GitHub. `.gitignore` menolak semua file capture di luar `sample_data`.
- Metadata tetap dapat bersifat pribadi, misalnya nama domain yang dikunjungi. Hapus sesi yang tidak diperlukan.
- Query string HTTP dibuang karena dapat memuat token.
- Aplikasi tidak memiliki login dan hanya mendengarkan di `127.0.0.1`.

## Limitations

- Isi trafik terenkripsi seperti HTTPS tidak dapat dibaca.
- HTTP, TLS, dan SSH dikenali dari awal tiap segmen. Segmen lanjutan tampil sebagai TCP karena aliran TCP tidak dirakit ulang.
- DHCP, NTP, SNMP, dan SSDP dikenali dari nomor port, jadi bisa keliru.
- Indikator port scan memakai ambang 20 port dan bukan bukti serangan.
- Secara bawaan hanya 100.000 paket pertama yang dianalisis.

## Roadmap

- Live capture pada interface yang dipilih, dengan izin dan tombol mulai/berhenti
- Indikator lonjakan koneksi
- Perbandingan dua sesi

## License

MIT, lihat [LICENSE](LICENSE). Pustaka di `app/static/vendor` memakai lisensinya masing-masing.
