"""Menjalankan aplikasi: `python run.py`, atau `python run.py --lab` beserta situs latihan."""

import argparse

from app import create_app
from config import BASE_DIR, Config


def main() -> None:
    parser = argparse.ArgumentParser(description="Web Security Testing Toolkit")
    parser.add_argument("--lab", action="store_true", help="jalankan juga dua situs latihan lokal dan izinkan target lokal")
    args = parser.parse_args()

    overrides = {}
    if args.lab:
        from lab.server import start_lab

        lab = start_lab(BASE_DIR / "instance" / "lab", insecure_port=5101, secure_port=5102)
        overrides = {"LAB_MODE": True, "CA_FILE": str(lab.ca_file), "LAB_URLS": [lab.insecure_url, lab.secure_url]}
        print(f"Situs latihan kurang aman: {lab.insecure_url}")
        print(f"Situs latihan aman:        {lab.secure_url}")

    create_app(overrides).run(host=Config.HOST, port=Config.PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
