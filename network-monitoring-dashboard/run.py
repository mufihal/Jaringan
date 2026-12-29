"""Menjalankan dashboard: `python run.py` atau `python run.py --demo`."""

import argparse
from pathlib import Path

from app import create_app
from config import BASE_DIR, Config


def main() -> None:
    parser = argparse.ArgumentParser(description="Network Monitoring Dashboard")
    parser.add_argument("--demo", action="store_true", help="pakai data simulasi; tidak mengirim probe apa pun")
    args = parser.parse_args()

    overrides = {}
    if args.demo:
        from scripts.seed_demo import seed

        demo_path = BASE_DIR / "instance" / "demo.db"
        for leftover in Path(demo_path.parent).glob("demo.db*"):
            leftover.unlink()
        overrides = {"DATABASE_PATH": str(demo_path), "SCHEDULER_ENABLED": False}
        seed(str(demo_path))

    app = create_app(overrides)
    # threaded=True agar beberapa tab tidak saling menunggu; reloader dimatikan
    # supaya scheduler tidak berjalan dua kali.
    app.run(host=Config.HOST, port=Config.PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
