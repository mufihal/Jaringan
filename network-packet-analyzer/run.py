"""Menjalankan aplikasi: `python run.py`."""

from app import create_app
from config import Config

if __name__ == "__main__":
    create_app().run(host=Config.HOST, port=Config.PORT, threaded=True, use_reloader=False)
