"""Laporan HTML mandiri: satu file tanpa skrip dan tanpa sumber luar, siap dicetak ke PDF."""

import base64
import hashlib
from pathlib import Path

from flask import render_template
from markupsafe import Markup

STYLE = (Path(__file__).resolve().parent.parent / "static" / "css" / "report.css").read_text(encoding="utf-8").replace("\r\n", "\n")
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
REPORT_CSP = f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def render(scan: dict) -> str:
    return render_template("report.html", scan=scan, style=Markup(STYLE))
