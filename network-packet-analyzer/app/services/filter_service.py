"""Menerjemahkan filter dari pengguna menjadi klausa SQL berparameter."""

import ipaddress
from collections.abc import Mapping

SORTABLE = {"number", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "length"}


class FilterError(ValueError):
    """Filter tidak sah; pesannya aman ditampilkan."""


def _ip_clause(column: str, value: str) -> tuple[str, list]:
    try:
        return f"{column} = ?", [str(ipaddress.ip_address(value))]
    except ValueError:
        raise FilterError(f"Alamat IP tidak valid: {value}") from None


def _number(value: str, label: str, kind: type):
    try:
        number = kind(value)
        if number != number or number in (float("inf"), float("-inf")):
            raise ValueError
        return number
    except (ValueError, OverflowError):
        raise FilterError(f"{label} harus berupa angka.") from None


def build_where(session: Mapping, args: Mapping) -> tuple[str, list]:
    """Semua filter digabung dengan AND.

    `time_from` dan `time_to` dihitung dalam detik sejak paket pertama.
    `ip` dan `port` cocok dengan sumber maupun tujuan.
    """
    clauses, params = ["session_id = ?"], [session["id"]]

    def add(clause: str, values: list) -> None:
        clauses.append(clause)
        params.extend(values)

    get = lambda key: str(args.get(key) or "").strip()  # noqa: E731
    if value := get("protocol"):
        # "TCP" dan "UDP" mencakup protokol di atasnya, mis. HTTP dan DNS.
        # Awalan "=" meminta kecocokan persis: TCP yang isinya tidak dikenali.
        if value.startswith("="):
            add("protocol = ? COLLATE NOCASE", [value[1:]])
        elif value.upper() in ("TCP", "UDP"):
            add("transport = ?", [value.upper()])
        else:
            add("protocol = ? COLLATE NOCASE", [value])
    if value := get("src_ip"):
        add(*_ip_clause("src_ip", value))
    if value := get("dst_ip"):
        add(*_ip_clause("dst_ip", value))
    if value := get("ip"):
        _, found = _ip_clause("src_ip", value)
        add("(src_ip = ? OR dst_ip = ?)", found * 2)
    if value := get("port"):
        port = _number(value, "Port", int)
        if not 0 <= port <= 65_535:
            raise FilterError("Port harus antara 0 dan 65535.")
        add("(src_port = ? OR dst_port = ?)", [port, port])
    start = session["started_at"] or 0
    if value := get("time_from"):
        add("timestamp >= ?", [start + _number(value, "Waktu mulai", float)])
    if value := get("time_to"):
        add("timestamp <= ?", [start + _number(value, "Waktu akhir", float)])
    return " AND ".join(clauses), params


def build_order(args: Mapping) -> str:
    column = args.get("sort") or "number"
    if column not in SORTABLE:
        raise FilterError("Kolom pengurutan tidak dikenal.")
    direction = "DESC" if args.get("direction") == "desc" else "ASC"
    return f"{column} {direction}, number ASC"
