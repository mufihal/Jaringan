"""Validasi target dan pencegahan SSRF.

Hostname diterjemahkan satu kali, semua IP hasilnya diperiksa, lalu koneksi dibuka
langsung ke IP tersebut. Dengan begitu DNS tidak dapat berganti jawaban di antara
pemeriksaan dan koneksi (DNS rebinding).
"""

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

PUBLIC_PORTS = {80, 443, 8080, 8443}
LAB_NETWORKS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")]
NAT64 = ipaddress.ip_network("64:ff9b::/96")
LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class TargetError(ValueError):
    """Target ditolak; pesannya aman ditampilkan."""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == {"http": 80, "https": 443}[self.scheme] else f"{host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.netloc}{self.path}"

    @property
    def display_url(self) -> str:
        """URL tanpa query string, yang dapat memuat token."""
        return self.url.split("?")[0]

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False


def parse_target(raw: object, lab_mode: bool = False) -> Target:
    text = str(raw or "").strip()
    if not text or len(text) > 2000:
        raise TargetError("URL wajib diisi, maksimal 2000 karakter.")
    if any(ord(c) <= 32 or ord(c) == 127 for c in text) or "\\" in text:
        raise TargetError("URL memuat karakter yang tidak diizinkan.")
    try:
        parts = urlsplit(text)
        port = parts.port
        hostname = parts.hostname or ""
    except ValueError:
        raise TargetError("URL tidak valid.") from None
    if parts.scheme not in ("http", "https"):
        raise TargetError("URL harus diawali http:// atau https://.")
    if parts.username is not None or parts.password is not None:
        raise TargetError("URL tidak boleh memuat nama pengguna atau kata sandi.")
    port = port if port is not None else {"http": 80, "https": 443}[parts.scheme]
    if port == 0 or (not lab_mode and port not in PUBLIC_PORTS):
        raise TargetError(f"Port {port} tidak diizinkan. Port yang didukung: 80, 443, 8080, 8443.")
    try:
        path = (parts.path or "/").encode("ascii").decode()
        path += f"?{parts.query}".encode("ascii").decode() if parts.query else ""
    except UnicodeEncodeError:
        raise TargetError("Path URL harus ditulis dalam bentuk percent-encoding.") from None
    return Target(parts.scheme, _hostname(hostname), port, path)


def _hostname(hostname: str) -> str:
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    try:
        ascii_name = hostname.rstrip(".").encode("idna").decode().lower()
    except UnicodeError:
        raise TargetError("Hostname tidak valid.") from None
    if not ascii_name or len(ascii_name) > 253 or not all(LABEL.match(label) for label in ascii_name.split(".")):
        raise TargetError("Hostname tidak valid.")
    return ascii_name


def is_allowed_ip(address: str, lab_mode: bool) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        # Bentuk IPv6 yang sebenarnya menuju IPv4 dinilai sebagai IPv4.
        embedded = ip.ipv4_mapped or ip.sixtofour or (ipaddress.ip_address(int(ip) & 0xFFFFFFFF) if ip in NAT64 else None)
        ip = embedded or ip
    if lab_mode and any(ip.version == net.version and ip in net for net in LAB_NETWORKS):
        return True
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def resolve(target: Target, lab_mode: bool = False) -> str:
    """Kembalikan satu IP yang aman. Bila ada satu saja IP terlarang, target ditolak."""
    try:
        found = socket.getaddrinfo(target.host, target.port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise TargetError(f"Hostname {target.host} tidak ditemukan (DNS).") from None
    addresses = [item[4][0] for item in sorted(found, key=lambda item: item[0] != socket.AF_INET)]
    if not all(is_allowed_ip(address, lab_mode) for address in addresses):
        raise TargetError(f"{target.host} mengarah ke alamat internal atau khusus. Target seperti ini hanya diizinkan dalam mode lab.")
    return addresses[0]


def same_scope(origin: Target, other: Target) -> bool:
    """Redirect hanya diikuti di host yang sama, dengan atau tanpa awalan www."""
    return origin.host.removeprefix("www.") == other.host.removeprefix("www.")


def redirect_target(current: Target, location: str, lab_mode: bool) -> Target:
    return parse_target(urljoin(current.url, location), lab_mode)
