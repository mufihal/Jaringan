"""HTTP client terbatas: satu GET per langkah, tanpa membaca body.

Setiap langkah redirect divalidasi ulang seperti target baru.
"""

import http.client
import socket
import ssl
import threading
from dataclasses import dataclass, field

from app.rules.engine import COULD_NOT_VERIFY, NOT_APPLICABLE, NOT_PRESENT, PASS, Check
from app.services import tls_checker
from app.services.target_validation import Target, TargetError, redirect_target, resolve, same_scope
from app.version import TOOL_VERSION

USER_AGENT = f"WebSecurityTestingToolkit/{TOOL_VERSION} (authorized configuration check)"
REDIRECTS = {301, 302, 303, 307, 308}


class FetchError(Exception):
    """Koneksi gagal. `kind` membedakan refused, timeout, dan lainnya."""

    def __init__(self, message: str, kind: str = "other"):
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True)
class Policy:
    lab_mode: bool = False
    ca_file: str | None = None
    timeout: float = 8
    max_redirects: int = 5


@dataclass
class Response:
    target: Target
    status: int
    headers: list[tuple[str, str]]
    tls: dict | None = None

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]

    def header(self, name: str) -> str | None:
        """Header berulang digabung dengan koma, sesuai RFC 9110."""
        found = self.values(name)
        return ", ".join(found) if found else None


@dataclass
class Chain:
    responses: list[Response] = field(default_factory=list)
    stopped: str | None = None  # alasan redirect tidak diikuti sampai selesai

    @property
    def last(self) -> Response:
        return self.responses[-1]


def _open(target: Target, ip: str, policy: Policy) -> tuple[socket.socket, dict | None]:
    def tcp() -> socket.socket:
        return socket.create_connection((ip, target.port), timeout=policy.timeout)

    if target.scheme == "http":
        return tcp(), None
    error = None
    raw = tcp()
    try:
        sock = tls_checker.make_context(policy.ca_file, verify=True).wrap_socket(raw, server_hostname=target.host)
    except ssl.SSLCertVerificationError as problem:
        raw.close()
        error = problem.verify_message
        raw = tcp()
        try:
            sock = tls_checker.make_context(None, verify=False).wrap_socket(raw, server_hostname=target.host)
        except BaseException:
            raw.close()
            raise
    except BaseException:
        raw.close()
        raise
    return sock, tls_checker.describe(sock, error)


def _abort(sock: socket.socket, expired: threading.Event) -> None:
    expired.set()
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def fetch(target: Target, policy: Policy) -> Response:
    """Kirim satu GET dan baca status serta header saja."""
    ip = resolve(target, policy.lab_mode)
    timer, expired = None, threading.Event()
    slow = FetchError(f"{target.host} tidak merespons dalam batas waktu.", "timeout")
    try:
        sock, tls = _open(target, ip, policy)
        # Timeout socket berlaku per pembacaan; timer ini membatasi server yang mengirim header sedikit demi sedikit.
        timer = threading.Timer(policy.timeout * 2, _abort, [sock, expired])
        timer.daemon = True
        timer.start()
        with sock:
            connection = http.client.HTTPConnection(target.host, target.port, timeout=policy.timeout)
            connection.sock = sock
            connection.request("GET", target.path, headers={
                "Host": target.netloc, "User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8",
                "Accept-Encoding": "identity", "Connection": "close",
            })
            reply = connection.getresponse()
            result = Response(target, reply.status, reply.getheaders(), tls)
            reply.close()
            if expired.is_set():  # koneksi diputus di tengah header, jadi hasilnya tidak lengkap
                raise slow
            return result
    except TimeoutError:
        raise slow from None
    except ConnectionRefusedError:
        raise FetchError(f"{target.host} menolak koneksi di port {target.port}.", "refused") from None
    except ssl.SSLError as problem:
        raise FetchError(f"Koneksi TLS gagal: {problem.reason or 'kesalahan protokol'}.") from None
    except (OSError, http.client.HTTPException):
        if expired.is_set():
            raise slow from None
        raise FetchError(f"Koneksi ke {target.host} terputus atau responsnya bukan HTTP yang sah.") from None
    finally:
        if timer:
            timer.cancel()


def follow(origin: Target, policy: Policy) -> Chain:
    """Ikuti redirect di dalam lingkup. Kegagalan pada permintaan pertama diteruskan sebagai galat."""
    chain, current, seen = Chain(), origin, {origin.url}
    while True:
        try:
            response = fetch(current, policy)
        except (FetchError, TargetError) as problem:
            if not chain.responses:
                raise
            chain.stopped = f"Redirect ke {current.display_url} gagal: {problem}"
            return chain
        chain.responses.append(response)
        location = response.header("Location")
        if response.status not in REDIRECTS or not location:
            return chain
        try:
            following = redirect_target(current, location, policy.lab_mode)
        except TargetError as problem:
            chain.stopped = f"Redirect tidak diikuti: {problem}"
            return chain
        if not same_scope(origin, following):
            chain.stopped = f"Redirect ke {following.host} tidak diikuti karena di luar lingkup izin."
        elif following.url in seen:
            chain.stopped = "Redirect berputar (redirect loop)."
        elif len(chain.responses) > policy.max_redirects:
            chain.stopped = f"Berhenti setelah {policy.max_redirects} redirect."
        if chain.stopped:
            return chain
        seen.add(following.url)
        current = following


def analyze_transport(origin: Target, chain: Chain, policy: Policy) -> list[Check]:
    final = chain.last.target
    if final.scheme == "https":
        https = Check("TRANSPORT-HTTPS", PASS, f"Respons akhir: {final.display_url}")
    elif chain.stopped:
        https = Check("TRANSPORT-HTTPS", COULD_NOT_VERIFY, chain.stopped)
    else:
        https = Check("TRANSPORT-HTTPS", NOT_PRESENT, f"Respons akhir tetap memakai HTTP: {final.display_url}")
    return [https, _redirect_check(origin, chain, policy)]


def _redirect_check(origin: Target, chain: Chain, policy: Policy) -> Check:
    rule = "TRANSPORT-REDIRECT"
    if origin.scheme == "https":
        if origin.port != 443:
            return Check(rule, NOT_APPLICABLE, f"Port HTTPS tidak baku ({origin.port}), jadi pasangan HTTP-nya tidak diketahui.")
        plain = Target("http", origin.host, 80, origin.path)
        try:
            chain = follow(plain, policy)
        except FetchError as problem:
            if problem.kind == "refused":
                return Check(rule, NOT_APPLICABLE, "Port 80 tertutup, jadi tidak ada layanan HTTP yang perlu dialihkan.")
            return Check(rule, COULD_NOT_VERIFY, str(problem))
        except TargetError as problem:
            return Check(rule, COULD_NOT_VERIFY, str(problem))
    if chain.last.target.scheme == "https":
        return Check(rule, PASS, f"{chain.responses[0].target.display_url} dialihkan ke {chain.last.target.display_url}")
    if chain.stopped:
        return Check(rule, COULD_NOT_VERIFY, chain.stopped)
    return Check(rule, NOT_PRESENT, f"{chain.responses[0].target.display_url} menjawab status {chain.last.status} tanpa beralih ke HTTPS.")
