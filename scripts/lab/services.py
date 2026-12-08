#!/usr/bin/env python3
"""Fictional lab services for an end-to-end ZeroScope check. Binds to 127.0.0.1 only.

Without arguments: HTTP on 8080, HTTPS (temporary self-signed certificate, needs openssl) on
8443, a text greeting on 2121 and, on ports a short scan misses, an SSH-like greeting on 2222,
a web application on 3000 and another on 61234.

With --stress, instead: a slow web server on 8010, one that rate limits on 8011 and one that
accepts connections and never answers on 8012.

With --protocols, instead: an SMTP-like service with STARTTLS on 2525, an RDP-like negotiation on
3389, a web portal with links and a form on 8081, and three awkward services: one that answers
nonsense (29001), one that resets every connection (29002) and one that greets late (29003).

INVENTORY lists what each mode really exposes; measure.py compares ZeroScope's records with it.
On exit every mode prints a STATS line: connections accepted, the most open at once and the most
accepted within one second.

Stop with Ctrl+C or SIGTERM. All content is fictional and temporary.
"""

import functools
import http.server
import json
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HOST = "127.0.0.1"
HTTP_PORT, HTTPS_PORT, GREETING_PORT = 8080, 8443, 2121
SSH_PORT, APP_PORT, HIGH_PORT = 2222, 3000, 61234
SLOW_PORT, LIMITED_PORT, SILENT_PORT = 8010, 8011, 8012
SMTP_PORT, RDP_PORT, PORTAL_PORT = 2525, 3389, 8081
# Below Linux's ephemeral range (32768-60999). A client connection that was given one of these
# numbers as its source port would stay in TIME_WAIT and block the listener ("Address already in
# use"), which is what happened with ports 40001-40003 after a scenario full of connections.
NOISE_PORT, RESET_PORT, LATE_PORT = 29001, 29002, 29003
BIND_WAIT = 15.0  # seconds a port that is just being released is waited for
LATE_SECONDS = 4.0
SLOW_SECONDS = 2.0
ALLOWED_REQUESTS = 20  # then the limited server answers 429
FILES = {
    "index.html": "<html><head><title>ZeroScope lab</title></head><body>Fictional</body></html>\n",
    "robots.txt": "User-agent: *\nDisallow: /admin/\n",
    "admin/index.html": "<html><body>Fictional admin placeholder</body></html>\n",
    "notes.txt": "Fictional lab note.\n",
    "app/index.html": "<html><body>Fictional app</body></html>\n",
    "app/page.html": "<html><body>Fictional app page</body></html>\n",
    ".well-known/security.txt": "Contact: fictional\n",
    "@/index.html": "<html><body>Fictional directory named with an at sign</body></html>\n",
}


# port -> protocol that really answers there; None when nothing identifiable does, so the
# correct result is "not identified".
INVENTORY = {
    "main": {
        "ports": {
            GREETING_PORT: None,
            SSH_PORT: "ssh",
            APP_PORT: "http",
            HTTP_PORT: "http",
            HTTPS_PORT: "https",
            HIGH_PORT: "http",
        },
        "web": {HTTP_PORT: ["/", "/robots.txt", "/admin/", "/notes.txt", "/app/"]},
    },
    "protocols": {
        "ports": {
            SMTP_PORT: "smtp",
            RDP_PORT: "rdp",
            PORTAL_PORT: "http",
            NOISE_PORT: None,
            RESET_PORT: None,
            LATE_PORT: None,
        },
        "web": {PORTAL_PORT: ["/", "/portal/login", "/api/v1/status", "/static/app.js"]},
    },
    # Started by real-services-extra.sh (start): more of the distribution's own daemons.
    "extra": {
        "ports": {
            21: "ftp",
            25: "smtp",
            110: "pop3",
            111: "rpcbind",
            143: "imap",
            993: "imap",
            995: "pop3",
            2049: "nfs",
            3306: "mysql",
            3389: "rdp",
            5432: "postgresql",
            6379: "redis",
            11211: "memcached",
            20048: "mountd",
        },
        "udp_open": [111, 161],
        "web": {},
    },
    # Started by real-services-extra.sh (ad): a Samba domain controller, not Microsoft's.
    "ad": {
        "ports": {
            53: "dns",
            88: "kerberos",
            135: "msrpc",
            139: "smb",
            389: "ldap",
            445: "smb",
            464: None,
            636: "ldap",
            3268: "ldap",
            3269: "ldap",
        },
        "web": {},
    },
    # Started by real-services.sh with the distribution's own daemons.
    "real": {
        "ports": {53: "dns", 111: "rpcbind", 139: "smb", 389: "ldap", 445: "smb", 636: "ldap"},
        "udp_open": [53, 111, 137],
        "web": {},
    },
}


class Counting:
    """Server mix-in that measures the load it receives."""

    lock = threading.Lock()
    accepted: list[float] = []
    active = 0
    peak = 0

    def process_request_thread(self, request, client_address):
        with Counting.lock:
            Counting.accepted.append(time.monotonic())
            Counting.active += 1
            Counting.peak = max(Counting.peak, Counting.active)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with Counting.lock:
                Counting.active -= 1

    @staticmethod
    def statistics() -> dict:
        times = sorted(Counting.accepted)
        busiest, start = 0, 0
        for end, moment in enumerate(times):
            while moment - times[start] > 1.0:
                start += 1
            busiest = max(busiest, end - start + 1)
        return {"connections": len(times), "peak_open": Counting.peak, "peak_per_second": busiest}


class Web(Counting, http.server.ThreadingHTTPServer):
    daemon_threads = True


class SmtpLike(socketserver.BaseRequestHandler):
    """Greeting, EHLO capabilities and a real STARTTLS upgrade; no mail is accepted."""

    context: ssl.SSLContext

    def handle(self):
        connection = self.request
        connection.settimeout(10)
        try:
            connection.sendall(b"220 mail.lab.test ESMTP Postfix\r\n")
            while True:
                line = connection.recv(1024)
                command = line[:8].upper()
                if command.startswith((b"EHLO", b"HELO")):
                    connection.sendall(b"250-mail.lab.test\r\n250-STARTTLS\r\n250 SIZE 10240\r\n")
                elif command.startswith(b"STARTTLS"):
                    connection.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                    connection = self.context.wrap_socket(connection, server_side=True)
                    connection.recv(1024)
                    return
                elif command.startswith(b"QUIT") or not line:
                    return
                else:
                    connection.sendall(b"502 5.5.2 Error: command not recognized\r\n")
        except OSError:
            pass


class RdpLike(socketserver.BaseRequestHandler):
    """Answers the X.224 negotiation selecting TLS, then performs the handshake."""

    context: ssl.SSLContext

    def handle(self):
        self.request.settimeout(10)
        try:
            request = self.request.recv(1024)
            if not request.startswith(b"\x03\x00") or len(request) < 11:
                return
            self.request.sendall(bytes.fromhex("030000130ed000001234000200080001000000"))
            with self.context.wrap_socket(self.request, server_side=True) as secure:
                secure.recv(1024)
        except OSError:
            pass


class Noise(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"\x00\x17??ok maybe\x00\n")


class Reset(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.request.close()


class Late(socketserver.BaseRequestHandler):
    def handle(self):
        time.sleep(LATE_SECONDS)
        try:
            self.request.sendall(b"hello after a while\r\n")
        except OSError:
            pass


PORTAL = b"""<!doctype html><html><head><title>Fictional portal</title>
<meta name="generator" content="FictionalCMS 2.3">
<script src="/static/app.js"></script></head><body>
<!-- staging copy lives under /old/backup -->
<a href="/portal/login">Sign in</a> <a href="/old/backup">old</a>
<a href="http://intranet.lab.test/wiki">wiki</a>
<form method="post" action="/portal/login">
<input name="username"><input type="password" name="password"></form>
</body></html>
"""


class Portal(http.server.BaseHTTPRequestHandler):
    server_version = "FictionalPortal/2.3"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        pages = {
            "/": ("text/html", PORTAL),
            "/portal/login": ("text/html", b"<html><body>Fictional sign in</body></html>\n"),
            "/api/v1/status": ("application/json", b'{"fictional": true}\n'),
            "/static/app.js": ("application/javascript", b"fetch('/api/v1/status')\n"),
        }
        kind, body = pages.get(self.path.split("?")[0], ("text/plain", b"not here\n"))
        self.send_response(200 if self.path.split("?")[0] in pages else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "PHPSESSID=fictional-secret-value; Path=/; HttpOnly")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET


class Greeting(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"220 zeroscope-lab fictional greeting ready\r\n")


class SshGreeting(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-OpenSSH_9.6p1 zeroscope-lab\r\n")
        self.request.settimeout(5)
        try:
            self.request.recv(256)
        except OSError:
            pass


class Silent(socketserver.BaseRequestHandler):
    def handle(self):
        time.sleep(60)


class Application(http.server.BaseHTTPRequestHandler):
    """A small fictional application: a titled front page and one API path."""

    server_version = "FictionalApp/1.0"
    sys_version = ""
    delay = 0.0
    allowed: int | None = None
    served = 0
    lock = threading.Lock()

    def log_message(self, format, *args):
        pass

    def answer(self, status: int, body: bytes, extra: tuple = ()) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        time.sleep(self.delay)
        if self.allowed is not None:
            with self.lock:
                type(self).served += 1
                over = type(self).served > self.allowed
            if over:
                self.answer(429, b"slow down\n", (("Retry-After", "60"),))
                return
        if self.path == "/":
            self.answer(200, b"<html><head><title>Fictional app</title></head></html>\n")
        elif self.path == "/api":
            self.answer(200, b'{"fictional": true}\n')
        else:
            self.answer(404, b"not here\n")

    do_HEAD = do_GET


def application(port: int, **settings):
    handler = type("Handler", (Application,), settings)
    return listen(Web, port, handler)


class Threaded(Counting, socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def certificate(directory: Path) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    if not openssl:
        raise SystemExit("openssl is required to create the temporary lab certificate.")
    key, cert = directory / "key.pem", directory / "cert.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"]
        + ["-subj", "/CN=zeroscope-lab", "-keyout", str(key), "-out", str(cert)],
        check=True,
        capture_output=True,
    )
    return cert, key


def stop(signum, frame) -> None:
    raise KeyboardInterrupt


def listen(factory, port: int, handler):
    """Bind one lab port. A busy port is waited for briefly, then reported; nothing is stopped."""
    deadline = time.monotonic() + BIND_WAIT
    while True:
        try:
            return factory((HOST, port), handler)
        except OSError as exc:
            if time.monotonic() >= deadline:
                raise SystemExit(
                    f"Port {port} on {HOST} is not available: {exc}\n"
                    f"See who holds it:  ss -tanp 'sport = :{port}'\n"
                    "Lab servers left by an earlier run:  pgrep -af scripts/lab/services.py\n"
                    "Nothing was stopped."
                ) from exc
            time.sleep(0.5)


def serve(servers, ready: str) -> None:
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(ready, flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        print("STATS " + json.dumps(Counting.statistics()), flush=True)


def main() -> None:
    # Background jobs ignore Ctrl+C; SIGTERM still removes the temporary files.
    signal.signal(signal.SIGTERM, stop)
    if sys.argv[1:] == ["--stress"]:
        serve(
            (
                application(SLOW_PORT, delay=SLOW_SECONDS),
                application(LIMITED_PORT, delay=0.05, allowed=ALLOWED_REQUESTS),
                listen(Threaded, SILENT_PORT, Silent),
            ),
            f"READY slow {SLOW_PORT} limited {LIMITED_PORT} silent {SILENT_PORT}",
        )
        return
    if sys.argv[1:] == ["--protocols"]:
        with tempfile.TemporaryDirectory(prefix="zeroscope-lab-") as temporary:
            cert, key = certificate(Path(temporary))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            SmtpLike.context = RdpLike.context = context
            serve(
                (
                    listen(Threaded, SMTP_PORT, SmtpLike),
                    listen(Threaded, RDP_PORT, RdpLike),
                    listen(Web, PORTAL_PORT, Portal),
                    listen(Threaded, NOISE_PORT, Noise),
                    listen(Threaded, RESET_PORT, Reset),
                    listen(Threaded, LATE_PORT, Late),
                ),
                f"READY smtp {SMTP_PORT} rdp {RDP_PORT} portal {PORTAL_PORT} noise {NOISE_PORT} "
                f"reset {RESET_PORT} late {LATE_PORT}",
            )
        return
    with tempfile.TemporaryDirectory(prefix="zeroscope-lab-") as temporary:
        base = Path(temporary)
        site = base / "site"
        for name, text in FILES.items():
            path = site / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(site))
        plain = listen(Web, HTTP_PORT, handler)
        secure = listen(Web, HTTPS_PORT, handler)
        cert, key = certificate(base)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        # The handshake happens in the request thread so one client cannot stall the listener.
        secure.socket = context.wrap_socket(
            secure.socket, server_side=True, do_handshake_on_connect=False
        )
        servers = (
            plain,
            secure,
            listen(Threaded, GREETING_PORT, Greeting),
            listen(Threaded, SSH_PORT, SshGreeting),
            application(APP_PORT),
            application(HIGH_PORT),
        )
        serve(
            servers,
            f"READY http://{HOST}:{HTTP_PORT} https://{HOST}:{HTTPS_PORT} "
            f"greeting {HOST}:{GREETING_PORT} ssh {SSH_PORT} app {APP_PORT} high {HIGH_PORT}",
        )


if __name__ == "__main__":
    main()
