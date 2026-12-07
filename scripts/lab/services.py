#!/usr/bin/env python3
"""Fictional lab services for an end-to-end ZeroScope check. Binds to 127.0.0.1 only.

Without arguments: HTTP on 8080, HTTPS (temporary self-signed certificate, needs openssl) on
8443, a text greeting on 2121 and, on ports a short scan misses, an SSH-like greeting on 2222,
a web application on 3000 and another on 61234.

With --stress, instead: a slow web server on 8010, one that rate limits on 8011 and one that
accepts connections and never answers on 8012.

Stop with Ctrl+C or SIGTERM. All content is fictional and temporary.
"""

import functools
import http.server
import shutil
import signal
import socketserver
import ssl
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
    server = http.server.ThreadingHTTPServer((HOST, port), handler)
    server.daemon_threads = True
    return server


class Threaded(socketserver.ThreadingTCPServer):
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


def main() -> None:
    # Background jobs ignore Ctrl+C; SIGTERM still removes the temporary files.
    signal.signal(signal.SIGTERM, stop)
    if sys.argv[1:] == ["--stress"]:
        serve(
            (
                application(SLOW_PORT, delay=SLOW_SECONDS),
                application(LIMITED_PORT, delay=0.05, allowed=ALLOWED_REQUESTS),
                Threaded((HOST, SILENT_PORT), Silent),
            ),
            f"READY slow {SLOW_PORT} limited {LIMITED_PORT} silent {SILENT_PORT}",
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
        plain = http.server.ThreadingHTTPServer((HOST, HTTP_PORT), handler)
        secure = http.server.ThreadingHTTPServer((HOST, HTTPS_PORT), handler)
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
            Threaded((HOST, GREETING_PORT), Greeting),
            Threaded((HOST, SSH_PORT), SshGreeting),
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
