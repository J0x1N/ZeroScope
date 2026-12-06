#!/usr/bin/env python3
"""Fictional lab services for an end-to-end ZeroScope check. Binds to 127.0.0.1 only.

HTTP on 8080, HTTPS (temporary self-signed certificate, needs openssl) on 8443 and a
text greeting on 2121. Stop with Ctrl+C or SIGTERM. All content is fictional and temporary.
"""

import functools
import http.server
import shutil
import signal
import socketserver
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path

HOST = "127.0.0.1"
HTTP_PORT, HTTPS_PORT, GREETING_PORT = 8080, 8443, 2121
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


def main() -> None:
    # Background jobs ignore Ctrl+C; SIGTERM still removes the temporary files.
    signal.signal(signal.SIGTERM, stop)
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
        greeting = Threaded((HOST, GREETING_PORT), Greeting)
        servers = (plain, secure, greeting)
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        print(
            f"READY http://{HOST}:{HTTP_PORT} https://{HOST}:{HTTPS_PORT} "
            f"greeting {HOST}:{GREETING_PORT}",
            flush=True,
        )
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    main()
