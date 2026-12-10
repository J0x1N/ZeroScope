#!/usr/bin/env python3
"""Fictional, bounded test services; every listener binds only to 127.0.0.1."""

import argparse
import json
import os
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path

HOST = "127.0.0.1"

# Protocol is ground truth; identifiable=False means no sufficient identification is promised.
INVENTORY = {
    2525: {
        "protocol": "http",
        "version": "9.3",
        "case": "HTTP on an SMTP-like port",
        "identifiable": True,
    },
    18222: {
        "protocol": "ssh",
        "version": "7.4",
        "case": "SSH on an unusual port",
        "identifiable": True,
    },
    8443: {
        "protocol": "smtp",
        "version": "4.2",
        "case": "SMTP on a TLS-like port",
        "identifiable": True,
    },
    18777: {
        "protocol": "https",
        "version": "3.2",
        "case": "HTTPS on an unusual port",
        "identifiable": True,
    },
    19001: {
        "protocol": None,
        "version": None,
        "case": "ambiguous 220 greeting",
        "identifiable": False,
    },
    19002: {
        "protocol": None,
        "version": None,
        "case": "malformed HTTP-like response",
        "identifiable": False,
    },
    19003: {"protocol": None, "version": None, "case": "silent service", "identifiable": False},
    19004: {
        "protocol": "ssh",
        "version": "0.4",
        "case": "delayed SSH greeting",
        "identifiable": True,
    },
    19005: {
        "protocol": None,
        "version": None,
        "case": "unexpected early close (reset where supported)",
        "identifiable": False,
    },
    19006: {
        "protocol": "http",
        "version": None,
        "case": "partial HTTP response",
        "identifiable": False,
    },
}


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.rows = defaultdict(
            lambda: {
                "connections": 0,
                "received_bytes": 0,
                "sent_bytes": 0,
                "active": 0,
                "peak_active": 0,
                "times": [],
                "errors": 0,
            }
        )

    def start(self, port):
        with self.lock:
            row = self.rows[port]
            row["connections"] += 1
            row["active"] += 1
            row["peak_active"] = max(row["peak_active"], row["active"])
            row["times"].append(time.monotonic())

    def end(self, port, received, sent, error):
        with self.lock:
            row = self.rows[port]
            row["active"] -= 1
            row["received_bytes"] += received
            row["sent_bytes"] += sent
            row["errors"] += int(error)

    def snapshot(self):
        with self.lock:
            result = {}
            for port in INVENTORY:
                row = self.rows[port]
                times = sorted(row["times"])
                start = peak = 0
                for end, moment in enumerate(times):
                    while moment - times[start] > 1:
                        start += 1
                    peak = max(peak, end - start + 1)
                result[str(port)] = {k: v for k, v in row.items() if k != "times"}
                result[str(port)]["peak_connections_per_second"] = peak
            return result


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, metrics, tls):
        self.metrics = metrics
        self.tls = tls
        super().__init__((HOST, port), Handler)

    def verify_request(self, request, client_address):
        return client_address[0] == HOST


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        port = self.server.server_address[1]
        metrics = self.server.metrics
        metrics.start(port)
        received = sent = 0
        error = False
        connection = self.request

        def send(data):
            nonlocal sent
            connection.sendall(data)
            sent += len(data)

        def receive():
            nonlocal received
            try:
                data = connection.recv(4096)
            except (TimeoutError, ConnectionResetError):
                return b""
            received += len(data)
            return data

        try:
            connection.settimeout(3)
            if port == 19005:
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            if port == 19003:
                receive()
                return
            if port == 19004:
                time.sleep(2)
                send(b"SSH-2.0-Delayed_0.4 fictional\r\n")
            elif port == 18222:
                send(b"SSH-2.0-LumenSSH_7.4 fictional\r\n")
            elif port == 8443:
                send(b"220 mail.invalid ESMTP QuillMail 4.2\r\n")
                if receive():
                    send(b"250 mail.invalid\r\n")
                return
            elif port == 19001:
                send(b"220 Ready\r\n")
                return
            elif port == 19002:
                if receive():
                    send(b"HTTP/1.1 xyz\r\nMalformed Header\r\n\r\n")
                return
            elif port == 19006:
                if receive():
                    send(b"HTTP/1.1 200 OK\r\nServer: Partial/0.8")
                return
            elif port in (2525, 18777):
                if port == 18777:
                    connection = self.server.tls.wrap_socket(connection, server_side=True)
                    connection.settimeout(3)
                request = receive()
                if request:
                    name = b"AsterHTTP/9.3" if port == 2525 else b"NovaTLS/3.2"
                    send(
                        b"HTTP/1.1 200 OK\r\nServer: "
                        + name
                        + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                return
            receive()
        except (OSError, ssl.SSLError):
            error = True
        finally:
            if connection is not self.request:
                connection.close()
            metrics.end(port, received, sent, error)


def ephemeral_tls_context():
    """Generate and load a local test certificate, removing its files before returning."""
    binary = shutil.which("openssl")
    if not binary:
        raise RuntimeError("The advanced TLS lab requires the OpenSSL executable on PATH.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory(prefix="zeroscope-lab-tls-") as temporary:
        directory = Path(temporary)
        certificate = directory / "certificate.pem"
        key = directory / "private-key.pem"
        for path in (certificate, key):
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
        environment = os.environ.copy()
        for name in ("OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
            environment.pop(name, None)
        try:
            subprocess.run(
                [
                    binary,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=zeroscope-fictitious-loopback",
                    "-config",
                    os.devnull,
                    "-keyout",
                    str(key),
                    "-out",
                    str(certificate),
                ],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                env=environment,
            )
            for path in (certificate, key):
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or (
                    os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o077
                ):
                    raise RuntimeError("Temporary TLS files must be private regular files.")
            context.load_cert_chain(certificate, key)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("Unable to generate or load the temporary TLS certificate.") from exc
    return context


def start_servers():
    """Bind every port or close the servers already created if any bind fails."""
    context = ephemeral_tls_context()
    metrics = Metrics()
    servers = []
    try:
        for port in INVENTORY:
            servers.append(Server(port, metrics, context))
    except BaseException:
        for server in servers:
            server.server_close()
        raise
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return servers, metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--stats", type=Path, required=True, help="New JSON load report to write on exit"
    )
    options = parser.parse_args()
    if options.stats.exists():
        parser.error("The stats file must not already exist")
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    try:
        servers, metrics = start_servers()
    except RuntimeError as exc:
        parser.exit(2, f"{exc}\n")
    print("READY " + json.dumps({"host": HOST, "ports": list(INVENTORY)}), flush=True)
    try:
        done.wait()
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        with options.stats.open("x", encoding="utf-8") as stream:
            json.dump(
                {"host": HOST, "services": metrics.snapshot()}, stream, indent=2, sort_keys=True
            )
            stream.write("\n")


if __name__ == "__main__":
    main()
