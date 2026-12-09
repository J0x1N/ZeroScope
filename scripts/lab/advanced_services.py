#!/usr/bin/env python3
"""Fictional, bounded test services; every listener binds only to 127.0.0.1."""

import argparse
import json
import signal
import socket
import socketserver
import ssl
import struct
import threading
import time
from collections import defaultdict
from pathlib import Path

HOST = "127.0.0.1"
FIXTURES = Path(__file__).with_name("advanced-fixtures")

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


def start_servers():
    """Bind every port or close the servers already created if any bind fails."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(FIXTURES / "cert.txt", FIXTURES / "key.txt")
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
    servers, metrics = start_servers()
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
