#!/usr/bin/env python3
"""Two fictional UDP services on 127.0.0.1 for scripts/lab/udp_loopback.sh.

Nothing here listens anywhere but loopback and nothing is ever sent to another address. Ports
above 1023 need no privileges: 1434 answers like a SQL Server Browser (the reviewed "Sqlping"
probe) and 5060 like a SIP server (the reviewed "SIPOptions" probe). Every other UDP port of
127.0.0.1 stays closed, which the kernel answers at once.

Prints ``READY ADDRESS PORT ...`` when both sockets are bound, then answers until it is stopped.
"""

from __future__ import annotations

import selectors
import socket
import sys

ADDRESS = "127.0.0.1"
SQL = b"ServerName;ZSLAB;InstanceName;MSSQLSERVER;IsClustered;No;Version;15.0.2000.5;tcp;1433;;"
SIP = (
    b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1\r\nAllow: INVITE, ACK, CANCEL, OPTIONS, BYE\r\n"
    b"Server: Fictional SIP Lab 1.0\r\nContent-Length: 0\r\n\r\n"
)


def answer(port: int, data: bytes) -> bytes | None:
    if port == 1434 and data[:1] in (b"\x02", b"\x03"):
        return b"\x05" + len(SQL).to_bytes(2, "little") + SQL
    if port == 5060 and data.startswith(b"OPTIONS "):
        return SIP
    return None


def main() -> int:
    selector = selectors.DefaultSelector()
    for port in (1434, 5060):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind((ADDRESS, port))
        except OSError as exc:
            print(f"Cannot bind {ADDRESS}:{port}: {exc}", file=sys.stderr)
            return 2
        udp.setblocking(False)
        selector.register(udp, selectors.EVENT_READ, port)
    print(f"READY {ADDRESS} 1434 5060", flush=True)
    while True:
        for key, _ in selector.select():
            data, peer = key.fileobj.recvfrom(4096)
            if peer[0] != ADDRESS:
                continue  # loopback only, whatever reaches the socket
            reply = answer(key.data, data)
            if reply is not None:
                key.fileobj.sendto(reply, peer)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0) from None
