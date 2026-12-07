#!/usr/bin/env python3
"""Count outgoing TCP connection attempts to one local address, packet by packet.

Linux, needs root (a packet socket), disposable lab only. It reads headers of the lab's own
loopback traffic and sends nothing. On SIGTERM it prints one JSON line.

Usage: python3 syn_meter.py ADDRESS OUTPUT_FILE
"""

import json
import signal
import socket
import struct
import sys

ETH_P_IP = 0x0800
SO_TIMESTAMPNS = 35


def busiest(times: list[float], window: float) -> int:
    best = start = 0
    for end, moment in enumerate(times):
        while moment - times[start] >= window:
            start += 1
        best = max(best, end - start + 1)
    return best


def main() -> None:
    address, output = sys.argv[1], sys.argv[2]
    wanted = socket.inet_aton(address)
    sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
    sniffer.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    sniffer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sniffer.bind(("lo", 0))
    times: list[float] = []

    def report(*_) -> None:
        result = {"syn_total": len(times)}
        if times:
            times.sort()
            result["syn_peak_in_1s"] = busiest(times, 1.0)
            result["syn_peak_in_10s_per_second"] = round(busiest(times, 10.0) / 10)
        with open(output, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(result) + "\n")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, report)
    print("READY", flush=True)
    while True:
        # A socket bound to one ethertype sees each loopback packet once, as received.
        packet, ancillary, _, _ = sniffer.recvmsg(96, 64)
        if len(packet) < 34 or packet[9] != socket.IPPROTO_TCP:
            continue
        header = (packet[0] & 0x0F) * 4
        if packet[16:20] != wanted or packet[header + 13] & 0x12 != 0x02:  # SYN without ACK
            continue
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                seconds, nanoseconds = struct.unpack("qq", data[:16])
                times.append(seconds + nanoseconds / 1e9)


if __name__ == "__main__":
    main()
