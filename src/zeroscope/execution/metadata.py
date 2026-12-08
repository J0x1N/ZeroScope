"""Read-only metadata exchanges made before any authentication.

Each function holds one short, fixed conversation on a connected socket and returns what was sent,
what was received, the attributes read from it and, when the protocol upgrades to TLS, the server
certificate. None of them logs in, reads data or changes anything on the server.
"""

import ssl
import struct
import time
from dataclasses import dataclass, field

TIMEOUT = 10
LIMIT = 64 * 1024
EHLO_NAME = "client.invalid"  # RFC 2606: reveals nothing about the operator's machine

# Capability request, text announcing the upgrade, upgrade command, text accepting it.
MAIL = {
    "smtp": (f"EHLO {EHLO_NAME}", "STARTTLS", "STARTTLS", b"220"),
    "pop3": ("CAPA", "STLS", "STLS", b"+OK"),
    "imap": ("a1 CAPABILITY", "STARTTLS", "a2 STARTTLS", b"a2 OK"),
    "ftp": ("FEAT", "AUTH TLS", "AUTH TLS", b"234"),
}
MAIL_PORTS = {21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp"}
MAIL_SERVICES = {"ftp": "ftp", "smtp": "smtp", "submission": "smtp", "pop3": "pop3", "imap": "imap"}

RDP_REQUEST = bytes.fromhex("030000130ee000000000000100080003000000")  # TLS or CredSSP offered
RDP_PROTOCOLS = {0: "standard RDP security", 1: "TLS", 2: "CredSSP (NLA)", 8: "CredSSP early"}
RDP_FAILURES = {
    1: "TLS required",
    2: "TLS not allowed",
    3: "no certificate on server",
    4: "inconsistent flags",
    5: "CredSSP (NLA) required",
    6: "TLS with user authentication required",
}

RPC_PROGRAMS = {
    100000: "portmapper",
    100003: "nfs",
    100005: "mountd",
    100021: "nlockmgr",
    100024: "status",
    100227: "nfs_acl",
    100004: "ypserv",
    100007: "ypbind",
    100009: "yppasswdd",
}
MAX_RPC_ENTRIES = 200

NETBIOS_SUFFIXES = {
    (0x00, False): "workstation",
    (0x00, True): "domain or workgroup",
    (0x03, False): "messenger",
    (0x20, False): "file server",
    (0x1B, False): "domain master browser",
    (0x1C, True): "domain controllers group",
    (0x1D, False): "master browser",
    (0x1E, True): "browser elections",
}


class ProtocolError(ValueError):
    """The answer is not the protocol this exchange expects."""


@dataclass
class Exchange:
    request: bytearray = field(default_factory=bytearray)
    response: bytearray = field(default_factory=bytearray)
    attributes: list[tuple[str, str]] = field(default_factory=list)
    tls: tuple[str, str, bytes] | None = None  # protocol, cipher, certificate DER
    error: str | None = None  # a later stage failed; what was learned before is kept

    def send(self, connection, data: bytes) -> None:
        self.request += data
        connection.sendall(data)

    def receive(self, connection) -> bytes:
        chunk = connection.recv(min(4096, LIMIT - len(self.response)))
        self.response += chunk
        return chunk


def _printable(data: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def _lines(exchange: Exchange, connection, complete) -> list[bytes]:
    """Read until ``complete(lines)``; bounded in size and time."""
    start = len(exchange.response)
    deadline = time.monotonic() + TIMEOUT
    while True:
        text = bytes(exchange.response[start:])
        lines = text.replace(b"\r", b"").split(b"\n")[:-1]
        if lines and complete(lines):
            return lines
        if time.monotonic() > deadline or len(exchange.response) >= LIMIT:
            raise ProtocolError("the reply did not end within the time and size limits")
        if not exchange.receive(connection):
            raise ProtocolError("connection closed during the reply")


def _smtp_done(lines):
    return len(lines[-1]) >= 4 and lines[-1][:3].isdigit() and lines[-1][3:4] == b" "


def _upgrade(exchange: Exchange, connection) -> None:
    """One TLS handshake on the open connection; the certificate is not verified."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with context.wrap_socket(connection, server_hostname=None) as secured:
            certificate = secured.getpeercert(binary_form=True)
            if not certificate:
                raise ProtocolError("the TLS handshake returned no certificate")
            exchange.tls = (secured.version() or "unknown", secured.cipher()[0], certificate)
    except (ssl.SSLError, OSError) as exc:
        exchange.error = f"TLS upgrade failed: {exc}"


def starttls(exchange: Exchange, connection, protocol: str) -> None:
    """Greeting, capability list and, when offered, the protocol's own TLS upgrade."""
    capability, marker, upgrade, accepted = MAIL[protocol]
    if protocol in ("smtp", "ftp"):
        greeting = _lines(exchange, connection, _smtp_done)
    else:
        greeting = _lines(exchange, connection, lambda lines: True)
    exchange.attributes.append(("greeting", _printable(greeting[0])[:512]))
    exchange.send(connection, capability.encode() + b"\r\n")
    if protocol in ("smtp", "ftp"):
        reply = _lines(exchange, connection, _smtp_done)
        ok = reply[-1].startswith(b"2")
        values = [line[4:] for line in reply[1:] if line[4:]]
        if protocol == "ftp":
            values = [line.strip() for line in reply[1:-1]]
    elif protocol == "pop3":
        reply = _lines(
            exchange,
            connection,
            lambda lines: lines[-1] == b"." or lines[0].startswith(b"-ERR"),
        )
        ok = reply[0].startswith(b"+OK")
        values = reply[1:-1]
    else:
        reply = _lines(exchange, connection, lambda lines: lines[-1].startswith(b"a1 "))
        ok = reply[-1].startswith(b"a1 OK")
        values = [
            word
            for line in reply
            if line.startswith(b"* CAPABILITY")
            for word in line[len(b"* CAPABILITY") :].split()
        ]
    if not ok:
        exchange.attributes.append(("capabilities", "not provided"))
        return
    capabilities = [_printable(value)[:120] for value in values][:60]
    exchange.attributes += [("capability", value) for value in capabilities]
    offered = any(value.upper().startswith(marker) for value in capabilities)
    exchange.attributes.append(("starttls", "offered" if offered else "not offered"))
    if not offered:
        return
    exchange.send(connection, upgrade.encode() + b"\r\n")
    if protocol in ("smtp", "ftp"):
        answer = _lines(exchange, connection, _smtp_done)[-1]
    else:
        answer = _lines(exchange, connection, lambda lines: True)[0]
    if not answer.startswith(accepted):
        exchange.error = f"the server refused the upgrade: {_printable(answer)[:80]}"
        return
    _upgrade(exchange, connection)


def rdp(exchange: Exchange, connection) -> None:
    """The first message of every RDP client: which security the server selects.

    When it selects TLS or CredSSP, only the TLS handshake follows, to read the certificate. No
    CredSSP, NTLM or logon message is ever sent.
    """
    exchange.send(connection, RDP_REQUEST)
    deadline = time.monotonic() + TIMEOUT
    while len(exchange.response) < 4 or len(exchange.response) < int.from_bytes(
        exchange.response[2:4], "big"
    ):
        if time.monotonic() > deadline or not exchange.receive(connection):
            raise ProtocolError("no complete RDP connection confirm")
    reply = bytes(exchange.response)
    if reply[0] != 3 or len(reply) < 11 or reply[5] & 0xF0 != 0xD0:
        raise ProtocolError("the answer is not an RDP connection confirm")
    selected = None
    if len(reply) >= 19 and reply[11] == 0x02:
        selected = struct.unpack_from("<I", reply, 15)[0]
        name = RDP_PROTOCOLS.get(selected, f"protocol 0x{selected:08x}")
        exchange.attributes.append(("rdp_security_selected", name))
    elif len(reply) >= 19 and reply[11] == 0x03:
        code = struct.unpack_from("<I", reply, 15)[0]
        exchange.attributes.append(("rdp_negotiation", RDP_FAILURES.get(code, f"failure {code}")))
    else:
        exchange.attributes.append(("rdp_security_selected", "standard RDP security"))
    if selected in (1, 2, 8):
        _upgrade(exchange, connection)


def rpc_dump_request(xid: int) -> bytes:
    """Portmapper version 2 DUMP: the list ``rpcinfo -p`` prints."""
    call = struct.pack(">10I", xid, 0, 2, 100000, 2, 4, 0, 0, 0, 0)
    return struct.pack(">I", 0x80000000 | len(call)) + call


def parse_rpc_dump(reply: bytes, xid: int) -> list[tuple[str, str]]:
    if len(reply) < 24:
        raise ProtocolError("the RPC reply is too short")
    answered, kind, status = struct.unpack_from(">3I", reply, 0)
    if answered != xid or kind != 1 or status != 0:
        raise ProtocolError("the RPC call was not accepted")
    verifier = struct.unpack_from(">I", reply, 16)[0]
    offset = 20 + (verifier + 3 & ~3)
    if len(reply) < offset + 4 or struct.unpack_from(">I", reply, offset)[0] != 0:
        raise ProtocolError("the portmapper did not perform the dump")
    offset += 4
    entries = []
    while len(reply) >= offset + 4 and struct.unpack_from(">I", reply, offset)[0] == 1:
        if len(reply) < offset + 20 or len(entries) >= MAX_RPC_ENTRIES:
            break
        program, version, transport, port = struct.unpack_from(">4I", reply, offset + 4)
        offset += 20
        name = RPC_PROGRAMS.get(program, str(program))
        kind = {6: "tcp", 17: "udp"}.get(transport, str(transport))
        entries.append(("rpc_program", f"{name} v{version} {kind}/{port}"))
    return entries or [("rpc_program", "none registered")]


def rpc(exchange: Exchange, connection, xid: int) -> None:
    exchange.send(connection, rpc_dump_request(xid))
    exchange.attributes = parse_rpc_dump(_record(exchange, connection), xid)


MOUNT_PROGRAM, MOUNT_EXPORT = 100005, 5
MAX_EXPORTS = 200


def mount_export_request(xid: int, version: int) -> bytes:
    """MOUNT EXPORT: the list ``showmount -e`` prints. Nothing is mounted."""
    call = struct.pack(">10I", xid, 0, 2, MOUNT_PROGRAM, version, MOUNT_EXPORT, 0, 0, 0, 0)
    return struct.pack(">I", 0x80000000 | len(call)) + call


def parse_mount_exports(reply: bytes, xid: int) -> list[tuple[str, str]]:
    offset = 0

    def number() -> int:
        nonlocal offset
        if len(reply) < offset + 4:
            raise ProtocolError("the export list is incomplete")
        value = struct.unpack_from(">I", reply, offset)[0]
        offset += 4
        return value

    def text() -> str:
        nonlocal offset
        size = number()
        if size > 1024 or len(reply) < offset + size:
            raise ProtocolError("the export list is incomplete")
        value = _printable(reply[offset : offset + size])
        offset += size + 3 & ~3
        return value

    if number() != xid or number() != 1 or number() != 0:
        raise ProtocolError("the RPC call was not accepted")
    number()  # verifier flavour
    verifier = number()
    offset += verifier + 3 & ~3
    if number() != 0:
        raise ProtocolError("mountd did not answer the export request")
    exports = []
    while number() == 1:
        path, groups = text(), []
        while number() == 1:
            groups.append(text())
        shown = ", ".join(groups[:20]) or "everyone"
        exports.append(("nfs_export", f"{path} for {shown}"))
        if len(exports) >= MAX_EXPORTS:
            break
    return exports or [("nfs_export", "none")]


def _record(exchange: Exchange, connection) -> bytes:
    """One RPC reply over TCP: record marking, bounded in size and time."""
    payload = bytearray()
    start = len(exchange.response)
    deadline = time.monotonic() + TIMEOUT
    while True:
        # Record marking: a 4-byte length per fragment, the top bit set on the last one.
        while len(exchange.response) - start >= 4:
            marker = int.from_bytes(exchange.response[start : start + 4], "big")
            size = marker & 0x7FFFFFFF
            if size > LIMIT:
                raise ProtocolError("the RPC reply is larger than the limit")
            if len(exchange.response) - start - 4 < size:
                break
            payload += exchange.response[start + 4 : start + 4 + size]
            start += 4 + size
            if marker & 0x80000000:
                return bytes(payload)
        if time.monotonic() > deadline or len(exchange.response) >= LIMIT:
            raise ProtocolError("the RPC reply did not end within the limits")
        if not exchange.receive(connection):
            raise ProtocolError("connection closed during the RPC reply")


def nfs(exchange: Exchange, connection, xid: int, version: int) -> None:
    exchange.send(connection, mount_export_request(xid, version))
    exchange.attributes = parse_mount_exports(_record(exchange, connection), xid)


# The SNMPv3 discovery message of RFC 3414: no community, no user name, no password. It is the
# same payload as the reviewed Nmap probe SNMPv3GetRequest.
SNMP_DISCOVERY = bytes.fromhex(
    "303a020103300f02024a69020300ffe30401040201030410300e040002010002010004000400040030"
    "12040004 00a00c020237f00201000201003000".replace(" ", "")
)
ENTERPRISES = {
    9: "Cisco",
    11: "Hewlett-Packard",
    311: "Microsoft",
    674: "Dell",
    2011: "Huawei",
    2636: "Juniper",
    6876: "VMware",
    8072: "Net-SNMP",
    12356: "Fortinet",
    14988: "MikroTik",
}


def _tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """One BER tag-length-value: (tag, value, offset after it)."""
    if offset + 2 > len(data):
        raise ProtocolError("the SNMP message is incomplete")
    tag, length = data[offset], data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 3 or offset + count > len(data):
            raise ProtocolError("the SNMP message is incomplete")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ProtocolError("the SNMP message is incomplete")
    return tag, data[offset : offset + length], offset + length


def parse_snmp_engine(reply: bytes) -> list[tuple[str, str]]:
    tag, message, _ = _tlv(reply, 0)
    if tag != 0x30:
        raise ProtocolError("the answer is not an SNMP message")
    _, version, offset = _tlv(message, 0)
    if version != b"\x03":
        raise ProtocolError("the answer is not an SNMPv3 message")
    _, _, offset = _tlv(message, offset)  # message header
    _, wrapped, _ = _tlv(message, offset)  # security parameters, an octet string
    _, security, _ = _tlv(wrapped, 0)
    _, engine, offset = _tlv(security, 0)
    _, boots, offset = _tlv(security, offset)
    _, uptime, _ = _tlv(security, offset)
    if not 5 <= len(engine) <= 32:
        raise ProtocolError("the SNMP engine identifier is not valid")
    attributes = [("engine_id", engine.hex())]
    if engine[0] & 0x80:
        enterprise = int.from_bytes(engine[:4], "big") & 0x7FFFFFFF
        name = ENTERPRISES.get(enterprise)
        attributes.append(("enterprise", f"{enterprise} ({name})" if name else str(enterprise)))
        kind, rest = engine[4], engine[5:]
        if kind == 1 and len(rest) == 4:
            attributes.append(("engine_ipv4", ".".join(map(str, rest))))
        elif kind == 3 and len(rest) == 6:
            attributes.append(("engine_mac", "-".join(f"{byte:02x}" for byte in rest)))
        elif kind == 4:
            attributes.append(("engine_text", _printable(rest)))
    attributes.append(("engine_boots", str(int.from_bytes(boots, "big"))))
    attributes.append(("engine_uptime_seconds", str(int.from_bytes(uptime, "big"))))
    return attributes


def netbios_request(transaction: int) -> bytes:
    """NetBIOS node status (NBSTAT) for the wildcard name, as ``nbtscan`` sends it."""
    name = b"*" + bytes(15)
    encoded = bytes(value for byte in name for value in (0x41 + (byte >> 4), 0x41 + (byte & 0x0F)))
    header = struct.pack(">6H", transaction, 0, 1, 0, 0, 0)
    return header + b"\x20" + encoded + b"\x00" + struct.pack(">2H", 0x0021, 0x0001)


def parse_netbios(reply: bytes, transaction: int) -> list[tuple[str, str]]:
    # Header (12), name (34), type, class, TTL, data length (10), number of names (1).
    if len(reply) < 57 or int.from_bytes(reply[:2], "big") != transaction or not reply[2] & 0x80:
        raise ProtocolError("the answer is not a NetBIOS node status reply")
    count = reply[56]
    offset = 57
    attributes = []
    for _ in range(count):
        if len(reply) < offset + 18:
            break
        text = _printable(reply[offset : offset + 15]).rstrip()
        suffix = reply[offset + 15]
        group = bool(reply[offset + 16] & 0x80)
        role = NETBIOS_SUFFIXES.get((suffix, group), "group" if group else "name")
        attributes.append(("netbios_name", f"{text} <{suffix:02x}> {role}"))
        offset += 18
    if len(reply) >= offset + 6 and any(reply[offset : offset + 6]):
        address = "-".join(f"{byte:02x}" for byte in reply[offset : offset + 6])
        attributes.append(("mac_address", address))
    if not attributes:
        raise ProtocolError("the node status reply lists no name")
    return attributes
