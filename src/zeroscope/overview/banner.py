"""Interpret the first bytes a server sends, without sending anything.

Only self-describing greetings are named, and only the words the server itself printed are
extracted. The result is *declared by the server*: it can be wrong, customized or deliberately
misleading, so it is never presented as a verified identification and no vulnerability is implied.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Banner:
    protocol: str | None  # what the greeting says it is, e.g. "SSH"
    product: str | None = None
    version: str | None = None
    detail: str | None = None  # extra text declared next to the product (distribution, comment)


SSH = re.compile(r"^SSH-(?P<proto>\d+\.\d+)-(?P<software>\S+)(?:\s+(?P<comment>.*))?$")
SOFTWARE = re.compile(r"^(?P<product>[A-Za-z][A-Za-z0-9.\-]*?)[_-](?P<version>\d[\w.+~\-]*)$")
FTP_DAEMONS = (
    "vsFTPd",
    "ProFTPD",
    "Pure-FTPd",
    "FileZilla Server",
    "Microsoft FTP Service",
    "Serv-U",
    "WU-FTPD",
    "NcFTPd",
    "bftpd",
    "Gene6 FTP",
    "Titan FTP",
    "CrushFTP",
)
SMTP_DAEMONS = (
    "Postfix",
    "Exim",
    "Sendmail",
    "OpenSMTPD",
    "Haraka",
    "qmail",
    "Microsoft ESMTP MAIL Service",
    "Courier",
    "MailEnable",
    "hMailServer",
)
MAIL_DAEMONS = ("Dovecot", "Cyrus", "Courier", "UW IMAP", "Zimbra", "MailEnable", "hMailServer")


def _daemon(names: tuple[str, ...], text: str) -> tuple[str | None, str | None]:
    """Find a known daemon name in the greeting and the version printed right after it."""
    for name in names:
        match = re.search(
            rf"(?i)\b{re.escape(name)}\b[ /,:]*(?:version[: ]+)?v?(\d+(?:\.\d+){{0,3}}[\w.+~\-]*)?",
            text,
        )
        if match:
            return name, match.group(1)
    return None, None


def _mysql(data: bytes) -> Banner | None:
    """MySQL/MariaDB initial handshake: 3-byte length, sequence 0, protocol 10, version, NUL."""
    if len(data) < 8 or data[3] != 0 or data[4] != 10:
        return None
    end = data.find(b"\x00", 5)
    text = data[5:end].decode("ascii", errors="replace") if end > 5 else ""
    if not re.fullmatch(r"[\w.+~\-]{3,64}", text):
        return None
    if "MariaDB" in text:
        number = re.sub(r"^5\.5\.5-", "", text)  # compatibility prefix sent by MariaDB servers
        return Banner("MySQL protocol", "MariaDB", number.split("-MariaDB")[0], text)
    return Banner("MySQL protocol", "MySQL", text.split("-", 1)[0], text)


def interpret(data: bytes) -> Banner | None:
    """Return what the greeting declares, or None when it is not a recognized greeting."""
    if not data:
        return None
    binary = _mysql(data)
    if binary:
        return binary
    if data.startswith(b"\xff"):  # IAC: the server opens a Telnet option negotiation
        return Banner("Telnet")
    first = data.replace(b"\r", b"").split(b"\n", 1)[0].decode("latin-1", errors="replace")
    first = "".join(c if 32 <= ord(c) < 127 else " " for c in first).strip()
    ssh = SSH.match(first)
    if ssh:
        software = SOFTWARE.match(ssh["software"])
        return Banner(
            "SSH",
            software["product"] if software else ssh["software"],
            software["version"] if software else None,
            (f"protocol {ssh['proto']}" + (f"; {ssh['comment']}" if ssh["comment"] else "")),
        )
    if first.startswith("RFB "):
        return Banner("RFB (VNC)", None, first[4:].strip() or None)
    if first.startswith("+OK"):
        name, number = _daemon(MAIL_DAEMONS, first)
        return Banner("POP3", name, number, None if name else first[3:].strip() or None)
    if first.startswith("* OK"):
        name, number = _daemon(MAIL_DAEMONS, first)
        return Banner("IMAP", name, number)
    if re.match(r"^220[ -]", first):
        if re.search(r"(?i)\bE?SMTP\b", first):
            name, number = _daemon(SMTP_DAEMONS, first)
            return Banner("SMTP", name, number, None if name else first[4:].strip() or None)
        name, number = _daemon(FTP_DAEMONS, first)
        if name or re.search(r"(?i)\bFTP\b", first):
            return Banner("FTP", name, number, None if name else first[4:].strip() or None)
    return None


def describe(banner: Banner) -> str:
    """One short phrase, e.g. ``OpenSSH 9.6p1``; empty when the greeting names no product."""
    return " ".join(part for part in (banner.product, banner.version) if part)
