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
    ambiguous_product: bool = False  # incompatible product markers in the same declaration


SSH = re.compile(r"^SSH-(?P<proto>\d+\.\d+)-(?P<software>\S+)(?:\s+(?P<comment>.*))?$")
SOFTWARE = re.compile(r"^(?P<product>[A-Za-z][A-Za-z0-9.\-]*?)[_-](?P<version>\d[\w.+~\-]*)$")
SMTP_DECLARATION = re.compile(
    r"^220[ -]\S+ ESMTP (?P<product>[A-Za-z][A-Za-z0-9_.-]{1,63})"
    r"[ /](?P<version>\d+(?:\.\d+){1,3}[A-Za-z0-9.+~_-]*)$",
    re.IGNORECASE,
)
SMTP_GENERIC_WORDS = frozenset({"ready", "service", "server", "smtp", "esmtp", "version"})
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
    length = int.from_bytes(data[:3], "little")
    if length < 2 or length > len(data) - 4:
        return None
    end = data.find(b"\x00", 5, length + 4)
    # Fixed fields up to the capability flags must be present in the declared packet.
    if end <= 5 or end + 16 > length + 4 or data[end + 13] != 0:
        return None
    text = data[5:end].decode("ascii", errors="replace") if end > 5 else ""
    if not re.fullmatch(r"[A-Za-z0-9_.+~\-]{3,64}", text):
        return None
    maria = bool(re.search(r"(?i)(?:^|-)mariadb(?:$|[-_.])", text))
    explicit_mysql = bool(re.search(r"(?i)(?:^|-)mysql(?:$|[-_.])", text))
    version_text = re.sub(r"^5\.5\.5-", "", text) if maria else text
    version = re.match(r"^\d{1,4}\.\d{1,4}(?:\.\d{1,4})?(?=$|[-_])", version_text)
    if not version:
        return None
    # Conflicting product markers do not support either product or a product-specific version.
    if maria and explicit_mysql:
        return Banner("MySQL protocol", detail=text, ambiguous_product=True)
    product = "MariaDB" if maria else "MySQL" if explicit_mysql else None
    return Banner("MySQL protocol", product, version[0], text)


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
            if not name and (declared := SMTP_DECLARATION.fullmatch(first)):
                if declared["product"].casefold() not in SMTP_GENERIC_WORDS:
                    name, number = declared["product"], declared["version"]
            return Banner("SMTP", name, number, None if name else first[4:].strip() or None)
        name, number = _daemon(FTP_DAEMONS, first)
        if name or re.search(r"(?i)\bFTP\b", first):
            return Banner("FTP", name, number, None if name else first[4:].strip() or None)
    return None


def describe(banner: Banner) -> str:
    """One short phrase, e.g. ``OpenSSH 9.6p1``; empty when the greeting names no product."""
    return " ".join(part for part in (banner.product, banner.version) if part)
