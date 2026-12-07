"""Read the descriptive fields of an X.509 certificate from its DER bytes.

The certificate is data the server chose to send. Nothing here verifies a signature, a chain,
revocation, validity against the clock or the name of the host: the result only says what the
certificate *declares*. The reader is bounded (size, depth, element count) because the bytes
come from an untrusted peer, and it raises ``CertificateError`` instead of guessing.
"""

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

MAX_DER = 1024 * 1024
MAX_NAMES = 64

NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
}
SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.4": "md5WithRSA",
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
OID_RSA, OID_EC = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1"
OID_SAN = "2.5.29.17"


class CertificateError(ValueError):
    """The bytes are not a certificate this reader understands."""


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    common_name: str | None
    names: tuple[str, ...] = field(default_factory=tuple)  # subjectAltName entries, as declared
    not_before: str | None = None
    not_after: str | None = None
    serial: str = ""
    signature: str = ""
    key: str = ""
    self_issued: bool = False  # subject and issuer are byte-for-byte the same Name


def _element(data: bytes, position: int, end: int) -> tuple[int, int, int, int]:
    """Return (tag, content start, content end, next position) of the element at ``position``."""
    if position + 2 > end:
        raise CertificateError("Truncated element.")
    tag = data[position]
    if tag & 0x1F == 0x1F:
        raise CertificateError("Unsupported multi-byte tag.")
    length = data[position + 1]
    start = position + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or start + count > end:
            raise CertificateError("Unsupported length encoding.")
        length = int.from_bytes(data[start : start + count], "big")
        start += count
    stop = start + length
    if stop > end:
        raise CertificateError("Element exceeds its container.")
    return tag, start, stop, stop


def _children(data: bytes, start: int, end: int):
    position, count = start, 0
    while position < end:
        count += 1
        if count > 4096:
            raise CertificateError("Too many elements.")
        tag, inner, stop, position = _element(data, position, end)
        yield tag, inner, stop


def _oid(data: bytes, start: int, end: int) -> str:
    if start >= end:
        raise CertificateError("Empty object identifier.")
    values, current = [], 0
    for byte in data[start:end]:
        current = (current << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            values.append(current)
            current = 0
    if not values:
        raise CertificateError("Invalid object identifier.")
    first = values[0]
    head = (first // 40, first % 40) if first < 80 else (2, first - 80)
    return ".".join(str(item) for item in (*head, *values[1:]))


def _text(tag: int, raw: bytes) -> str:
    try:
        if tag == 0x1E:  # BMPString
            return raw.decode("utf-16-be")
        if tag == 0x1C:  # UniversalString
            return raw.decode("utf-32-be")
        if tag in (0x13, 0x16, 0x14, 0x1A, 0x19):  # Printable, IA5, T61, Visible, Numeric
            return raw.decode("latin-1")
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise CertificateError("Invalid text in certificate name.") from exc


def _name(data: bytes, start: int, end: int) -> tuple[str, str | None]:
    """Render a Name as ``C=ZZ, O=Lab, CN=host`` and return its CN, if any."""
    parts, common = [], None
    for tag, inner, stop in _children(data, start, end):
        if tag != 0x31:
            raise CertificateError("Malformed name.")
        for kind, inside, last in _children(data, inner, stop):
            if kind != 0x30:
                raise CertificateError("Malformed name.")
            items = list(_children(data, inside, last))
            if len(items) != 2 or items[0][0] != 0x06:
                raise CertificateError("Malformed name attribute.")
            oid = _oid(data, items[0][1], items[0][2])
            value = _text(items[1][0], data[items[1][1] : items[1][2]])
            label = NAME_OIDS.get(oid, oid)
            parts.append(f"{label}={value}")
            if label == "CN" and common is None:
                common = value
    return ", ".join(parts), common


def _time(tag: int, raw: bytes) -> str:
    text = raw.decode("ascii", errors="replace")
    try:
        if tag == 0x17 and len(text) in (11, 13):
            year = int(text[:2])
            moment = datetime.strptime(
                f"{2000 + year if year < 50 else 1900 + year}{text[2:]}".rstrip("Z"),
                "%Y%m%d%H%M" + ("%S" if len(text) == 13 else ""),
            )
        elif tag == 0x18 and len(text) in (13, 15):
            moment = datetime.strptime(
                text.rstrip("Z"), "%Y%m%d%H%M" + ("%S" if len(text) == 15 else "")
            )
        else:
            raise ValueError
    except ValueError as exc:
        raise CertificateError("Invalid validity time.") from exc
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def _serial(raw: bytes) -> str:
    # A leading zero byte only keeps a positive INTEGER positive; openssl omits it.
    return (raw[1:] if len(raw) > 1 and raw[0] == 0 else raw).hex().upper()


def _names(data: bytes, start: int, end: int) -> list[str]:
    """subjectAltName entries (the extension value is an OCTET STRING holding a SEQUENCE)."""
    tag, inner, stop, _ = _element(data, start, end)
    if tag != 0x30:
        raise CertificateError("Malformed subjectAltName.")
    result = []
    for kind, begin, last in _children(data, inner, stop):
        raw = data[begin:last]
        if kind == 0x82:  # dNSName
            result.append("DNS:" + raw.decode("ascii", errors="replace"))
        elif kind == 0x87 and len(raw) in (4, 16):  # iPAddress
            result.append("IP:" + str(ipaddress.ip_address(raw)))
        elif kind == 0x81:  # rfc822Name
            result.append("email:" + raw.decode("ascii", errors="replace"))
        elif kind == 0x86:  # uniformResourceIdentifier
            result.append("URI:" + raw.decode("ascii", errors="replace"))
        else:
            result.append(f"other:{kind & 0x1F}")
        if len(result) >= MAX_NAMES:
            break
    return result


def _key(data: bytes, start: int, end: int) -> str:
    items = list(_children(data, start, end))
    if len(items) != 2 or items[0][0] != 0x30:
        raise CertificateError("Malformed public key.")
    algorithm = list(_children(data, items[0][1], items[0][2]))
    if not algorithm or algorithm[0][0] != 0x06:
        raise CertificateError("Malformed key algorithm.")
    oid = _oid(data, algorithm[0][1], algorithm[0][2])
    if oid == OID_RSA and items[1][0] == 0x03:
        # BIT STRING (unused-bits byte) holding SEQUENCE { INTEGER modulus, INTEGER exponent }.
        inner = items[1][1] + 1
        _, begin, last, _ = _element(data, inner, items[1][2])
        modulus = next(iter(_children(data, begin, last)), None)
        if modulus is None or modulus[0] != 0x02:
            raise CertificateError("Malformed RSA key.")
        return f"RSA {int.from_bytes(data[modulus[1] : modulus[2]], 'big').bit_length()} bit"
    if oid == OID_EC and len(algorithm) > 1 and algorithm[1][0] == 0x06:
        curve = _oid(data, algorithm[1][1], algorithm[1][2])
        return f"EC {CURVES.get(curve, curve)}"
    return {"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"}.get(oid, oid)


def parse(der: bytes) -> Certificate:
    """Decode one DER certificate; raise ``CertificateError`` on anything unexpected."""
    if not der or len(der) > MAX_DER:
        raise CertificateError("Certificate is empty or larger than 1 MiB.")
    try:
        tag, start, end, _ = _element(der, 0, len(der))
        if tag != 0x30:
            raise CertificateError("Not a certificate.")
        outer = list(_children(der, start, end))
        if len(outer) < 3 or outer[0][0] != 0x30:
            raise CertificateError("Not a certificate.")
        fields = list(_children(der, outer[0][1], outer[0][2]))
        index = 1 if fields and fields[0][0] == 0xA0 else 0  # explicit version
        if len(fields) < index + 6:
            raise CertificateError("Incomplete certificate.")
        serial, algorithm, issuer, validity, subject, public = fields[index : index + 6]
        if serial[0] != 0x02 or algorithm[0] != 0x30 or validity[0] != 0x30:
            raise CertificateError("Malformed certificate.")
        signature = list(_children(der, algorithm[1], algorithm[2]))
        oid = _oid(der, signature[0][1], signature[0][2]) if signature else ""
        times = list(_children(der, validity[1], validity[2]))
        if len(times) != 2:
            raise CertificateError("Malformed validity.")
        issuer_text, _ = _name(der, issuer[1], issuer[2])
        subject_text, common = _name(der, subject[1], subject[2])
        names: list[str] = []
        for kind, begin, last in fields[index + 6 :]:
            if kind != 0xA3:  # extensions
                continue
            _, inside, stop, _ = _element(der, begin, last)
            for _, extension, finish in _children(der, inside, stop):
                parts = list(_children(der, extension, finish))
                if parts and parts[0][0] == 0x06 and _oid(der, parts[0][1], parts[0][2]) == OID_SAN:
                    value = parts[-1]  # OCTET STRING; an optional BOOLEAN critical may precede
                    if value[0] == 0x04:
                        names = _names(der, value[1], value[2])
        return Certificate(
            subject=subject_text,
            issuer=issuer_text,
            common_name=common,
            names=tuple(names),
            not_before=_time(times[0][0], der[times[0][1] : times[0][2]]),
            not_after=_time(times[1][0], der[times[1][1] : times[1][2]]),
            serial=_serial(der[serial[1] : serial[2]]),
            signature=SIGNATURE_OIDS.get(oid, oid),
            key=_key(der, public[1], public[2]),
            self_issued=der[subject[1] : subject[2]] == der[issuer[1] : issuer[2]],
        )
    except (IndexError, ValueError) as exc:
        if isinstance(exc, CertificateError):
            raise
        raise CertificateError(f"Malformed certificate: {exc}") from exc
