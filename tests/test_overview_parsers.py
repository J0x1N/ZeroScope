"""The local readers behind the overview: certificates, greetings, web pages and Nmap coverage.

Everything they return is text a server or a tool stated; none of it is a verified identity.
"""

import random
from pathlib import Path

import pytest
from overview_data import CERTIFICATES, nmap_xml

from zeroscope.overview import banner, certificate, nmapinfo, webinfo

# --- X.509 certificates ---------------------------------------------------------------------


def load(name: str) -> bytes:
    return (CERTIFICATES / name).read_bytes()


def test_rsa_certificate_fields_match_openssl():
    cert = certificate.parse(load("rsa.der"))
    assert cert.common_name == "lab.test"
    assert cert.subject == "C=ZZ, O=ZeroScope Lab, OU=Fictional Unit, CN=lab.test"
    assert cert.issuer == cert.subject and cert.self_issued
    assert cert.names == (
        "DNS:lab.test",
        "DNS:*.lab.test",
        "IP:10.0.0.5",
        "IP:2001:db8::5",
        "email:admin@lab.test",
    )
    assert cert.serial == "3B0A2BEF128DA080A82408F064C90AA278F844D6"
    assert cert.signature == "sha256WithRSA" and cert.key == "RSA 2048 bit"
    assert cert.not_before.endswith("UTC") and cert.not_after.endswith("UTC")
    assert cert.not_before < cert.not_after


def test_ec_certificate_is_not_self_issued():
    cert = certificate.parse(load("ec.der"))
    assert cert.common_name == "ec.lab.test" and cert.names == ()
    assert cert.issuer == "CN=Fictional Lab CA, O=ZeroScope Lab" and not cert.self_issued
    assert cert.key == "EC P-256" and cert.signature == "sha384WithRSA"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x30",
        b"\x30\x03\x01\x01\x01",
        b"\x00" * 64,
        b"\x30\x84\xff\xff\xff\xff" + b"A" * 20,  # length far beyond the data
        b"\x30\x80" + b"A" * 20,  # indefinite length is not DER
        b"\x1f\x81\x01\x00",  # multi-byte tag
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ],
)
def test_unusable_bytes_raise_certificate_error(data):
    with pytest.raises(certificate.CertificateError):
        certificate.parse(data)


def test_oversize_input_is_refused_before_it_is_read():
    with pytest.raises(certificate.CertificateError, match="larger than 1 MiB"):
        certificate.parse(b"\x30\x84\x00\x20\x00\x00" + bytes(certificate.MAX_DER))


@pytest.mark.parametrize("name", ["rsa.der", "ec.der"])
def test_truncated_and_damaged_certificates_never_crash(name):
    """The reader only ever answers with a result or CertificateError, whatever the bytes."""
    der = load(name)
    for cut in range(0, len(der), 5):
        try:
            certificate.parse(der[:cut])
        except certificate.CertificateError:
            pass
    generator = random.Random(2026)
    for _ in range(400):
        damaged = bytearray(der)
        for _ in range(generator.randint(1, 4)):
            damaged[generator.randrange(len(damaged))] = generator.randrange(256)
        try:
            certificate.parse(bytes(damaged))
        except certificate.CertificateError:
            pass


def test_random_bytes_never_crash():
    generator = random.Random(7)
    for _ in range(300):
        blob = bytes(generator.randrange(256) for _ in range(generator.randint(0, 200)))
        try:
            certificate.parse(blob)
        except certificate.CertificateError:
            pass


def test_name_count_is_bounded():
    assert certificate.MAX_NAMES <= 64


# --- greetings -------------------------------------------------------------------------------


def test_ssh_greeting_names_product_version_and_comment():
    found = banner.interpret(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
    assert (found.protocol, found.product, found.version) == ("SSH", "OpenSSH", "9.6p1")
    assert found.detail == "protocol 2.0; Ubuntu-3ubuntu13.5"
    assert banner.describe(found) == "OpenSSH 9.6p1"


def test_ssh_without_a_version_names_only_the_product():
    found = banner.interpret(b"SSH-2.0-Lab\r\n")
    assert (found.product, found.version) == ("Lab", None)
    assert banner.describe(found) == "Lab"


@pytest.mark.parametrize(
    ("greeting", "protocol", "product", "version"),
    [
        (b"220 (vsFTPd 3.0.5)\r\n", "FTP", "vsFTPd", "3.0.5"),
        (b"220 ProFTPD 1.3.5e Server (Debian) [10.0.0.1]\r\n", "FTP", "ProFTPD", "1.3.5e"),
        (b"220 Microsoft FTP Service\r\n", "FTP", "Microsoft FTP Service", None),
        (b"220 mail.test ESMTP Postfix (Ubuntu)\r\n", "SMTP", "Postfix", None),
        (b"220 mx.test ESMTP Exim 4.96 Tue, 01 Jan 2030\r\n", "SMTP", "Exim", "4.96"),
        (b"+OK Dovecot ready.\r\n", "POP3", "Dovecot", None),
        (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "IMAP", "Dovecot", None),
        (b"RFB 003.008\n", "RFB (VNC)", None, "003.008"),
    ],
)
def test_known_greetings(greeting, protocol, product, version):
    found = banner.interpret(greeting)
    assert (found.protocol, found.product, found.version) == (protocol, product, version)


def test_mysql_handshake_is_read_from_the_binary_header():
    payload = b"\x0a" + b"8.0.36-0ubuntu0.22.04.1\x00" + bytes(30)
    found = banner.interpret(len(payload).to_bytes(3, "little") + b"\x00" + payload)
    assert (found.protocol, found.product, found.version) == ("MySQL protocol", None, "8.0.36")
    payload = b"\x0a" + b"5.5.5-10.11.6-MariaDB-0+deb12u1\x00" + bytes(30)
    found = banner.interpret(len(payload).to_bytes(3, "little") + b"\x00" + payload)
    assert (found.product, found.version) == ("MariaDB", "10.11.6")


def test_mysql_compatible_greeting_does_not_invent_a_product():
    payload = b"\x0a8.0.36-compatible\x00" + bytes(30)
    packet = len(payload).to_bytes(3, "little") + b"\x00" + payload
    found = banner.interpret(packet)
    assert (found.protocol, found.product, found.version) == ("MySQL protocol", None, "8.0.36")


def test_mysql_compatible_greeting_with_conflicting_product_markers_is_not_attributed():
    payload = b"\x0a8.0.36-MariaDB-MySQL\x00" + bytes(30)
    packet = len(payload).to_bytes(3, "little") + b"\x00" + payload
    found = banner.interpret(packet)
    assert (found.protocol, found.product, found.version) == ("MySQL protocol", None, None)
    assert found.detail == "8.0.36-MariaDB-MySQL"


@pytest.mark.parametrize("kind", ["truncated", "invalid_length", "missing_fields", "not_version"])
def test_mysql_rejects_malformed_or_incomplete_packets(kind):
    payload = b"\x0a8.0.36\x00" + bytes(30)
    packet = len(payload).to_bytes(3, "little") + b"\x00" + payload
    if kind == "truncated":
        packet = packet[:-1]
    elif kind == "invalid_length":
        packet = b"\x03\x00\x00" + packet[3:]
    elif kind == "missing_fields":
        payload = b"\x0a8.0.36\x00" + bytes(2)
        packet = len(payload).to_bytes(3, "little") + b"\x00" + payload
    else:
        payload = b"\x0aMariaDB\x00" + bytes(30)
        packet = len(payload).to_bytes(3, "little") + b"\x00" + payload
    assert banner.interpret(packet) is None


def test_telnet_negotiation_is_recognized_without_a_product():
    found = banner.interpret(b"\xff\xfd\x18\xff\xfd\x20")
    assert found.protocol == "Telnet" and found.product is None


@pytest.mark.parametrize("data", [b"", b"HELLO\r\n", b"\x00\x01\x02\x03", b"220 welcome\r\n"])
def test_unrecognized_greetings_are_not_guessed(data):
    assert banner.interpret(data) is None


def test_control_characters_never_survive_interpretation():
    found = banner.interpret(b"SSH-2.0-Evil\x1b[31m_1.0 \x07comment\r\n")
    for value in (found.protocol, found.product, found.version, found.detail):
        assert not value or all(32 <= ord(c) < 127 for c in value), found


# --- web pages -------------------------------------------------------------------------------


def test_title_collapses_whitespace_and_decodes_entities():
    body = b"<html><head><title>  Fictional &amp;\n  Co  </title></head></html>"
    assert webinfo.title(body) == "Fictional & Co"
    assert webinfo.title(b"<p>none</p>") is None
    assert webinfo.title(b"") is None and webinfo.title(None) is None
    assert len(webinfo.title(b"<title>" + b"x" * 500 + b"</title>")) == 120


def test_only_the_beginning_of_a_page_is_examined():
    body = b"x" * (webinfo.MAX_BODY + 10) + b"<title>late</title>"
    assert webinfo.title(body) is None


def test_generator_meta_tag():
    body = b'<meta name="generator" content="WordPress 6.4.2"><meta name="x" content="y">'
    assert webinfo.generator(body) == "WordPress 6.4.2"
    assert webinfo.generator(b"<meta name='viewport' content='width'>") is None


def test_robots_entries_keep_order_drop_comments_and_duplicates():
    body = (
        b"User-agent: *\nDisallow: /admin/\nDISALLOW: /backup # old\n"
        b"Disallow: /admin/\nAllow: /public\nSitemap: /sitemap.xml\n"
    )
    assert webinfo.robots_entries(body) == [
        ("Disallow", "/admin/"),
        ("Disallow", "/backup"),
        ("Allow", "/public"),
        ("Sitemap", "/sitemap.xml"),
    ]
    assert webinfo.robots_entries(None) == []


def test_robots_entries_are_bounded():
    body = "".join(f"Disallow: /d{n}\n" for n in range(500)).encode()
    assert len(webinfo.robots_entries(body)) == webinfo.MAX_ROBOTS


def test_cookie_name_never_keeps_the_value():
    assert webinfo.cookie_name("PHPSESSID=topsecretvalue; path=/") == "PHPSESSID"
    assert "secret" not in webinfo.cookie_name("a=topsecret")
    assert len(webinfo.cookie_name("n" * 300 + "=v")) == 80


def test_declared_software_keeps_response_order_and_ignores_other_headers():
    headers = [
        ("Content-Type", "text/html"),
        ("X-Powered-By", "PHP/8.2.12"),
        ("server", "Apache/2.4.58  (Ubuntu)"),
        ("X-Frame-Options", "DENY"),
    ]
    assert webinfo.declared_software(headers) == [
        ("X-Powered-By", "PHP/8.2.12"),
        ("server", "Apache/2.4.58 (Ubuntu)"),
    ]


# --- Nmap coverage ---------------------------------------------------------------------------


def test_coverage_from_scaninfo_and_runstats():
    found = nmapinfo.parse(nmap_xml())
    assert found.scanned == 16 and found.elapsed == 3.12 and found.started == 1796580000
    assert found.covers(21) and found.covers(8443) and not found.covers(8000)
    assert found.counts == {}


def test_coverage_counts_extraports_and_ranges():
    xml = (
        b'<nmaprun scanner="nmap"><scaninfo type="connect" protocol="tcp" services="1-1000,3389"/>'
        b'<host><address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        b'<extraports state="closed" count="995"/><extraports state="filtered" count="5"/>'
        b'<port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>'
    )
    found = nmapinfo.parse(xml)
    assert found.scanned == 1001 and found.counts == {"closed": 995, "filtered": 5}
    assert found.covers(3389) and found.covers(500) and not found.covers(1001)


@pytest.mark.parametrize(
    "xml",
    [
        b"",
        b"not xml",
        b"<other/>",
        b"<nmaprun><scaninfo services='1-999999999'/></nmaprun>",
        b'<!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>',
        b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun>&e;</nmaprun>',
    ],
)
def test_unreadable_or_hostile_xml_never_raises(xml):
    found = nmapinfo.parse(xml)
    assert found is None or found.scanned == 0


def test_certificate_fixtures_live_with_the_tests():
    assert Path(CERTIFICATES).is_dir() and {p.name for p in CERTIFICATES.iterdir()} >= {
        "rsa.der",
        "ec.der",
    }


def test_generic_smtp_product_version_is_a_server_declaration():
    found = banner.interpret(b"220 mail.invalid ESMTP QuillMail 4.2\r\n")
    assert (found.protocol, found.product, found.version) == ("SMTP", "QuillMail", "4.2")


@pytest.mark.parametrize(
    "greeting",
    [
        b"220 mail.invalid ESMTP ready 4.2\r\n",
        b"220 mail.invalid ESMTP QuillMail 4.2 OtherMail 5.0\r\n",
        b"220 mail.invalid ESMTP QuillMail\r\n",
        b"220 mail.invalid ESMTP QuillMail 4.2 additional text\r\n",
    ],
)
def test_ambiguous_smtp_product_is_not_guessed(greeting):
    found = banner.interpret(greeting)
    assert found.protocol == "SMTP" and found.product is None and found.version is None
