"""A fictional workspace with every kind of data the terminal overview can show."""

import hashlib
import uuid
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core.observations import Observations, ServiceObservation, TLSObservation
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import probes
from zeroscope.parsers import curl, gobuster, nmap
from zeroscope.reporting.audit import record_event
from zeroscope.storage.database import save_import

TARGET = "192.0.2.10"
CERTIFICATES = Path(__file__).parent / "fixtures" / "certificates"
PORTS = "21-22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443"
LABELS = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    8080: "http-proxy",
    8443: "https-alt",
}
OPEN = (21, 22, 80, 443, 445, 3389)
FILTERED = (110, 143)

SSH = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
FTP = b"220 (vsFTPd 3.0.5)\r\n"
ROOT_HEAD = (
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\nX-Powered-By: PHP/8.2.12\r\n"
    b"Set-Cookie: PHPSESSID=topsecretvalue; path=/\r\nContent-Type: text/html\r\n\r\n"
)
ROOT_BODY = (
    b"<html><head><title>Fictional  Company\n Portal</title>"
    b'<meta name="generator" content="WordPress 6.4.2"></head><body>hello</body></html>'
)
ROOT_GET = (
    b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\nContent-Type: text/html\r\n"
    b"Content-Length: " + str(len(ROOT_BODY)).encode() + b"\r\n\r\n" + ROOT_BODY
)
ROBOTS_BODY = b"User-agent: *\nDisallow: /admin/\nDisallow: /backup # old\nSitemap: /sitemap.xml\n"
ROBOTS = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
    + str(len(ROBOTS_BODY)).encode()
    + b"\r\n\r\n"
    + ROBOTS_BODY
)
OPTIONS = b"HTTP/1.1 200 OK\r\nAllow: GET, POST, OPTIONS, PUT\r\nContent-Length: 0\r\n\r\n"
HTTPS_HEAD = (
    b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\n"
    b'WWW-Authenticate: Basic realm="Staff only"\r\n\r\n'
)
SAME = "".join(f"page{n:02d}      (Status: 200) [Size: 4242]\n" for n in range(8))
GOBUSTER = (
    "admin                (Status: 301) [Size: 169] [--> http://192.0.2.10/admin/]\n"
    "backup               (Status: 403) [Size: 277]\n"
    "index.php            (Status: 200) [Size: 1234]\n"
    ".htaccess            (Status: 403) [Size: 277]\n" + SAME
).encode()


def nmap_xml(*, open_ports=OPEN, filtered=FILTERED) -> bytes:
    rows = []
    for number in sorted(LABELS):
        state = "open" if number in open_ports else "filtered" if number in filtered else "closed"
        rows.append(
            f'<port protocol="tcp" portid="{number}"><state state="{state}"/>'
            f'<service name="{LABELS[number]}" method="table" conf="3"/></port>'
        )
    return (
        '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95" start="1796580000">'
        f'<scaninfo type="connect" protocol="tcp" numservices="16" services="{PORTS}"/>'
        f'<host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/>'
        f"<ports>{''.join(rows)}</ports></host>"
        '<runstats><finished time="1796580003" elapsed="3.12" exit="success"/></runstats>'
        "</nmaprun>"
    ).encode()


def store(root: Path, kind: str, data: bytes, context: str, observations: Observations) -> int:
    name = hashlib.sha256(data + context.encode()).hexdigest()[:12]
    source = root / "evidence" / f"{kind}-{name}.bin"
    source.write_bytes(data)
    return save_import(root, kind, source, data, context, observations)


def greeting(root: Path, port: int, data: bytes) -> int:
    attributes = probes.parse_greeting(data)
    observations = Observations(services=[ServiceObservation(TARGET, port, "greeting", attributes)])
    return store(root, "greeting", data, f"zeroscope:greeting:{TARGET}:{port}", observations)


def service(root: Path, kind: str, port: int, probe: str, attributes: list) -> int:
    observations = Observations(services=[ServiceObservation(TARGET, port, probe, attributes)])
    return store(
        root, kind, repr(attributes).encode(), f"zeroscope:{probe}:{TARGET}:{port}", observations
    )


def tls(root: Path, port: int, certificate: str = "rsa.der") -> int:
    der = (CERTIFICATES / certificate).read_bytes()
    digest = hashlib.sha256(der).hexdigest()
    observation = TLSObservation(TARGET, port, "TLSv1.3", "TLS_AES_256_GCM_SHA384", digest)
    return store(root, "tls", der, f"tls:{port}:{certificate}", Observations(tls=[observation]))


def web(root: Path, url: str, data: bytes, *, headers_only=False, options=False) -> int:
    observations = curl.parse(data, url, headers_only=headers_only)
    return store(root, "curl", data, url + ("#OPTIONS" if options else ""), observations)


def populate(base: Path, *, runs: bool = True) -> Path:
    """Create the workspace and return its root."""
    root = init_workspace(base)
    xml = nmap_xml()
    store(root, "nmap", xml, "zeroscope:port-label:tcp-basic", nmap.parse(xml))
    greeting(root, 22, SSH)
    greeting(root, 21, FTP)
    tls(root, 443)
    service(
        root,
        "smb",
        445,
        "smb2-negotiate",
        [("dialect", "SMB 3.1.1"), ("signing_enabled", "yes"), ("signing_required", "no")],
    )
    origin = f"http://{TARGET}:80"
    web(root, origin + "/", ROOT_HEAD, headers_only=True)
    web(root, origin + "/", ROOT_GET)
    web(root, origin + "/robots.txt", ROBOTS)
    web(root, origin + "/", OPTIONS, options=True)
    web(root, f"https://{TARGET}:443/", HTTPS_HEAD, headers_only=True)
    store(root, "gobuster", GOBUSTER, origin, gobuster.parse(GOBUSTER, origin))
    if runs:
        started = datetime(2026, 12, 6, 18, 22, tzinfo=UTC).isoformat()
        record_event(
            root,
            {
                "event_id": uuid.uuid4().hex,
                "status": "completed",
                "operation": "authorization",
                "target": TARGET,
                "authorization": "explicit-command",
            },
        )
        record_event(
            root,
            {
                "event_id": uuid.uuid4().hex,
                "status": "completed",
                "operation": "run-summary",
                "target": TARGET,
                "command": "scan",
                "profile": "tcp-basic",
                "outcome": "partial",
                "started_at": started,
                "duration_seconds": 102.4,
                "not_applicable": ["ldap", "dns"],
                "steps": [
                    {"step": "nmap tcp-basic", "status": "completed", "detail": "import #1"},
                    {"step": "greeting tcp/22", "status": "completed", "detail": "import #2"},
                    {"step": "TLS tcp/443", "status": "completed", "detail": "import #4"},
                    {
                        "step": f"gobuster http://{TARGET}:80",
                        "status": "partial",
                        "detail": "3 failed requests",
                    },
                    {"step": "greeting tcp/3389", "status": "skipped", "detail": "not selected"},
                ],
            },
        )
    return root
