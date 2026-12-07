"""Derive the terminal overview of one target from what the workspace already stores.

Pure reading: no network, no tool, no write. Every rule is deterministic and says in words what
it saw and where; none assigns a severity or a probability, and no stored value is reinterpreted
as a vulnerability. Values the server declared are repeated as declared.
"""

import hashlib
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.overview import banner as banners
from zeroscope.overview import certificate, nmapinfo, webinfo
from zeroscope.overview.model import (
    HIGHLIGHT_ORDER,
    Block,
    CoverageRow,
    EvidenceInfo,
    Highlight,
    Overview,
    PortRow,
    PortStats,
    RunInfo,
    WebOrigin,
    WebRow,
)
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import DATABASE
from zeroscope.storage.views import ViewData, latest_ports, read_view

SAME_RESPONSE_MIN = 5  # identical status and size at least this many times is "the same answer"
LABEL_FAMILY = {
    "http": "web",
    "https": "web",
    "http-alt": "web",
    "https-alt": "web",
    "http-proxy": "web",
    "ssl/http": "web",
    "ssh": "ssh",
    "ftp": "ftp",
    "smtp": "smtp",
    "smtps": "smtp",
    "submission": "smtp",
    "domain": "dns",
    "ldap": "ldap",
    "ldaps": "ldap",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "pop3": "pop3",
    "pop3s": "pop3",
    "imap": "imap",
    "imaps": "imap",
    "mysql": "mysql",
    "vnc": "vnc",
    "telnet": "telnet",
}
PROTOCOL_FAMILY = {
    "SSH": "ssh",
    "FTP": "ftp",
    "SMTP": "smtp",
    "POP3": "pop3",
    "IMAP": "imap",
    "MySQL protocol": "mysql",
    "RFB (VNC)": "vnc",
    "Telnet": "telnet",
    "http": "web",
    "https": "web",
    "smb2": "smb",
    "ldap": "ldap",
    "dns": "dns",
}
STATUS_ORDER = {"2": 0, "3": 1, "4": 2, "5": 3}
SERVER = re.compile(
    r"^(?P<product>[A-Za-z][\w.\-]*)(?:/(?P<version>[\w.+~\-]+))?(?:\s+(?P<rest>.*))?$"
)
STATE_GROUP = {
    "closed": "closed",
    "filtered": "filtered",
    "open|filtered": "filtered",
    "closed|filtered": "filtered",
}


def _ids(numbers) -> str:
    ordered = sorted(set(numbers))
    shown = ", ".join(f"#{n}" for n in ordered[:3])
    return shown + (f" +{len(ordered) - 3}" if len(ordered) > 3 else "")


def _query(root: Path, sql: str, params: tuple = ()) -> list[tuple]:
    try:
        with closing(sqlite3.connect((root / DATABASE).as_uri() + "?mode=ro", uri=True)) as conn:
            return conn.execute(sql, params).fetchall()
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read workspace view: {exc}") from exc


def _originals(root: Path, ids: set[int]) -> dict[int, bytes]:
    if not ids or not (root / DATABASE).exists():
        return {}
    marks = ",".join("?" for _ in ids)
    rows = _query(root, f"SELECT id, original FROM imports WHERE id IN ({marks})", tuple(ids))
    return {row[0]: bytes(row[1]) for row in rows}


@lru_cache(maxsize=65536)
def _authority(url: str | None) -> tuple[str, int, str] | None:
    """(origin, port, scheme) of a stored URL, or None when it has no usable authority."""
    if not url:
        return None
    try:
        parts = urlsplit(url)
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc or port is None:
        return None
    return f"{parts.scheme}://{parts.netloc}", port, parts.scheme


def _split_server(value: str) -> tuple[str | None, str | None, str | None]:
    match = SERVER.match(value.strip())
    if not match:
        return None, None, value.strip() or None
    return match["product"], match["version"], match["rest"]


# --- ports ---------------------------------------------------------------------------------


class _Evidence:
    """Everything ZeroScope itself learned about one port."""

    def __init__(self) -> None:
        self.web: list[dict] = []
        self.tls: list[dict] = []
        self.probes: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.probe_imports: dict[str, set[int]] = defaultdict(set)
        self.imports: set[int] = set()


def _collect(view: ViewData) -> dict[int, _Evidence]:
    found: dict[int, _Evidence] = defaultdict(_Evidence)
    for row in view.data["resources"]:
        authority = _authority(row["url"])
        if authority:
            found[authority[1]].web.append(row)
            found[authority[1]].imports.add(row["import_id"])
    for row in view.data["tls"]:
        found[row["port"]].tls.append(row)
        found[row["port"]].imports.add(row["import_id"])
    for row in view.data["responses"]:
        item = found[row["port"]]
        item.probes[row["probe"]].append((row["name"], row["value"]))
        item.probe_imports[row["probe"]].add(row["import_id"])
        item.imports.add(row["import_id"])
    return found


def _greeting_bytes(
    evidence: _Evidence, originals: dict[int, bytes]
) -> tuple[bytes, banners.Banner | None]:
    for number in sorted(evidence.probe_imports.get("greeting", ()), reverse=True):
        if number in originals:
            data = originals[number]
            return data, banners.interpret(data)
    lines = [value for name, value in evidence.probes.get("greeting", []) if name == "greeting"]
    data = "\n".join(lines).encode("latin-1", errors="replace")
    return data, banners.interpret(data)


def _labelled(label: str | None) -> str | None:
    return LABEL_FAMILY.get((label or "").lower())


def _port_rows(
    view: ViewData,
    evidence: dict[int, _Evidence],
    originals: dict[int, bytes],
    runs: dict[int, nmapinfo.Coverage | None],
    highlights: list[Highlight],
) -> list[PortRow]:
    rows = []
    nmap_ids = sorted(runs)
    for record in latest_ports(view.data["ports"]):
        number, state = record["number"], record["state"]
        item = evidence.get(number, _Evidence())
        label = None if not record["service"] else record["service"]
        is_label = bool(record.get("port_based_label")) or record.get("service_method") == "table"
        probed = record.get("service_method") == "probed"
        service, confirmed, product, version = label, False, record["product"], record["version"]
        sources: list[str] = []
        families: set[str] = set()
        if probed:
            confirmed = True
            sources.append("Nmap probe")
            families.add(_labelled(label) or "")
        if item.web:
            secure = any(_authority(r["url"])[2] == "https" for r in item.web)
            service, confirmed = ("https" if secure else "http"), True
            sources.append("HTTP")
            families.add("web")
        if item.tls:
            if not item.web:
                service = "tls"
            confirmed = True
            sources.append("TLS")
        if "smb2-negotiate" in item.probes:
            service, confirmed = "smb2", True
            sources.append("SMB2")
            families.add("smb")
        if "ldap-rootdse" in item.probes:
            service, confirmed = "ldap", True
            sources.append("LDAP")
            families.add("ldap")
        if any(name.startswith("dns-") for name in item.probes):
            service, confirmed = "dns", True
            sources.append("DNS")
            families.add("dns")
        if "greeting" in item.probes:
            _, banner = _greeting_bytes(item, originals)
            if banner and banner.protocol:
                service, confirmed = banner.protocol, True
                sources.append("banner")
                families.add(PROTOCOL_FAMILY.get(banner.protocol, ""))
                if banner.product:
                    product, version = banner.product, banner.version
        if item.web and not product:
            server = _server_of(item.web, view)
            if server and server[0]:
                product, version = server[0], server[1]
        families.discard("")
        label_family = _labelled(label) if is_label else None
        note = None
        if confirmed and label_family and families and label_family not in families:
            note = f"port label says {label}"
            highlights.append(
                Highlight(
                    "contradiction",
                    f"tcp/{number}: port label '{label}' but the server answered as "
                    f"{', '.join(sorted(f for f in families)) or service}",
                    "The port table and the server's answer differ; trust the answer.",
                    f"tcp/{number} · {' + '.join(sources)} · {_ids(item.imports)}",
                    number,
                    f"{number:05d}",
                )
            )
        stale = None
        if state == "open":
            for later in nmap_ids:
                coverage = runs[later]
                if (
                    later > record["import_id"]
                    and coverage
                    and coverage.covers(number)
                    and not any(
                        r["number"] == number and r["import_id"] == later
                        for r in view.data["ports"]
                    )
                ):
                    stale = later
        rows.append(
            PortRow(
                number=number,
                protocol=record["protocol"],
                state=state,
                service=service,
                confirmed=confirmed,
                product=product or None,
                version=version or None,
                source=" + ".join(sources) if sources else ("port label" if service else "-"),
                imports=tuple(sorted({record["import_id"], *item.imports})),
                stale_by=stale,
                note=note,
            )
        )
    return rows


def _server_of(resources: list[dict], view: ViewData):
    ids = {row["id"]: row for row in resources}
    latest = None
    for header in view.data["headers"]:
        if header["resource_id"] in ids and header["name"].lower() == "server":
            if latest is None or header["import_id"] >= latest["import_id"]:
                latest = header
    return _split_server(latest["value"]) if latest else None


# --- web -----------------------------------------------------------------------------------


def _method(row: dict, kind: str) -> str:
    if row.get("request_method"):
        return row["request_method"]
    return "HEAD" if row["size"] is None else "GET"


def _status_key(status: str) -> tuple:
    return (STATUS_ORDER.get(status[:1], 9), status)


def _web(view: ViewData, bodies: dict[int, bytes], kinds: dict[int, str]) -> list[WebOrigin]:
    headers: dict[int, list[tuple[str, str]]] = defaultdict(list)
    for row in view.data["headers"]:
        headers[row["resource_id"]].append((row["name"], row["value"]))
    grouped: dict[str, dict[tuple[str, str], list[dict]]] = defaultdict(lambda: defaultdict(list))
    origins: dict[str, int] = {}
    for row in view.data["resources"]:
        authority = _authority(row["url"])
        if not authority:
            continue
        origins[authority[0]] = authority[1]
        grouped[authority[0]][(row["url"], _method(row, kinds.get(row["import_id"], "")))].append(
            row
        )
    result = []
    for origin in sorted(grouped):
        item = WebOrigin(origin, origins[origin])
        merged: list[WebRow] = []
        for (url, method), rows in grouped[origin].items():
            rows.sort(key=lambda r: (r["import_id"], r["id"]))
            latest = rows[-1]
            statuses = sorted({str(r["status"]) for r in rows}, key=_status_key)
            parts = urlsplit(url)
            merged.append(
                WebRow(
                    url=url,
                    path=(parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
                    status=" / ".join(statuses),
                    method=method,
                    size="-" if latest["size"] is None else str(latest["size"]),
                    redirect=latest["redirect"],
                    tool=kinds.get(latest["import_id"], "curl"),
                    imports=tuple(sorted({r["import_id"] for r in rows})),
                    variant=len(statuses) > 1,
                    headers=tuple(headers.get(latest["id"], ())),
                )
            )
        enumerated = [row for row in merged if row.tool == "gobuster"]
        item.total_paths = len(enumerated)
        counts = Counter(
            (row.status, row.size) for row in enumerated if row.size != "-" and not row.variant
        )
        generic = {key for key, count in counts.items() if count >= SAME_RESPONSE_MIN}
        item.same_response = sorted(
            (
                (status, size, count)
                for (status, size), count in counts.items()
                if (status, size) in generic
            ),
            key=lambda entry: (-entry[2], entry[0], entry[1]),
        )
        kept = [
            row for row in merged if row.tool != "gobuster" or (row.status, row.size) not in generic
        ]
        kept.sort(key=lambda r: (r.tool == "gobuster", _status_key(r.status), r.path, r.method))
        item.rows = kept
        _describe_origin(item, view, bodies, merged)
        result.append(item)
    return result


def _describe_origin(
    item: WebOrigin, view: ViewData, bodies: dict[int, bytes], rows: list[WebRow]
) -> None:
    responses = [
        r for r in view.data["resources"] if (_authority(r["url"]) or ("",))[0] == item.origin
    ]
    server = _server_of(responses, view)
    if server:
        item.server = " ".join(
            part for part in (server[0], server[1] and f"/{server[1]}", server[2]) if part
        ).replace(" /", "/")
    software = []
    for row in rows:
        for name, value in webinfo.declared_software(list(row.headers)):
            if name.lower() != "server" and f"{name}: {value}" not in software:
                software.append(f"{name}: {value}")
    item.technologies = tuple(software[:6])
    roots = [r for r in responses if urlsplit(r["url"]).path in ("", "/") and r["id"] in bodies]
    if roots:
        body = bodies[max(roots, key=lambda r: (r["import_id"], r["id"]))["id"]]
        item.title = webinfo.title(body)
        generator = webinfo.generator(body)
        if generator:
            item.technologies = (*item.technologies, f"generator: {generator}")[:7]
    robots = [
        r for r in responses if urlsplit(r["url"]).path == "/robots.txt" and r["id"] in bodies
    ]
    if robots:
        latest = max(robots, key=lambda r: (r["import_id"], r["id"]))
        if latest["status"] == 200:
            item.robots = tuple(webinfo.robots_entries(bodies[latest["id"]]))
    for row in rows:
        if row.method == "OPTIONS":
            allow = next((v for n, v in row.headers if n.lower() in ("allow", "public")), None)
            if allow:
                item.allow = " ".join(allow.split())[:160]


def _web_highlights(origins: list[WebOrigin], out: list[Highlight]) -> None:
    for item in origins:
        port = item.port
        where = f"tcp/{port} · HTTP"
        if item.server:
            out.append(
                Highlight(
                    "banner",
                    f"HTTP server on tcp/{port} declares {item.server}",
                    "Declared by the server, not verified.",
                    f"{where} · Server header",
                    port,
                    f"{port:05d}a",
                )
            )
        for technology in item.technologies:
            out.append(
                Highlight(
                    "header",
                    f"tcp/{port} declares {technology}",
                    "Named by the response itself; not verified.",
                    f"{where} · response",
                    port,
                    f"{port:05d}{technology}",
                )
            )
        if item.title:
            out.append(
                Highlight(
                    "header",
                    f"tcp/{port} page title: {item.title}",
                    "Taken from the page returned for GET /.",
                    f"{where} · GET /",
                    port,
                    f"{port:05d}title",
                )
            )
        curl_rows = [row for row in item.rows if row.tool == "curl"]
        for row in curl_rows:
            if row.method == "OPTIONS":
                continue
            first = row.status.split(" / ")[0]
            challenged = any(n.lower() == "www-authenticate" for n, _ in row.headers)
            if row.path == "/" and first[:1] in ("4", "5") and not (first == "401" and challenged):
                out.append(
                    Highlight(
                        "web-status",
                        f"{row.method} {row.path} on tcp/{port} answers HTTP {row.status}",
                        "The origin root is not served normally.",
                        f"{where} · {row.method} · {_ids(row.imports)}",
                        port,
                        f"{port:05d}{row.method}",
                    )
                )
            if row.redirect:
                out.append(_redirect(row, port, item.origin, where))
            for name, value in row.headers:
                lowered = name.lower()
                if lowered == "www-authenticate":
                    out.append(
                        Highlight(
                            "auth",
                            f"{row.path} on tcp/{port} asks for authentication: {value[:80]}",
                            "Challenge only; ZeroScope tries no credentials.",
                            f"{where} · {row.method} · {_ids(row.imports)}",
                            port,
                            f"{port:05d}{row.path}",
                        )
                    )
                elif lowered == "set-cookie":
                    out.append(
                        Highlight(
                            "header",
                            f"tcp/{port} sets cookie '{webinfo.cookie_name(value)}'",
                            "Name only; values are never shown.",
                            f"{where} · {row.method} · {_ids(row.imports)}",
                            port,
                            f"{port:05d}cookie{webinfo.cookie_name(value)}",
                        )
                    )
        if item.allow:
            out.append(
                Highlight(
                    "header",
                    f"tcp/{port} lists allowed methods: {item.allow}",
                    "Answer to OPTIONS, as the server declares it.",
                    f"{where} · OPTIONS",
                    port,
                    f"{port:05d}allow",
                )
            )
        if item.robots:
            names = ", ".join(value for _, value in item.robots[:6])
            more = f" (+{len(item.robots) - 6})" if len(item.robots) > 6 else ""
            out.append(
                Highlight(
                    "robots",
                    f"robots.txt on tcp/{port} lists {len(item.robots)} entries: {names}{more}",
                    "Declared by the site; ZeroScope did not request them.",
                    f"{where} · GET /robots.txt",
                    port,
                    f"{port:05d}",
                )
            )
        found = [r for r in item.rows if r.tool == "gobuster"]
        for row in found[:6]:
            note = f" -> {row.redirect}" if row.redirect else ""
            out.append(
                Highlight(
                    "web-found",
                    f"{row.path} on tcp/{port}: HTTP {row.status}{note}",
                    {"3": "Redirect, not followed."}.get(
                        row.status[:1], "Answered during enumeration."
                    ),
                    f"{where} · gobuster {row.method} · {_ids(row.imports)}",
                    port,
                    f"{port:05d}{_status_key(row.status)}{row.path}",
                )
            )
        if len(found) > 6:
            out.append(
                Highlight(
                    "web-found",
                    f"{len(found) - 6} more enumerated paths on tcp/{port}",
                    "See the web section, or run zeroscope summary --all.",
                    f"{where} · gobuster",
                    port,
                    f"{port:05d}zz",
                )
            )
        for status, size, count in item.same_response:
            out.append(
                Highlight(
                    "variant",
                    f"{count} paths on tcp/{port} answered HTTP {status} with the same size "
                    f"({size} bytes)",
                    "Identical answers; check by hand before treating them as separate.",
                    f"{where} · gobuster",
                    port,
                    f"{port:05d}{status}{size}",
                )
            )
        for row in item.rows:
            if row.variant:
                out.append(
                    Highlight(
                        "variant",
                        f"{row.method} {row.path} on tcp/{port} was recorded as HTTP {row.status}",
                        "Different answers recorded; request conditions are unknown.",
                        f"{where} · {_ids(row.imports)}",
                        port,
                        f"{port:05d}{row.path}",
                    )
                )


def _redirect(row: WebRow, port: int, origin: str, where: str) -> Highlight:
    target = urlsplit(row.redirect or "")
    foreign = bool(target.netloc) and target.netloc != urlsplit(origin).netloc
    return Highlight(
        "redirect",
        f"{row.path} on tcp/{port} redirects to {row.redirect}",
        "Points to another host; not followed by ZeroScope."
        if foreign
        else "Not followed by ZeroScope.",
        f"{where} · {row.method} · {_ids(row.imports)}",
        port,
        f"{port:05d}{row.path}",
    )


# --- protocol blocks, TLS and banners --------------------------------------------------------


def _blocks(
    view: ViewData,
    evidence: dict[int, _Evidence],
    originals: dict[int, bytes],
    highlights: list[Highlight],
) -> list[Block]:
    blocks: list[Block] = []
    for number in sorted(evidence):
        item = evidence[number]
        for row in sorted(item.tls, key=lambda r: r["import_id"]):
            lines = [("protocol", row["protocol"]), ("cipher", row["cipher"])]
            source = f"TLS #{row['import_id']}"
            try:
                cert = certificate.parse(originals[row["import_id"]])
            except (KeyError, certificate.CertificateError):
                lines.append(
                    ("certificate", f"SHA-256 {row['certificate_sha256'][:16]}… (not decoded)")
                )
            else:
                lines += _certificate_lines(cert, row["certificate_sha256"])
                _certificate_highlight(cert, number, f"tcp/{number} · {source}", highlights)
            blocks.append(Block("TLS", number, lines, source))
        if "greeting" in item.probes:
            data, banner = _greeting_bytes(item, originals)
            first = next((v for n, v in item.probes["greeting"] if n == "greeting"), "")
            lines = [("banner", first)]
            source = f"greeting {_ids(item.probe_imports['greeting'])}"
            if banner:
                declared = banners.describe(banner)
                lines.append(
                    (
                        "declares",
                        " · ".join(x for x in (banner.protocol, declared, banner.detail) if x),
                    )
                )
                if declared:
                    highlights.append(
                        Highlight(
                            "banner",
                            f"{banner.protocol} banner on tcp/{number} declares {declared}",
                            "Declared by the server; not verified.",
                            f"tcp/{number} · {source}",
                            number,
                            f"{number:05d}b",
                        )
                    )
            else:
                lines.append(("declares", "not a recognized greeting"))
                highlights.append(
                    Highlight(
                        "protocol",
                        f"tcp/{number} greeting not recognized: {first[:70]}",
                        "Server spoke first; protocol not recognized. Identify by hand.",
                        f"tcp/{number} · {source}",
                        number,
                        f"{number:05d}g",
                    )
                )
            blocks.append(
                Block(
                    banner.protocol if banner and banner.protocol else "Banner",
                    number,
                    lines,
                    source,
                )
            )
        if "smb2-negotiate" in item.probes:
            attributes = item.probes["smb2-negotiate"]
            blocks.append(
                Block(
                    "SMB2",
                    number,
                    attributes,
                    f"negotiate {_ids(item.probe_imports['smb2-negotiate'])}",
                )
            )
            values = dict(attributes)
            signing = (
                f"signing enabled: {values.get('signing_enabled', '?')}, "
                f"required: {values.get('signing_required', '?')}"
            )
            highlights.append(
                Highlight(
                    "protocol",
                    f"SMB2 on tcp/{number}: dialect {values.get('dialect', '?')}; {signing}",
                    "Reported in the negotiate response; no session was opened.",
                    f"tcp/{number} · SMB2 negotiate · {_ids(item.probe_imports['smb2-negotiate'])}",
                    number,
                    f"{number:05d}s",
                )
            )
        if "ldap-rootdse" in item.probes:
            attributes = item.probes["ldap-rootdse"]
            source = f"rootDSE {_ids(item.probe_imports['ldap-rootdse'])}"
            blocks.append(Block("LDAP", number, attributes, source))
            keys = ("defaultNamingContext", "dnsHostName", "vendorName", "vendorVersion")
            shown = [f"{n}: {v}" for n, v in attributes if n in keys][:3]
            if shown:
                highlights.append(
                    Highlight(
                        "protocol",
                        f"LDAP rootDSE on tcp/{number}: " + "; ".join(shown),
                        "Anonymous rootDSE only; no directory entry was read.",
                        f"tcp/{number} · {source}",
                        number,
                        f"{number:05d}l",
                    )
                )
        for probe, attributes in sorted(item.probes.items()):
            if probe.startswith("dns-"):
                source = f"dig {probe[4:]} {_ids(item.probe_imports[probe])}"
                blocks.append(Block("DNS", number, attributes, source))
                status = dict(attributes).get("status", "?")
                count = sum(1 for n, _ in attributes if n in ("answer", "authority", "additional"))
                highlights.append(
                    Highlight(
                        "protocol",
                        f"DNS {probe[4:]} query on tcp/{number}: status {status}, {count} records",
                        "Answer from the target's DNS server, recursion off.",
                        f"tcp/{number} · {source}",
                        number,
                        f"{number:05d}d{probe}",
                    )
                )
    return blocks


def _certificate_lines(cert: certificate.Certificate, digest: str) -> list[tuple[str, str]]:
    lines = [("subject", cert.subject or "(empty)")]
    lines.append(("issuer", cert.issuer + (" (same as subject)" if cert.self_issued else "")))
    if cert.names:
        lines.append(("names", ", ".join(cert.names)))
    lines.append(("valid", f"{cert.not_before} to {cert.not_after}"))
    lines.append(("key", f"{cert.key}; signed with {cert.signature}"))
    lines.append(("SHA-256", digest))
    return lines


def _certificate_highlight(cert, number: int, source: str, out: list[Highlight]) -> None:
    named = [name for name in cert.names if name.startswith(("DNS:", "IP:"))]
    label = cert.common_name or (cert.subject or "no subject")
    text = f"TLS certificate on tcp/{number}: CN {label}"
    if named:
        text += (
            "; names " + ", ".join(named[:5]) + (f" (+{len(named) - 5})" if len(named) > 5 else "")
        )
    out.append(
        Highlight(
            "cert",
            text + ("; subject equals issuer" if cert.self_issued else f"; issuer {cert.issuer}"),
            "Names declared by the certificate; trust not verified, scope unchanged.",
            source,
            number,
            f"{number:05d}",
        )
    )


# --- audit-derived parts -------------------------------------------------------------------


def _runs(events: list[dict], target: str) -> tuple[RunInfo, list[CoverageRow], tuple[str, ...]]:
    mine = [e for e in events if e.get("operation") == "run-summary" and e.get("target") == target]
    authorized = any(
        e.get("operation") == "authorization" and e.get("target") == target for e in events
    )
    scope = (
        "1 literal IP; authorized by the explicit command (recorded)"
        if authorized
        else "from imported data; no ZeroScope run recorded"
    )
    coverage: dict[str, CoverageRow] = {}
    for event in mine:
        for step in event.get("steps", []):
            if isinstance(step, dict) and step.get("step"):
                coverage[step["step"]] = CoverageRow(
                    str(step["step"]), str(step.get("status", "?")), str(step.get("detail", ""))
                )
    scans = [e for e in mine if e.get("profile")]
    last = scans[-1] if scans else (mine[-1] if mine else None)
    info = RunInfo(
        profile=last.get("profile") if last else None,
        started=last.get("started_at") if last else None,
        seconds=last.get("duration_seconds") if last else None,
        outcome=last.get("outcome") if last else None,
        scope=scope,
    )
    skipped = tuple(last.get("not_applicable", ())) if last else ()
    return info, list(coverage.values()), skipped


def _evidence(root: Path, view: ViewData, events: list[dict]) -> EvidenceInfo:
    damaged, verified = [], 0
    if (root / DATABASE).exists():
        try:
            with closing(
                sqlite3.connect((root / DATABASE).as_uri() + "?mode=ro", uri=True)
            ) as conn:
                for number, expected, original in conn.execute(
                    "SELECT id, sha256, original FROM imports ORDER BY id"
                ):
                    if hashlib.sha256(original).hexdigest() == expected:
                        verified += 1
                    else:
                        damaged.append(number)
        except sqlite3.Error as exc:
            raise ImportDataError(f"Cannot read workspace view: {exc}") from exc
    refs = tuple((i["id"], i["kind"], i["sha256"][:8]) for i in view.imports[-6:])
    return EvidenceInfo(len(view.imports), verified, tuple(damaged), len(events), refs)


def _statistics(view: ViewData, runs: dict[int, nmapinfo.Coverage | None]) -> PortStats:
    ids = sorted(runs)
    latest = ids[-1] if ids else None
    rows = [r for r in view.data["ports"] if r["import_id"] == latest] if latest else []
    counts = Counter(STATE_GROUP.get(r["state"], "other") for r in rows if r["state"] != "open")
    coverage = runs.get(latest) if latest else None
    for state, count in (coverage.counts if coverage else {}).items():
        counts[STATE_GROUP.get(state, "other")] += count
    profile = None
    for item in view.imports:
        if item["id"] == latest and item["context"].startswith("zeroscope:port-label:"):
            profile = item["context"].rsplit(":", 1)[1]
    return PortStats(
        open=sum(1 for r in latest_ports(view.data["ports"]) if r["state"] == "open"),
        closed=counts["closed"],
        filtered=counts["filtered"],
        other=counts["other"],
        scanned=coverage.scanned if coverage and coverage.scanned else None,
        profile=profile,
        import_id=latest,
    )


# --- incomplete information and the public entry point ----------------------------------------


def _incomplete(
    ports: list[PortRow], coverage: list[CoverageRow], highlights: list[Highlight]
) -> None:
    labelled = [row for row in ports if row.state == "open" and row.service and not row.confirmed]
    if labelled:
        names = ", ".join(f"{r.number} ({r.service})" for r in labelled[:8])
        more = f" (+{len(labelled) - 8})" if len(labelled) > 8 else ""
        highlights.append(
            Highlight(
                "incomplete",
                f"{len(labelled)} open {'port has' if len(labelled) == 1 else 'ports have'} only a "
                f"port-table label: {names}{more}",
                "No ZeroScope query covers them (-sV is off by design); identify by hand.",
                "Nmap port table",
                None,
                "ports",
            )
        )
    for row in ports:
        if row.state == "open" and not row.service:
            highlights.append(
                Highlight(
                    "incomplete",
                    f"tcp/{row.number} is open and has no service name",
                    "Nothing identified this port; check it manually.",
                    f"tcp/{row.number} · {_ids(row.imports)}",
                    row.number,
                    f"{row.number:05d}",
                )
            )
    for row in coverage:
        if row.status in ("failed", "partial", "interrupted", "no response"):
            highlights.append(
                Highlight(
                    "incomplete",
                    f"{row.step}: {row.status}" + (f" ({row.detail[:80]})" if row.detail else ""),
                    "Step did not complete; results are partial or missing.",
                    "run summary",
                    None,
                    row.step,
                )
            )


def choose_target(view: ViewData, target: str | None) -> str:
    if target is not None:
        if view.target not in view.known_targets:
            raise ImportDataError(f"Target not found: {target}")
        return view.target
    known = sorted(view.known_targets)
    if not known:
        raise ImportDataError("No target is recorded yet. Run 'zeroscope scan TARGET' first.")
    if len(known) > 1:
        raise ImportDataError(
            "Several targets are recorded; choose one with --target: " + ", ".join(known)
        )
    return known[0]


def build(root: Path, target: str | None = None) -> Overview:
    """Build the overview of one target. Raises ImportDataError for unreadable workspaces."""
    view = read_view(root, target)
    chosen = choose_target(view, target)
    if view.target != chosen:
        view = read_view(root, chosen)
    kinds = {item["id"]: item["kind"] for item in view.imports}
    nmap_ids = [i for i, kind in kinds.items() if kind == "nmap"]
    wanted = {r["import_id"] for r in view.data["tls"]}
    wanted |= {r["import_id"] for r in view.data["responses"] if r["probe"] == "greeting"}
    originals = _originals(root, wanted | set(nmap_ids))
    runs = {i: nmapinfo.parse(originals.get(i, b"")) for i in nmap_ids}
    bodies: dict[int, bytes] = {}
    curl_resources = [
        r["id"]
        for r in view.data["resources"]
        if kinds.get(r["import_id"]) == "curl"
        and urlsplit(r["url"] or "").path in ("", "/", "/robots.txt")
        and r["size"] is not None
    ]
    if curl_resources:
        marks = ",".join("?" for _ in curl_resources)
        for number, body in _query(
            root,
            f"SELECT id, substr(body, 1, {webinfo.MAX_BODY}) FROM web_resources"
            f" WHERE length(body) > 0 AND id IN ({marks})",
            tuple(curl_resources),
        ):
            bodies[number] = bytes(body or b"")
    events = read_events(root)
    highlights: list[Highlight] = []
    evidence = _collect(view)
    ports = _port_rows(view, evidence, originals, runs, highlights)
    web = _web(view, bodies, kinds)
    _web_highlights(web, highlights)
    blocks = _blocks(view, evidence, originals, highlights)
    run, coverage, not_applicable = _runs(events, chosen)
    if run.profile == "tcp-basic":
        coverage.append(
            CoverageRow(
                "TCP ports beyond tcp-basic",
                "not run",
                "only 16 ports were checked; wider: --profile tcp-common or tcp-full",
            )
        )
    _incomplete(ports, coverage, highlights)
    footnotes = []
    for row in ports:
        if row.stale_by:
            footnotes.append(
                f"tcp/{row.number}: last seen open in {_ids(row.imports[:1])}; the newer scan "
                f"#{row.stale_by} covers this port and does not list it as open."
            )
            highlights.append(
                Highlight(
                    "contradiction",
                    f"tcp/{row.number} was open in an older import but not in scan #{row.stale_by}",
                    "Historical record; the old state may no longer apply.",
                    f"tcp/{row.number} · {_ids(row.imports)}",
                    row.number,
                    f"{row.number:05d}h",
                )
            )
    unique = {(h.kind, h.title): h for h in highlights}
    ordered = sorted(
        unique.values(),
        key=lambda h: (
            HIGHLIGHT_ORDER.index(h.kind),
            h.port if h.port is not None else 70000,
            h.sort,
            h.title,
        ),
    )
    names = sorted({r["name"] for r in view.data["hostnames"]})
    latest = view.last_import["imported_at"] if view.last_import else None
    return Overview(
        target=chosen,
        workspace=str(root),
        names=tuple(names),
        run=run,
        stats=_statistics(view, runs),
        ports=ports,
        web=web,
        blocks=blocks,
        highlights=ordered,
        coverage=coverage,
        not_applicable=not_applicable,
        evidence=_evidence(root, view, events),
        latest_import=latest,
        footnotes=footnotes,
    )
