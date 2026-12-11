"""Derive the terminal overview of one target from what the workspace already stores.

Pure reading: no network, no tool, no write. Every rule is deterministic and says in words what
it saw and where; none assigns a severity or a probability, and no stored value is reinterpreted
as a vulnerability. Values the server declared are repeated as declared.
"""

import hashlib
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.execution.ports import ALL
from zeroscope.overview import banner as banners
from zeroscope.overview import (
    certificate,
    nmapinfo,
    webcontent,
    webinfo,
    webmap,
    windows,
)
from zeroscope.overview.correlate import (
    DETECTION_CONTEXT,
    Evidence,
    authority,
    collect,
    diagnose,
    greeting_bytes,
    port_rows,
    read_originals,
    server_of,
)
from zeroscope.overview.model import (
    HIGHLIGHT_ORDER,
    Block,
    CoverageRow,
    EvidenceInfo,
    Gaps,
    Highlight,
    Overview,
    PortRow,
    PortStats,
    RunInfo,
    WebOrigin,
    WebRow,
)
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import DATABASE, evidence_state, read_connection
from zeroscope.storage.views import ViewData, latest_ports, read_view

SAME_RESPONSE_MIN = 5  # identical status and size at least this many times is "the same answer"
TCP_PORTS = 65535
PROBED_FILES = ("/sitemap.xml", "/.well-known/security.txt")  # asked on every web origin
# Scripts of Nmap's version category whose output only repeats what is shown elsewhere.
REDUNDANT_SCRIPTS = ("http-server-header",)
STATUS_ORDER = {"2": 0, "3": 1, "4": 2, "5": 3}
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
        with closing(read_connection(root / DATABASE)) as conn:
            return conn.execute(sql, params).fetchall()
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read workspace view: {exc}") from exc


# --- web -----------------------------------------------------------------------------------


def _method(row: dict, kind: str) -> str:
    if row.get("request_method"):
        return row["request_method"]
    return "HEAD" if row["size"] is None else "GET"


def _status_key(status: str) -> tuple:
    return (STATUS_ORDER.get(status[:1], 9), status)


def _unanswered(events: list[dict], target: str) -> set[str]:
    """URLs that were requested and never produced a usable response."""
    return {
        event["url"]
        for event in events
        if event.get("tool") == "curl"
        and event.get("target") == target
        and event.get("operation") in ("headers", "root", "resource")
        and event.get("url")
        and event.get("status") in ("failed", "timeout")
    }


def _baseline(view: ViewData, origin: str, bodies: dict) -> webmap.Baseline | None:
    rows = [row for row in view.data["baselines"] if (authority(row["url"]) or ("",))[0] == origin]
    if not rows:
        return None
    row = max(rows, key=lambda r: (r["import_id"], r["id"]))
    return webmap.Baseline(
        urlsplit(row["url"]).path,
        row["status"],
        bodies.get(row["id"], (b"", False))[0],
        row["redirect"],
    )


def _local_path(url: str) -> str:
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _web(
    view: ViewData,
    bodies: dict[int, tuple[bytes, bool]],
    kinds: dict[int, str],
    unanswered: set[str] = frozenset(),
) -> list[WebOrigin]:
    headers: dict[int, list[tuple[str, str]]] = defaultdict(list)
    for row in view.data["headers"]:
        headers[row["resource_id"]].append((row["name"], row["value"]))
    grouped: dict[str, dict[tuple[str, str], list[dict]]] = defaultdict(lambda: defaultdict(list))
    origins: dict[str, int] = {}
    for row in view.data["resources"]:
        found_at = authority(row["url"])
        if not found_at:
            continue
        origins[found_at[0]] = found_at[1]
        grouped[found_at[0]][(row["url"], _method(row, kinds.get(row["import_id"], "")))].append(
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
        item.unique_paths = len({row.path for row in merged})
        _describe_origin(item, view, {i: body for i, (body, _) in bodies.items()}, merged)
        item.content = _content(item, view, bodies, headers, merged)
        # The latest GET body of each path, to compare with the answer for a missing path.
        read: dict[str, bytes] = {}
        for row in sorted(view.data["resources"], key=lambda r: (r["import_id"], r["id"])):
            if (authority(row["url"]) or ("",))[0] == origin and row["id"] in bodies:
                if row.get("request_method") != "OPTIONS":
                    read[_local_path(row["url"])] = bodies[row["id"]][0]
        item.map = webmap.build(
            merged,
            item.content.relations,
            read,
            baseline=_baseline(view, origin, bodies),
            unanswered={_local_path(u) for u in unanswered if (authority(u) or ("",))[0] == origin},
            same_response=item.same_response,
        )
        # A standard file that is not there is not a resource of this site.
        nothing = {
            r.path
            for r in item.map.resources
            if r.path in PROBED_FILES and r.state in ("absent", "ambiguous") and not r.referenced
        }
        item.rows = [row for row in item.rows if row.path not in nothing]
        item.unique_paths -= len(nothing)
        result.append(item)
    return result


def _content(
    item: WebOrigin,
    view: ViewData,
    bodies: dict[int, tuple[bytes, bool]],
    headers: dict[int, list[tuple[str, str]]],
    rows: list[WebRow],
) -> webcontent.Content:
    responses = [
        webcontent.Response(
            r["url"],
            r["status"],
            r["content_type"] or "",
            *bodies.get(r["id"], (b"", False)),
            headers=tuple(headers.get(r["id"], ())),
            import_id=r["import_id"],
        )
        for r in view.data["resources"]
        if (authority(r["url"]) or ("",))[0] == item.origin
    ]
    observed = {_local_path(row.url): row.status for row in rows}
    redirects = [(row.url, row.redirect) for row in rows if row.redirect]
    content = webcontent.analyze(item.origin, view.target or "", responses, observed, redirects)
    # Parameter names that an imported capture shows being sent.
    for row in view.data["resources"]:
        if (authority(row["url"]) or ("",))[0] == item.origin:
            query = urlsplit(row["url"]).query
            names = [name for name, _ in parse_qsl(query[:8192], keep_blank_values=True)][:200]
            names.extend(row.get("request_parameters", ()))
            for name in names:
                if not name or len(name) > 80:
                    continue
                if name not in content.parameters:
                    content.parameters.append(name)
                path = urlsplit(row["url"]).path or "/"
                fact = webcontent.Parameter(name, "observed", f"{path} #{row['import_id']}")
                if fact not in content.parameter_facts:
                    content.parameter_facts.append(fact)
    return content


def _describe_origin(
    item: WebOrigin, view: ViewData, bodies: dict[int, bytes], rows: list[WebRow]
) -> None:
    responses = [
        r for r in view.data["resources"] if (authority(r["url"]) or ("",))[0] == item.origin
    ]
    server = server_of(responses, view.data)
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
    # Only a page that was actually served speaks for the site: not an OPTIONS answer, not an
    # error page, not a redirect notice.
    roots = [
        r
        for r in responses
        if urlsplit(r["url"]).path in ("", "/")
        and r["id"] in bodies
        and _method(r, "curl") == "GET"
        and 200 <= (r["status"] or 0) < 300
    ]
    if roots:
        latest = max(roots, key=lambda r: (r["import_id"], r["id"]))
        body = bodies[latest["id"]]
        item.title = webinfo.title(body)
        item.title_import = latest["import_id"]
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
            item.robots_import = latest["import_id"]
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
                    f"{where} · GET / · #{item.title_import}",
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
                    "Declared by the site; see zeroscope map for which were requested.",
                    f"{where} · GET /robots.txt · #{item.robots_import}",
                    port,
                    f"{port:05d}",
                )
            )
        _content_highlights(item, out)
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


def _content_highlights(item: WebOrigin, out: list[Highlight]) -> None:
    """The few things in the page text that most often decide what to look at next."""
    port, content = item.port, item.content
    where = f"tcp/{port} · stored responses"
    for form in content.forms:
        if form.asks_password:
            out.append(
                Highlight(
                    "form",
                    f"{form.page} on tcp/{port} has a form with a password field: "
                    f"{form.method} {form.action}",
                    "Read from the page; ZeroScope submits no form.",
                    where,
                    port,
                    f"{port:05d}{form.action}",
                )
            )
    if content.hostnames:
        names = ", ".join(name for name, _ in content.hostnames[:4])
        more = f" (+{len(content.hostnames) - 4})" if len(content.hostnames) > 4 else ""
        out.append(
            Highlight(
                "hostname",
                f"responses on tcp/{port} mention other host names: {names}{more}",
                "Referenced only; not resolved, contacted or added to the scope.",
                where,
                port,
                f"{port:05d}",
            )
        )
    unseen = [r.path for r in item.map.resources if r.state in ("pending", "skipped")]
    unseen = [path for path in unseen if not webmap.STATIC.search(path)]
    if unseen:
        more = f" (+{len(unseen) - 4})" if len(unseen) > 4 else ""
        out.append(
            Highlight(
                "reference",
                f"tcp/{port} references {len(unseen)} paths with no recorded answer: "
                f"{', '.join(unseen[:4])}{more}",
                "Unverified; see zeroscope map, or scan --check-references.",
                where,
                port,
                f"{port:05d}",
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
        else "Same origin; the resource map says whether it was requested.",
        f"{where} · {row.method} · {_ids(row.imports)}",
        port,
        f"{port:05d}{row.path}",
    )


# --- protocol blocks, TLS and banners --------------------------------------------------------


def _blocks(
    view: ViewData,
    evidence: dict[tuple[str, int], Evidence],
    originals: dict[int, bytes],
    highlights: list[Highlight],
) -> list[Block]:
    blocks: list[Block] = []
    for (transport, number), item in sorted(evidence.items()):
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
            data, banner = greeting_bytes(item, originals)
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
        if transport != "tcp":
            responses = {"netbios-status": "NetBIOS", "snmp-engine": "SNMPv3 engine"}
            for probe, records in item.probe_records.items():
                title = "DNS" if probe.startswith("dns-") else responses.get(probe)
                if title is None:
                    continue
                by_import: dict[int, list[tuple[str, str]]] = defaultdict(list)
                for record in records:
                    by_import[record["import_id"]].append((record["name"], record["value"]))
                for identifier, attributes in by_import.items():
                    blocks.append(
                        Block(title, number, attributes, f"{probe} #{identifier}", transport)
                    )
            continue
        for probe, attributes in sorted(item.probes.items()):
            if probe.startswith("dns-"):
                source = f"dig {probe[4:]} {_ids(item.probe_imports[probe])}"
                blocks.append(Block("DNS", number, attributes, source, transport))
                status = dict(attributes).get("status", "?")
                count = sum(1 for n, _ in attributes if n in ("answer", "authority", "additional"))
                highlights.append(
                    Highlight(
                        "protocol",
                        f"DNS {probe[4:]} query on {transport}/{number}: "
                        f"status {status}, {count} records",
                        (
                            "Imported DNS response; request conditions may be unknown."
                            if probe == "dns-imported"
                            else "Answer from the target's DNS server, recursion off."
                        ),
                        f"{transport}/{number} · {source}",
                        number,
                        f"{number:05d}d{probe}",
                    )
                )
        for probe, title in (
            ("starttls", "STARTTLS"),
            ("rdp-negotiate", "RDP"),
            ("rpc-dump", "RPC programs"),
            ("netbios-status", "NetBIOS"),
            ("nfs-exports", "NFS exports"),
            ("snmp-engine", "SNMPv3 engine"),
        ):
            if probe in item.probes:
                blocks.append(
                    Block(
                        title,
                        number,
                        item.probes[probe],
                        f"{probe} {_ids(item.probe_imports[probe])}",
                        transport,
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
    scans = [e for e in mine if e.get("profile")]
    last = scans[-1] if scans else (mine[-1] if mine else None)
    coverage: dict[str, CoverageRow] = {}
    latest_position = next((i for i, event in enumerate(mine) if event is last), 0)
    for position, event in enumerate(mine):
        for step in event.get("steps", []):
            if isinstance(step, dict) and step.get("step"):
                coverage[step["step"]] = CoverageRow(
                    str(step["step"]),
                    str(step.get("status", "?")),
                    str(step.get("detail", "")),
                    earlier=position < latest_position,
                )
    discovery = last.get("discovery") if last else None
    info = RunInfo(
        profile=last.get("profile") if last else None,
        started=last.get("started_at") if last else None,
        seconds=last.get("duration_seconds") if last else None,
        outcome=last.get("outcome") if last else None,
        scope=scope,
        discovery=discovery if isinstance(discovery, dict) else None,
        operations=tuple(
            item for item in (last or {}).get("operations") or () if isinstance(item, dict)
        ),
    )
    if last and last.get("references"):
        info = replace(info, references=str(last["references"]))
    if last:
        events_seen = tuple(str(item) for item in last.get("load_events") or ())
        info = replace(info, load_events=events_seen)
    skipped = tuple(last.get("not_applicable", ())) if last else ()
    return info, sorted(coverage.values(), key=lambda row: row.earlier), skipped


def _evidence(root: Path, view: ViewData, events: list[dict]) -> EvidenceInfo:
    damaged, verified = [], 0
    selected = {item["id"] for item in view.imports}
    if selected and (root / DATABASE).exists():
        try:
            with closing(read_connection(root / DATABASE)) as conn:
                for number, expected, original in conn.execute(
                    "SELECT id, sha256, original FROM imports ORDER BY id"
                ):
                    if number not in selected:
                        continue
                    if (
                        isinstance(original, bytes)
                        and hashlib.sha256(original).hexdigest() == expected
                    ):
                        verified += 1
                    else:
                        try:
                            _, state = evidence_state(root, number)
                        except ImportDataError:
                            damaged.append(number)
                        else:
                            verified += state["state"] == "verified"
        except sqlite3.Error as exc:
            raise ImportDataError(f"Cannot read workspace view: {exc}") from exc
    refs = tuple((i["id"], i["kind"], i["sha256"][:8]) for i in view.imports[-6:])
    return EvidenceInfo(len(view.imports), verified, tuple(damaged), len(events), refs)


def _moment(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


def _imported_before(view: ViewData, run: RunInfo) -> set[int]:
    """Imports that already existed when the latest run started."""
    started = _moment(run.started)
    if run.discovery is None or started is None:
        return set()
    found = set()
    for item in view.imports:
        imported = _moment(item["imported_at"])
        if imported is not None and (imported.tzinfo is None) == (started.tzinfo is None):
            if imported < started:
                found.add(item["id"])
    return found


def _statistics(
    view: ViewData, runs: dict[int, nmapinfo.Coverage | None], run: RunInfo
) -> PortStats:
    """Counts of the latest scan: every block of the latest run, or the newest imported XML."""
    contexts = {item["id"]: item["context"] for item in view.imports}
    scans = [
        number
        for number in sorted(runs)
        if contexts.get(number) != DETECTION_CONTEXT
        and (runs[number] is None or runs[number].protocol == "tcp")
    ]
    chosen = scans[-1:]
    discovery = run.discovery
    if discovery is not None:
        own = [number for number in discovery.get("imports", []) if number in runs]
        older = _imported_before(view, run)
        # A file imported by hand after the run is the newest picture of the ports.
        external = [
            number
            for number in scans
            if number not in older
            and number > max(own, default=0)
            and not contexts.get(number, "").startswith("zeroscope:")
        ]
        if external:
            chosen, discovery = external[-1:], None
        else:
            chosen = own
    counts = Counter(
        STATE_GROUP.get(row["state"], "other")
        for row in view.data["ports"]
        if row["import_id"] in chosen and row["protocol"] == "tcp" and row["state"] != "open"
    )
    scanned = 0
    for number in chosen:
        coverage = runs.get(number)
        if coverage is not None:
            scanned += coverage.scanned
            for state, count in coverage.counts.items():
                counts[STATE_GROUP.get(state, "other")] += count
    profile = run.profile if discovery is not None else None
    if profile is None and chosen:
        context = contexts.get(chosen[-1], "")
        if context.startswith("zeroscope:port-label:"):
            profile = context.rsplit(":", 1)[1]
    not_examined = None
    if discovery is not None:
        scanned = int(discovery.get("examined", scanned))
        not_examined = max(0, TCP_PORTS - scanned)
    return PortStats(
        open=sum(
            r["state"] == "open" and r["protocol"] == "tcp"
            for r in latest_ports(view.data["ports"])
        ),
        closed=counts["closed"],
        filtered=counts["filtered"],
        other=counts["other"],
        scanned=scanned or None,
        profile=profile,
        import_id=chosen[-1] if chosen else (scans[-1] if scans else None),
        not_examined=not_examined,
    )


def _warnings(
    run: RunInfo, stats: PortStats, coverage: list[CoverageRow], ports: list[PortRow]
) -> list[str]:
    """What the reader must not assume after the latest run."""
    found: list[str] = []
    discovery = run.discovery or {}
    examined = discovery.get("examined", stats.scanned)
    if run.profile in ("tcp-basic", "tcp-common"):
        count = (
            examined if examined is not None else {"tcp-basic": 16, "tcp-common": 1000}[run.profile]
        )
        found.append(
            f"{run.profile} examined {count} of {TCP_PORTS} TCP ports; the state of the others "
            "is unknown, not closed."
        )
    elif discovery and discovery.get("examined", 0) < discovery.get("requested", 0):
        missing = str(discovery.get("not_examined_ports") or "")
        found.append(
            f"Only {discovery.get('examined', 0)} of {discovery.get('requested', 0)} TCP ports "
            "were examined; the others are unknown, not closed."
            + (f" Not examined: {missing[:120]}." if missing else "")
        )
    if discovery.get("unreliable_ports"):
        found.append(
            f"Ports {discovery['unreliable_ports']}: the target stopped answering, so closed or "
            "filtered results there are unreliable."
        )
    if discovery.get("gave_up"):
        found.append(
            "Nmap stopped retransmitting to some ports; ports reported filtered may be open."
        )
    for event in run.load_events[:5]:
        found.append(f"Load: {event}.")
    if len(run.load_events) > 5:
        found.append(f"Load: {len(run.load_events) - 5} more such events are in the audit log.")
    latest = [row for row in coverage if not row.earlier]
    broken = [row.step for row in latest if row.status in ("failed", "partial", "interrupted")]
    if broken:
        shown = ", ".join(broken[:3]) + (f" +{len(broken) - 3}" if len(broken) > 3 else "")
        found.append(
            f"{len(broken)} {'step' if len(broken) == 1 else 'steps'} failed or incomplete: "
            f"{shown} (see Enumeration coverage)."
        )
    if run.outcome == "interrupted":
        found.append("The latest run was interrupted before it finished.")
    unknown = [r for r in ports if r.state == "open" and r.protocol == "tcp" and not r.confirmed]
    if run.profile and unknown:
        shown = ", ".join(str(r.number) for r in unknown[:8])
        shown += f" +{len(unknown) - 8}" if len(unknown) > 8 else ""
        found.append(
            f"{len(unknown)} open TCP {'port is' if len(unknown) == 1 else 'ports are'} not "
            f"identified ({shown}); the enumeration of this target is not complete."
        )
    waiting = [o for o in run.operations if o.get("status") in ("pending", "not run")]
    if waiting:
        shown = ", ".join(_operation_name(o) for o in waiting[:5])
        shown += f" +{len(waiting) - 5}" if len(waiting) > 5 else ""
        verb = "operation was" if len(waiting) == 1 else "operations were"
        found.append(f"{len(waiting)} applicable {verb} not run: {shown}.")
    return found


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def _gaps(
    run: RunInfo,
    stats: PortStats,
    coverage: list[CoverageRow],
    ports: list[PortRow],
    web: list[WebOrigin],
    udp_seen: bool,
    udp_coverage: tuple[tuple[int, nmapinfo.HostCoverage], ...],
) -> Gaps:
    """Separate what the run left unknown from what nobody asked it to examine."""
    unfinished: list[str] = []
    outside: list[str] = []
    discovery = run.discovery or {}
    if stats.import_id is None:
        unfinished.append("no TCP port scan recorded" if udp_seen else "no port scan recorded")
    elif discovery.get("examined", 0) < discovery.get("requested", 0):
        missing = discovery["requested"] - discovery.get("examined", 0)
        unfinished.append(_count(missing, "requested TCP port", "requested TCP ports") + " left")
    elif stats.scanned is None:
        unfinished.append("which TCP ports were examined is not recorded")
    elif stats.scanned < TCP_PORTS:
        outside.append(f"TCP: {stats.scanned} of {TCP_PORTS} ports")
    if discovery.get("unreliable_ports") or discovery.get("gave_up"):
        unfinished.append("some closed or filtered TCP results are unreliable")
    requested = any(row.step == "nmap udp-common" and not row.earlier for row in coverage)
    if not udp_seen and requested:
        unfinished.append("UDP requested but not scanned")
    elif not udp_seen:
        outside.append("UDP not scanned")
    elif not any(coverage.complete and coverage.ranges == ALL for _, coverage in udp_coverage):
        outside.append(
            "UDP coverage is limited to the ranges of each import."
            if any(coverage.ranges for _, coverage in udp_coverage)
            else "UDP port states are recorded; examined ranges are unknown."
        )
    outcome_gap = {
        "failed": "the run failed",
        "partial": "the run was partial",
        "interrupted": "the run was interrupted",
    }.get(run.outcome)
    if outcome_gap:
        unfinished.append(outcome_gap)
    # "no response" is the answer to a tentative probe (is this unknown port a web server?),
    # not a step that failed: a port that stays unidentified is counted below.
    broken = [
        row
        for row in coverage
        if not row.earlier and row.status in ("failed", "partial", "interrupted")
    ]
    if broken:
        unfinished.append(_count(len(broken), "step did not finish", "steps did not finish"))
    waiting = [o for o in run.operations if o.get("status") in ("pending", "not run")]
    if waiting:
        unfinished.append(_count(len(waiting), "operation not run", "operations not run"))
    unknown = [row for row in ports if row.state == "open" and not row.confirmed]
    if unknown:
        unfinished.append(
            _count(len(unknown), "open port", "open ports") + " without an identified service"
        )
    states = Counter()
    for item in web:
        states.update(item.map.counts())
    if states["pending"]:
        text = _count(states["pending"], "referenced web resource", "referenced web resources")
        if run.references == "all":
            unfinished.append(f"{text} not requested")
        else:
            outside.append(f"{text} not requested (--check-references)")
    if states["skipped"]:
        outside.append(
            _count(states["skipped"], "web reference", "web references")
            + " left alone on purpose (forms, actions)"
        )
    unlisted = [
        item for item in web if not item.total_paths and item.port not in (5985, 5986, 47001)
    ]
    if unlisted:
        outside.append(
            "no path enumeration on " + _count(len(unlisted), "web origin", "web origins")
        )
    return Gaps(tuple(unfinished), tuple(outside))


def _operation_name(item: dict) -> str:
    return f"{item.get('kind', '?')} {item.get('transport', 'tcp')}/{item.get('port', '?')}"


def _changes(view: ViewData, events: list[dict], target: str) -> tuple[str, ...] | None:
    """What differs between the latest scan and the one before it. None without history."""
    scans = [
        e
        for e in events
        if e.get("operation") == "run-summary"
        and e.get("target") == target
        and isinstance(e.get("discovery"), dict)
    ]
    if len(scans) < 2:
        return None
    before, now = scans[-2], scans[-1]

    def opened(run: dict) -> dict[int, str]:
        discovery = run["discovery"]
        detection = discovery.get("service_detection") or {}
        wanted = {
            *discovery.get("imports", ()),
            *detection.get("imports", ()),
            detection.get("import"),
        }
        found: dict[int, str] = {}
        for row in sorted(view.data["ports"], key=lambda r: r["import_id"]):
            if row["import_id"] in wanted and row["protocol"] == "tcp" and row["state"] == "open":
                described = " ".join(
                    x for x in (row["service"], row["product"], row["version"]) if x
                )
                if row["product"] or row["number"] not in found:
                    found[row["number"]] = described
        return found

    def examined(run: dict, number: int) -> bool:
        spelled = str(run["discovery"].get("examined_ports") or "")
        if not spelled:  # tcp-common: Nmap chooses the ports and does not list them here
            return False
        for part in spelled.split(","):
            low, _, high = part.strip().partition("-")
            if low.isdigit() and int(low) <= number <= int(high if high.isdigit() else low):
                return True
        return False

    old, new = opened(before), opened(now)
    lines = []
    for number in sorted(new.keys() - old.keys()):
        why = "was not open before" if examined(before, number) else "not recorded as open before"
        lines.append(f"tcp/{number} is open; {why}")
    for number in sorted(old.keys() - new.keys()):
        if examined(now, number):
            lines.append(f"tcp/{number} is no longer open")
        else:
            lines.append(f"tcp/{number} was open before and was not examined this time")
    for number in sorted(old.keys() & new.keys()):
        if old[number] != new[number] and old[number] and new[number]:
            lines.append(f"tcp/{number}: '{old[number]}' before, '{new[number]}' now")
    started = _moment(now.get("started_at"))
    if started is not None:
        times = {item["id"]: _moment(item["imported_at"]) for item in view.imports}
        earlier, later = set(), set()
        for row in view.data["resources"]:
            when = times.get(row["import_id"])
            if when is None or (when.tzinfo is None) != (started.tzinfo is None):
                continue
            (earlier if when < started else later).add(row["url"])
        added = sorted(u for u in later - earlier if u)
        if earlier and added:
            more = f" +{len(added) - 5}" if len(added) > 5 else ""
            lines.append(f"{len(added)} new web answers: {', '.join(added[:5])}{more}")
    return tuple(lines)


def _scripts(view: ViewData, kinds: dict[int, str]) -> list[Block]:
    """Stored Nmap script text, with UDP outputs kept per import."""
    imported = [
        Block(
            "Imported Nmap output",
            row["number"],
            [(row["name"], row["output"])],
            f"nmap #{row['import_id']}",
            row["protocol"] or "unknown",
        )
        for row in view.data["scripts"]
        if nmapinfo.is_imported_protocol_output(row) and kinds.get(row["import_id"]) == "nmap"
    ]
    latest: dict[tuple[int, str], dict] = {}
    for row in view.data["scripts"]:
        if (
            row["number"] is None
            or row["protocol"] != "tcp"
            or row["name"] in REDUNDANT_SCRIPTS
            or kinds.get(row["import_id"]) != "nmap"
        ):
            continue
        key = (row["number"], row["name"])
        if key not in latest or row["import_id"] >= latest[key]["import_id"]:
            latest[key] = row
    ports: dict[int, list[dict]] = defaultdict(list)
    for (number, _), row in sorted(latest.items()):
        ports[number].append(row)
    return [
        Block(
            "Nmap scripts",
            number,
            [(row["name"], " ".join(row["output"].split())[:240]) for row in rows],
            f"nmap {_ids(row['import_id'] for row in rows)}",
        )
        for number, rows in ports.items()
    ] + imported


# --- incomplete information and the public entry point ----------------------------------------


def _incomplete(
    ports: list[PortRow], coverage: list[CoverageRow], highlights: list[Highlight]
) -> None:
    labelled = [row for row in ports if row.state == "open" and row.service and not row.confirmed]
    if labelled:
        names = ", ".join(
            f"{r.number}{'/udp' if r.protocol == 'udp' else ''} ({r.service})" for r in labelled[:8]
        )
        more = f" (+{len(labelled) - 8})" if len(labelled) > 8 else ""
        highlights.append(
            Highlight(
                "incomplete",
                f"{len(labelled)} open {'port has' if len(labelled) == 1 else 'ports have'} only a "
                f"port-table label: {names}{more}",
                "Neither a ZeroScope query nor a version probe identified them; check by hand.",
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
                    f"{row.protocol}/{row.number} is open and has no service name",
                    "Nothing identified this port; check it manually.",
                    f"{row.protocol}/{row.number} · {_ids(row.imports)}",
                    row.number,
                    f"{row.number:05d}",
                )
            )
    for row in coverage:
        if row.status in ("failed", "partial", "interrupted") and not row.earlier:
            detail = row.detail
            if len(detail) > 80:  # the full text is in the coverage section
                detail = detail[:80].rsplit(" ", 1)[0] + "…"
            highlights.append(
                Highlight(
                    "incomplete",
                    f"{row.step}: {row.status}" + (f" ({detail})" if detail else ""),
                    "Step did not complete; results are partial or missing.",
                    "run summary",
                    None,
                    row.step,
                )
            )


def _certificates(
    view: ViewData, originals: dict[int, bytes]
) -> list[tuple[int, str, tuple[str, ...]]]:
    found = []
    for row in view.data["tls"]:
        try:
            cert = certificate.parse(originals[row["import_id"]])
        except (KeyError, certificate.CertificateError):
            continue
        found.append((row["port"], cert.common_name or "", tuple(cert.names)))
    return found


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
    return build_from_view(view, chosen, read_events(root))


def build_from_view(view: ViewData, chosen: str, events: list[dict]) -> Overview:
    """Describe a selected snapshot and its accompanying audit records."""
    root = view.root
    kinds = {item["id"]: item["kind"] for item in view.imports}
    nmap_ids = [i for i, kind in kinds.items() if kind == "nmap"]
    wanted = {r["import_id"] for r in view.data["tls"]}
    wanted |= {r["import_id"] for r in view.data["responses"] if r["probe"] == "greeting"}
    originals = read_originals(root, wanted | set(nmap_ids))
    runs = {i: nmapinfo.parse(originals.get(i, b""), target=chosen) for i in nmap_ids}
    bodies: dict[int, tuple[bytes, bool]] = {}
    stored = [r["id"] for r in [*view.data["resources"], *view.data["baselines"]]]
    if stored:
        limit = webcontent.MAX_ANALYZED
        wanted_ids = set(stored)
        for number, body, length in _query(
            root,
            f"SELECT id, substr(body, 1, {limit}), length(body) FROM web_resources"
            " WHERE length(body) > 0",
            (),
        ):
            if number in wanted_ids:
                bodies[number] = (bytes(body or b""), length > limit)
    highlights: list[Highlight] = []
    evidence = collect(view.data)
    run, coverage, not_applicable = _runs(events, chosen)
    ports = port_rows(view.data, evidence, originals, runs, highlights, _imported_before(view, run))
    ports, unidentified = diagnose(view.data, view.imports, ports, evidence, originals, nmap_ids)
    web = _web(view, bodies, kinds, _unanswered(events, chosen))
    _web_highlights(web, highlights)
    blocks = _blocks(view, evidence, originals, highlights) + _scripts(view, kinds)
    stats = _statistics(view, runs, run)
    warnings = _warnings(run, stats, coverage, ports)
    udp_coverage = tuple(
        (item["id"], coverage)
        for item in view.imports
        if item["kind"] == "nmap"
        and (original := originals.get(item["id"]))
        and hashlib.sha256(original).hexdigest() == item["sha256"]
        for coverage in nmapinfo.host_coverage(original)
        if coverage.target == chosen and coverage.protocol == "udp"
    )
    udp_seen = (
        bool(udp_coverage)
        or any(row.protocol == "udp" for row in ports)
        or any(row.step == "nmap udp-common" and row.status == "completed" for row in coverage)
    )
    # Requested and skipped or failed: that step is already in the coverage, with its reason.
    requested = any(row.step == "nmap udp-common" for row in coverage)
    if run.profile and not udp_seen and not requested:
        coverage.append(
            CoverageRow(
                "UDP ports",
                "not run",
                "left out (--no-udp, or tcp-basic); scan runs it by default, or run udp",
            )
        )
    if run.profile == "tcp-basic":
        coverage.append(
            CoverageRow(
                "TCP ports beyond tcp-basic",
                "not run",
                "only 16 ports were checked; the default, tcp-full, checks all",
            )
        )
    gaps = _gaps(run, stats, coverage, ports, web, udp_seen, udp_coverage)
    _incomplete(ports, coverage, highlights)
    shown_products = {row.number for row in ports if row.state == "open" and row.product}
    highlights = [
        replace(item, in_port_table=True)
        if item.kind == "banner" and item.port in shown_products
        else item
        for item in highlights
    ]
    footnotes = []
    executed = {event.get("import_id") for event in events if event.get("import_id")}
    by_hand = [item["id"] for item in view.imports if item["id"] not in executed]
    if by_hand:
        footnotes.append("Imported by hand, not obtained by ZeroScope: " + _ids(by_hand))
    earlier = [f"{row.number}/{row.protocol}" for row in ports if row.earlier]
    if earlier:
        footnotes.append(
            "Recorded before the latest run, which did not examine them again: "
            + ", ".join(earlier[:20])
            + (f" +{len(earlier) - 20}" if len(earlier) > 20 else "")
        )
    for row in ports:
        if row.stale_by:
            footnotes.append(
                f"{row.protocol}/{row.number}: last seen open in {_ids(row.imports[:1])}; "
                f"newer scan #{row.stale_by} covers this port and does not list it as open."
            )
            highlights.append(
                Highlight(
                    "contradiction",
                    f"{row.protocol}/{row.number} was open in an older import "
                    f"but not in scan #{row.stale_by}",
                    "Historical record; the old state may no longer apply.",
                    f"{row.protocol}/{row.number} · {_ids(row.imports)}",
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
        stats=stats,
        warnings=tuple(warnings),
        ports=ports,
        web=web,
        blocks=blocks,
        highlights=ordered,
        coverage=coverage,
        not_applicable=not_applicable,
        evidence=_evidence(root, view, events),
        latest_import=latest,
        footnotes=footnotes,
        windows=windows.build(
            ports,
            view.data["responses"],
            _certificates(view, originals),
            web,
            view.data["scripts"],
            {item["id"]: item["imported_at"] for item in view.imports},
            target=chosen,
        ),
        changes=_changes(view, events, chosen),
        unidentified=unidentified,
        gaps=gaps,
        udp_coverage=udp_coverage,
    )
