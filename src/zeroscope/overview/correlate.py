"""One answer to "what is on this port", shared by every view and report.

Imported records stay exactly as they were stored. This module reads them together (Nmap's
records, ZeroScope's own queries, greetings, certificates and HTTP answers) and says what each
port is, from which evidence, and what remains unidentified. ``summary``, ``target show``, the
dashboard, the observation rules and the reports all use it, so they cannot disagree.
"""

import re
import sqlite3
from collections import defaultdict
from contextlib import closing
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.core.ports import latest_ports
from zeroscope.overview import banner as banners
from zeroscope.overview import identify, nmapinfo
from zeroscope.overview.model import Highlight, PortRow
from zeroscope.storage.database import DATABASE, read_connection

Snapshot = dict[str, list[dict]]

DETECTION_CONTEXT = "zeroscope:service-detection"
UNIDENTIFIED = ("", "unknown", "tcpwrapped")  # Nmap probed and still cannot say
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
SERVER = re.compile(
    r"^(?P<product>[A-Za-z][\w.\-]*)(?:/(?P<version>[\w.+~\-]+))?(?:\s+(?P<rest>.*))?$"
)


@lru_cache(maxsize=65536)
def authority(url: str | None) -> tuple[str, int, str] | None:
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


def split_server(value: str) -> tuple[str | None, str | None, str | None]:
    match = SERVER.match(value.strip())
    if not match:
        return None, None, value.strip() or None
    return match["product"], match["version"], match["rest"]


class Evidence:
    """Everything ZeroScope itself learned about one port."""

    def __init__(self) -> None:
        self.web: list[dict] = []
        self.tls: list[dict] = []
        self.probes: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.probe_imports: dict[str, set[int]] = defaultdict(set)
        self.probe_records: dict[str, list[dict]] = defaultdict(list)
        self.imports: set[int] = set()


def collect(data: Snapshot) -> dict[tuple[str, int], Evidence]:
    found: dict[tuple[str, int], Evidence] = defaultdict(Evidence)
    for row in data["resources"]:
        found_at = authority(row["url"])
        if found_at:
            item = found["tcp", found_at[1]]
            item.web.append(row)
            item.imports.add(row["import_id"])
    for row in data["tls"]:
        item = found["tcp", row["port"]]
        item.tls.append(row)
        item.imports.add(row["import_id"])
    for row in data["responses"]:
        item = found[row["transport"], row["port"]]
        item.probes[row["probe"]].append((row["name"], row["value"]))
        item.probe_records[row["probe"]].append(row)
        item.probe_imports[row["probe"]].add(row["import_id"])
        item.imports.add(row["import_id"])
    return found


def greeting_bytes(
    evidence: Evidence, originals: dict[int, bytes]
) -> tuple[bytes, banners.Banner | None]:
    for number in sorted(evidence.probe_imports.get("greeting", ()), reverse=True):
        if number in originals:
            data = originals[number]
            return data, banners.interpret(data)
    lines = [value for name, value in evidence.probes.get("greeting", []) if name == "greeting"]
    data = "\n".join(lines).encode("latin-1", errors="replace")
    return data, banners.interpret(data)


def greeting_source(evidence: Evidence, originals: dict[int, bytes]) -> int | None:
    """Identify the import chosen by ``greeting_bytes``, including its legacy fallback."""
    for number in sorted(evidence.probe_imports.get("greeting", ()), reverse=True):
        if number in originals:
            return number
    return next(
        (
            row["import_id"]
            for row in evidence.probe_records.get("greeting", ())
            if row["name"] == "greeting"
        ),
        None,
    )


def labelled(label: str | None) -> str | None:
    return LABEL_FAMILY.get((label or "").lower())


def _same_protocol(first: str | None, second: str | None) -> bool:
    if not first or not second:
        return False
    if first.casefold() == second.casefold():
        return True
    left = labelled(first) or PROTOCOL_FAMILY.get(first)
    right = labelled(second) or PROTOCOL_FAMILY.get(second)
    return bool(left and right and left == right)


PORTMAPPER = 111


def _programs(data: Snapshot, protocol: str, number: int) -> list[str]:
    """Program names the portmapper registers on one port, in the order it lists them."""
    suffix = f" {protocol}/{number}"
    return list(
        dict.fromkeys(
            row["value"].split(" ", 1)[0]
            for row in data.get("responses", [])
            if row["probe"] == "rpc-dump" and row["value"].endswith(suffix)
        )
    )


def port_rows(
    data: Snapshot,
    evidence: dict[tuple[str, int], Evidence],
    originals: dict[int, bytes],
    runs: dict[int, nmapinfo.Coverage | None],
    highlights: list[Highlight],
    before_run: set[int],
) -> list[PortRow]:
    rows = []
    nmap_ids = sorted(runs)
    for record in latest_ports(data["ports"]):
        number, state = record["number"], record["state"]
        transport = record["protocol"]
        item = evidence.get((transport, number), Evidence())
        label = None if not record["service"] else record["service"]
        is_label = bool(record.get("port_based_label")) or record.get("service_method") == "table"
        probed = (
            record.get("service_method") == "probed" and (label or "").lower() not in UNIDENTIFIED
        )
        service, confirmed = label, False
        # A port-table guess cannot support product or version fields supplied alongside it.
        # Keep the imported values in the original evidence; direct responses may replace them.
        product = None if is_label else record["product"]
        version = None if is_label else record["version"]
        product_origin = "reported" if product or version else ""
        product_source = None
        sources: list[str] = []
        families: set[str] = set()
        if probed:
            confirmed = True
            sources.append("Nmap probe")
            families.add(labelled(label) or "")
        probed_family = labelled(label) if probed else None
        if (
            item.web
            and probed
            and probed_family != "web"
            and (label or "").lower() not in ("ssl", "tls")
        ):
            highlights.append(
                Highlight(
                    "contradiction",
                    f"tcp/{number}: Nmap's probe says {label} but the port also answers HTTP",
                    "Two kinds of evidence disagree; check it by hand.",
                    f"tcp/{number} · Nmap probe + HTTP · {_ids(item.imports)}",
                    number,
                    f"{number:05d}n",
                )
            )
        if item.web:
            secure = any(authority(r["url"])[2] == "https" for r in item.web)
            service, confirmed = ("https" if secure else "http"), True
            sources.append("HTTP")
            families.add("web")
        if item.tls:
            # An application Nmap recognised inside TLS (imap, pop3) keeps its own name.
            if not item.web and (not probed or label.lower() in ("ssl", "tls")):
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
        # Without NSE, Nmap calls every Sun RPC service "rpcbind". The program on a port is
        # what the portmapper's own list registers there.
        if probed and label == "rpcbind" and number != PORTMAPPER:
            registered = _programs(data, record["protocol"], number)
            service = "/".join(registered) if registered else "rpc"
            if registered:
                sources.append("portmapper list")
        for probe, name, source in (
            ("rdp-negotiate", "rdp", "RDP negotiation"),
            ("rpc-dump", "rpcbind", "RPC list"),
            ("netbios-status", "netbios-ns", "NetBIOS status"),
            ("nfs-exports", "mountd", "export list"),
            ("snmp-engine", "snmp", "SNMPv3 discovery"),
        ):
            if probe in item.probes:
                service, confirmed = name, True
                sources.append(source)
        if "greeting" in item.probes:
            _, banner = greeting_bytes(item, originals)
            if banner and banner.protocol:
                if banner.ambiguous_product:
                    highlights.append(
                        Highlight(
                            "contradiction",
                            f"tcp/{number}: greeting contains conflicting product markers",
                            "The greeting does not establish a product or version; "
                            "other tool reports remain separate.",
                            f"tcp/{number} · banner · {_ids(item.probe_imports['greeting'])}",
                            number,
                            f"{number:05d}a",
                        )
                    )
                if (
                    probed
                    and (label or "").lower() not in ("ssl", "tls")
                    and not _same_protocol(label, banner.protocol)
                ):
                    highlights.append(
                        Highlight(
                            "contradiction",
                            f"tcp/{number}: Nmap's probe says {label} but the greeting says "
                            f"{banner.protocol}",
                            "Two kinds of evidence disagree; check it by hand.",
                            f"tcp/{number} · Nmap probe + banner · {_ids(item.imports)}",
                            number,
                            f"{number:05d}b",
                        )
                    )
                service, confirmed = banner.protocol, True
                sources.append("banner")
                families.add(PROTOCOL_FAMILY.get(banner.protocol, ""))
                if banner.product:
                    product, version = banner.product, banner.version
                    product_origin = "banner"
                    source_id = greeting_source(item, originals)
                    product_source = f"banner #{source_id}" if source_id is not None else "banner"
        # A STARTTLS exchange separately retains its initial SMTP greeting as an observation.
        # Do not attribute that declaration to Nmap or attach it to a conflicting protocol.
        starts = [r for r in item.probe_records.get("starttls", []) if r["name"] == "greeting"]
        if starts:
            recorded = max(starts, key=lambda row: (row["import_id"], row["id"]))
            mail = banners.interpret(recorded["value"].encode("latin-1", errors="replace"))
            if mail and mail.protocol == "SMTP":
                if (
                    confirmed
                    and service
                    and service.lower() not in ("ssl", "tls")
                    and not _same_protocol(service, "SMTP")
                ):
                    highlights.append(
                        Highlight(
                            "contradiction",
                            f"tcp/{number}: {service} conflicts with the STARTTLS SMTP greeting",
                            "The product declaration is kept separate; review both sources.",
                            f"tcp/{number} · STARTTLS greeting #{recorded['import_id']}",
                            number,
                            f"{number:05d}c",
                        )
                    )
                else:
                    service, confirmed = "SMTP", True
                    sources.append("STARTTLS greeting")
                    families.add("smtp")
                    if mail.product and product_origin != "banner":
                        product, version = mail.product, mail.version
                        product_origin = "banner"
                        product_source = f"STARTTLS greeting #{recorded['import_id']}"
        # Product/version evidence from one protocol cannot be attached to a different one.
        if product_origin == "reported" and (
            (label and service and not _same_protocol(label, service)) or (not probed and sources)
        ):
            product, version = None, None
        if item.web and service in ("http", "https") and not product:
            header = _server_header(item.web, data)
            server = split_server(header["value"]) if header else None
            if server and server[0]:
                product, version = server[0], server[1]
                product_source = f"HTTP Server #{header['import_id']}"
        families.discard("")
        label_family = labelled(label) if is_label else None
        note = None
        if confirmed and label_family and families and label_family not in families:
            note = f"port label says {label}"
            highlights.append(
                Highlight(
                    "contradiction",
                    f"{transport}/{number}: port label '{label}' but the server answered as "
                    f"{', '.join(sorted(f for f in families)) or service}",
                    "The port label and recorded response differ; review the sources.",
                    f"{transport}/{number} · {' + '.join(sources)} · {_ids(item.imports)}",
                    number,
                    f"{number:05d}",
                )
            )
        stale = None
        if state == "open" and transport == "tcp":
            for later in nmap_ids:
                coverage = runs[later]
                if (
                    later > record["import_id"]
                    and coverage
                    and coverage.protocol == record["protocol"]
                    and coverage.covers(number)
                    and not any(
                        r["number"] == number and r["import_id"] == later for r in data["ports"]
                    )
                ):
                    stale = later
        reported = bool(
            not confirmed
            and label
            and not is_label
            and record.get("service_method") in (None, "unknown")
            and label.lower() not in UNIDENTIFIED
        )
        if not sources:
            sources = ["reported" if reported else "port label"] if service else []
        tentative = None
        if transport == "udp" and state == "open|filtered":
            if confirmed or reported:
                tentative = service
            confirmed = reported = False
        if transport == "udp" and probed and label and _same_protocol(label, service):
            if product or version:
                product_source = f"Nmap #{record['import_id']}"
        rows.append(
            PortRow(
                number=number,
                protocol=record["protocol"],
                state=state,
                service=service,
                confirmed=confirmed,
                product=product or None,
                version=version or None,
                source=" + ".join(sources) or "-",
                reported=reported,
                tentative=tentative,
                product_source=product_source,
                imports=tuple(sorted({record["import_id"], *item.imports})),
                stale_by=stale,
                note=note,
                earlier=state == "open" and stale is None and record["import_id"] in before_run,
            )
        )
    return rows


def diagnose(
    data: Snapshot,
    imports: list[dict],
    ports: list[PortRow],
    evidence: dict[tuple[str, int], Evidence],
    originals: dict[int, bytes],
    nmap_ids: list[int],
) -> tuple[list[PortRow], tuple[identify.Diagnosis, ...]]:
    """Say why each open port without an identification has none."""
    probes: dict[int, nmapinfo.Service] = {}
    contexts = {item["id"]: item["context"] for item in imports}
    detection = False
    for number in sorted(nmap_ids):
        xml = originals.get(number, b"")
        found = nmapinfo.services(xml)
        versioned = contexts.get(number) == DETECTION_CONTEXT or any(
            protocol == "tcp" and (service.method == "probed" or service.fingerprint)
            for (protocol, _), service in found.items()
        )
        if not versioned:
            continue
        detection = True
        for (protocol, port), service in found.items():
            if protocol == "tcp":
                probes[port] = service
    programs = [row["value"] for row in data["responses"] if row["probe"] == "rpc-dump"]
    rows, reasons = [], []
    for row in ports:
        if row.state != "open" or row.confirmed:
            rows.append(row)
            continue
        if row.protocol == "udp":
            diagnosis = identify.diagnose_udp(row.number, programs)
        else:
            item = evidence.get(("tcp", row.number), Evidence())
            greeting = b""
            if "greeting" in item.probes:
                greeting = greeting_bytes(item, originals)[0]
            service = probes.get(row.number)
            diagnosis = identify.diagnose_tcp(
                row.number,
                nmap_name=service.name if service else "",
                probed=service is not None,
                fingerprint=service.fingerprint if service else "",
                greeting=greeting,
                detection_ran=detection,
            )
        reasons.append(diagnosis)
        rows.append(replace(row, tentative=diagnosis.tentative, cause=diagnosis.cause))
    return rows, tuple(reasons)


def _server_header(resources: list[dict], data: Snapshot):
    ids = {row["id"] for row in resources}
    latest = None
    for header in data["headers"]:
        if header["resource_id"] in ids and header["name"].lower() == "server":
            if latest is None or header["import_id"] >= latest["import_id"]:
                latest = header
    return latest


def server_of(resources: list[dict], data: Snapshot):
    header = _server_header(resources, data)
    return split_server(header["value"]) if header else None


def read_originals(root: Path, ids: set[int]) -> dict[int, bytes]:
    """Stored bytes of the given imports."""
    if not ids or not (root / DATABASE).exists():
        return {}
    marks = ",".join("?" for _ in ids)
    try:
        with closing(read_connection(root / DATABASE)) as conn:
            rows = conn.execute(
                f"SELECT id, original FROM imports WHERE id IN ({marks})", tuple(ids)
            ).fetchall()
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read stored evidence: {exc}") from exc
    return {row[0]: bytes(row[1]) for row in rows}


def _ids(numbers) -> str:
    return ", ".join(f"#{number}" for number in sorted(set(numbers)))


def port_facts(root: Path, data: Snapshot, imports: list[dict]) -> dict[tuple, PortRow]:
    """Correlated rows keyed by (target, protocol, number), for any number of targets."""
    kinds = {item["id"]: item.get("kind") for item in imports}
    nmap_ids = sorted(number for number, kind in kinds.items() if kind == "nmap")
    wanted = {r["import_id"] for r in data.get("tls", [])}
    wanted |= {r["import_id"] for r in data.get("responses", []) if r["probe"] == "greeting"}
    stored = read_originals(root, wanted | set(nmap_ids))
    result: dict[tuple, PortRow] = {}
    for target in sorted({row["target"] for row in data["ports"] if row["target"]}):
        own = {
            kind: [row for row in rows if row.get("target") == target]
            for kind, rows in data.items()
        }
        present = {row["import_id"] for row in own["ports"]}
        mine = [number for number in nmap_ids if number in present]
        runs = {number: nmapinfo.parse(stored.get(number, b""), target=target) for number in mine}
        evidence = collect(own)
        rows = port_rows(own, evidence, stored, runs, [], set())
        rows, _ = diagnose(own, imports, rows, evidence, stored, mine)
        for row in rows:
            result[(target, row.protocol, row.number)] = row
    return result


def identification(row: PortRow, language: str = "en") -> str:
    """What a port is, in words that never turn a guess into an identification."""
    es = language == "es"
    if row.confirmed or row.reported:
        if (row.service or "").lower() not in UNIDENTIFIED:
            return " ".join(x for x in (row.service, row.product, row.version) if x)
    if row.tentative:
        return f"{row.tentative}? ({'provisional' if es else 'tentative'})"
    if row.source == "port label" and (row.service or "").lower() not in UNIDENTIFIED:
        note = "etiqueta de puerto, no identificado" if es else "port label, not identified"
        return f"{row.service}? ({note})"
    return "no identificado" if es else "not identified"


def source_description(row: PortRow, language: str = "en") -> str:
    """Keep the origin of a declared product separate from the protocol's sources."""
    if not row.product_source:
        return row.source
    label = "producto/versión declarados" if language == "es" else "product/version declared"
    return f"{row.source}; {label}: {row.product_source}"


SUPPORTING = ("responses", "tls", "resources")


def _port_of(kind: str, record: dict) -> int | None:
    if kind != "resources":
        return record["port"]
    found = authority(record["url"])
    return found[1] if found else None


def service_records(root: Path, data: Snapshot, imports: list[dict]) -> list[dict]:
    """Correlated services in the shape of port records, for the observation rules.

    Each carries the raw record it comes from, and ``supporting`` names the first record of
    every other kind of evidence used, so an observation can cite them without growing each
    time one more page is read.
    """
    facts = port_facts(root, data, imports)
    first: dict[tuple, dict] = {}
    for kind in SUPPORTING:
        for record in data.get(kind, []):
            number = _port_of(kind, record)
            group = record.get("probe", kind)
            transport = record["transport"] if kind == "responses" else "tcp"
            first.setdefault((record["target"], transport, number, group), record)
    supporting: dict[tuple, list[dict]] = defaultdict(list)
    for (target, transport, number, _), record in first.items():
        supporting[(target, transport, number)].append(record)
    history: dict[tuple, list[dict]] = defaultdict(list)
    for record in data["ports"]:
        history[(record["target"], record["protocol"], record["number"])].append(record)
    result = []
    for raw in latest_ports(data["ports"]):
        row = facts.get((raw["target"], raw["protocol"], raw["number"]))
        if row is None:
            continue
        service = row.service
        if (row.protocol == "udp" and row.state == "open|filtered") or (
            not row.confirmed and (service or "").lower() in UNIDENTIFIED
        ):
            service = None
        record = {
            "table": raw.get("table", "ports"),
            "id": raw["id"],
            "import_id": raw["import_id"],
            "target": raw["target"],
            "protocol": row.protocol,
            "number": row.number,
            "state": row.state,
            "service": service,
            "product": row.product,
            "version": row.version,
            "confirmed": row.confirmed,
            "port_based_label": bool(not row.confirmed and raw.get("port_based_label") and service),
            "evidence": source_description(row),
            "correlated": True,
        }
        if raw.get("service_method") and (not row.confirmed or row.source == "Nmap probe"):
            record["service_method"] = raw["service_method"]
        if row.tentative:
            record["tentative"] = row.tentative
        if row.product_source:
            record["product_source"] = row.product_source
        # Earlier records that said the same stay cited; older, different names do not.
        record["history"] = [
            earlier
            for earlier in history[(raw["target"], row.protocol, row.number)]
            if earlier["service"] == service and earlier["import_id"] != raw["import_id"]
        ]
        record["supporting"] = (
            supporting.get((raw["target"], row.protocol, row.number), []) if row.confirmed else []
        )
        result.append(record)
    return result
