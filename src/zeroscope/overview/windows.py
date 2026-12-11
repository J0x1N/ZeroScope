"""Windows and Active Directory inventory, built only from what the workspace already records.

A port number never establishes a role. LDAP rootDSE attributes remain labelled as declared,
and DNS SRV records are tentative references. Names from different sources are put side by side:
agreement is listed with every source, disagreement is said.
"""

import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from ipaddress import ip_address

# Ports worth listing next to each other on a Windows host, with their conventional use. The
# name describes the convention, not what ZeroScope found there.
PORTS = {
    53: "DNS",
    88: "Kerberos",
    135: "RPC endpoint mapper",
    139: "NetBIOS session",
    389: "LDAP",
    445: "SMB",
    464: "Kerberos password change",
    593: "RPC over HTTP",
    636: "LDAPS",
    3268: "global catalog",
    3269: "global catalog over TLS",
    3389: "RDP",
    5985: "WinRM",
    5986: "WinRM over TLS",
    9389: "AD web services",
    47001: "WinRM listener",
}
# DNS alone, or a lone web port, says nothing about Windows.
TRIGGERS = frozenset(PORTS) - {53, 47001}
PROBES = ("smb2-negotiate", "ldap-rootdse", "rdp-negotiate", "netbios-status")
DIRECTORY_ATTRIBUTES = (
    "defaultNamingContext",
    "rootDomainNamingContext",
    "namingContexts",
    "dnsHostName",
    "serverName",
    "ldapServiceName",
    "domainFunctionality",
    "forestFunctionality",
    "domainControllerFunctionality",
    "isGlobalCatalogReady",
    "supportedSASLMechanisms",
    "supportedLDAPVersion",
    "vendorName",
    "vendorVersion",
)
# Fields that Windows-related Nmap scripts print, from XML the operator obtained and imported.
SCRIPT_NAMES = (
    "rdp-ntlm-info",
    "smb-os-discovery",
    "smtp-ntlm-info",
    "http-ntlm-info",
    "imap-ntlm-info",
    "pop3-ntlm-info",
    "ms-sql-ntlm-info",
)
SCRIPT_FIELDS = {
    "dns_domain_name": "domain",
    "domain name": "domain",
    "netbios_domain_name": "netbios domain",
    "netbios domain name": "netbios domain",
    "dns_computer_name": "computer",
    "fqdn": "computer",
    "netbios_computer_name": "computer",
    "netbios computer name": "computer",
    "computer name": "computer",
    "product_version": "system",
    "os": "system",
    "forest name": "forest",
    "dns_tree_name": "forest",
}
KERBEROS_TOLERANCE = 300  # seconds of clock difference Kerberos accepts by default
# Attributes that only an Active Directory domain controller publishes in its rootDSE.
CONTROLLER_ATTRIBUTES = ("domainControllerFunctionality", "isGlobalCatalogReady")


@dataclass(frozen=True)
class Fact:
    value: str
    source: str


@dataclass(frozen=True)
class ADService:
    kind: str
    domain: str
    hostname: str
    port: int
    priority: int
    weight: int
    owner: str
    source: str


@dataclass
class Inventory:
    protocols: list[tuple[int, str, str]] = field(default_factory=list)  # port, use, evidence
    datagrams: list[tuple[int, str, str]] = field(default_factory=list)
    domains: list[Fact] = field(default_factory=list)
    forests: list[Fact] = field(default_factory=list)
    netbios_domains: list[Fact] = field(default_factory=list)
    realms: list[Fact] = field(default_factory=list)
    naming_contexts: list[Fact] = field(default_factory=list)
    computers: list[Fact] = field(default_factory=list)
    directory: list[tuple[str, str]] = field(default_factory=list)
    smb: list[tuple[str, str]] = field(default_factory=list)
    smb_facts: list[Fact] = field(default_factory=list)
    other: list[tuple[str, str]] = field(default_factory=list)  # RDP, WinRM, NetBIOS details
    certificates: list[Fact] = field(default_factory=list)
    dns: list[Fact] = field(default_factory=list)
    ad_services: list[ADService] = field(default_factory=list)
    statement: str = ""
    pending: list[str] = field(default_factory=list)
    system: list[Fact] = field(default_factory=list)  # version or clock the host declares
    windows_indicators: list[Fact] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)  # sources that disagree
    evidence_limits: list[str] = field(default_factory=list)
    controller_status: str = "unknown"
    windows_status: str = "unknown"


def _domain_of(context: str) -> str | None:
    parts = [part.strip() for part in context.split(",")]
    labels = [part[3:] for part in parts if part.casefold().startswith("dc=")]
    # "DC=DomainDnsZones,DC=..." and configuration partitions are not further domains.
    if not labels or len(labels) != len(parts):
        return None
    if labels[0].casefold() in ("domaindnszones", "forestdnszones"):
        return None
    # Do not reinterpret escaped or otherwise complex DNs as DNS names.
    if any(
        not re.fullmatch(r"(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        return None
    domain = ".".join(labels).lower()
    return domain if len(domain) <= 253 else None


def _add(facts: list[Fact], value: str, source: str, *, case_sensitive: bool = False) -> None:
    """Add a name, or add this source to the name already listed."""
    if not value:
        return
    for index, item in enumerate(facts):
        same = item.value == value if case_sensitive else item.value.casefold() == value.casefold()
        if same:
            if source not in item.source.split("; "):
                facts[index] = replace(item, source=f"{item.source}; {source}")
            return
    facts.append(Fact(value, source))


def _reference(row: dict) -> str:
    return f" #{row['import_id']}" if row.get("import_id") is not None else ""


def _dns_record(value: str) -> tuple[str, str, list[str]] | None:
    parts = value.split()
    if len(parts) < 5 or parts[2].upper() != "IN":
        return None
    return parts[0].rstrip("."), parts[3].upper(), parts[4:]


def _dns_name(found: Inventory, value: str, source: str, target: str | None) -> None:
    record = _dns_record(value)
    if not record or not target:
        return
    try:
        address = ip_address(target)
    except ValueError:
        return
    owner, kind, values = record
    if (
        kind == "PTR"
        and owner.casefold() == address.reverse_pointer.casefold()
        and len(values) == 1
    ):
        _add(found.computers, values[0].rstrip("."), source + " (PTR; unverified)")
    elif kind in ("A", "AAAA") and len(values) == 1:
        try:
            matches = ip_address(values[0]) == address
        except ValueError:
            matches = False
        if matches:
            _add(found.computers, owner, source + " (address record; unverified)")


def parse_ad_srv(value: str, source: str) -> ADService | None:
    """Interpret only well-formed AD SRV answers; DNS names are unverified references."""
    record = _dns_record(value)
    if not record:
        return None
    owner, kind, values = record
    if len(owner) > 253:
        return None
    ttl = value.split()[1]
    if not ttl.isascii() or not ttl.isdecimal() or len(ttl) > 10 or int(ttl) > 4294967295:
        return None
    match = re.fullmatch(r"(?i)_(ldap|kerberos)\._(tcp|udp)\.(dc|gc)\._msdcs\.(.+)", owner)
    if not match or kind != "SRV" or len(values) != 4:
        return None
    service, transport, role, domain = (part.lower() for part in match.groups())
    if role == "gc" and (service, transport) != ("ldap", "tcp"):
        return None
    labels = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
    hostname = values[3].rstrip(".")
    if not re.fullmatch(rf"(?i){labels}(?:\.{labels})*", domain):
        return None
    if not hostname or not re.fullmatch(rf"(?i){labels}(?:\.{labels})*", hostname):
        return None
    if len(hostname) > 253 or not all(re.fullmatch(r"[0-9]{1,5}", n) for n in values[:3]):
        return None
    priority, weight, port = map(int, values[:3])
    if max(priority, weight, port) > 65535 or port == 0:
        return None
    role_name = "global catalog" if role == "gc" else "domain controller"
    return ADService(
        f"{service.upper()} {role_name} ({transport.upper()})",
        domain,
        hostname,
        port,
        priority,
        weight,
        owner,
        source,
    )


def describe_ad_service(item: ADService) -> str:
    return (
        f"{item.kind}: {item.hostname}:{item.port}; priority {item.priority}; "
        f"weight {item.weight}; {item.owner}; {item.source}"
    )


def _controller_srv(found: Inventory) -> bool:
    names = {fact.value.rstrip(".").casefold() for fact in found.computers if "." in fact.value}
    return any(item.hostname.casefold() in names for item in found.ad_services)


def _imported_scripts(found: Inventory, scripts: list[dict]) -> None:
    for row in scripts:
        if row["name"] not in SCRIPT_NAMES:
            continue
        source = f"imported Nmap script {row['name']} #{row['import_id']}"
        for line in row["output"].splitlines():
            label, separator, value = line.partition(":")
            kind = SCRIPT_FIELDS.get(label.strip().casefold())
            value = value.replace("\\x00", "").strip()[:120]
            if not separator or not kind or not value:
                continue
            if kind == "computer":
                _add(found.computers, value, source)
            elif kind == "system":
                _add(found.system, value, source)
            else:
                destination = {
                    "domain": found.domains,
                    "forest": found.forests,
                    "netbios domain": found.netbios_domains,
                }[kind]
                _add(destination, value, source)


def _clock(found: Inventory, responses: list[dict], imported_at: dict[int, str]) -> None:
    """The SMB2 negotiation states the server's time: compare it with when it was received."""
    for row in responses:
        if row["name"] != "server_time" or row["import_id"] not in imported_at:
            continue
        try:
            server = datetime.fromisoformat(row["value"])
            here = datetime.fromisoformat(imported_at[row["import_id"]])
            skew = round((server - here).total_seconds())
        except (ValueError, TypeError):
            continue
        text = f"server clock {skew:+d} s from this machine"
        if abs(skew) > KERBEROS_TOLERANCE:
            text += "; exceeds a common 300 s default; actual policy and transit delay are unknown"
        _add(found.system, text, f"SMB2 time tcp/{row['port']}" + _reference(row))


def _disagreements(found: Inventory) -> None:
    """Compare the first label of every full name: different hosts or domains are worth a look."""
    for title, facts in (("computer", found.computers), ("domain", found.domains)):
        # A server may publish several legitimate naming contexts, including other domains.
        full = [
            item
            for item in facts
            if "." in item.value and (title != "domain" or "(namingContexts)" not in item.source)
        ]
        if len({item.value.rstrip(".").casefold() for item in full}) > 1:
            found.conflicts.append(
                f"sources give different {title} names: "
                + ", ".join(f"{item.value} ({item.source})" for item in full[:4])
            )


def _realm_disagreements(found: Inventory, rows: list[dict]) -> None:
    """Compare only values returned in the same rootDSE import; realms may legitimately differ."""
    grouped: dict[tuple[int, int], dict[str, list[str]]] = {}
    for row in rows:
        if row.get("import_id") is None or row["name"] not in (
            "defaultNamingContext",
            "ldapServiceName",
        ):
            continue
        grouped.setdefault((row["port"], row["import_id"]), {}).setdefault(row["name"], []).append(
            row["value"]
        )
    for (port, import_id), attributes in grouped.items():
        domains = {_domain_of(value) for value in attributes.get("defaultNamingContext", [])}
        domains.discard(None)
        realms = {
            value.rsplit("@", 1)[1].strip().rstrip(".")
            for value in attributes.get("ldapServiceName", [])
            if "@" in value
        }
        for domain in sorted(domains):
            for realm in sorted(realms):
                normalized = _domain_of(",".join(f"DC={label}" for label in realm.split(".")))
                if normalized and normalized.casefold() != domain.casefold():
                    found.conflicts.append(
                        f"LDAP rootDSE tcp/{port} #{import_id}: default domain {domain} and "
                        f"declared realm {realm} differ; this may be intentional"
                    )


def build(
    ports: list,
    responses: list[dict],
    certificates: list[tuple[int, str, tuple[str, ...]]],
    web: list,
    scripts: list[dict] = (),
    imported_at: dict[int, str] | None = None,
    target: str | None = None,
) -> Inventory | None:
    """Return None when nothing recorded points to a Windows or directory service.

    ``ports`` are the overview's port rows, ``certificates`` are (port, common name, names).
    """
    open_ports = {row.number: row for row in ports if row.state == "open" and row.protocol == "tcp"}
    udp_ports = {row.number: row for row in ports if row.state == "open" and row.protocol == "udp"}
    answered: dict[str, list[dict]] = {}
    for row in responses:
        answered.setdefault(row["probe"], []).append(row)
    dns_status = {
        (row["probe"], row.get("transport"), row["port"], row.get("import_id")): row[
            "value"
        ].upper()
        for row in responses
        if row["probe"].startswith("dns-") and row["name"] == "status"
    }

    def usable_dns(row: dict) -> bool:
        return (
            dns_status.get(
                (row["probe"], row.get("transport"), row["port"], row.get("import_id")), "NOERROR"
            )
            == "NOERROR"
        )

    windows_script = any(row["name"] in SCRIPT_NAMES for row in scripts)
    if not (
        TRIGGERS & set(open_ports)
        or {88, 137, 389, 464} & set(udp_ports)
        or any(name in answered for name in PROBES)
        or windows_script
        or any(
            row.state == "open"
            and row.product
            and (row.confirmed or row.reported)
            and re.search(r"(?i)\bwindows\b", row.product)
            for row in ports
        )
        or any(
            row["name"] in ("answer", "additional", "authority")
            and usable_dns(row)
            and parse_ad_srv(row["value"], "") is not None
            for probe, rows in answered.items()
            if probe.startswith("dns-")
            for row in rows
        )
    ):
        return None
    found = Inventory()
    for row in ports:
        name = (row.service or "").casefold()
        if (
            row.state == "open"
            and "Nmap probe" in row.source.split(" + ")
            and (name.startswith("kerberos") or name == "krb5")
        ):
            refs = ", ".join(f"#{number}" for number in row.imports) or "import not identified"
            found.evidence_limits.append(
                f"{row.protocol}/{row.number}: Nmap reports {row.service} ({refs}); "
                "the particular probe and response fields are not independently decoded."
            )
    for number in sorted(PORTS):
        row = open_ports.get(number)
        if row is None:
            continue
        if row.confirmed:
            evidence = f"confirmed as {row.service} ({row.source})"
            if row.product:
                evidence += f": {row.product} {row.version or ''}".rstrip()
        else:
            evidence = "open; protocol not identified"
            found.pending.append(
                f"tcp/{number} ({PORTS[number]} by convention): open, protocol not identified"
            )
        found.protocols.append((number, PORTS[number], evidence))

    for row in ports:
        if (
            row.state == "open"
            and row.product
            and (row.confirmed or row.reported)
            and re.search(r"(?i)\bwindows\b", row.product)
        ):
            refs = ", ".join(f"#{number}" for number in row.imports)
            _add(found.windows_indicators, row.product, f"{row.source} {refs}".strip())

    for number, use in (
        (53, "DNS"),
        (88, "Kerberos"),
        (137, "NetBIOS"),
        (389, "LDAP"),
        (464, "Kerberos password change"),
    ):
        row = udp_ports.get(number)
        if row:
            evidence = (
                f"reported as {row.service} ({row.source})"
                if row.source == "Nmap probe" or row.reported
                else f"confirmed as {row.service} ({row.source})"
                if row.confirmed
                else "open; protocol not identified"
            )
            found.datagrams.append((number, use, evidence))

    attributes: set[str] = set()
    has_default = any(
        row["name"] == "defaultNamingContext" for row in answered.get("ldap-rootdse", [])
    )
    for row in answered.get("ldap-rootdse", []):
        name, value = row["name"], row["value"]
        source = f"LDAP rootDSE tcp/{row['port']}" + _reference(row)
        attributes.add(name)
        if name in DIRECTORY_ATTRIBUTES and (name, value) not in found.directory:
            found.directory.append((name, value))
        if name in ("defaultNamingContext", "rootDomainNamingContext", "namingContexts"):
            _add(found.naming_contexts, value, f"{source} ({name})")
            domain = _domain_of(value)
            if domain and (name != "namingContexts" or not has_default):
                destination = found.forests if name == "rootDomainNamingContext" else found.domains
                _add(destination, domain, f"{source} ({name})")
        elif name == "dnsHostName":
            _add(found.computers, value, source)
        elif name == "serverName":
            match = re.match(r"(?i)cn=([^,]+),cn=servers,", value)
            if match:
                _add(found.computers, match[1], source)
        elif name == "ldapServiceName" and "@" in value:
            realm = value.rsplit("@", 1)[1].strip()
            if realm:
                _add(found.realms, realm, source + " (ldapServiceName)", case_sensitive=True)
    for row in answered.get("netbios-status", []):
        if row["name"] == "netbios_name":
            match = re.match(r"(.*?) <([0-9a-f]{2})> (.*)", row["value"])
            if not match:
                continue
            text, suffix, role = match[1], match[2], match[3]
            source = f"NetBIOS udp/{row['port']} <{suffix}>" + _reference(row)
            if suffix == "00" and "group" in role:
                _add(found.netbios_domains, text, source + " (workgroup or domain)")
            elif suffix == "00":
                _add(found.computers, text, source)
        entry = (f"NetBIOS udp/{row['port']}", row["value"])
        if entry not in found.other:
            found.other.append(entry)
    for row in answered.get("smb2-negotiate", []):
        entry = (row["name"].replace("_", " "), row["value"])
        if entry not in found.smb:
            found.smb.append(entry)
        _add(
            found.smb_facts, f"{entry[0]}: {entry[1]}", f"SMB2 tcp/{row['port']}" + _reference(row)
        )
    for row in answered.get("rdp-negotiate", []):
        entry = (f"RDP tcp/{row['port']}", f"{row['name'].replace('_', ' ')}: {row['value']}")
        if entry not in found.other:
            found.other.append(entry)
    for origin in web:
        if origin.port in (5985, 5986, 47001):
            challenges = sorted(
                {
                    value[:60]
                    for item in origin.rows
                    for name, value in item.headers
                    if name.lower() == "www-authenticate"
                }
            )
            text = origin.server or "HTTP answer recorded"
            if challenges:
                text += "; authentication offered: " + ", ".join(challenges)
            found.other.append((f"WinRM tcp/{origin.port}", text))
    for probe, rows in answered.items():
        if probe.startswith("dns-"):
            for row in rows:
                if row["name"] in ("answer", "authority", "additional"):
                    transport = row.get("transport", "unknown")
                    location = (
                        f"port {row['port']} (transport unknown)"
                        if transport == "unknown"
                        else f"{transport}/{row['port']}"
                    )
                    source = f"DNS {probe[4:]} {location}" + _reference(row) + f" ({row['name']})"
                    _add(found.dns, row["value"], source)
                    if row["name"] == "answer" and usable_dns(row):
                        _dns_name(found, row["value"], source, target)
                        service = parse_ad_srv(row["value"], source)
                        if service and service not in found.ad_services:
                            found.ad_services.append(service)
    for port, common_name, names in certificates:
        if port not in PORTS:
            continue
        shown = ", ".join(dict.fromkeys(n for n in (common_name, *names) if n))
        _add(found.certificates, shown, f"certificate tcp/{port}")

    _imported_scripts(found, list(scripts))
    _clock(found, answered.get("smb2-negotiate", []), imported_at or {})
    _disagreements(found)
    _realm_disagreements(found, answered.get("ldap-rootdse", []))

    controller = [name for name in CONTROLLER_ATTRIBUTES if name in attributes]
    if controller:
        found.controller_status = "declared"
        sources = list(
            dict.fromkeys(
                f"tcp/{row['port']}" + _reference(row)
                for row in answered.get("ldap-rootdse", [])
                if row["name"] in controller
            )
        )
        found.statement = (
            "The LDAP rootDSE declares Active Directory domain controller attributes "
            f"({', '.join(controller)}; {', '.join(sources)}). "
            "Declared by the server, not verified."
        )
    elif attributes:
        found.statement = (
            "A directory server answered the rootDSE query. Nothing in it declares an Active "
            "Directory domain controller."
        )
    else:
        found.statement = (
            "No directory metadata is recorded. Open ports alone do not establish a domain "
            "member or a domain controller."
        )

    # A DNS SRV record can name this host as a directory service, but matching a
    # self-declared hostname does not verify its identity or prove its role.
    if not controller and _controller_srv(found):
        found.controller_status = "tentative"
        found.statement += (
            " DNS advertises a matching hostname as an AD service; "
            "possible domain controller (tentative)."
        )
    if any("windows" in fact.value.casefold() for fact in found.system):
        found.windows_status = "declared"
    elif found.windows_indicators or found.controller_status in ("declared", "tentative"):
        found.windows_status = "tentative"

    for number, use, probe in (
        (445, "SMB", "smb2-negotiate"),
        (389, "LDAP", "ldap-rootdse"),
        (636, "LDAPS", "ldap-rootdse"),
        (3268, "LDAP global catalog", "ldap-rootdse"),
        (3269, "LDAPS global catalog", "ldap-rootdse"),
        (3389, "RDP", "rdp-negotiate"),
    ):
        if number in open_ports and not any(r["port"] == number for r in answered.get(probe, [])):
            found.pending.append(f"{use} on tcp/{number}: no metadata answer recorded")
    if open_ports and 139 in open_ports and "netbios-status" not in answered:
        found.pending.append("NetBIOS names: no node status answer recorded (udp/137)")
    if found.domains and 53 in open_ports and not found.dns:
        found.pending.append(
            f"DNS zone records for {found.domains[0].value} were not queried (declared name)"
        )
    if found.computers or found.domains:
        found.pending.append(
            "Declared names are not verified; add them to your hosts file by hand if you use them"
        )
    return found
