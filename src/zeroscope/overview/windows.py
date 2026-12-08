"""Windows and Active Directory inventory, built only from what the workspace already records.

A port number never establishes a role. The one statement about a directory comes from attributes
that the server itself declares in its LDAP rootDSE, and it stays labelled as declared. Names from
different sources are put side by side: agreement is listed with every source, disagreement is said.
"""

import re
from dataclasses import dataclass, field, replace
from datetime import datetime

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


@dataclass
class Inventory:
    protocols: list[tuple[int, str, str]] = field(default_factory=list)  # port, use, evidence
    domains: list[Fact] = field(default_factory=list)
    computers: list[Fact] = field(default_factory=list)
    directory: list[tuple[str, str]] = field(default_factory=list)
    smb: list[tuple[str, str]] = field(default_factory=list)
    other: list[tuple[str, str]] = field(default_factory=list)  # RDP, WinRM, NetBIOS details
    certificates: list[Fact] = field(default_factory=list)
    dns: list[Fact] = field(default_factory=list)
    statement: str = ""
    pending: list[str] = field(default_factory=list)
    system: list[Fact] = field(default_factory=list)  # version or clock the host declares
    conflicts: list[str] = field(default_factory=list)  # sources that disagree


def _domain_of(context: str) -> str | None:
    parts = [part.strip() for part in context.split(",")]
    labels = [part[3:] for part in parts if part.casefold().startswith("dc=")]
    # "DC=DomainDnsZones,DC=..." and configuration partitions are not further domains.
    if not labels or len(labels) != len(parts):
        return None
    if labels[0].casefold() in ("domaindnszones", "forestdnszones"):
        return None
    return ".".join(labels).lower()


def _add(facts: list[Fact], value: str, source: str) -> None:
    """Add a name, or add this source to the name already listed."""
    if not value:
        return
    for index, item in enumerate(facts):
        if item.value.casefold() == value.casefold():
            if source not in item.source.split("; "):
                facts[index] = replace(item, source=f"{item.source}; {source}")
            return
    facts.append(Fact(value, source))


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
                _add(found.domains, value, source if kind == "domain" else f"{source} ({kind})")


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
            text += "; beyond the 300 s Kerberos accepts by default"
        _add(found.system, text, f"SMB2 time tcp/{row['port']}")


def _disagreements(found: Inventory) -> None:
    """Compare the first label of every full name: different hosts or domains are worth a look."""
    for title, facts in (("computer", found.computers), ("domain", found.domains)):
        full = [item for item in facts if "." in item.value]
        if len({item.value.casefold() for item in full}) > 1:
            found.conflicts.append(
                f"sources give different {title} names: "
                + ", ".join(f"{item.value} ({item.source})" for item in full[:4])
            )


def build(
    ports: list,
    responses: list[dict],
    certificates: list[tuple[int, str, tuple[str, ...]]],
    web: list,
    scripts: list[dict] = (),
    imported_at: dict[int, str] | None = None,
) -> Inventory | None:
    """Return None when nothing recorded points to a Windows or directory service.

    ``ports`` are the overview's port rows, ``certificates`` are (port, common name, names).
    """
    open_ports = {row.number: row for row in ports if row.state == "open" and row.protocol == "tcp"}
    answered: dict[str, list[dict]] = {}
    for row in responses:
        answered.setdefault(row["probe"], []).append(row)
    windows_script = any(row["name"] in SCRIPT_NAMES for row in scripts)
    if not (
        TRIGGERS & set(open_ports) or any(name in answered for name in PROBES) or windows_script
    ):
        return None
    found = Inventory()
    for number in sorted(PORTS):
        row = open_ports.get(number)
        if row is None:
            continue
        if row.confirmed:
            evidence = f"answered as {row.service} ({row.source})"
            if row.product:
                evidence += f": {row.product} {row.version or ''}".rstrip()
        else:
            evidence = "open; protocol not identified"
            found.pending.append(
                f"tcp/{number} ({PORTS[number]} by convention): open, protocol not identified"
            )
        found.protocols.append((number, PORTS[number], evidence))

    attributes: set[str] = set()
    for row in answered.get("ldap-rootdse", []):
        name, value = row["name"], row["value"]
        source = f"LDAP rootDSE tcp/{row['port']}"
        attributes.add(name)
        if name in DIRECTORY_ATTRIBUTES and (name, value) not in found.directory:
            found.directory.append((name, value))
        if name in ("defaultNamingContext", "rootDomainNamingContext", "namingContexts"):
            domain = _domain_of(value)
            if domain:
                _add(found.domains, domain, source)
        elif name == "dnsHostName":
            _add(found.computers, value, source)
        elif name == "serverName":
            match = re.match(r"(?i)cn=([^,]+),cn=servers,", value)
            if match:
                _add(found.computers, match[1], source)
    for row in answered.get("netbios-status", []):
        if row["name"] == "netbios_name":
            match = re.match(r"(.*?) <([0-9a-f]{2})> (.*)", row["value"])
            if not match:
                continue
            text, suffix, role = match[1], match[2], match[3]
            source = f"NetBIOS udp/{row['port']} <{suffix}>"
            if suffix == "00" and "group" in role:
                _add(found.domains, text, source + " (workgroup or domain)")
            elif suffix == "00":
                _add(found.computers, text, source)
        entry = (f"NetBIOS udp/{row['port']}", row["value"])
        if entry not in found.other:
            found.other.append(entry)
    for row in answered.get("smb2-negotiate", []):
        entry = (row["name"].replace("_", " "), row["value"])
        if entry not in found.smb:
            found.smb.append(entry)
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
                    _add(found.dns, row["value"], f"{probe[4:]} query tcp/{row['port']}")
    for port, common_name, names in certificates:
        if port not in PORTS:
            continue
        shown = ", ".join(dict.fromkeys(n for n in (common_name, *names) if n))
        _add(found.certificates, shown, f"certificate tcp/{port}")

    _imported_scripts(found, list(scripts))
    _clock(found, answered.get("smb2-negotiate", []), imported_at or {})
    _disagreements(found)

    controller = [name for name in CONTROLLER_ATTRIBUTES if name in attributes]
    if controller:
        found.statement = (
            "The LDAP rootDSE declares Active Directory domain controller attributes "
            f"({', '.join(controller)}). Declared by the server, not verified."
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

    for number, use, probe in (
        (445, "SMB", "smb2-negotiate"),
        (389, "LDAP", "ldap-rootdse"),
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
