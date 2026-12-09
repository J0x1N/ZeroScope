"""Choose follow-up descriptive queries from open TCP ports. Pure and deterministic.

A port's service is taken from Nmap's probes (``identified``) when version detection recognised
it; otherwise from the usual meaning of its number. A port that matches nothing is still looked
at, tentatively: first the passive greeting read, then HTTP and HTTPS. Sensitive services
(execution.sensitive) get no step at all.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from zeroscope.core.observations import Observations
from zeroscope.execution import metadata, sensitive

# Historical kinds remain available to interpret stored records; neither is selected here.
KINDS = (
    *("web", "tls", "greeting", "starttls", "smb", "netbios", "ldap", "dns", "rdp", "rpc"),
    *("nfs", "snmp"),
)
FOLLOWING = frozenset({"nfs", "snmp"})
UDP_KINDS = frozenset({"netbios", "snmp"})
# WinRM answers HTTP, but it is a management endpoint: no path enumeration there.
WINRM_PORTS = frozenset({5985, 5986, 47001})
WEB_PORTS = frozenset(
    {80, 81, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443, *WINRM_PORTS}
)
HTTPS_PORTS = frozenset({443, 4443, 5986, 8443, 9443})
TLS_PORTS = frozenset({443, 465, 636, 853, 990, 993, 995, 3269, 4443, 5986, 8443, 9443})
TLS_LABELS = frozenset({"https", "https-alt", "ssl/http", "ldaps", "imaps", "pop3s", "smtps"})
GREETING_PORTS = frozenset({21, 22, 23, 25, 110, 143, 587, 3306, 5900})
GREETING_LABELS = frozenset(
    {"ftp", "ssh", "telnet", "smtp", "submission", "pop3", "imap", "mysql", "vnc"}
)
LDAP_PORTS = frozenset({389, 3268})
LDAPS_PORTS = frozenset({636, 3269})
NETBIOS_PORT = 137  # UDP; one node status request when SMB or NetBIOS answers over TCP
# A target with many open ports must not turn follow-ups into unbounded activity. Whatever is
# left out is listed, with the command that runs it.
MAX_PER_KIND = 32


@dataclass(frozen=True)
class Step:
    kind: str
    port: int
    scheme: str | None = None
    # Nothing says this port speaks the protocol: silence is a result, not a failure.
    tentative: bool = False


def open_tcp_ports(observations: Observations, target: str) -> list[tuple[int, str]]:
    """Only ports explicitly reported open for the authorized address."""
    ports = {
        port.number: (port.service or "").lower()
        for host in observations.hosts
        if any(address == target for _, address in host.addresses)
        for port in host.ports
        if port.protocol == "tcp" and port.state == "open" and 1 <= port.number <= 65535
    }
    return sorted(ports.items())


def _web(number: int, label: str, by_number: bool) -> Step | None:
    if label.startswith(("http", "ssl/http")) and "rpc" not in label:
        matches = True
    else:
        matches = by_number and number in WEB_PORTS
    if not matches:
        return None
    secure = label.startswith(("https", "ssl")) or (by_number and number in HTTPS_PORTS)
    return Step("web", number, "https" if secure else "http")


def _kinds(number: int, label: str, *, probed: bool = False) -> list[Step]:
    """Steps for one port. With ``probed`` the label is what answered, so the number is ignored."""
    by_number = not probed
    web = _web(number, label, by_number)
    steps = [web] if web else []
    if (by_number and number in TLS_PORTS) or label in TLS_LABELS or label.startswith("ssl/"):
        steps.append(Step("tls", number))
    if (by_number and number in GREETING_PORTS) or label in GREETING_LABELS:
        steps.append(Step("greeting", number))
    if (by_number and number in metadata.MAIL_PORTS) or (
        probed and label in metadata.MAIL_SERVICES
    ):
        steps.append(Step("starttls", number, mail_protocol(number, label if probed else "")))
    # Nmap names Samba "netbios-ssn" on 445 too. Port 139 needs a NetBIOS session first.
    if (by_number and number == 445) or (
        probed and (label == "microsoft-ds" or (label == "netbios-ssn" and number != 139))
    ):
        steps.append(Step("smb", number))
    if (by_number and number in (139, 445)) or (
        probed and label in ("netbios-ssn", "microsoft-ds")
    ):
        steps.append(Step("netbios", NETBIOS_PORT))
    if label in ("ldaps", "ssl/ldap") or (by_number and number in LDAPS_PORTS):
        steps.append(Step("ldap", number, "ldaps"))
    elif (by_number and number in LDAP_PORTS) or label == "ldap":
        steps.append(Step("ldap", number))
    if (by_number and number == 53) or label == "domain":
        steps.append(Step("dns", number))
    if (by_number and number == 3389) or label in ("ms-wbt-server", "ssl/ms-wbt-server"):
        steps.append(Step("rdp", number))
    if (by_number and number == 111) or label == "rpcbind":
        steps.append(Step("rpc", number))
    return steps


def mail_protocol(number: int, identified: str = "") -> str:
    """Which of the SMTP, POP3, IMAP or FTP dialogues a port speaks."""
    return metadata.MAIL_SERVICES.get(identified) or metadata.MAIL_PORTS.get(number, "smtp")


def left_alone(
    ports: list[tuple[int, str]], identified: Mapping[int, str] | None = None
) -> list[tuple[int, str]]:
    """Open ports that get no automatic query, with the reason."""
    identified = identified or {}
    return [
        (number, why)
        for number, _ in ports
        if (why := sensitive.reason(number, identified.get(number)))
    ]


def select(
    ports: list[tuple[int, str]],
    *,
    skip: frozenset[str] = frozenset(),
    covered: frozenset[tuple[str, int]] = frozenset(),
    identified: Mapping[int, str] | None = None,
    probe_unknown: bool = False,
) -> tuple[list[Step], list[Step]]:
    """Return the selected steps and those left out by the per-protocol limit."""
    identified = identified or {}
    selected: list[Step] = []
    tentative: list[Step] = []
    omitted: list[Step] = []
    counts: dict[str, int] = {}
    queued: set[tuple[str, int]] = set()
    # Nmap calls any Sun RPC service "rpcbind": with a portmapper on 111, only it is asked.
    portmapper = any(number == 111 for number, _ in ports)
    for number, label in ports:
        if sensitive.reason(number, identified.get(number)):
            continue
        probed = number in identified
        steps = _kinds(number, identified.get(number, label), probed=probed)
        unmatched = not steps and not probed
        if unmatched and probe_unknown:
            steps = [
                Step("greeting", number, tentative=True),
                Step("web", number, "http", tentative=True),
            ]
        if portmapper and number != 111:
            steps = [step for step in steps if step.kind != "rpc"]
        for step in steps:
            key = (step.kind, step.port)
            if step.kind in skip or key in covered or key in queued:
                continue
            queued.add(key)
            # Tentative work has its own count, so it never displaces a recognised service.
            group = f"unknown {step.kind}" if step.tentative else step.kind
            counts[group] = counts.get(group, 0) + 1
            if counts[group] > MAX_PER_KIND:
                omitted.append(step)
            else:
                (tentative if step.tentative else selected).append(step)
    selected.sort(key=lambda step: (KINDS.index(step.kind), step.port))
    return selected + tentative, omitted
