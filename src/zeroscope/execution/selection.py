"""Choose follow-up descriptive queries from open TCP ports. Pure and deterministic.

A port's service is taken from Nmap's probes (``identified``) when version detection recognised
it; otherwise from the usual meaning of its number. A port that matches nothing is still looked
at, tentatively: first the passive greeting read, then HTTP and HTTPS.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from zeroscope.core.observations import Observations

KINDS = ("web", "tls", "greeting", "smb", "ldap", "dns")
WEB_PORTS = frozenset({80, 81, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443})
HTTPS_PORTS = frozenset({443, 4443, 8443, 9443})
TLS_PORTS = frozenset({443, 465, 636, 853, 990, 993, 995, 3269, 4443, 8443, 9443})
TLS_LABELS = frozenset({"https", "https-alt", "ssl/http", "ldaps", "imaps", "pop3s", "smtps"})
GREETING_PORTS = frozenset({21, 22, 23, 25, 110, 143, 587, 3306, 5900})
GREETING_LABELS = frozenset(
    {"ftp", "ssh", "telnet", "smtp", "submission", "pop3", "imap", "mysql", "vnc"}
)
LDAP_PORTS = frozenset({389, 3268})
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
    if (by_number and number == 445) or (probed and label == "microsoft-ds"):
        steps.append(Step("smb", number))
    if (by_number and number in LDAP_PORTS) or label == "ldap":
        steps.append(Step("ldap", number))
    if (by_number and number == 53) or label == "domain":
        steps.append(Step("dns", number))
    return steps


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
    for number, label in ports:
        probed = number in identified
        steps = _kinds(number, identified.get(number, label), probed=probed)
        unmatched = not steps and not probed
        if unmatched and probe_unknown:
            steps = [
                Step("greeting", number, tentative=True),
                Step("web", number, "http", tentative=True),
            ]
        for step in steps:
            if step.kind in skip or (step.kind, step.port) in covered:
                continue
            # Tentative work has its own count, so it never displaces a recognised service.
            group = f"unknown {step.kind}" if step.tentative else step.kind
            counts[group] = counts.get(group, 0) + 1
            if counts[group] > MAX_PER_KIND:
                omitted.append(step)
            else:
                (tentative if step.tentative else selected).append(step)
    selected.sort(key=lambda step: (KINDS.index(step.kind), step.port))
    return selected + tentative, omitted
