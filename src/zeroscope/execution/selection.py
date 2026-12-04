"""Choose follow-up descriptive queries from open TCP ports. Pure and deterministic."""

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
# A target with many open ports must not turn follow-ups into unbounded activity.
MAX_PER_KIND = 8


@dataclass(frozen=True)
class Step:
    kind: str
    port: int
    scheme: str | None = None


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


def _kinds(number: int, label: str) -> list[Step]:
    steps = []
    if number in WEB_PORTS or (label.startswith(("http", "ssl/http")) and "rpc" not in label):
        secure = number in HTTPS_PORTS or label.startswith(("https", "ssl"))
        steps.append(Step("web", number, "https" if secure else "http"))
    if number in TLS_PORTS or label in TLS_LABELS:
        steps.append(Step("tls", number))
    if number in GREETING_PORTS or label in GREETING_LABELS:
        steps.append(Step("greeting", number))
    if number == 445:
        steps.append(Step("smb", number))
    if number in LDAP_PORTS or label == "ldap":
        steps.append(Step("ldap", number))
    if number == 53 or label == "domain":
        steps.append(Step("dns", number))
    return steps


def select(
    ports: list[tuple[int, str]],
    *,
    skip: frozenset[str] = frozenset(),
    covered: frozenset[tuple[str, int]] = frozenset(),
) -> tuple[list[Step], list[Step]]:
    """Return the selected steps and those left out by the per-protocol limit."""
    selected: list[Step] = []
    omitted: list[Step] = []
    counts: dict[str, int] = {}
    for number, label in ports:
        for step in _kinds(number, label):
            if step.kind in skip or (step.kind, step.port) in covered:
                continue
            counts[step.kind] = counts.get(step.kind, 0) + 1
            (selected if counts[step.kind] <= MAX_PER_KIND else omitted).append(step)
    selected.sort(key=lambda step: (KINDS.index(step.kind), step.port))
    return selected, omitted
