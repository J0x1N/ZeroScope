"""What an Nmap XML says about the ports it did *not* list as open.

The importer stores listed ports only. Nmap collapses long runs of closed or filtered ports into
``extraports`` and records the scanned range in ``scaninfo``; both are needed to say how much of
the port space a run covered. The original bytes in the database are the source of truth, so no
schema change is needed and older workspaces work too.
"""

from collections import Counter
from dataclasses import dataclass, field
from ipaddress import ip_address

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from zeroscope.execution.ports import count, from_ports, merge, subtract

MAX_RANGES = 70_000
HOST_PROTOCOL_OUTPUTS = frozenset({"nbstat", "dns-nsid", "snmp-info", "snmp-sysdescr"})


def is_imported_protocol_output(row: dict) -> bool:
    return row["protocol"] == "udp" or (
        row["protocol"] is None and row["name"] in HOST_PROTOCOL_OUTPUTS
    )


@dataclass(frozen=True)
class Coverage:
    ranges: tuple[tuple[int, int], ...] = ()
    scanned: int = 0
    counts: dict[str, int] = field(default_factory=dict)  # state -> ports not listed individually
    elapsed: float | None = None
    started: int | None = None  # epoch seconds, as Nmap reports it
    protocol: str = "tcp"

    def covers(self, port: int) -> bool:
        return any(low <= port <= high for low, high in self.ranges)


@dataclass(frozen=True)
class Service:
    """What Nmap wrote about one port's service, including fields the importer does not store."""

    name: str = ""
    tunnel: str = ""
    method: str = ""  # "table" (guessed from the number) or "probed" (the service answered)
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    fingerprint: str = ""  # Nmap's servicefp: answers that no signature matched

    @property
    def label(self) -> str:
        return f"ssl/{self.name}" if self.tunnel == "ssl" and self.name else self.name


def _ranges(services: str) -> tuple[tuple[int, int], ...]:
    ranges = []
    for item in services.split(",")[:MAX_RANGES]:
        low, _, high = item.partition("-")
        if low.isascii() and low.isdigit() and (not high or high.isdigit()):
            start, end = int(low), int(high or low)
            if 1 <= start <= end <= 65535:
                ranges.append((start, end))
    return tuple(ranges)


@dataclass(frozen=True)
class HostCoverage:
    target: str
    protocol: str
    ranges: tuple[tuple[int, int], ...]
    states: Counter[str]
    complete: bool
    unassigned_states: Counter[str] = field(default_factory=Counter)


def host_coverage(xml: bytes) -> list[HostCoverage]:
    """Describe each host's recorded scope and states, without assigning mixed extraports."""
    try:
        root = ElementTree.fromstring(xml, forbid_entities=True, forbid_external=True)
        if root.tag != "nmaprun":
            return []
        scans = root.findall("scaninfo")
        scopes = {}
        for info in scans:
            protocol = info.get("protocol")
            if protocol in ("tcp", "udp"):
                scopes[protocol] = merge(
                    (*scopes.get(protocol, ()), *_ranges(info.get("services", "")))
                )
        finished = root.find("./runstats/finished")
        success = finished is not None and finished.get("exit") == "success"
        records = []
        for host in root.findall("host"):
            target = _host_address(host)
            if target is None:
                continue
            status = host.find("status")
            up = status is not None and status.get("state") == "up"
            extras = _extra_states(host)
            listed_protocols = {port.get("protocol") for port in host.findall("./ports/port")}
            for protocol in sorted((set(scopes) | listed_protocols) & {"tcp", "udp"}):
                ranges = scopes.get(protocol, ())
                includes_extraports = (
                    bool(scans)
                    and listed_protocols <= {protocol}
                    and all(info.get("protocol") == protocol for info in scans)
                )
                states, listed = _host_states(host, protocol)
                unassigned = Counter()
                if includes_extraports:
                    states.update(extras)
                elif protocol == "udp":
                    unassigned = extras
                if ranges or states or unassigned:
                    complete = (
                        success
                        and up
                        and bool(ranges)
                        and states.total() == count(ranges)
                        and not subtract(from_ports(listed), ranges)
                    )
                    records.append(
                        HostCoverage(target, protocol, ranges, states, complete, unassigned)
                    )
        return records
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return []


def _host_address(host) -> str | None:
    for address in host.findall("address"):
        if address.get("addrtype") not in ("ipv4", "ipv6"):
            continue
        try:
            return str(ip_address(address.get("addr", "")))
        except ValueError:
            continue
    return None


def _host_states(host, protocol: str) -> tuple[Counter[str], dict[int, str]]:
    listed = {}
    for port in host.findall(f"./ports/port[@protocol='{protocol}']"):
        number = port.get("portid", "")
        state = port.find("state")
        if number.isascii() and number.isdigit() and state is not None:
            listed[int(number)] = state.get("state", "unknown")
    return Counter(listed.values()), listed


def _extra_states(host) -> Counter[str]:
    counts: Counter[str] = Counter()
    for extra in host.findall("./ports/extraports"):
        size = extra.get("count", "")
        if size.isascii() and size.isdigit():
            counts[extra.get("state", "unknown")] += int(size)
    return counts


def parse(xml: bytes, *, target: str | None = None) -> Coverage | None:
    """Return the run's coverage, or None when the XML cannot be read (never raises)."""
    try:
        root = ElementTree.fromstring(xml, forbid_entities=True, forbid_external=True)
        if root.tag != "nmaprun":
            return None
        infos = root.findall("scaninfo")
        info = infos[0] if infos else None
        hosts = root.findall("host")
        if target is not None:
            tcp = [item for item in infos if item.get("protocol", "tcp") == "tcp"]
            if tcp:
                info = tcp[0]
            hosts = [host for host in hosts if _host_address(host) == target]
        protocol = (info.get("protocol") if info is not None else None) or "tcp"
        ranges = _ranges(info.get("services", "")) if info is not None else ()
        if target is not None:
            ranges = (
                merge(
                    bounds
                    for item in infos
                    if item.get("protocol", "tcp") == protocol
                    for bounds in _ranges(item.get("services", ""))
                )
                if hosts
                else ()
            )
        scanned = count(ranges)
        counts: dict[str, int] = {}
        # Extraports do not label their transport in a mixed XML file.
        if target is None or all(item.get("protocol", "tcp") == protocol for item in infos):
            extras: Counter[str] = Counter()
            for host in hosts:
                extras.update(_extra_states(host))
            counts = dict(extras)
        finished = root.find("./runstats/finished")
        elapsed = started = None
        if finished is not None:
            try:
                elapsed = float(finished.get("elapsed", ""))
            except ValueError:
                elapsed = None
        start_text = root.get("start") or ""
        if start_text.isascii() and start_text.isdigit():
            started = int(start_text)
        return Coverage(ranges, scanned, counts, elapsed, started, protocol)
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return None


def services(xml: bytes) -> dict[tuple[str, int], Service]:
    """Service fields per (protocol, port); empty when the XML cannot be read (never raises)."""
    found: dict[tuple[str, int], Service] = {}
    try:
        root = ElementTree.fromstring(xml, forbid_entities=True, forbid_external=True)
        for port in root.findall("./host/ports/port"):
            number, element = port.get("portid") or "", port.find("service")
            if element is None or not (number.isascii() and number.isdigit()):
                continue
            fields = ("name", "tunnel", "method", "product", "version", "extrainfo")
            found[(port.get("protocol") or "", int(number))] = Service(
                *(element.get(name) or "" for name in fields),
                fingerprint=element.get("servicefp") or "",
            )
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return {}
    return found
