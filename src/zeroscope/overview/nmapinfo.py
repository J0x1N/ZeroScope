"""What an Nmap XML says about the ports it did *not* list as open.

The importer stores listed ports only. Nmap collapses long runs of closed or filtered ports into
``extraports`` and records the scanned range in ``scaninfo``; both are needed to say how much of
the port space a run covered. The original bytes in the database are the source of truth, so no
schema change is needed and older workspaces work too.
"""

from dataclasses import dataclass, field

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

MAX_RANGES = 70_000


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


def parse(xml: bytes) -> Coverage | None:
    """Return the run's coverage, or None when the XML cannot be read (never raises)."""
    try:
        root = ElementTree.fromstring(xml, forbid_entities=True, forbid_external=True)
        if root.tag != "nmaprun":
            return None
        info = root.find("scaninfo")
        ranges: list[tuple[int, int]] = []
        scanned = 0
        if info is not None:
            for item in (info.get("services") or "").split(",")[:MAX_RANGES]:
                low, _, high = item.partition("-")
                if low.isascii() and low.isdigit() and (not high or high.isdigit()):
                    start, end = int(low), int(high or low)
                    if 1 <= start <= end <= 65535:
                        ranges.append((start, end))
                        scanned += end - start + 1
        counts: dict[str, int] = {}
        for extra in root.findall("./host/ports/extraports"):
            state, count = extra.get("state") or "unknown", extra.get("count") or ""
            if count.isascii() and count.isdigit():
                counts[state] = counts.get(state, 0) + int(count)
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
        return Coverage(tuple(ranges), scanned, counts, elapsed, started)
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return None
