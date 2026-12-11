"""Plain data describing one target, ready to be shown or tested without a terminal.

Nothing here is a severity or a score. Every fact says where it came from, using a small fixed
vocabulary (``PROVENANCE``) that the documentation explains one term at a time.
"""

from dataclasses import dataclass, field

from zeroscope.overview.identify import Diagnosis
from zeroscope.overview.nmapinfo import HostCoverage
from zeroscope.overview.webcontent import Content
from zeroscope.overview.webmap import Map
from zeroscope.overview.windows import Inventory

# How a value reached ZeroScope. The words are shown to the user; they are not ranks.
PROVENANCE = {
    "confirmed": "ZeroScope sent a query and the server answered in that protocol",
    "declared": "text the server (or the page) states about itself; not verified",
    "label": "name from Nmap's port table; the service was not identified",
    "tool": "reported by an imported tool result (for example Nmap probes)",
    "historical": "recorded in an older import; a newer scan no longer lists it",
}

# Display order of highlight kinds (documented in docs/ARCHITECTURE.md). It orders attention, it
# does not grade it: no kind is "more severe" than another.
HIGHLIGHT_ORDER = (
    "banner",
    "contradiction",
    "web-found",
    "web-status",
    "redirect",
    "auth",
    "robots",
    "form",
    "hostname",
    "reference",
    "header",
    "cert",
    "variant",
    "protocol",
    "incomplete",
)


@dataclass(frozen=True)
class Highlight:
    kind: str  # one of HIGHLIGHT_ORDER
    title: str
    why: str
    source: str  # "tcp/22 · greeting · #7"
    port: int | None = None
    sort: str = ""  # tie-breaker inside a kind, so the order never depends on insertion order
    in_port_table: bool = False  # says what the port table already shows; listed with --all


@dataclass
class PortRow:
    number: int
    protocol: str
    state: str
    service: str | None
    confirmed: bool  # a ZeroScope query (or an imported Nmap probe) identified the protocol
    product: str | None = None
    version: str | None = None
    source: str = "label"  # short words: banner, HTTP, TLS, SMB2, LDAP, DNS, Nmap probe, label
    imports: tuple[int, ...] = ()
    stale_by: int | None = None  # newer scan that covers this port without listing it as open
    note: str | None = None
    earlier: bool = False  # open in an earlier record that the latest run did not examine
    tentative: str | None = None  # suggested by evidence; never counted as identified
    cause: str | None = None  # why there is no identification (overview.identify)
    reported: bool = False  # named by an import that does not say how it was obtained
    product_source: str | None = None  # product/version declared by this specific evidence


@dataclass(frozen=True)
class PortStats:
    open: int = 0
    closed: int = 0
    filtered: int = 0
    other: int = 0
    scanned: int | None = None  # how many ports the latest Nmap run covered, when known
    profile: str | None = None
    import_id: int | None = None
    not_examined: int | None = None  # TCP ports the latest run did not examine

    @property
    def not_open(self) -> int:
        return self.closed + self.filtered + self.other


@dataclass
class WebRow:
    url: str
    path: str
    status: str  # "200" or "200 / 403" when recorded answers differ
    method: str  # HEAD, GET, OPTIONS
    size: str  # "1234", or "-" when unknown (a HEAD answer has no body)
    redirect: str | None
    tool: str  # curl or gobuster
    imports: tuple[int, ...]
    variant: bool = False
    headers: tuple[tuple[str, str], ...] = ()


@dataclass
class WebOrigin:
    origin: str
    port: int
    server: str | None = None
    title: str | None = None
    technologies: tuple[str, ...] = ()
    rows: list[WebRow] = field(default_factory=list)  # distinct answers, most useful first
    same_response: list[tuple[str, str, int]] = field(default_factory=list)  # status, size, count
    robots: tuple[tuple[str, str], ...] = ()
    allow: str | None = None
    total_paths: int = 0  # answers recorded by enumeration
    unique_paths: int = 0  # distinct paths with any recorded answer
    content: Content = field(default_factory=Content)  # read from stored responses
    map: Map = field(default_factory=Map)  # every resource with its state
    title_import: int | None = None
    robots_import: int | None = None


@dataclass
class Block:
    """What one protocol query returned on one port (server-supplied values)."""

    protocol: str
    port: int | None
    lines: list[tuple[str, str]]
    source: str
    transport: str = "tcp"


@dataclass(frozen=True)
class CoverageRow:
    step: str
    status: str  # completed, partial, failed, skipped, interrupted, not run, no response
    detail: str = ""
    earlier: bool = False  # recorded by a run before the latest one


@dataclass(frozen=True)
class EvidenceInfo:
    imports: int
    verified: int
    damaged: tuple[int, ...]
    audit_records: int
    refs: tuple[tuple[int, str, str], ...]  # (id, kind, short SHA-256) of the latest imports


@dataclass(frozen=True)
class Gaps:
    """What is still unknown, whatever the outcome of the execution was.

    A run can complete every step it was asked for and still leave the target partly unexamined.
    """

    unfinished: tuple[str, ...] = ()  # attempted or applicable, and still not known
    not_requested: tuple[str, ...] = ()  # outside what the executed commands asked for

    @property
    def verdict(self) -> str:
        if self.unfinished:
            return "incomplete"
        return "limited" if self.not_requested else "no known gaps"


@dataclass(frozen=True)
class RunInfo:
    profile: str | None
    started: str | None
    seconds: float | None
    outcome: str | None  # completed, partial, failed, interrupted
    scope: str  # how the target was authorized, in words
    discovery: dict | None = None  # which ports the latest run examined, from the audit trail
    operations: tuple[dict, ...] = ()  # applicable operations and their state
    references: str | None = None  # "all" when the run asked to check references
    load_events: tuple[str, ...] = ()  # signs that the target could not keep up


@dataclass
class Overview:
    target: str
    workspace: str
    names: tuple[str, ...]
    run: RunInfo
    stats: PortStats
    ports: list[PortRow]
    web: list[WebOrigin]
    blocks: list[Block]
    highlights: list[Highlight]
    coverage: list[CoverageRow]
    not_applicable: tuple[str, ...]
    evidence: EvidenceInfo
    latest_import: str | None
    footnotes: list[str] = field(default_factory=list)
    warnings: tuple[str, ...] = ()  # what the latest run does not know
    windows: Inventory | None = None
    unidentified: tuple[Diagnosis, ...] = ()  # open ports without an identified service
    changes: tuple[str, ...] | None = None  # None: there is no earlier run to compare
    gaps: Gaps = field(default_factory=Gaps)
    udp_coverage: tuple[tuple[int, HostCoverage], ...] = ()

    @property
    def open_ports(self) -> list[PortRow]:
        return [row for row in self.ports if row.state == "open"]

    @property
    def confirmed(self) -> int:
        return sum(row.confirmed for row in self.open_ports)

    @property
    def labelled(self) -> int:
        return sum(bool(row.service) and not row.confirmed for row in self.open_ports)
