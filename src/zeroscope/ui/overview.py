"""Compact terminal rendering of one target's overview.

Colour carries meaning, never decoration: green is a completed or protocol-confirmed fact, cyan is
structure, yellow is something worth reading, red is a real failure and grey is secondary or
unconfirmed. Everything also reads without colour (redirected output, NO_COLOR) because each
state has a word or a symbol next to it. Untrusted text is always passed through ``safe``.
"""

from datetime import UTC, datetime
from importlib.metadata import version

from rich import box
from rich.console import Console
from rich.padding import Padding
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from zeroscope.overview import webmap, webtech, windows
from zeroscope.overview.model import Block, Highlight, Overview, PortRow, WebOrigin, WebRow
from zeroscope.overview.presentation import (
    operation_summary,
    operation_tone,
    recorded_steps,
    service_status,
    service_tone,
    udp_coverage_lines,
)
from zeroscope.reporting.reports import display_text, safe_reference_path, safe_url
from zeroscope.ui.terminal import EXAM_NOTICE, TONE_STYLE, safe

MAX_WIDTH = 118
NARROW = 64  # below this tables become stacked lines
HIGHLIGHTS_SHOWN = 10
OPEN_PORTS_LISTED = 24
WEB_ROWS_SHOWN = 4
WEB_CONTENT_SHOWN = 6

UNICODE = {"ok": "✔", "fail": "✖", "warn": "▲", "dot": "●", "sep": "·", "arrow": "→", "skip": "○"}
UNICODE |= {"half": "◐", "ask": "?", "more": "…"}
PLAIN = {"ok": "+", "fail": "x", "warn": "!", "dot": "*", "sep": "|", "arrow": "->", "skip": "o"}
PLAIN |= {"half": "~", "ask": "?", "more": "..."}
KIND_LABEL = {
    "banner": "declared",
    "contradiction": "conflict",
    "web-found": "web",
    "web-status": "web",
    "redirect": "redirect",
    "auth": "auth",
    "robots": "robots",
    "header": "header",
    "cert": "certificate",
    "variant": "web",
    "protocol": "protocol",
    "incomplete": "incomplete",
}


class Look:
    """Width and symbol choices for one console."""

    def __init__(self, console: Console):
        self.console = console
        self.width = max(1, min(console.width, MAX_WIDTH))
        utf = (console.encoding or "").lower().replace("-", "").startswith("utf")
        self.g = UNICODE if utf and not console.options.ascii_only else PLAIN

    @property
    def narrow(self) -> bool:
        return self.width < NARROW

    def fit(self, value: object) -> str:
        """Untrusted text made printable; model separators fall back to ASCII on plain consoles."""
        text = safe(display_text(value))
        if self.g is PLAIN:
            text = text.replace("·", "|").replace("…", "...").replace("→", "->")
        return text

    def out(self, renderable="") -> None:
        if self.g is UNICODE:
            self.console.print(renderable, width=self.width, highlight=False)
            return
        # A console that cannot encode Unicode: let Rich lay the text out, then keep every
        # character writable (Rich itself may add "…" when it has to shorten a cell).
        with self.console.capture() as captured:
            self.console.print(renderable, width=self.width, highlight=False)
        text = captured.get().replace("…", "...")
        self.console.file.write(text.encode("ascii", "replace").decode("ascii"))


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def duration(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, rest = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {rest:02d}s"
    return f"{minutes // 60}h {minutes % 60:02d}m"


def moment(value: str | None) -> str:
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(value).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return safe(value)[:32]


def section(look: Look, title: str, note: str = "") -> None:
    look.out()
    label = Text(title.upper(), style="bold cyan")
    if note and not look.narrow:
        label.append("  " + note, style="dim")
    look.out(
        Rule(label, align="left", style="dim cyan", characters="─" if look.g is UNICODE else "-")
    )


VERDICT_STYLE = {"incomplete": "yellow", "limited": "cyan", "no known gaps": "green"}


def header(look: Look, status: str, verdict: str | None = None) -> None:
    g = look.g
    grid = Table.grid(expand=True)
    grid.add_column(ratio=1)
    grid.add_column(justify="right", no_wrap=True)
    title = Text("ZEROSCOPE", style="bold cyan")
    state = Text(f"v{version('zeroscope')} {g['sep']} ", style="dim")
    state.append(f"{g['dot']} {status}", style=TONE_STYLE[operation_tone(status)])
    if verdict and look.width >= 70:  # narrower: the Coverage row below says it
        # How the execution ended and how much of the target is known are different things.
        state.append(f" {g['sep']} ", style="dim")
        word = "no known gaps" if verdict == "no known gaps" else f"coverage {verdict}"
        state.append(word, style=VERDICT_STYLE[verdict])
    slogan = "  Discover. Enumerate. Understand."
    if look.width >= len(title.plain) + len(slogan) + len(state.plain) + 2:
        title.append(slogan, style="dim")
    if look.width < 40:
        look.out(title)
        look.out(state)
        return
    grid.add_row(title, state)
    look.out(grid)


def _pair(label: str, value: Text | str, width: int = 10) -> Text:
    text = Text(label.ljust(width), style="dim")
    text.append_text(value if isinstance(value, Text) else Text(safe(value)))
    return text


def _run_text(look: Look, data: Overview) -> Text:
    run = data.run
    if run.started is None and run.seconds is None and not run.outcome:
        return Text("no ZeroScope run recorded; data come from imports", style="dim")
    sep = look.g["sep"]
    timed = [moment(run.started), duration(run.seconds)] if run.started or run.seconds else []
    text = Text.assemble((look.fit(f" {sep} ".join(timed)), "dim"))
    if run.outcome:
        if timed:
            text.append(f" {sep} ")
        text.append(look.fit(run.outcome), style=TONE_STYLE[operation_tone(run.outcome)])
    return text


def executive(look: Look, data: Overview, show_all: bool) -> None:
    section(look, "Executive summary")
    look.out(_pair("Target", Text(look.fit(data.target), style="bold")))
    look.out(_pair("Run", _run_text(look, data)))
    if look.width < 70:
        verdict = data.gaps.verdict
        look.out(_pair("Coverage", Text(verdict, style=VERDICT_STYLE[verdict])))
    profile = data.run.profile or data.stats.profile
    if profile:
        look.out(_pair("Profile", look.fit(profile)))
    if show_all and data.run.scope:
        look.out(_pair("Scope", look.fit(data.run.scope)))
    opened = data.open_ports
    if opened:
        statuses = [service_status(row) for row in opened]
        confirmed = statuses.count("Protocol confirmed")
        nmap = statuses.count("Nmap reported")
        imported = statuses.count("Import reported") + statuses.count("RPC registry declared")
        tentative = statuses.count("Tentative")
        details = Text(plural(len(opened), "recorded open port"))
        separator = f" {look.g['sep']} "
        if confirmed:
            details.append(separator)
            details.append(plural(confirmed, "protocol") + " confirmed", style="green")
        if nmap:
            details.append(separator)
            details.append(f"{nmap} reported by Nmap", style="cyan")
        if imported:
            details.append(separator)
            details.append(f"{imported} from other imports", style="cyan")
        if tentative:
            details.append(separator)
            details.append(f"{tentative} tentative", style="yellow")
        look.out(details)
    limited_tcp = any(reason.startswith("TCP:") for reason in data.gaps.not_requested)
    if data.stats.scanned is not None and not data.stats.not_examined and not limited_tcp:
        look.out(_pair("TCP examined", str(data.stats.scanned), 14))
    info = data.evidence
    if info.damaged:
        look.out(
            Text(
                "Evidence integrity failed for imports " + ", ".join(f"#{n}" for n in info.damaged),
                style="red",
            )
        )
    run_reasons = {f"the run was {data.run.outcome}", f"the run {data.run.outcome}"}
    reasons = [reason for reason in data.gaps.unfinished if reason not in run_reasons]
    if reasons:
        line = Text.assemble(("Still unknown: ", "yellow"))
        line.append(look.fit(". ".join(reasons)))
        look.out(line)
    discovery = data.run.discovery or {}
    if discovery.get("not_examined_ports"):
        look.out(
            Text(
                look.fit(f"TCP ranges not examined: {discovery['not_examined_ports']}"), style="dim"
            )
        )
    if discovery.get("unreliable_ports"):
        look.out(
            Text(
                look.fit(f"Unreliable TCP results: {discovery['unreliable_ports']}"), style="yellow"
            )
        )
    if discovery.get("gave_up"):
        look.out(Text("Some TCP ports reported filtered may be open.", style="yellow"))
    outside = [reason for reason in data.gaps.not_requested if not reason.startswith("UDP ")]
    if outside:
        look.out(Text(look.fit("Not requested: " + ". ".join(outside)), style="dim"))
    if not show_all and data.windows and data.windows.evidence_limits:
        look.out(Text(look.fit(data.windows.evidence_limits[0]), style="yellow"))
    if data.run.load_events:
        look.out(Text(look.fit("Load: " + data.run.load_events[0]), style="yellow"))


def _marker(look: Look, item: Highlight) -> Text:
    g = look.g
    if item.kind == "incomplete":
        return Text(g["ask"], style="dim yellow")
    if item.kind in {"contradiction", "auth"}:
        return Text(g["warn"], style="yellow")
    return Text(g["dot"], style="cyan")


def highlights(look: Look, data: Overview, show_all: bool) -> None:
    items = data.highlights
    # The service table already presents its banner evidence. Keep attention on other observations.
    already_covered = {"web-found", "web-status", "redirect", "incomplete"}
    shown = (
        items
        if show_all
        else [i for i in items if not i.in_port_table and i.kind not in already_covered][
            :HIGHLIGHTS_SHOWN
        ]
    )
    if not shown:
        return
    section(look, "Key highlights")
    wide = look.width >= 96
    grid = Table.grid(padding=(0, 1), expand=True)
    grid.add_column(no_wrap=True, width=1)
    grid.add_column(ratio=1, overflow="fold")
    if wide:
        longest = max((len(look.fit(item.source)) for item in shown), default=1)
        # Folded, never cut: a source that does not fit continues on the next line.
        grid.add_column(justify="right", overflow="fold", width=min(longest, 40))
    explained: set[str] = set()
    for item in shown:
        title = item.title
        if item.kind == "auth":
            title = title.split(" asks for authentication:", 1)[0] + " asks for authentication"
        elif item.kind == "protocol" and " greeting not recognized:" in title:
            title = title.split(" greeting not recognized:", 1)[0] + " greeting not recognized"
        body = Text(look.fit(title))
        if not show_all:
            body.append("  " + KIND_LABEL.get(item.kind, item.kind), style="dim")
        # The same explanation is given once, under the first item it applies to.
        why = "" if item.why in explained else item.why
        explained.add(item.why)
        if not wide:
            why = f" {look.g['sep']} ".join(part for part in (why, item.source) if part)
        if why:
            body.append("\n")
            body.append_text(Text(look.fit(why), style="dim"))
        cells = [_marker(look, item), body]
        if wide:
            cells.append(Text(look.fit(item.source), style="dim"))
        grid.add_row(*cells)
    look.out(grid)
    if len(items) > len(shown):
        look.out(Text(f"{len(items) - len(shown)} more: zeroscope summary --all", style="dim"))


def _service_text(row: PortRow) -> Text:
    name = safe(display_text(row.service or "unknown"))
    if row.confirmed:
        style = "bold" if service_tone(row) == "success" else ""
        return Text(name, style=style)
    if row.tentative:
        return Text(safe(display_text(row.tentative)) + "? (tentative)", style="italic")
    return Text(name + ("?" if row.service else ""), style="dim italic")


def _state_text(row: PortRow) -> Text:
    if row.stale_by:
        return Text("open*", style="yellow")
    if row.earlier:
        return Text("open (earlier)", style="yellow")
    return Text(safe(row.state), style="" if row.state == "open" else "dim")


def _service_source(look: Look, row: PortRow) -> Text:
    source = row.source
    status = service_status(row)
    if row.product_source:
        parts = [status, f"declared by {row.product_source}"]
        if not row.product_source.startswith(source):
            parts.insert(1, source)
    else:
        parts = [status] if source.casefold() in {"-", status.casefold()} else [status, source]
    declared_id = (row.product_source or "").rpartition(" #")[2]
    others = tuple(n for n in row.imports if str(n) != declared_id)
    if others:
        ids = ", ".join(f"#{n}" for n in others[:3])
        more = f" +{len(others) - 3}" if len(others) > 3 else ""
        parts.append(ids + more)
    styled = Text.assemble((look.fit(parts[0]), TONE_STYLE[service_tone(row)]))
    if len(parts) > 1:
        styled.append(look.fit(" | " + " | ".join(parts[1:])), style="dim")
    return styled


def render_ports(look: Look, rows: list[PortRow]) -> None:
    if look.narrow:
        for row in rows:
            line = Text(look.fit(f"{row.number}/{row.protocol}") + " ")
            line.append_text(_state_text(row))
            line.append("  ")
            line.append_text(_service_text(row))
            look.out(line)
            detail = " ".join(x for x in (row.product, row.version) if x)
            prefix = f"{detail}  " if detail else ""
            evidence_text = Text(look.fit(prefix))
            evidence_text.append_text(_service_source(look, row))
            look.out(Padding(evidence_text, (0, 0, 0, 2)))
        return
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, padding=(0, 1))
    for label, kwargs in (
        ("PORT", {"no_wrap": True}),
        ("STATE", {"no_wrap": True}),
        ("SERVICE", {"overflow": "fold"}),
        ("PRODUCT", {"overflow": "fold"}),
        ("VERSION", {"overflow": "fold"}),
        ("SOURCE", {"overflow": "fold"}),
    ):
        table.add_column(label, header_style="bold cyan", **kwargs)
    for row in rows:
        table.add_row(
            Text(look.fit(f"{row.number}/{row.protocol}")),
            _state_text(row),
            _service_text(row),
            Text(look.fit(row.product or "-"), style="" if row.product else "dim"),
            Text(look.fit(row.version or "-"), style="" if row.version else "dim"),
            _service_source(look, row),
        )
    look.out(table)


def _no_open_ports(data: Overview) -> str:
    """Say why the table is empty; direct checks may have answered without any port scan."""
    if data.udp_coverage or any(row.protocol == "udp" for row in data.ports):
        return "No open TCP or UDP port is recorded."
    if data.stats.import_id is not None:
        return "No open TCP port is recorded."
    answered = sorted(
        {f"tcp/{item.port}" for item in data.web}
        | {f"{block.transport}/{block.port}" for block in data.blocks if block.port is not None}
    )
    text = "No port scan is recorded."
    if answered:
        text += " Direct checks answered on " + ", ".join(answered) + "."
    return text


def inventory(look: Look, data: Overview, show_all: bool = False, *, compact: bool = False) -> None:
    g, stats = look.g, data.stats
    section(look, "Ports and services")

    rows = (
        data.ports
        if show_all
        else [
            row
            for row in data.ports
            if row.state == "open" or (row.protocol == "udp" and row.state == "open|filtered")
        ]
    )
    if rows:
        shown = rows[:OPEN_PORTS_LISTED] if compact else rows
        render_ports(look, shown)
        if len(rows) > len(shown):
            look.out(Text(f"{len(rows) - len(shown)} more: zeroscope inventory", style="dim"))
    else:
        look.out(Text(look.fit(_no_open_ports(data)), style="dim"))
    if not show_all and stats.not_open:
        look.out(
            Text(
                f"Not open: {stats.closed} closed {g['sep']} {stats.filtered} filtered"
                + (f" {g['sep']} {stats.other} other" if stats.other else "")
                + f" {g['sep']} all ports: zeroscope inventory",
                style="dim",
            )
        )
    if show_all and stats.not_examined:
        look.out(
            Text(f"Not examined by the latest run: {stats.not_examined} TCP ports", style="yellow")
        )
    for note in data.footnotes:
        look.out(Text(look.fit("* " + note), style="yellow"))
    _udp_line(look, data, show_all)
    _unidentified(look, data, show_all)


def _unidentified(look: Look, data: Overview, show_all: bool) -> None:
    """Why each open port without a service has none. Ports with the same reason share a line."""
    if not data.unidentified:
        return
    grouped: dict[tuple[str, str, str, str], list[str]] = {}
    for item in data.unidentified:
        key = (item.cause, item.explanation, item.tentative or "", item.basis)
        grouped.setdefault(key, []).append(f"{item.port}/{item.protocol}")
    look.out(Text(f"Not identified ({len(data.unidentified)} open):", style="bold"))
    limit = len(grouped) if show_all else 6
    for (cause, explanation, tentative, basis), ports in list(grouped.items())[:limit]:
        shown = ", ".join(ports[:8]) + (f" +{len(ports) - 8}" if len(ports) > 8 else "")
        line = Text(look.fit(f"  {shown}  "))
        line.append(look.fit(f"{cause}: {explanation}"), style="dim")
        if tentative:
            line.append(look.fit(f"; tentative {tentative}, from {basis}"), style="yellow")
        look.out(line)
    if len(grouped) > limit:
        look.out(Text(f"  {len(grouped) - limit} more: zeroscope inventory", style="dim"))


def _udp_line(look: Look, data: Overview, show_all: bool) -> None:
    states: dict[str, int] = {}
    for row in data.ports:
        if row.protocol == "udp":
            states[row.state] = states.get(row.state, 0) + 1
    if states:
        parts = [f"{number} {state}" for state, number in sorted(states.items())]
        look.out(Text(look.fit("UDP port records: " + f" {look.g['sep']} ".join(parts))))
    for reason in data.gaps.not_requested:
        if reason == "UDP not scanned":
            look.out(Text("UDP not examined (no port inventory recorded).", style="dim"))
        elif reason.startswith("UDP "):
            look.out(Text(look.fit(reason), style="dim"))
    lines = udp_coverage_lines(data)
    for line in lines if show_all else lines[-1:]:
        look.out(Text(safe("UDP " + line), style="dim"))
    if not show_all and len(lines) > 1:
        look.out(Text("Earlier UDP coverage: zeroscope inventory", style="dim"))
    if "open|filtered" in states:
        look.out(Text(look.fit("  open|filtered leaves the port state undetermined."), style="dim"))


def changes(look: Look, data: Overview) -> None:
    if data.changes is None:
        return
    section(look, "Since the previous run")
    if not data.changes:
        look.out(Text("Same open TCP ports and identifications; no new web answers.", style="dim"))
    for line in data.changes[:12]:
        look.out(Text(look.fit("  " + line)))
    if len(data.changes) > 12:
        look.out(Text(f"  {len(data.changes) - 12} more differences", style="dim"))


def windows_summary(look: Look, data: Overview) -> None:
    found = data.windows
    if found is None:
        return
    section(look, "Windows / directory services", "from recorded evidence only")
    look.out(Text(look.fit(found.statement)))
    look.out(Text(f"Controller: {found.controller_status} | Windows: {found.windows_status}"))
    rows = [
        ("domains (declared)", ", ".join(fact.value for fact in found.domains[:4])),
        ("hosts (declared)", ", ".join(fact.value for fact in found.computers[:4])),
        ("NetBIOS group (declared)", ", ".join(fact.value for fact in found.netbios_domains[:4])),
        (
            "realms",
            "; ".join(f"{fact.value} (declared; {fact.source})" for fact in found.realms[:4])
            or "unknown: no LDAP realm recorded",
        ),
        (
            "SMB (declared)",
            "; ".join(f"{fact.value} ({fact.source})" for fact in found.smb_facts[:3]),
        ),
        ("pending", f"{len(found.pending)} items to verify" if found.pending else ""),
    ]
    for label, value in rows:
        if value:
            look.out(_pair(label, Text(look.fit(value)), 16))
    for note in found.evidence_limits:
        look.out(Text(look.fit(note), style="dim"))
    for item in found.ad_services[:4]:
        look.out(Text(look.fit("DNS SRV (tentative): " + windows.describe_ad_service(item))))
    if len(found.ad_services) > 4:
        look.out(Text(f"  {len(found.ad_services) - 4} more DNS SRV records; see windows"))
    for conflict in found.conflicts:
        look.out(Text(look.fit(f"{look.g['warn']} {conflict}"), style="yellow"))
    look.out(Text(f"Full view: zeroscope windows --target {data.target}", style="dim"))


def render_windows(console: Console, data: Overview) -> None:
    look = Look(console)
    header(look, "recorded")
    look.out(Rule(style="dim", characters="─" if look.g is UNICODE else "-"))
    look.out(_pair("Target", Text(look.fit(data.target), style="bold")))
    found = data.windows
    if found is None:
        look.out(Text("Nothing recorded points to a Windows or directory service.", style="dim"))
        return
    look.out(Text(look.fit(found.statement)))
    look.out(Text(f"Controller: {found.controller_status} | Windows: {found.windows_status}"))
    for text in found.conflicts:
        look.out(Text(look.fit(f"{look.g['warn']} {text}"), style="yellow"))
    for note in found.evidence_limits:
        look.out(Text(look.fit(note), style="dim"))
    sections = (
        (
            "Protocols",
            [(f"tcp/{port} {use}", text) for port, use, text in found.protocols]
            + [(f"udp/{port} {use}", text) for port, use, text in found.datagrams],
        ),
        ("Domain names (declared)", [(f.value, f.source) for f in found.domains]),
        ("Forest names (declared)", [(f.value, f.source) for f in found.forests]),
        (
            "Kerberos realm evidence",
            [(f.value, f"declared; {f.source}") for f in found.realms]
            or [("unknown", "no LDAP realm recorded")],
        ),
        (
            "NetBIOS domain or workgroup (declared)",
            [(f.value, f.source) for f in found.netbios_domains],
        ),
        ("Computer names (declared)", [(f.value, f.source) for f in found.computers]),
        ("System and clock (declared)", [(f.value, f.source) for f in found.system]),
        (
            "Windows indications (tentative)",
            [(f.value, f.source) for f in found.windows_indicators],
        ),
        ("LDAP rootDSE", found.directory),
        ("Naming contexts (declared)", [(f.value, f.source) for f in found.naming_contexts]),
        (
            "AD DNS services (tentative; hosts not contacted)",
            [(item.kind, windows.describe_ad_service(item)) for item in found.ad_services],
        ),
        ("SMB negotiation (declared)", [(f.value, f.source) for f in found.smb_facts]),
        ("RDP, WinRM and NetBIOS", found.other),
        ("DNS records", [(f.source, f.value) for f in found.dns]),
        (
            "Certificates (trust and names unverified)",
            [(f.source, f.value) for f in found.certificates],
        ),
    )
    for title, rows in sections:
        if not rows:
            continue
        section(look, title)
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", overflow="fold")
        grid.add_column(ratio=1, overflow="fold")
        for name, value in rows:
            grid.add_row(Text(look.fit(name)), Text(look.fit(value)))
        look.out(grid)
    if found.pending:
        section(look, "Pending verification")
        for text in found.pending:
            look.out(Text(look.fit("  " + text)))
    if found.domains and not found.dns and any(port == 53 for port, _, _ in found.protocols):
        look.out(
            Text(
                look.fit(f"  zeroscope dns {data.target} --domain {found.domains[0].value}"),
                style="dim",
            )
        )


def _code(status: str) -> Text:
    first = status[:1]
    style = {"2": "green", "3": "cyan", "4": "yellow", "5": "yellow"}.get(first, "dim")
    return Text(safe(status), style=style)


def _web_table(look: Look, rows: list[WebRow]) -> None:
    if look.narrow:
        for row in rows:
            line = Text(look.fit(safe_reference_path(row.path)) + " ")
            line.append_text(_code(row.status))
            line.append(look.fit(f" {row.method} {row.size}"), style="dim")
            line.append(" " + ", ".join(f"#{n}" for n in row.imports[:3]), style="dim")
            look.out(line)
            if row.redirect:
                redirect = safe_reference_path(row.redirect)
                look.out(Text(look.fit(f"  {look.g['arrow']} {redirect}"), style="dim"))
        return
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, padding=(0, 1))
    for label in ("PATH", "CODE", "METHOD", "SIZE", "REDIRECT", "SOURCE"):
        table.add_column(label, header_style="bold cyan", overflow="fold")
    for row in rows:
        table.add_row(
            Text(look.fit(safe_reference_path(row.path))),
            _code(row.status),
            Text(look.fit(row.method), style="dim"),
            Text(look.fit(row.size), style="dim"),
            Text(
                look.fit(safe_reference_path(row.redirect) if row.redirect else "-"),
                style="" if row.redirect else "dim",
            ),
            Text(
                look.fit(f"{row.tool} " + ", ".join(f"#{n}" for n in row.imports[:3])), style="dim"
            ),
        )
    look.out(table)


def _form_text(form) -> str:
    fields = ", ".join(f"{name}:{kind}" for name, kind in form.fields) or "no names"
    return f"{form.method} {form.action} ({fields})"


def _web_content(look: Look, item: WebOrigin, show_all: bool) -> None:
    """What the stored responses mention. Referenced is not the same as observed."""
    content = item.content
    if not content and not item.title and not item.server:
        return
    references = [*content.api, *content.links, *content.scripts]
    unseen = [r.value for r in references if r.observed is None]
    seen = [f"{r.value} ({r.observed})" for r in references if r.observed is not None]
    groups = (
        ("title (declared)", [item.title] if item.title else []),
        ("server (declared)", [item.server] if item.server else []),
        ("technologies", [webtech.describe(fact) for fact in content.technologies]),
        ("indications (unverified)", [f"{name} ({why})" for name, why in content.indications]),
        (
            "metadata",
            [
                f"{name}: {value}"
                for name, value in content.metadata
                if f"{name}: {value}" not in item.technologies
            ],
        ),
        ("cookies", [f"{name} [{flags}]" for name, flags in content.cookies]),
        ("forms", [_form_text(form) for form in content.forms]),
        ("parameters", [f"{f.name} [{f.state}; {f.source}]" for f in content.parameter_facts]),
        (
            "JS calls (declared)",
            [f"{page}: {method} {value}" for page, method, value in content.js_calls],
        ),
        ("JS dependencies", [f"{page}: {value}" for page, value in content.dependencies]),
        ("API references", [r.value for r in content.api]),
        ("referenced, unverified", unseen),
        ("referenced and observed", seen),
        ("other origins", [r.value for r in content.external]),
        ("host names", [name for name, _ in content.hostnames]),
        ("comments", [f"{page}: {text}" for page, text in content.comments]),
    )
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column(ratio=1, overflow="fold")
    hidden = False
    for label, values in groups:
        if not values:
            continue
        shown = values if show_all else values[:WEB_CONTENT_SHOWN]
        text = Text(look.fit("; ".join(shown)))
        if len(values) > len(shown):
            hidden = True
            text.append(f"  (+{len(values) - len(shown)})", style="dim")
        grid.add_row("  " + label, text)
    look.out(grid)
    note = f"  read from {plural(content.pages, 'stored response')}; nothing executed or followed"
    if content.truncated:
        note += f"; {content.truncated} analysed only in part"
    if hidden:
        note += "; all values: zeroscope summary --all"
    look.out(Text(look.fit(note), style="dim"))


STATE_STYLE = {
    "verified": "green",
    "inaccessible": "yellow",
    "ambiguous": "yellow",
    "pending": "cyan",
    "skipped": "dim",
    "absent": "dim",
}


def _state_line(look: Look, item: WebOrigin) -> None:
    counts = item.map.counts()
    if not counts:
        return
    line = Text("  resources: ", style="dim")
    parts = [(state, counts[state]) for state in webmap.STATES if counts[state]]
    for index, (state, count) in enumerate(parts):
        if index:
            line.append(f" {look.g['sep']} ", style="dim")
        line.append(f"{count} {state}", style=STATE_STYLE[state])
    if counts["pending"] or counts["skipped"] or counts["ambiguous"]:
        line.append("  (zeroscope map)", style="dim")
    look.out(line)


def render_map(
    console: Console,
    data: Overview,
    *,
    origin: str | None = None,
    state: str | None = None,
    relations: bool = False,
) -> None:
    """Every resource of every web origin, with how it is known and why it was not requested."""
    look = Look(console)
    header(look, "recorded")
    look.out(Rule(style="dim", characters="─" if look.g is UNICODE else "-"))
    look.out(_pair("Target", Text(look.fit(data.target), style="bold")))
    if origin is None and state is None and data.windows is not None:
        windows_summary(look, data)
    origins = [item for item in data.web if origin is None or item.origin == origin]
    if not origins:
        look.out(Text("No web answers are recorded for this selection.", style="dim"))
        return
    for item in origins:
        found = item.map
        section(look, look.fit(item.origin), f"{len(found.resources)} resources")
        _state_line(look, item)
        _web_content(look, item, False)
        if found.baseline is not None:
            look.out(
                Text(
                    f"  a path that does not exist answers HTTP {found.baseline.status}",
                    style="dim",
                )
            )
        listed = [r for r in found.resources if state is None or r.state == state]
        listed.sort(key=lambda r: (webmap.STATES.index(r.state), r.path))
        assets = [r for r in listed if r.state == "skipped" and r.reason == "static asset"]
        if state is None:
            listed = [r for r in listed if r not in assets]
        grid = Table(box=box.SIMPLE, pad_edge=False, expand=False)
        for column in ("State", "HTTP", "Path", "Known by", "Referenced from / reason"):
            grid.add_column(column, overflow="fold")
        for resource in listed:
            detail = [", ".join(resource.sources[:3])]
            if len(resource.sources) > 3:
                detail[0] += f" +{len(resource.sources) - 3}"
            detail.append(resource.reason)
            if resource.state == "verified" and not resource.content_read:
                detail.append("content not read")
            grid.add_row(
                Text(resource.state, style=STATE_STYLE[resource.state]),
                Text(resource.status or "-"),
                Text(look.fit(resource.path)),
                Text(look.fit(", ".join(resource.kinds)), style="dim"),
                Text(look.fit(" | ".join(x for x in detail if x)), style="dim"),
            )
        if listed:
            look.out(grid)
        if assets and state is None:
            look.out(
                Text(f"  {len(assets)} static assets are referenced and not requested", style="dim")
            )
        if found.external:
            look.out(Text("  Other origins mentioned (never requested):", style="yellow"))
            for url in found.external[:40]:
                look.out(Text(look.fit("    " + url), style="dim"))
        if relations:
            look.out(Text("  Relations:", style="bold"))
            for page, kind, target in found.relations:
                line = f"    {page} {look.g['arrow']} [{kind}] {target}"
                look.out(Text(look.fit(line), style="dim"))


def web(look: Look, origins: list[WebOrigin], show_all: bool) -> None:
    if not origins:
        return
    section(look, "Web enumeration", "recorded answers; references are not proof of existence")
    shown_origins = origins if show_all else origins[:4]
    for index, item in enumerate(shown_origins):
        if index:
            look.out()
        title = Text(look.fit(safe_url(item.origin)), style="bold")
        if not show_all:
            title.append(f"  {plural(item.unique_paths, 'recorded path')}", style="dim")
        if show_all and item.server:
            title.append("  " + look.fit(item.server), style="dim")
        if show_all and item.title:
            title.append(look.fit(f'  "{item.title}"'), style="dim")
        look.out(title)
        if not show_all:
            paths = {}
            for row in item.rows:
                paths.setdefault(row.path, row)
            shown_rows = list(paths.values()) if len(item.rows) > WEB_ROWS_SHOWN else item.rows
            if shown_rows:
                _web_table(look, shown_rows[:WEB_ROWS_SHOWN])
            if item.same_response:
                repeated = sum(count for _, _, count in item.same_response)
                look.out(Text(f"  {plural(repeated, 'path')} with repeated responses", style="dim"))
            continue
        facts = []
        if item.technologies:
            facts.append("declares " + "; ".join(item.technologies))
        if item.allow:
            facts.append("allow " + item.allow)
        if item.robots:
            facts.append("robots.txt " + " ".join(f"{d} {v}" for d, v in item.robots[:6]))
        for fact in facts:
            look.out(Text(look.fit("  " + fact), style="dim"))
        _state_line(look, item)
        if item.rows:
            _web_table(look, item.rows)
        for status, size, count in item.same_response:
            look.out(
                Text(
                    f"  {count} paths answered HTTP {status} with {size} bytes each; "
                    "grouped as one answer",
                    style="dim",
                )
            )
        _web_content(look, item, show_all)
    if len(shown_origins) < len(origins):
        look.out(
            Text(f"{len(origins) - len(shown_origins)} more origins: zeroscope map", style="dim")
        )
    elif not show_all:
        look.out(Text("Web details: zeroscope map or summary --all", style="dim"))


def protocols(look: Look, blocks: list[Block]) -> None:
    if not blocks:
        return
    section(look, "Other protocols", "values supplied by the server")
    for block in blocks:
        location = (
            f"{block.transport}/{block.port}"
            if block.port is not None
            else "host-level (transport unrecorded)"
        )
        title = Text(look.fit(f"{block.protocol} {location}"), style="bold")
        title.append(look.fit(f"  {look.g['sep']} {block.source}"), style="dim")
        look.out(title)
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column(ratio=1, overflow="fold")
        for name, value in block.lines[:12]:
            displayed = display_text(value) if block.protocol == "Imported Nmap output" else value
            grid.add_row("  " + look.fit(name).replace("_", " "), Text(look.fit(displayed)))
        if len(block.lines) > 12:
            grid.add_row("", Text(f"{len(block.lines) - 12} more values are stored", style="dim"))
        look.out(grid)


def coverage(look: Look, data: Overview) -> None:
    g = look.g
    section(look, "Enumeration coverage")
    steps = recorded_steps(data)
    if not steps and not data.run.operations:
        look.out(
            Text(
                "No ZeroScope run is recorded for this target; data come from imports.", style="dim"
            )
        )
        return
    marks = {
        "completed": g["ok"],
        "partial": g["half"],
        "failed": g["fail"],
        "timeout": g["fail"],
        "interrupted": g["half"],
    }
    grid = Table.grid(padding=(0, 1))
    grid.add_column(no_wrap=True, width=1)
    grid.add_column(ratio=3, overflow="fold")
    grid.add_column(ratio=2, overflow="fold")
    for row in steps:
        style = TONE_STYLE[operation_tone(row.status)]
        step = Text(look.fit(row.step))
        if row.earlier:
            step.append("  (earlier run)", style="dim")
        grid.add_row(
            Text(marks.get(row.status, g["skip"]), style=style),
            step,
            Text.assemble(
                (look.fit(row.status), style),
                (look.fit(f": {row.detail}"), "dim") if row.detail else "",
            ),
        )
    if steps:
        look.out(grid)
    unfinished: dict[tuple[str, str], list[str]] = {}
    for item in data.run.operations:
        if item.get("status") != "completed":
            key = (str(item.get("status")), str(item.get("reason") or ""))
            unfinished.setdefault(key, []).append(
                f"{item.get('kind')} {item.get('transport', 'tcp')}/{item.get('port')}"
            )
    if unfinished:
        look.out(Text("Applicable operations that did not complete:", style="yellow"))
        for (status, reason), names in unfinished.items():
            text = f"  {status}: {', '.join(names)}" + (f" ({reason})" if reason else "")
            look.out(Text(look.fit(text), style="dim"))
    if data.not_applicable:
        look.out(
            Text(
                look.fit(
                    "Not applicable (no matching open port): " + ", ".join(data.not_applicable)
                ),
                style="dim",
            )
        )


def _compact_operations(look: Look, data: Overview) -> None:
    counts, exceptions = operation_summary(data)
    if not counts and not exceptions:
        return
    section(look, "Operations")
    if counts:
        totals = Text("Recorded steps: ")
        for index, (status, count) in enumerate(counts.items()):
            if index:
                totals.append(" | ", style="dim")
            totals.append(look.fit(f"{status} {count}"), style=TONE_STYLE[operation_tone(status)])
        look.out(totals)
    for (status, reason), labels in list(exceptions.items())[:5]:
        text = ", ".join(labels[:3])
        if len(labels) > 3:
            text += f" +{len(labels) - 3}"
        if reason:
            text += f" ({reason})"
        line = Text.assemble(
            (look.fit(f"{status.capitalize()} ({len(labels)})"), TONE_STYLE[operation_tone(status)])
        )
        line.append("  " + look.fit(text))
        look.out(line)
    if len(exceptions) > 5:
        look.out(Text(f"{len(exceptions) - 5} more groups: zeroscope summary --all", style="dim"))


def evidence(look: Look, data: Overview, show_all: bool) -> None:
    info = data.evidence
    if not info.imports and not info.audit_records:
        return
    section(look, "Evidence and audit")
    tone = "neutral"
    if info.damaged:
        tone = "danger"
    elif info.imports:
        tone = "success" if info.verified == info.imports else "warning"
    state = Text.assemble((f"{info.verified}/{info.imports}", TONE_STYLE[tone]))
    state.append(" imports verified by SHA-256")
    state.append(f" {look.g['sep']} {plural(info.audit_records, 'audit record')}", style="dim")
    look.out(state)
    if show_all and info.refs:
        refs = f" {look.g['sep']} ".join(f"#{n} {kind} {sha}" for n, kind, sha in info.refs)
        look.out(Text(look.fit(refs), style="dim"))
    look.out(
        Text(
            "Details: summary --all · target show --verbose · import-info · audit check",
            style="dim",
        )
    )


def render(
    console: Console,
    data: Overview,
    *,
    status: str = "recorded",
    show_all: bool = False,
) -> None:
    """Open with a concise result and expose secondary evidence with --all."""
    look = Look(console)
    header(look, status, data.gaps.verdict)
    look.out(Text(EXAM_NOTICE, style="yellow"))
    executive(look, data, show_all)
    highlights(look, data, show_all)
    inventory(look, data, compact=not show_all)
    web(look, data.web, show_all)
    if show_all:
        if data.names:
            section(look, "Recorded names")
            look.out(Text(look.fit(", ".join(data.names))))
        changes(look, data)
        protocols(look, data.blocks)
        windows_summary(look, data)
        coverage(look, data)
    else:
        _compact_operations(look, data)
    evidence(look, data, show_all)


def render_inventory(console: Console, data: Overview) -> None:
    look = Look(console)
    header(look, "recorded")
    look.out(Rule(style="dim", characters="─" if look.g is UNICODE else "-"))
    look.out(_pair("Target", Text(look.fit(data.target), style="bold")))
    inventory(look, data, show_all=True)
    stats = data.stats
    if stats.import_id is None:
        return  # no scan, so there is no count of closed or filtered ports to give
    section(look, "Not open")
    look.out(
        Text(
            f"{stats.closed} closed {look.g['sep']} {stats.filtered} filtered"
            + (f" {look.g['sep']} {stats.other} other" if stats.other else "")
            + (f" {look.g['sep']} {stats.scanned} ports scanned" if stats.scanned else ""),
        )
    )
