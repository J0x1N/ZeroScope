"""Compact terminal rendering of one target's overview.

Colour carries meaning, never decoration: green is a completed or protocol-confirmed fact, cyan is
structure, yellow is something worth reading, red is a real failure and grey is secondary or
unconfirmed. Everything also reads without colour (redirected output, NO_COLOR) because each
state has a word or a symbol next to it. Untrusted text is always passed through ``safe``.
"""

import shlex
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from zeroscope.overview import webmap, webtech, windows
from zeroscope.overview.correlate import source_description
from zeroscope.overview.model import Block, Highlight, Overview, PortRow, WebOrigin, WebRow
from zeroscope.ui.terminal import EXAM_NOTICE, safe

MAX_WIDTH = 118
NARROW = 64  # below this tables become stacked lines
HIGHLIGHTS_SHOWN = 10
OPEN_PORTS_LISTED = 24
WEB_ROWS_SHOWN = 12
WEB_CONTENT_SHOWN = 6

UNICODE = {"ok": "✔", "fail": "✖", "warn": "▲", "dot": "●", "sep": "·", "arrow": "→", "skip": "○"}
UNICODE |= {"half": "◐", "ask": "?", "more": "…"}
PLAIN = {"ok": "+", "fail": "x", "warn": "!", "dot": "*", "sep": "|", "arrow": "->", "skip": "o"}
PLAIN |= {"half": "~", "ask": "?", "more": "..."}
STATUS_STYLE = {
    "completed": "green",
    "partial": "yellow",
    "interrupted": "yellow",
    "failed": "red",
    "timeout": "red",
    "skipped": "dim",
    "not run": "dim",
    "no response": "dim",
    "dry run": "cyan",
    "running": "cyan",
    "recorded": "dim",
}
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
        text = safe(value)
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


def shorten(path: str) -> str:
    home = str(Path.home())
    if path == home or path.startswith(home + ("\\" if "\\" in path else "/")):
        return "~" + path[len(home) :]
    return path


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
    state.append(f"{g['dot']} {status}", style=STATUS_STYLE.get(status, "dim"))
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
    return Text(
        f"{moment(run.started)} {sep} {duration(run.seconds)}"
        + (f" {sep} {run.outcome}" if run.outcome else "")
    )


def _open_list(look: Look, data: Overview) -> Text | None:
    """Every open port at a glance, before anything else."""
    rows = data.open_ports
    if not rows:
        return None if data.stats.import_id is None else Text("none recorded", style="dim")
    line = Text()
    for index, row in enumerate(rows[:OPEN_PORTS_LISTED]):
        if index:
            line.append(f" {look.g['sep']} ", style="dim")
        port = f"{row.number}" + ("" if row.protocol == "tcp" else f"/{row.protocol}")
        line.append(port, style="bold green")
        if row.service:
            name = look.fit(row.service) + ("" if row.confirmed else "?")
            line.append(" " + name, style="" if row.confirmed else "dim")
    if len(rows) > OPEN_PORTS_LISTED:
        line.append(f"  +{len(rows) - OPEN_PORTS_LISTED} more below", style="dim")
    return line


def warnings_panel(look: Look, data: Overview) -> None:
    if not data.warnings:
        return
    grid = Table.grid(padding=(0, 1))
    grid.add_column(no_wrap=True, width=1)
    grid.add_column(ratio=1, overflow="fold")
    for text in data.warnings:
        grid.add_row(Text(look.g["warn"], style="yellow"), Text(look.fit(text)))
    look.out(
        Panel(
            grid,
            title=Text("INCOMPLETE COVERAGE", style="bold yellow"),
            title_align="left",
            box=box.ROUNDED,
            border_style="yellow",
            padding=(0, 1),
            expand=True,
        )
    )


def _coverage_text(look: Look, data: Overview) -> Text:
    gaps = data.gaps
    text = Text(gaps.verdict, style=VERDICT_STYLE[gaps.verdict])
    if gaps.unfinished:
        text.append(look.fit(": " + "; ".join(gaps.unfinished)))
    if gaps.not_requested:
        text.append("\nNot requested: ", style="dim")
        text.append(look.fit("; ".join(gaps.not_requested)), style="dim")
    return text


def target_panel(look: Look, data: Overview) -> None:
    g = look.g
    run, stats = data.run, data.stats
    profile = run.profile or stats.profile
    covered = f" {g['sep']} {stats.scanned} TCP ports" if stats.scanned else ""
    opened = _open_list(look, data)
    rows = [
        ("Target", Text(look.fit(data.target), style="bold")),
        *([("Open", opened)] if opened is not None else []),
        ("Workspace", Text(look.fit(shorten(data.workspace)))),
        ("Profile", Text(look.fit((profile or "imports only") + covered))),
        ("Run", _run_text(look, data)),
        ("Scope", Text(look.fit(run.scope))),
        ("Coverage", _coverage_text(look, data)),
    ]
    if data.names:
        rows.append(("Names", Text(look.fit(", ".join(data.names[:4])))))
    grid = Table.grid(padding=(0, 2))
    if look.width < 45:
        grid.add_column(overflow="fold")
        for label, value in rows:
            item = Text(label + "\n", style="dim")
            item.append_text(value)
            grid.add_row(item)
        look.out(Panel(grid, box=box.ROUNDED, border_style="dim", padding=(0, 1), expand=True))
        return
    grid.add_column(no_wrap=True)
    grid.add_column(ratio=1, overflow="fold")
    for label, value in rows:
        grid.add_row(Text(label, style="dim"), value)
    look.out(Panel(grid, box=box.ROUNDED, border_style="dim", padding=(0, 1), expand=True))


def _card(label: str, value: str, sub: str, style: str) -> Panel:
    body = Text.assemble(
        (label.upper() + "\n", "dim"), (value + "\n", f"bold {style}"), (sub, "dim")
    )
    return Panel(body, box=box.ROUNDED, border_style="dim", padding=(0, 1))


def cards(look: Look, data: Overview, total: int) -> None:
    stats, ev = data.stats, data.evidence
    paths = sum(origin.unique_paths for origin in data.web)
    scanned = "latest scan"
    if stats.scanned:
        scanned = f"of {stats.scanned}" + (" scanned" if look.width >= 110 else "")
    earlier = sum(row.earlier for row in data.open_ports)
    if earlier:
        scanned = f"{earlier} from earlier"
    udp = sum(row.protocol == "udp" for row in data.open_ports)
    if udp:
        scanned = f"{len(data.open_ports) - udp} tcp {look.g['sep']} {udp} udp"
    not_open = f"{stats.filtered} filtered"
    if stats.other:
        not_open += f" {look.g['sep']} {stats.other} other"
    if stats.not_examined:
        not_open += f"\n{stats.not_examined} unexamined"
    items = [
        _card("Open ports", str(stats.open or len(data.open_ports)), scanned, "green"),
        _card("Not open", f"{stats.closed} closed", not_open, "white"),
        _card(
            "Services",
            f"{data.confirmed} confirmed",
            f"{data.labelled} label only",
            "green" if data.confirmed else "white",
        ),
        _card(
            "Web",
            plural(paths, "path"),
            plural(len(data.web), "origin"),
            "cyan" if paths else "white",
        ),
        _card(
            "Highlights",
            str(total),
            "to review" if total else "none",
            "yellow" if total else "white",
        ),
        _card(
            "Evidence",
            f"{ev.imports} imports",
            f"{look.g['fail']} {len(ev.damaged)} damaged"
            if ev.damaged
            else f"{ev.verified}/{ev.imports} verified",
            "red" if ev.damaged else "green" if ev.verified == ev.imports else "yellow",
        ),
    ]
    per_row = 6 if look.width >= 96 else 3 if look.width >= 60 else 2 if look.width >= 44 else 1
    for start in range(0, len(items), per_row):
        grid = Table.grid(expand=True, padding=(0, 1))
        chunk = items[start : start + per_row]
        for _ in range(per_row):
            grid.add_column(ratio=1)
        grid.add_row(*chunk, *("" for _ in range(per_row - len(chunk))))
        look.out(grid)


def _marker(look: Look, item: Highlight) -> Text:
    g = look.g
    if item.kind == "incomplete":
        return Text(g["ask"], style="dim yellow")
    return Text(g["warn"], style="yellow")


def highlights(look: Look, data: Overview, show_all: bool) -> None:
    items = data.highlights
    section(look, "Key highlights", f"{len(items)} to review; declared values are not verified")
    if not items:
        look.out(Text("Nothing stands out in the recorded data.", style="dim"))
        return
    # What the port table already says is repeated here only with --all.
    shown = items if show_all else [i for i in items if not i.in_port_table][:HIGHLIGHTS_SHOWN]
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
        body = Text(look.fit(item.title))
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
    name = safe(row.service or "unknown")
    if row.confirmed:
        return Text(name, style="bold green")
    if row.tentative:
        return Text(safe(row.tentative) + "? (tentative)", style="yellow italic")
    return Text(name + ("?" if row.service else ""), style="dim italic")


def _state_text(row: PortRow) -> Text:
    if row.stale_by:
        return Text("open*", style="yellow")
    if row.earlier:
        return Text("open (earlier)", style="yellow")
    return Text(row.state, style="green" if row.state == "open" else "dim")


def render_ports(look: Look, rows: list[PortRow]) -> None:
    if look.narrow:
        for row in rows:
            line = Text(f"{row.number}/{row.protocol} ")
            line.append_text(_state_text(row))
            line.append("  ")
            line.append_text(_service_text(row))
            look.out(line)
            detail = " ".join(x for x in (row.product, row.version) if x)
            look.out(
                Text(
                    look.fit(f"  {detail + ' ' if detail else ''}({source_description(row)})"),
                    style="dim",
                )
            )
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
            f"{row.number}/{row.protocol}",
            _state_text(row),
            _service_text(row),
            Text(look.fit(row.product or "-"), style="" if row.product else "dim"),
            Text(look.fit(row.version or "-"), style="" if row.version else "dim"),
            Text(look.fit(source_description(row)), style="dim"),
        )
    look.out(table)


def _no_open_ports(data: Overview) -> str:
    """Say why the table is empty; direct checks may have answered without any port scan."""
    if data.stats.import_id is not None:
        return "No open TCP port is recorded."
    answered = sorted({item.port for item in data.web} | {block.port for block in data.blocks})
    text = "No port scan is recorded."
    if answered:
        text += " Direct checks answered on " + ", ".join(f"tcp/{n}" for n in answered) + "."
    return text


def inventory(look: Look, data: Overview, show_all: bool = False) -> None:
    g, stats = look.g, data.stats
    section(look, "Ports and services")
    look.out(
        Text("? = port label; tentative = indication; product/version: see source", style="dim")
    )
    rows = data.ports if show_all else data.open_ports
    if rows:
        render_ports(look, rows)
    else:
        look.out(Text(look.fit(_no_open_ports(data)), style="dim"))
    if not show_all and stats.not_open:
        look.out(
            Text(
                f"Not open: {stats.closed} closed {g['sep']} {stats.filtered} filtered"
                + (f" {g['sep']} {stats.other} other" if stats.other else "")
                + (f" {g['sep']} profile {stats.profile}" if stats.profile else "")
                + f" {g['sep']} all ports: zeroscope inventory",
                style="dim",
            )
        )
    if not show_all and stats.not_examined:
        look.out(
            Text(f"Not examined by the latest run: {stats.not_examined} TCP ports", style="yellow")
        )
    for note in data.footnotes:
        look.out(Text(look.fit("* " + note), style="yellow"))
    _udp_line(look, data)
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


def _udp_line(look: Look, data: Overview) -> None:
    """UDP states are kept apart: silence is open|filtered, which is not closed."""
    rows = [row for row in data.ports if row.protocol == "udp"]
    if not rows:
        return
    states: dict[str, list[int]] = {}
    for row in rows:
        states.setdefault(row.state, []).append(row.number)
    parts = [f"{len(rows)} ports asked"]
    for state in ("open", "closed", "filtered", "open|filtered"):
        numbers = states.pop(state, [])
        if numbers:
            listed = "" if state == "closed" else f" ({', '.join(map(str, sorted(numbers)))})"
            parts.append(f"{len(numbers)} {state}{listed}")
    parts += [f"{len(numbers)} {state}" for state, numbers in sorted(states.items())]
    look.out(Text(look.fit("UDP: " + f" {look.g['sep']} ".join(parts))))
    if any(row.state == "open|filtered" for row in rows):
        look.out(Text("  open|filtered means no answer arrived; it is not closed.", style="dim"))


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
            line = Text(look.fit(row.path) + " ")
            line.append_text(_code(row.status))
            line.append(look.fit(f" {row.method} {row.size}"), style="dim")
            look.out(line)
            if row.redirect:
                look.out(Text(look.fit(f"  {look.g['arrow']} {row.redirect}"), style="dim"))
        return
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, padding=(0, 1))
    for label in ("PATH", "CODE", "METHOD", "SIZE", "REDIRECT", "SOURCE"):
        table.add_column(label, header_style="bold cyan", overflow="fold")
    for row in rows:
        table.add_row(
            Text(look.fit(row.path)),
            _code(row.status),
            Text(row.method, style="dim"),
            Text(row.size, style="dim"),
            Text(look.fit(row.redirect or "-"), style="" if row.redirect else "dim"),
            Text(f"{row.tool} " + ", ".join(f"#{n}" for n in row.imports[:3]), style="dim"),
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
    for index, item in enumerate(origins):
        if index:
            look.out()
        title = Text(look.fit(item.origin), style="bold")
        if item.server:
            title.append("  " + look.fit(item.server), style="dim")
        if item.title:
            title.append(look.fit(f'  "{item.title}"'), style="dim")
        look.out(title)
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
        shown = item.rows if show_all else item.rows[:WEB_ROWS_SHOWN]
        if shown:
            _web_table(look, shown)
        if len(item.rows) > len(shown):
            look.out(
                Text(f"  {len(item.rows) - len(shown)} more: zeroscope summary --all", style="dim")
            )
        for status, size, count in item.same_response:
            look.out(
                Text(
                    f"  {count} paths answered HTTP {status} with {size} bytes each; "
                    "grouped as one answer",
                    style="dim",
                )
            )
        _web_content(look, item, show_all)


def protocols(look: Look, blocks: list[Block]) -> None:
    if not blocks:
        return
    section(look, "Other protocols", "values supplied by the server")
    for block in blocks:
        title = Text(look.fit(f"{block.protocol} {block.transport}/{block.port}"), style="bold")
        title.append(look.fit(f"  {look.g['sep']} {block.source}"), style="dim")
        look.out(title)
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column(ratio=1, overflow="fold")
        for name, value in block.lines[:12]:
            grid.add_row("  " + look.fit(name).replace("_", " "), Text(look.fit(value)))
        if len(block.lines) > 12:
            grid.add_row("", Text(f"{len(block.lines) - 12} more values are stored", style="dim"))
        look.out(grid)


def coverage(look: Look, data: Overview) -> None:
    g = look.g
    section(look, "Enumeration coverage")
    if not data.coverage:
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
    for row in data.coverage:
        style = STATUS_STYLE.get(row.status, "dim")
        step = Text(look.fit(row.step))
        if row.earlier:
            step.append("  (earlier run)", style="dim")
        grid.add_row(
            Text(marks.get(row.status, g["skip"]), style=style),
            step,
            Text(
                look.fit(f"{row.status}" + (f": {row.detail}" if row.detail else "")), style=style
            ),
        )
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
                "Not applicable (no matching open port): " + ", ".join(data.not_applicable),
                style="dim",
            )
        )


def evidence(look: Look, data: Overview) -> None:
    g, info = look.g, data.evidence
    section(look, "Evidence and audit")
    state = Text()
    if info.damaged:
        state.append(
            f"{g['fail']} integrity failed for imports " + ", ".join(f"#{n}" for n in info.damaged),
            style="red",
        )
    else:
        state.append(
            f"{g['ok']} {info.verified}/{info.imports} imports verified by SHA-256", style="green"
        )
    state.append(f" {g['sep']} {info.audit_records} audit records", style="dim")
    look.out(state)
    if info.refs:
        refs = f" {g['sep']} ".join(f"#{n} {kind} {sha}" for n, kind, sha in info.refs)
        look.out(Text(look.fit(refs), style="dim"))
    quoted = shlex.quote(data.workspace) if " " in data.workspace else data.workspace
    for label, command in (
        ("Details", f"zeroscope target show {data.target} -v -w {quoted}"),
        ("Report", f"zeroscope report export --output report.md -w {quoted}"),
        ("Audit", f"zeroscope audit export --private --output audit.zip -w {quoted}"),
    ):
        look.out(_pair(label, Text(look.fit(command), style="dim"), 8))


def render(
    console: Console,
    data: Overview,
    *,
    status: str = "recorded",
    show_all: bool = False,
) -> None:
    """Print the whole overview: header, target, cards, highlights and the detail sections."""
    look = Look(console)
    header(look, status, data.gaps.verdict)
    look.out(Rule(style="dim", characters="─" if look.g is UNICODE else "-"))
    look.out(Text(EXAM_NOTICE, style="yellow"))
    target_panel(look, data)
    warnings_panel(look, data)
    cards(look, data, len(data.highlights))
    inventory(look, data)
    changes(look, data)
    highlights(look, data, show_all)
    web(look, data.web, show_all)
    protocols(look, data.blocks)
    windows_summary(look, data)
    coverage(look, data)
    evidence(look, data)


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
