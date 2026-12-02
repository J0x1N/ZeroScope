"""Accessible Rich presentation for workspace and target views."""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from zeroscope.storage.views import ViewData, summary
from zeroscope.ui.terminal import safe


def section(console: Console, title: str, lines: list[str], style: str = "") -> None:
    content = Text(title + "\n", style="bold cyan")
    content.append(
        "\n".join(safe(line) for line in lines) if lines else "None recorded.", style=style
    )
    console.print(Panel(content, border_style="cyan"))


def show_dashboard(console: Console, view: ViewData) -> None:
    counts = summary(view)
    if console.width < 55:
        last_import = view.last_import["imported_at"] if view.last_import else "None"
        rows = [
            f"Workspace: {view.root.name or view.root}",
            f"Scope: {view.target if view.target is not None else 'All targets'}",
            *(f"{label}: {count}" for label, count in counts.items()),
            f"Last import (workspace): {last_import}",
            f"Analysis (workspace): {view.freshness}",
        ]
        section(console, "Dashboard", rows)
        console.print(
            Text("Counts describe recorded observations, not current live state.", style="dim")
        )
        return
    grid = Table.grid(padding=(0, 2), expand=False)
    grid.add_column(style="cyan")
    grid.add_column(overflow="fold")
    grid.add_row("Workspace", Text(safe(view.root.name or view.root)))
    grid.add_row("Scope", Text(safe(view.target if view.target is not None else "All targets")))
    for label, count in counts.items():
        grid.add_row(label, str(count))
    grid.add_row(
        "Last import (workspace)",
        Text(safe(view.last_import["imported_at"] if view.last_import else "None")),
    )
    style = "yellow" if view.freshness != "Up to date" else "green"
    grid.add_row("Analysis (workspace)", Text(safe(view.freshness), style=style))
    console.print(Panel(grid, title=Text("Dashboard", style="bold cyan"), border_style="cyan"))
    console.print(
        Text("Counts describe recorded observations, not current live state.", style="dim")
    )


def _finding_line(row: dict) -> str:
    return (
        f"{row['id'][:12]} | {row['category']} | {row['title']} | "
        f"{row['review_state']} | values: {row['values_json']}"
    )


def show_target(console: Console, view: ViewData) -> None:
    section(
        console,
        "Target",
        [
            f"Identifier: {view.target}",
            "Matching: exact recorded address or URL host",
            f"Analysis (workspace): {view.freshness}",
        ],
    )
    hosts = view.data["hosts"]
    names = view.data["hostnames"]
    section(
        console,
        "IP and hostnames",
        [
            f"Address: {row['target']} | state: {row['state']} | import #{row['import_id']}"
            for row in hosts
        ]
        + [f"Hostname: {row['name']} | import #{row['import_id']}" for row in names],
    )
    section(
        console,
        "Ports and services",
        [
            f"{r['protocol']}/{r['number']} | {r['state']} | service: {r['service'] or '-'} | "
            f"product: {r['product'] or '-'} | version: {r['version'] or '-'} | "
            f"import #{r['import_id']}"
            for r in view.data["ports"]
        ],
    )
    section(
        console,
        "Web resources",
        [
            f"{r['url'] or r['path'] or '(unknown)'} | HTTP {r['status']} | "
            f"size: {r['size'] if r['size'] is not None else '-'} | "
            f"redirect: {r['redirect'] or '-'} | import #{r['import_id']}"
            for r in view.data["resources"]
        ],
    )
    section(
        console,
        "HTTP headers",
        [
            f"{r['url'] or '(unknown)'} | {r['name']}: {r['value']} | import #{r['import_id']}"
            for r in view.data["headers"]
        ],
    )
    section(
        console,
        "Observations",
        [
            _finding_line(r)
            for r in view.findings
            if r["category"] not in ("incomplete", "contradictory")
        ],
    )
    section(
        console,
        "Incomplete and contradictory",
        [
            _finding_line(r)
            for r in view.findings
            if r["category"] in ("incomplete", "contradictory")
        ],
        style="yellow",
    )
    section(
        console,
        "Evidence and imports",
        [
            f"#{r['id']} | {r['kind']} | {r['source_path']} | SHA-256 {r['sha256']} | "
            f"{r['imported_at']}"
            for r in view.imports
        ],
    )


def show_finding(console: Console, row: dict, references: list, metadata: dict[int, dict]) -> None:
    values = row["values_json"]
    excerpt = values if len(values) <= 200 else values[:200] + "..."
    body = Text()
    body.append(safe(f"ID: {row['id'][:12]}\nTitle: {row['title']}\n"))
    body.append(safe(f"Target: {row['target'] or '(unknown)'} | Review: {row['review_state']}\n"))
    body.append("Category: ")
    body.append(
        safe(row["category"]),
        style="yellow" if row["category"] in ("incomplete", "contradictory") else "",
    )
    body.append(safe(f"\nValues (excerpt): {excerpt}\n"))
    ids = sorted({ref[0] for ref in references})
    for import_id in ids:
        body.append(safe(f"Source #{import_id}: {metadata[import_id]['source_path']}\n"))
    title = Text("Observation", style="bold cyan")
    console.print(Panel(body, title=title, border_style="cyan"))


def sort_findings(rows: list[dict], order: str, reverse: bool) -> list[dict]:
    fields = {
        "rule": "rule",
        "target": "target",
        "category": "category",
        "review": "review_state",
        "date": "created_at",
    }
    return sorted(
        rows,
        key=lambda row: (str(row[fields[order]] or "").casefold(), row["id"]),
        reverse=reverse,
    )
