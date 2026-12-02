"""The ZeroScope command-line entry point."""

from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table
from rich.text import Text

from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import WorkspaceError, init_workspace, inspect_workspace
from zeroscope.parsers import curl, gobuster, nmap
from zeroscope.storage.database import (
    list_rows,
    original_evidence,
    read_source,
    save_import,
    workspace_root,
)
from zeroscope.ui.terminal import console, error_console, show_banner

app = typer.Typer(
    help="Organize security assessment work locally.",
    no_args_is_help=True,
    add_completion=False,
)
import_app = typer.Typer(help="Import local files; no external tools are executed.")
app.add_typer(import_app, name="import")

WorkspaceOption = Annotated[
    Path,
    typer.Option("--workspace", "-w", help="Workspace directory (default: current directory)."),
]


def version_callback(value: bool) -> None:
    if value:
        console.print(f"ZeroScope {version('zeroscope')}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=version_callback,
            is_eager=True,
            help="Show the installed version and exit.",
        ),
    ] = False,
) -> None:
    """Local-first assessment workspace management."""


@app.command()
def init(
    path: Annotated[
        Path,
        typer.Argument(help="Workspace directory (defaults to the current directory)."),
    ] = Path("."),
) -> None:
    """Initialize a local workspace without overwriting existing files."""
    try:
        root = init_workspace(path)
    except WorkspaceError as exc:
        error_console.print(Text.assemble(("Error: ", "bold red"), str(exc)))
        raise typer.Exit(code=1) from exc
    show_banner()
    console.print(Text.assemble(("Workspace initialized: ", "green"), str(root)))
    console.print("Directories: results, evidence, reports")


@app.command()
def status(
    path: Annotated[
        Path,
        typer.Argument(help="Workspace directory (defaults to the current directory)."),
    ] = Path("."),
) -> None:
    """Display the state of a local workspace."""
    try:
        root, metadata, missing = inspect_workspace(path)
    except WorkspaceError as exc:
        error_console.print(Text.assemble(("Error: ", "bold red"), str(exc)))
        raise typer.Exit(code=1) from exc
    show_banner()
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column(style="bold")
    table.add_column(overflow="fold")
    table.add_row("Workspace", Text(str(root)))
    table.add_row("Created", metadata.created_at.isoformat())
    table.add_row("Format", str(metadata.format_version))
    table.add_row("Directories", "Missing: " + ", ".join(missing) if missing else "Ready")
    console.print(table)
    if missing:
        raise typer.Exit(code=1)


def _show_error(exc: Exception) -> None:
    error_console.print(Text.assemble(("Error: ", "bold red"), str(exc)))
    raise typer.Exit(code=1) from exc


def _import_file(kind: str, source: Path, workspace: Path, context: str = "") -> None:
    try:
        root = workspace_root(workspace)
        data = read_source(source)
        if kind == "nmap":
            observations = nmap.parse(data)
        elif kind == "gobuster":
            observations = gobuster.parse(data, context)
        else:
            observations = curl.parse(data, context or None)
        import_id = save_import(root, kind, source, data, context, observations)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Import saved: ", "green"), f"#{import_id} ({kind})"))


@import_app.command("nmap")
def import_nmap(
    source: Annotated[Path, typer.Argument(help="Local Nmap XML file.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import a completed Nmap XML file."""
    _import_file("nmap", source, workspace)


@import_app.command("gobuster")
def import_gobuster(
    source: Annotated[Path, typer.Argument(help="Local Gobuster directory output.")],
    base_url: Annotated[str, typer.Option("--base-url", help="Base URL for discovered paths.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import Gobuster directory-mode text output."""
    _import_file("gobuster", source, workspace, base_url)


@import_app.command("curl")
def import_curl(
    source: Annotated[Path, typer.Argument(help="Local HTTP response with headers and body.")],
    url: Annotated[
        str | None, typer.Option("--url", help="Original response URL, if known.")
    ] = None,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import HTTP response bytes saved locally."""
    _import_file("curl", source, workspace, url or "")


def _list(kind: str, workspace: Path, columns: tuple[str, ...]) -> None:
    try:
        rows = list_rows(workspace_root(workspace), kind)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    if not rows:
        console.print(f"No {kind} recorded.")
        return
    table = Table(title=kind.capitalize(), show_lines=True)
    for column in columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*(Text(str(value)) for value in row))
    console.print(table)


@app.command()
def targets(workspace: WorkspaceOption = Path(".")) -> None:
    """List imported target addresses and hostnames."""
    _list("targets", workspace, ("Address", "Type", "State", "Hostnames", "Import"))


@app.command()
def services(workspace: WorkspaceOption = Path(".")) -> None:
    """List imported ports and service observations."""
    _list(
        "services", workspace, ("Address", "Port", "State", "Service / product / version", "Import")
    )


@app.command()
def resources(workspace: WorkspaceOption = Path(".")) -> None:
    """List imported HTTP resources."""
    _list("resources", workspace, ("URL / path", "Status", "Size", "Redirect", "Type", "Import"))


@app.command("imports")
def imports_command(workspace: WorkspaceOption = Path(".")) -> None:
    """List import history and source hashes."""
    _list("imports", workspace, ("ID", "Type", "Imported (UTC)", "Source", "SHA-256", "Context"))


@app.command()
def evidence(
    import_id: Annotated[int, typer.Argument(min=1, help="Import ID.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="New output file.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Restore original import bytes after verifying their SHA-256."""
    try:
        data = original_evidence(workspace_root(workspace), import_id)
        try:
            with output.open("xb") as file:
                try:
                    file.write(data)
                except OSError:
                    file.close()
                    output.unlink()
                    raise
        except OSError as exc:
            raise ImportDataError(f"Cannot write evidence: {exc}") from exc
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Evidence restored: ", "green"), str(output)))
