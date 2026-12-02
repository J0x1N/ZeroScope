"""The ZeroScope command-line entry point."""

from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table
from rich.text import Text

from zeroscope.core.workspace import WorkspaceError, init_workspace, inspect_workspace
from zeroscope.ui.terminal import console, error_console, show_banner

app = typer.Typer(
    help="Organize security assessment work locally.",
    no_args_is_help=True,
    add_completion=False,
)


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
