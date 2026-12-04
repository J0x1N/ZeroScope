"""Helpers shared by command modules."""

from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.text import Text

from zeroscope.ui.terminal import error_console, safe

WorkspaceOption = Annotated[
    Path,
    typer.Option("--workspace", "-w", help="Workspace directory (default: current directory)."),
]


def show_error(exc: Exception) -> NoReturn:
    error_console.print(Text.assemble(("Error: ", "bold red"), safe(exc)))
    raise typer.Exit(code=1) from exc
