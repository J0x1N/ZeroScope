"""Minimal terminal presentation for ZeroScope."""

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()
error_console = Console(stderr=True)


def show_banner() -> None:
    title = Text("ZEROSCOPE", style="bold cyan")
    title.append("\nDiscover. Enumerate. Understand.", style="dim")
    console.print(Panel(title, border_style="cyan", expand=False))
