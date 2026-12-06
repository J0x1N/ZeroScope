"""Minimal terminal presentation for ZeroScope."""

import unicodedata

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

console = Console()
error_console = Console(stderr=True)


def safe(value: object) -> str:
    """Render terminal control and formatting characters visibly, not as instructions."""
    result = []
    for character in str(value):
        if unicodedata.category(character) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            code = ord(character)
            result.append(f"\\x{code:02x}" if code <= 255 else f"\\u{code:04x}")
        else:
            result.append(character)
    return "".join(result)


def show_banner() -> None:
    title = Text("ZEROSCOPE", style="bold green")
    title.append("\nDiscover. Enumerate. Understand.", style="dim")
    console.print(Panel(title, border_style="green", expand=False))
