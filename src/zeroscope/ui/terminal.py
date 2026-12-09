"""Minimal terminal presentation for ZeroScope."""

import unicodedata

from rich.console import Console
from rich.text import Text

console = Console()
error_console = Console(stderr=True)
EXAM_NOTICE = "OSCP+: compliance not confirmed. Do not use ZeroScope during the exam."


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
    # Import here because overview uses the shared safe renderer above.
    from rich.rule import Rule

    from zeroscope.ui.overview import Look, header

    look = Look(console)
    look.width = min(look.width, 100)
    header(look, "recorded")
    look.out(Rule(style="dim", characters="─" if look.g["sep"] == "·" else "-"))
    look.out(Text(EXAM_NOTICE, style="yellow"))
