"""Minimal terminal presentation for ZeroScope."""

import os
import re
import sys
import unicodedata
from contextlib import contextmanager
from contextvars import ContextVar
from enum import StrEnum

from rich.console import Console
from rich.text import Text
from typer import rich_utils

EXAM_NOTICE = "OSCP+: compliance not confirmed. Do not use ZeroScope during the exam."
TONE_STYLE = {
    "success": "green",
    "warning": "yellow",
    "danger": "red",
    "info": "cyan",
    "neutral": "dim",
}
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")


class ColorMode(StrEnum):
    AUTO = "auto"
    ALWAYS = "always"
    NEVER = "never"


_consoles: ContextVar[tuple[Console, Console] | None] = ContextVar("consoles", default=None)


class _CommandConsole:
    """Keep a stable reference for modules that import a shared console."""

    def __init__(self, *, stderr: bool = False):
        self.stderr = stderr
        self.default = Console(stderr=stderr)

    def __getattr__(self, name):
        current = _consoles.get()
        return getattr(current[self.stderr] if current else self.default, name)


console = _CommandConsole()
error_console = _CommandConsole(stderr=True)


@contextmanager
def command_color(mode: ColorMode):
    """Configure Rich for this invocation while keeping its output streams dynamic."""
    disabled = (
        mode == ColorMode.NEVER
        or bool(os.getenv("NO_COLOR"))
        or os.getenv("TERM", "").strip().lower() in {"dumb", "unknown"}
    )
    forced = mode == ColorMode.ALWAYS and not disabled
    stdout_tty, stderr_tty = sys.stdout.isatty(), sys.stderr.isatty()
    color_system = None if disabled else "auto"
    token = _consoles.set(
        tuple(
            Console(
                stderr=stderr,
                color_system=color_system,
                force_terminal=True if forced else (None if tty and not disabled else False),
                force_interactive=False,
                # The legacy API writes styles directly and only works on attached consoles.
                legacy_windows=False if disabled or not tty else None,
            )
            for stderr, tty in ((False, stdout_tty), (True, stderr_tty))
        )
    )
    # Typer creates separate Rich consoles for help and usage errors.
    previous = rich_utils.COLOR_SYSTEM, rich_utils.FORCE_TERMINAL
    rich_utils.COLOR_SYSTEM = color_system
    rich_utils.FORCE_TERMINAL = (
        True if forced else (None if not disabled and (stdout_tty or stderr_tty) else False)
    )
    try:
        yield
    finally:
        rich_utils.COLOR_SYSTEM, rich_utils.FORCE_TERMINAL = previous
        _consoles.reset(token)


def plain_terminal_text(text: str) -> str:
    """Strip terminal presentation codes from a captured console stream."""
    return _ANSI.sub("", text)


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
