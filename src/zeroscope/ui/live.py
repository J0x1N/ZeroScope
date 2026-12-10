"""Live lines for one execution: calm by default, one line per step, detail on request.

Every line also reads without colour: each state has a word or a symbol next to it. Untrusted
text (banners, headers, error messages from tools) always goes through ``Look.fit``.
"""

from rich.console import Console
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from zeroscope.overview.presentation import operation_tone
from zeroscope.ui.overview import UNICODE, Look, header
from zeroscope.ui.terminal import TONE_STYLE

MARKS = {
    "completed": "ok",
    "partial": "half",
    "interrupted": "half",
    "failed": "fail",
    "timeout": "fail",
}


def banner(console: Console, status: str) -> None:
    """Logo line, slogan, version and state, then a discreet rule."""
    look = Look(console)
    header(look, status)
    look.out(Rule(style="dim", characters="─" if look.g is UNICODE else "-"))


def facts(console: Console, rows: list[tuple[str, Text | str]]) -> None:
    """Aligned label/value rows such as Target, Workspace and Profile."""
    look = Look(console)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(ratio=1, overflow="fold")
    for label, value in rows:
        if not isinstance(value, Text):
            value = Text("\n".join(look.fit(line) for line in str(value).split("\n")))
        grid.add_row(Text(label, style="dim"), value)
    look.out(grid)


def tools(console: Console, found: dict[str, str | None]) -> Text:
    """``nmap ✔ · curl ✔ · dig ○ missing``: a missing optional tool only skips its own steps."""
    look = Look(console)
    line = Text()
    for index, (name, path) in enumerate(found.items()):
        if index:
            line.append(f" {look.g['sep']} ", style="dim")
        line.append(name + " ")
        if path:
            line.append(look.g["ok"], style="green")
        else:
            line.append(f"{look.g['skip']} missing", style="yellow")
    return line


def step(
    console: Console,
    status: str,
    label: str,
    detail: str = "",
    seconds: float | None = None,
    indent: int = 0,
) -> None:
    """One finished step: ``✔ curl HEAD http://…  HTTP/1.1 200 OK; import #4  0.2s``."""
    look = Look(console)
    line = Text(" " * indent)
    style = TONE_STYLE[operation_tone(status)]
    line.append(look.g[MARKS.get(status, "skip")] + " ", style=style)
    line.append(look.fit(label))
    if status not in ("completed",):
        line.append(f"  {status}", style=style)
    if detail:
        line.append("  " + look.fit(detail), style="dim")
    if seconds is not None and seconds >= 0.05:
        line.append(f"  {seconds:.1f}s", style="dim")
    look.out(line)


def counter(console: Console, index: int, total: int, label: str) -> None:
    """``[2/5] web tcp/80``: where the execution is among the selected follow-ups."""
    look = Look(console)
    line = Text()
    line.append(f"[{index}/{total}]", style="bold cyan")
    line.append(" " + look.fit(label), style="bold")
    look.out(line)


def note(console: Console, text: str) -> None:
    """A secondary line in grey."""
    look = Look(console)
    look.out(Text(look.fit(text), style="dim"))
