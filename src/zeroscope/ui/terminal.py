"""Minimal terminal presentation for ZeroScope."""

import hashlib
import os
import re
import sys
import threading
import unicodedata
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from contextvars import ContextVar
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO

from rich.console import Console
from rich.text import Text
from typer import rich_utils

from zeroscope.core.privacy import open_private

EXAM_NOTICE = "OSCP+: compliance not confirmed. Do not use ZeroScope during the exam."
TONE_STYLE = {
    "success": "green",
    "warning": "yellow",
    "danger": "red",
    "info": "cyan",
    "neutral": "dim",
}
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
# A control sequence cut off at the end of a write; its remainder arrives with the next one.
_UNFINISHED = re.compile(r"\x1b(?:\[[0-?]*[ -/]*|\][^\x07\x1b]*\x1b?)?$")
_UNFINISHED_LIMIT = 256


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


def _plain(text: str) -> bytes:
    """Text for the copy: no complete styling code and no stray escape character."""
    return plain_terminal_text(text).replace("\x1b", "").encode("utf-8", "replace")


class PlainLog:
    """A text copy of the console without styling codes, written as the console writes.

    It remembers how many bytes it wrote and their SHA-256, so that the audit can say what the
    copy held when the command finished. It is a derived copy, never the original output.
    """

    def __init__(self, stream: BinaryIO, path: Path | None = None):
        self.stream = stream
        self.path = path
        self.pending = ""
        self.lock = threading.Lock()
        self.size = 0
        self.digest = hashlib.sha256()

    def summary(self) -> dict:
        """Where the copy is and what it held at this moment (not what it will hold later)."""
        with self.lock:
            self.stream.flush()
            return {
                "path": str(self.path) if self.path else None,
                "bytes": self.size,
                "sha256": self.digest.hexdigest(),
                "derived": True,
                "ansi_removed": True,
                "covers": "console text up to the completion record of this command",
            }

    def write(self, text: str) -> None:
        with self.lock:
            text = self.pending + text
            cut = _UNFINISHED.search(text)
            if cut and len(text) - cut.start() <= _UNFINISHED_LIMIT:
                text, self.pending = text[: cut.start()], text[cut.start() :]
            else:
                self.pending = ""
            data = _plain(text)
            self.digest.update(data)
            self.size += len(data)
            self.stream.write(data)

    def flush(self) -> None:
        with self.lock:
            self.stream.flush()

    def close(self) -> None:
        # A sequence that never finished is control data, not text, so it is dropped.
        with self.lock:
            self.stream.close()


class _Mirror:
    """Pass everything to the real stream and copy it, without styling, into the log."""

    def __init__(self, stream, log: PlainLog):
        self.stream = stream
        self.log = log

    def write(self, text):
        written = self.stream.write(text)
        if isinstance(text, bytes):
            # Click probes streams with write(b""); only bytes the stream took are copied.
            text = text.decode("utf-8", "replace") if text else ""
        if text:
            self.log.write(text)
        return written

    def flush(self):
        self.stream.flush()
        self.log.flush()

    def __getattr__(self, name):
        return getattr(self.stream, name)


def open_log(path: Path) -> PlainLog:
    """Create the ``--tee`` file with the workspace's own private-file mechanism.

    The file must not exist: nothing is overwritten and nothing is appended to a file that held
    other content. It is created owner-only (``O_EXCL``), never through a link, and a link in
    any parent directory is refused.
    """
    requested = Path(path).expanduser().absolute()
    try:
        stream = open_private(requested)
    except FileExistsError as exc:
        raise OSError(
            f"{requested} already exists; the --tee file is never overwritten or appended to. "
            "Choose a new path."
        ) from exc
    return PlainLog(stream, requested)


@contextmanager
def command_color(mode: ColorMode, tee: Path | None = None):
    """Configure Rich for this invocation while keeping its output streams dynamic.

    With ``tee`` the screen keeps the colours the mode allows, and the file gets the same text
    without them. Neither the mode nor the terminal checks change: the mirror only copies. It
    yields the log (or None) so that the audit can record where the copy is.
    """
    if tee is None:
        with _command_color(mode):
            yield None
        return
    try:
        log = open_log(tee)
    except OSError as exc:
        print(f"Error: cannot open the --tee file: {safe(exc)}", file=sys.stderr)
        raise SystemExit(2) from exc
    try:
        with (
            _command_color(mode),
            redirect_stdout(_Mirror(sys.stdout, log)),
            redirect_stderr(_Mirror(sys.stderr, log)),
        ):
            yield log
    finally:
        log.close()


@contextmanager
def _command_color(mode: ColorMode):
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
