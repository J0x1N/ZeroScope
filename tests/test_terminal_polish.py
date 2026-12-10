"""Synthetic, local-only checks for terminal layout and evidence presentation."""

import io
import re
import sqlite3
import sys
from contextlib import closing
from dataclasses import replace

import overview_data
import pytest
from rich.console import Console
from typer.testing import CliRunner

from zeroscope.cli import main
from zeroscope.overview.build import build
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import DATABASE
from zeroscope.ui import overview
from zeroscope.ui.terminal import ColorMode, command_color, console

ANSI = re.compile(r"\x1b\[[0-9;]*m")


@pytest.fixture
def compatible_term(monkeypatch):
    monkeypatch.setenv("TERM", "xterm-256color")
    for name in ("NO_COLOR", "FORCE_COLOR", "TTY_COMPATIBLE", "TTY_INTERACTIVE"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.usefixtures("compatible_term")
def test_auto_color_respects_the_stream(monkeypatch):
    class Interactive(io.StringIO):
        def isatty(self):
            return True

    redirected, interactive = io.StringIO(), Interactive()
    monkeypatch.setattr(sys, "stdout", interactive)
    with command_color(ColorMode.AUTO):
        console.print("[green]Completed[/]")
    monkeypatch.setattr(sys, "stdout", redirected)
    with command_color(ColorMode.AUTO):
        console.print("[green]Completed[/]")
    assert ANSI.sub("", interactive.getvalue()) == redirected.getvalue() == "Completed\n"
    assert ANSI.search(interactive.getvalue())


@pytest.mark.usefixtures("compatible_term")
def test_force_color_does_not_store_escapes_or_break_audit_dispatch(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    runner = CliRunner()
    args = ["--color", "always", "summary", "-w", str(root)]
    result = runner.invoke(main.app, args)
    assert result.exit_code == 0, (result.output, result.exception)
    assert ANSI.search(result.stdout)
    assert "[32m" in result.stdout and "[33m" in result.stdout and "[36m" in result.stdout
    event = read_events(root)[-1]
    assert event["arguments"] == args
    assert event["stdout"] == ANSI.sub("", result.stdout)
    assert "\x1b" not in event["stdout"]

    target_args = ["--color=always", "target", "show", "192.0.2.99", "-w", str(root)]
    error = runner.invoke(main.app, target_args)
    assert error.exit_code != 0 and ANSI.search(error.stderr)
    event = read_events(root)[-1]
    assert event["arguments"] == target_args and event["target"] == "192.0.2.99"
    assert event["stderr"] == ANSI.sub("", error.stderr)

    before = read_events(root)
    check = runner.invoke(main.app, ["--color=always", "audit", "check", "-w", str(root)])
    assert check.exit_code == 1 and "discrepancies" in check.stdout and ANSI.search(check.stdout)
    assert read_events(root) == before


@pytest.mark.parametrize(("variable", "value"), [("NO_COLOR", "1"), ("TERM", "dumb")])
@pytest.mark.usefixtures("compatible_term")
def test_environment_opt_out_takes_precedence_over_always(monkeypatch, variable, value):
    monkeypatch.setenv(variable, value)
    runner = CliRunner()
    for args in (["--color", "always", "--help"], ["--color=always", "summary", "--help"]):
        result = runner.invoke(main.app, args)
        assert result.exit_code == 0 and "\x1b" not in result.output


@pytest.mark.usefixtures("compatible_term")
def test_never_color_and_isolation_between_invocations(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    runner = CliRunner()
    for mode in ("always", "never", "auto"):
        result = runner.invoke(main.app, ["--color", mode, "summary", "-w", str(root)])
        assert result.exit_code == 0 and ("\x1b" in result.stdout) == (mode == "always")
    invalid = runner.invoke(main.app, ["--color", "rainbow", "summary", "-w", str(root)])
    assert invalid.exit_code == 2 and "rainbow" in invalid.output


def render(data, width, **options):
    stream = io.StringIO()
    console = Console(file=stream, width=width, force_terminal=False, color_system=None)
    overview.render(console, data, **options)
    return stream.getvalue()


@pytest.mark.parametrize("width", [24, 32, 40, 80])
def test_synthetic_overview_respects_width_and_explains_exam_limit(tmp_path, width):
    root = overview_data.populate(tmp_path / "work")
    query = "SELECT id, original, sha256 FROM imports ORDER BY id"
    with closing(sqlite3.connect(root / DATABASE)) as connection:
        before = connection.execute(query).fetchall()
    text = render(build(root), width)
    assert all(len(line) <= width for line in text.splitlines())
    assert "ZEROSCOPE" in text
    assert "OSCP+" in text and "exam" in text
    assert "\\x0aNot requested" not in text
    assert "\x1b" not in text
    with closing(sqlite3.connect(root / DATABASE)) as connection:
        assert connection.execute(query).fetchall() == before


def test_untrusted_control_characters_remain_visible_not_executed(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    data = build(root)
    data.names = ("test\x1b[2J\u202e.example",)
    text = render(data, 80, show_all=True)
    assert "\\x1b[2J\\u202e.example" in text
    assert "\x1b" not in text and "\u202e" not in text


def test_evidence_section_counts_only_verified_imports_and_appears_once(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    data = build(root)
    data.evidence = replace(data.evidence, verified=5)
    text = render(data, 120)
    assert text.count("5/11 imports verified by SHA-256") == 1


def test_audit_shows_references_without_duplicate_or_control_sequences(monkeypatch):
    stream = io.StringIO()
    console = Console(file=stream, width=60, force_terminal=False, color_system=None)
    monkeypatch.setattr(main, "console", console)
    reference = {
        "path": "/tmp/synthetic\x1b[2J.txt",
        "category": "external-generated",
        "status": "unverified",
        "event_id": "fictional",
        "sha256": "0" * 64,
    }
    issue = {"kind": "unverified-file-reference", **reference}
    main._show_audit_check(
        {"status": "discrepancies", "file_references": [reference], "issues": [issue]}
    )
    text = stream.getvalue()
    assert "Issues (1)" in text and "status: unverified" in text
    assert text.count("path:") == 1
    assert "\\x1b[2J" in text and "\x1b" not in text
    assert "cannot guarantee" in text
