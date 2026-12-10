"""Synthetic, local-only checks for terminal layout and evidence presentation."""

import hashlib
import io
import os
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


def lines_without_style(text: str) -> list[str]:
    return ANSI.sub("", text).splitlines()


@pytest.mark.usefixtures("compatible_term")
def test_tee_shows_color_on_screen_and_saves_a_plain_copy(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    log = tmp_path / "console.txt"
    runner = CliRunner()
    args = ["--color", "always", "--tee", str(log), "summary", "-w", str(root)]
    result = runner.invoke(main.app, args)
    assert result.exit_code == 0, (result.output, result.exception)
    assert ANSI.search(result.stdout) and "[33m" in result.stdout
    saved = log.read_text(encoding="utf-8")
    assert "\x1b" not in saved and saved == ANSI.sub("", result.stdout)
    assert "OSCP+" in saved and "coverage incomplete" in saved
    if os.name == "posix":
        assert log.stat().st_mode & 0o777 == 0o600
    events = [e for e in read_events(root) if e.get("arguments") == args]
    started, event = events[0], events[-1]
    assert event["arguments"] == args and event["stdout"] == saved and "\x1b" not in event["stdout"]
    # The audit says where the derived copy is and what it held when the command finished.
    assert started["console_copy"]["path"] == str(log)
    copy = event["console_copy"]
    assert copy["path"] == str(log) and copy["derived"] is True and copy["ansi_removed"] is True
    assert copy["bytes"] == log.stat().st_size == len(saved.encode("utf-8"))
    assert copy["sha256"] == hashlib.sha256(log.read_bytes()).hexdigest()
    assert "completion record" in copy["covers"]


@pytest.mark.usefixtures("compatible_term")
def test_tee_copies_errors_in_order_and_never_appends_to_an_existing_file(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    log = tmp_path / "console.txt"
    runner = CliRunner()
    failed = runner.invoke(
        main.app,
        ["--color=always", f"--tee={log}", "target", "show", "192.0.2.99", "-w", str(root)],
    )
    assert failed.exit_code != 0 and ANSI.search(failed.stderr)
    saved = log.read_text(encoding="utf-8")
    assert "\x1b" not in saved and ANSI.sub("", failed.stderr).strip()[:20] in saved
    events = read_events(root)
    # A second command may not reuse the file: nothing is overwritten, appended to or run.
    again = runner.invoke(main.app, ["--tee", str(log), "summary", "-w", str(root)])
    assert again.exit_code == 2 and "already exists" in again.stderr
    assert "never overwritten or appended to" in " ".join(again.stderr.split())
    assert log.read_text(encoding="utf-8") == saved and read_events(root) == events


@pytest.mark.parametrize(("variable", "value"), [("NO_COLOR", "1"), ("TERM", "dumb")])
@pytest.mark.usefixtures("compatible_term")
def test_tee_does_not_override_the_opt_out_of_color(tmp_path, monkeypatch, variable, value):
    monkeypatch.setenv(variable, value)
    root = overview_data.populate(tmp_path / "work")
    log = tmp_path / "console.txt"
    result = CliRunner().invoke(
        main.app, ["--color", "always", "--tee", str(log), "summary", "-w", str(root)]
    )
    assert result.exit_code == 0 and "\x1b" not in result.stdout
    assert log.read_text(encoding="utf-8") == result.stdout


@pytest.mark.usefixtures("compatible_term")
def test_tee_refuses_links_existing_files_and_directories_before_running_anything(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    events = read_events(root)
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    folder = tmp_path / "folder"
    folder.mkdir()
    through = tmp_path / "through"
    through.symlink_to(folder, target_is_directory=True)
    existing = tmp_path / "existing.txt"
    existing.write_text("mine\n", encoding="utf-8")
    runner = CliRunner()
    for bad in (link, folder, through / "copy.txt", existing, tmp_path / "missing" / "copy.txt"):
        result = runner.invoke(main.app, ["--tee", str(bad), "summary", "-w", str(root)])
        assert result.exit_code == 2 and "cannot open the --tee file" in result.stderr, bad
    assert target.read_text(encoding="utf-8") == "keep\n" and read_events(root) == events
    assert existing.read_text(encoding="utf-8") == "mine\n" and not list(folder.iterdir())


def test_plain_log_removes_codes_split_across_writes(tmp_path):
    from zeroscope.ui.terminal import PlainLog

    path = tmp_path / "log.txt"
    log = PlainLog(open(path, "wb"))  # noqa: SIM115 - closed by the log
    for piece in ("\x1b[3", "1mred\x1b", "[0m and \x1b]8;;http://x", "\x07link\x1b]8;;\x07 end\n"):
        log.write(piece)
    log.write("cut \x1b[3")
    log.close()
    assert path.read_text(encoding="utf-8") == "red and link end\ncut "
    long = tmp_path / "long.txt"
    log = PlainLog(open(long, "wb"))  # noqa: SIM115 - closed by the log
    log.write("a\x1b[" + "9" * 400 + "b")
    log.close()
    assert "\x1b" not in long.read_text(encoding="utf-8")
    assert ANSI.sub("", "\x1b[31mred\x1b[0m") == "red"


@pytest.mark.parametrize("columns", [24, 32, 40])
@pytest.mark.usefixtures("compatible_term")
def test_narrow_terminals_keep_every_line_inside_the_width(tmp_path, columns):
    root = overview_data.populate(tmp_path / "work")
    runner = CliRunner(env={"COLUMNS": str(columns)})
    for args in (["summary"], ["target", "show", overview_data.TARGET], ["map"]):
        for mode in ("always", "never"):
            result = runner.invoke(main.app, ["--color", mode, *args, "-w", str(root)])
            assert result.exit_code == 0, (args, result.output, result.exception)
            assert all(len(line) <= columns for line in lines_without_style(result.stdout)), args


@pytest.mark.parametrize("columns", [30, 80, 200])
@pytest.mark.usefixtures("compatible_term")
def test_report_on_the_console_is_exactly_the_markdown(tmp_path, columns):
    from zeroscope.reporting.reports import report

    root = overview_data.populate(tmp_path / "work")
    expected = report(root).rstrip("\n")
    for mode in ("always", "never"):
        result = CliRunner(env={"COLUMNS": str(columns)}).invoke(
            main.app, ["--color", mode, "report", "-w", str(root)]
        )
        assert result.exit_code == 0 and "\x1b" not in result.stdout
        assert result.stdout.rstrip("\n") == expected


def test_plain_log_reports_what_it_wrote(tmp_path):
    from zeroscope.ui.terminal import open_log

    path = tmp_path / "copy.txt"
    log = open_log(path)
    log.write("\x1b[31mred\x1b[0m text\n")
    log.write("más\n")
    summary = log.summary()
    log.close()
    assert summary["path"] == str(path) and summary["bytes"] == path.stat().st_size
    assert summary["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert path.read_text(encoding="utf-8") == "red text\nmás\n"
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
