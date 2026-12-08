"""A standalone command spends the same load budget as an integrated scan."""

import pytest
from test_exhaustive_scan import lab, scanner, summary_event
from test_integrated import TARGET, fake_tools, invoke

from zeroscope.cli import enumeration
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import budget as budgets


def gobuster_run(tmp_path, monkeypatch, *options):
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    calls = fake_tools(monkeypatch, b"")
    pauses = []
    monkeypatch.setattr(enumeration.time, "sleep", pauses.append)
    root = init_workspace(tmp_path / "w")
    result = invoke(
        ["web", TARGET, "--url", f"http://{TARGET}", "--wordlist", str(words), "-w", str(root)]
        + list(options)
    )
    assert result.exit_code == 0, (result.output, result.exception)
    (arguments,) = [args for args, _ in calls if args[1:2] == ["dir"]]
    return arguments, result.output, pauses


def value(arguments, option):
    return arguments[arguments.index(option) + 1]


@pytest.mark.parametrize(
    "options, load, threads, delay",
    [
        ((), "normal", None, None),
        (("--load", "low"), "low", "2", "100ms"),
        (("--max-rate", "100"), "normal", None, None),
    ],
)
def test_web_takes_the_shared_budget(tmp_path, monkeypatch, options, load, threads, delay):
    rate = 100 if "--max-rate" in options else None
    budget = budgets.resolve(load, rate=rate)
    assert budget.delay_ms > 0, "the integrated scan never runs Gobuster without a delay"
    arguments, output, _ = gobuster_run(tmp_path, monkeypatch, *options)
    assert value(arguments, "--delay") == (delay or f"{budget.delay_ms}ms")
    assert value(arguments, "--threads") == (threads or str(budget.threads))
    assert "load budget" in " ".join(output.split())


def test_an_explicit_delay_is_respected(tmp_path, monkeypatch):
    arguments, _, _ = gobuster_run(tmp_path, monkeypatch, "--delay", "0", "--threads", "3")
    assert "--delay" not in arguments and value(arguments, "--threads") == "3"


def test_low_load_pauses_between_web_queries(tmp_path, monkeypatch):
    _, _, pauses = gobuster_run(tmp_path, monkeypatch, "--get", "--load", "low")
    assert pauses.count(budgets.PRESETS["low"].pause) >= 3


def test_rate_limiting_stays_visible_after_the_run(tmp_path, monkeypatch):
    def limited(process, arguments):
        if process.tool == "curl" and "--version" not in arguments:
            return b"HTTP/1.1 429 Too Many Requests\r\n\r\n", b""
        return scanner({80: "http"})(process, arguments)

    lab(monkeypatch, limited)
    root = init_workspace(tmp_path / "w")
    result = invoke(["scan", TARGET, "--no-wordlist", "-w", str(root)])
    assert result.exit_code == 1, (result.output, result.exception)
    assert any("429" in event for event in summary_event(root)["load_events"])
    shown = " ".join(invoke(["summary", "-w", str(root)]).output.replace("│", " ").split())
    assert "Load: http://192.0.2.10 answered" in shown
