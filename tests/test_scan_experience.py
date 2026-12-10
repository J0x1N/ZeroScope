"""What `zeroscope scan TARGET` shows while it runs and when it ends.

The tools and sockets are doubles (see test_integrated); nothing here touches a network.
"""

import json
from datetime import datetime

import pytest
from test_integrated import (
    ALL_OPEN,
    SOCKETS,
    TARGET,
    fake_sockets,
    fake_tools,
    invoke,
    nmap_xml,
    smb_response,
)

from zeroscope.cli.session import Record, Session
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import list_rows

CHATTER = ("Checking curl version", "Dependency nmap", "Planned command", "stdout:", "Import #1")


@pytest.fixture
def root(tmp_path):
    return init_workspace(tmp_path / "work")


def run_summary(root):
    found = [e for e in read_events(root) if e.get("operation") == "run-summary"]
    assert len(found) == 1, found
    return found[0]


def steps(summary):
    return {item["step"]: item for item in summary["steps"]}


def test_default_output_groups_follow_ups(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    result = invoke(["scan", TARGET, "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    lines = result.output.splitlines()
    assert lines[0].startswith("ZEROSCOPE") and "running" in lines[0]
    assert any(line.startswith("Target") and TARGET in line for line in lines)
    assert any(line.startswith("Tools") and "nmap" in line for line in lines)
    assert "Follow-up queries selected" in result.output
    assert "[1/3] web tcp/80" not in result.output
    assert not any(line.lstrip().startswith("✔ curl HEAD") for line in lines)
    assert not any(text in result.output for text in CHATTER)
    # The final overview replaces the old dashboard and the list of next commands.
    assert [line for line in lines if line.startswith("ZEROSCOPE")][-1].count("completed") == 1
    for title in ("EXECUTIVE SUMMARY", "PORTS AND SERVICES", "OPERATIONS"):
        assert title in result.output
    assert "Execution summary" not in result.output
    identifier = run_summary(root)["event_id"]
    report_path = root / "reports" / f"run-{identifier}.md"
    assert str(report_path) in result.output
    assert identifier in report_path.read_text(encoding="utf-8")


def test_verbose_restores_every_command_file_and_response(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    result = invoke(["scan", TARGET, "-v", "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    for text in CHATTER:
        assert text in result.output
    assert "Response: HTTP/1.1 200 OK" in result.output
    assert "curl -q --silent" in result.output  # the exact argument vector, before it runs


def test_dry_run_shows_the_exact_plan_and_runs_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    result = invoke(["scan", TARGET, "--dry-run"])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "dry run" in result.output.splitlines()[0]
    for text in ("Planned command: nmap", "Dependency nmap", "no tool executed", "curl HEAD"):
        assert text in result.output
    assert "-sV" not in result.output.replace("no -sV", "") and "--script" not in result.output
    assert not list(tmp_path.iterdir())


def test_the_plan_is_short_and_says_what_is_not_done(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    output = invoke(["scan", TARGET, "--dry-run"]).output
    assert "one literal IP; no other address is contacted" in output
    assert "no -sV, no NSE" in output and "Then, on open ports only: web, tls" in output
    flat = " ".join(output.split())
    assert "tcp-full" in output and "Nmap UDP scanning is disabled" in flat
    assert "not an OffSec rule" in flat
    basic = invoke(["scan", TARGET, "--dry-run", "--profile", "tcp-basic"]).output
    assert "tcp-basic checks 16 ports" in basic and "--profile tcp-common" in basic
    assert "No --wordlist" in output


def test_the_run_summary_records_what_ran_and_what_did_not(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    assert invoke(["scan", TARGET, "-w", str(root)]).exit_code == 0
    summary = run_summary(root)
    assert summary["outcome"] == "completed" and summary["profile"] == "tcp-basic"
    assert summary["target"] == TARGET and summary["not_applicable"] == [
        "tls",
        "starttls",
        "smb",
        "netbios",
        "ldap",
        "rdp",
        "rpc",
    ]
    assert summary["duration_seconds"] >= 0 and datetime.fromisoformat(summary["started_at"])
    recorded = steps(summary)
    assert recorded["nmap tcp-basic"]["status"] == "completed"
    assert recorded["greeting tcp/22"]["detail"].startswith("import #")
    assert recorded["gobuster paths"] == {
        "step": "gobuster paths",
        "status": "not run",
        "detail": "no --wordlist given",
        "seconds": None,
    }
    assert all(isinstance(item["seconds"], (int, float, type(None))) for item in summary["steps"])
    json.dumps(summary)  # plain data


def test_authorization_is_still_one_explicit_record_per_stage(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    result = invoke(["scan", TARGET, "-w", str(root)], input="")
    assert result.exit_code == 0
    events = read_events(root)
    kinds = [e["authorization"] for e in events if e.get("operation") == "authorization"]
    assert kinds == ["explicit-command", "explicit-command"]
    summary = next(e for e in events if e.get("operation") == "run-summary")
    assert summary["tool"] == "ZeroScope" and summary["workspace"] == str(root)


def test_a_partial_run_says_so_everywhere(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN, common=True), missing=("dig",))
    fake_sockets(monkeypatch, {445: smb_response()})  # the SSH greeting times out
    result = invoke(["scan", TARGET, "--profile", "tcp-common", "-w", str(root)])
    assert result.exit_code == 1, (result.output, result.exception)
    lines = result.output.splitlines()
    assert [line for line in lines if line.startswith("ZEROSCOPE")][-1].count("partial") == 1
    assert "dig is not available" in result.output and "timed out" in result.output
    recorded = steps(run_summary(root))
    assert run_summary(root)["outcome"] == "partial"
    assert recorded["greeting tcp/22"]["status"] == "failed"
    assert recorded["dns reverse tcp/53"]["status"] == "skipped"
    assert recorded["smb tcp/445"]["status"] == "completed"
    coverage = result.output.split("OPERATIONS")[1]
    assert "failed" in coverage and "skipped" in coverage and "completed" in coverage


def test_an_interrupted_run_lists_the_steps_it_never_started(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml([(22, "ssh"), (445, "microsoft-ds"), (80, "http")]))
    fake_sockets(monkeypatch, {22: KeyboardInterrupt(), 445: smb_response()})
    result = invoke(["scan", TARGET, "-w", str(root)])
    assert result.exit_code == 130, (result.output, result.exception)
    assert "Interrupted" in result.output
    summary = run_summary(root)
    assert summary["outcome"] == "interrupted"
    recorded = steps(summary)
    assert recorded["greeting tcp/22"]["status"] == "interrupted"
    assert recorded["smb tcp/445"] == {
        "step": "smb tcp/445",
        "status": "not run",
        "detail": "interrupted before it started",
        "seconds": None,
    }
    # HEAD, GET /, robots.txt and OPTIONS are kept; no content file is read by default.
    assert [row[1] for row in list_rows(root, "imports")].count("curl") == 4
    assert any(
        line.startswith("ZEROSCOPE") and "interrupted" in line
        for line in result.output.splitlines()
    )
    report_path = root / "reports" / f"run-{summary['event_id']}.md"
    assert str(report_path) in result.output
    assert "interrumpid" in report_path.read_text(encoding="utf-8")


def test_ports_only_and_skip_are_recorded_as_choices_not_failures(root, tmp_path, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    assert invoke(["scan", TARGET, "--ports-only", "-w", str(root)]).exit_code == 0
    assert steps(run_summary(root))["follow-ups"]["detail"] == "--ports-only"
    other = init_workspace(tmp_path / "other")
    result = invoke(["scan", TARGET, "--skip", "web", "--skip", "greeting", "-w", str(other)])
    assert result.exit_code == 0
    recorded = steps(run_summary(other))
    assert recorded["web"]["detail"] == "--skip web" and recorded["greeting"]["status"] == "skipped"


def test_a_wordlist_replaces_the_hint_to_use_one(root, tmp_path, monkeypatch):
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    result = invoke(["scan", TARGET, "--wordlist", str(words), "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "gobuster paths" not in steps(run_summary(root))
    assert any(key.startswith("gobuster http://") for key in steps(run_summary(root)))
    assert "Wordlist" in result.output and "1 usable entries" in " ".join(result.output.split())


def test_nmap_progress_reports_elapsed_time_without_inventing_a_percentage(root, monkeypatch):
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:1]))
    result = invoke(["scan", TARGET, "--ports-only", "-w", str(root)])
    assert result.exit_code == 0 and "%" not in result.output
    assert "elapsed" in result.output


def test_a_run_without_any_import_still_shows_its_steps(root, monkeypatch):
    def broken(process, arguments):
        if process.tool == "nmap" and "--version" not in arguments:
            process.returncode = 1
            return b"", b"nmap: failure\n"

    fake_tools(monkeypatch, b"", behaviour=broken)
    result = invoke(["scan", TARGET, "--ports-only", "-w", str(root)])
    assert result.exit_code == 1, (result.output, result.exception)
    assert "Nmap failed" in result.output and "Traceback" not in result.output
    report_path = root / "reports" / f"run-{run_summary(root)['event_id']}.md"
    assert str(report_path) in result.output
    assert "carece de importaciones vinculadas" in report_path.read_text(encoding="utf-8")


# --- Session units ------------------------------------------------------------------------------


def test_compact_session_prints_a_step_line_and_the_legacy_one_prints_none(root, capsys):
    compact = Session(root, TARGET, compact=True)
    assert compact.attempt("curl HEAD /", lambda: ("completed", "import #4"))
    printed = capsys.readouterr().out
    assert printed.strip().startswith("✔ curl HEAD /") and "import #4" in printed
    legacy = Session(root, TARGET)
    assert legacy.attempt("curl HEAD /", lambda: ("completed", "import #4"))
    assert capsys.readouterr().out == ""
    assert compact.records[0].seconds is not None and compact.records[0].status == "completed"


def test_session_records_failures_with_their_time(root, capsys):
    session = Session(root, TARGET, compact=True)

    def broken():
        raise OSError("connection refused")

    assert not session.attempt("tls tcp/443", broken)
    assert session.records == [
        Record("tls tcp/443", "failed", "connection refused", session.records[0].seconds)
    ]
    assert session.failed and "connection refused" in capsys.readouterr().err


def test_session_notes_ride_on_the_step_line_only(root, capsys):
    session = Session(root, TARGET, compact=True)

    def action():
        session.note = "HTTP/1.1 200 OK"
        return "completed", "import #5"

    session.attempt("curl", action)
    assert "HTTP/1.1 200 OK; import #5" in capsys.readouterr().out
    assert session.records[0].detail == "import #5"
