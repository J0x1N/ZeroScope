import json
import re
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import digest, read_events, record_event
from zeroscope.reporting.package import export_package
from zeroscope.reporting.reports import export_obsidian, md

FIXTURE = Path(__file__).parent / "fixtures" / "nmap.xml"


def test_private_audit_and_reproducible_package(tmp_path):
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    result = runner.invoke(app, ["import", "nmap", str(FIXTURE), "-w", str(root)])
    assert result.exit_code == 0, result.output
    events = read_events(root)
    assert len(events) == 1
    event = events[0]
    assert event["arguments"][:2] == ["import", "nmap"]
    assert "Import saved" in event["stdout"]
    assert event["return_code"] == 0 and event["duration_seconds"] >= 0
    assert event["evidence"][0]["sha256"] == digest(FIXTURE.read_bytes())
    identity = event["source_fingerprint"]
    packages = [tmp_path / "a.zip", tmp_path / "b.zip"]
    for package in packages:
        result = runner.invoke(
            app, ["audit", "export", "--private", "--output", str(package), "-w", str(root)]
        )
        assert result.exit_code == 0, result.output
    assert packages[0].read_bytes() == packages[1].read_bytes()
    assert len(read_events(root)) == 1
    with zipfile.ZipFile(packages[0]) as archive:
        assert archive.read("evidence/1.bin") == FIXTURE.read_bytes()
        assert f"sources/{identity}/src/zeroscope/cli/main.py" in archive.namelist()
        assert json.loads(archive.read("audit/events.json"))[0]["source_fingerprint"] == identity
        for line in archive.read("SHA256SUMS").decode().splitlines():
            expected, name = line.split("  ", 1)
            assert digest(archive.read(name)) == expected


def test_redaction_and_linked_obsidian(tmp_path):
    assert "hunter2" not in md("password=hunter2")
    assert "abc123" not in md("Authorization: Bearer abc123")
    assert "secret123" not in md('{"password": "secret123"}')
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    assert runner.invoke(app, ["import", "nmap", str(FIXTURE), "-w", str(root)]).exit_code == 0
    assert runner.invoke(app, ["analyze", "-w", str(root)]).exit_code == 0
    vault = tmp_path / "vault"
    vault.mkdir()
    overview = export_obsidian(root, vault, None, "es")
    evidence_links = []
    for document in overview.parent.rglob("*.md"):
        markdown = document.read_text(encoding="utf-8")
        for path, anchor in re.findall(r"\]\(([^)#]+\.md)(?:#([^)]*))?\)", markdown):
            linked = document.parent / path
            assert linked.is_file(), (document, path)
            if anchor:
                assert f'id="{anchor}"' in linked.read_text(encoding="utf-8")
                evidence_links.append(anchor)
    assert "evidence-1" in evidence_links
    assert list((overview.parent / "Findings").glob("*.md"))
    assert (overview.parent / "Evidence" / "manifest.md").is_file()
    first = overview.read_text(encoding="utf-8") + "\nMy notes\n"
    overview.write_text(first, encoding="utf-8")
    export_obsidian(root, vault, None, "es")
    assert "My notes" in overview.read_text(encoding="utf-8")


def test_fictional_demo_end_to_end(tmp_path):
    root = tmp_path / "demo"
    examples = Path(__file__).parent.parent / "examples" / "demo"
    runner = CliRunner()
    commands = [
        ["init", str(root)],
        ["import", "nmap", str(examples / "nmap-initial.xml"), "-w", str(root)],
        ["import", "nmap", str(examples / "nmap-followup.xml"), "-w", str(root)],
        [
            "import",
            "gobuster",
            str(examples / "gobuster.txt"),
            "--base-url",
            "http://192.0.2.10",
            "-w",
            str(root),
        ],
        [
            "import",
            "curl",
            str(examples / "curl.http"),
            "--url",
            "http://192.0.2.10/admin",
            "-w",
            str(root),
        ],
        [
            "import",
            "curl",
            str(examples / "second.http"),
            "--url",
            "http://192.0.2.20:8080",
            "-w",
            str(root),
        ],
        ["analyze", "-w", str(root)],
        ["dashboard", "-w", str(root)],
        ["report", "--target", "192.0.2.10", "-w", str(root)],
        ["audit", "export", "--private", "--output", str(tmp_path / "audit.zip"), "-w", str(root)],
    ]
    for command in commands:
        result = runner.invoke(app, command)
        assert result.exit_code == 0, (command, result.output, result.exception)
    assert len(read_events(root)) == len(commands) - 1


def test_redacted_export_keeps_original_event_private(tmp_path):
    root = init_workspace(tmp_path / "work")
    record_event(
        root,
        {
            "arguments": ["--token", "private-value"],
            "stdout": "Authorization: Bearer private-value\npassword=hunter2",
            "stderr": "Cookie: sessionid=private-value",
        },
    )
    output = tmp_path / "shared.zip"
    export_package(root, output)
    with zipfile.ZipFile(output) as archive:
        text = archive.read("audit/events.json").decode()
        assert "private-value" not in text
        assert "hunter2" not in text
    assert read_events(root)[0]["arguments"][1] == "private-value"


def test_invalid_cli_and_failure_are_recorded(tmp_path):
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    for args in (["invalid-command", "-w", str(root)], ["import", "nmap", "-w", str(root)]):
        result = runner.invoke(app, args)
        assert result.exit_code == 2
        event = read_events(root)[-1]
        assert event["status"] == "failed"
        assert event["return_code"] == result.exit_code
        assert event["stderr"] == result.stderr


def test_audit_initialization_failure_prevents_import(tmp_path, monkeypatch):
    from zeroscope.reporting import audit

    root = init_workspace(tmp_path / "work")

    def failed(*args, **kwargs):
        raise OSError("audit storage unavailable")

    monkeypatch.setattr(audit, "record_event", failed)
    result = CliRunner().invoke(app, ["import", "nmap", str(FIXTURE), "-w", str(root)])
    assert result.exit_code != 0
    assert "command was not started" in result.stderr
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_source_change_and_interrupted_command(tmp_path, monkeypatch):
    from zeroscope.cli import main
    from zeroscope.reporting import audit

    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    assert runner.invoke(app, ["targets", "-w", str(root)]).exit_code == 0
    snapshot = audit.source_snapshot()
    snapshot["src/zeroscope/change.py"] = b"# changed\n"
    monkeypatch.setattr(audit, "source_snapshot", lambda: snapshot)

    def interrupt(_root):
        raise KeyboardInterrupt

    monkeypatch.setattr(main, "analyze_findings", interrupt)
    result = runner.invoke(app, ["analyze", "-w", str(root)])
    event = read_events(root)[-1]
    assert result.exit_code != 0
    assert event["status"] == "interrupted"
    assert event["source_changed"] is True
    assert event["source_fingerprint"] != event["previous_source_fingerprint"]
    assert event["installation_type"] in {"editable", "installed", "unknown"}


def test_audit_completion_failure_leaves_started_event(tmp_path, monkeypatch):
    from zeroscope.reporting import audit

    root = init_workspace(tmp_path / "work")
    original = audit.record_event

    def fail_completion(root, event, snapshot=None):
        if snapshot is None:
            raise OSError("audit full")
        return original(root, event, snapshot)

    monkeypatch.setattr(audit, "record_event", fail_completion)
    result = CliRunner().invoke(app, ["import", "nmap", str(FIXTURE), "-w", str(root)])
    # The import happened, but an undocumented execution must not report success.
    assert result.exit_code == audit.AUDIT_FAILURE_EXIT
    assert "audit completion could not be recorded" in result.stderr
    assert "NOT fully documented" in result.stderr
    assert (root / ".zeroscope" / "zeroscope.sqlite3").exists()
    assert read_events(root)[0]["status"] == "started"
