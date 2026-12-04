import os
import subprocess
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap
from zeroscope.reporting.audit import digest, read_events
from zeroscope.reporting.package import export_package
from zeroscope.storage.database import original_evidence

XML = b"""<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">
<state state="open"/><service name="ssh"/></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""


def fake_process(monkeypatch, *, scan_output=XML, mode="success"):
    calls = []

    class Process:
        def __init__(self, args, **kwargs):
            calls.append((args, kwargs))
            self.returncode = 0
            self.is_version = "--version" in args
            self.killed = False

        def communicate(self, timeout=None):
            if not self.is_version and not self.killed:
                if mode == "timeout":
                    raise subprocess.TimeoutExpired("nmap", timeout)
                if mode == "interrupt":
                    raise KeyboardInterrupt
                if mode == "failed":
                    self.returncode = 2
            if self.killed:
                self.returncode = -9
                return b"partial", b"error detail"
            return (b"Nmap version 7.95\n" if self.is_version else scan_output), b""

        def kill(self):
            self.killed = True

    monkeypatch.setattr(nmap, "executable", lambda: "nmap.exe" if os.name == "nt" else "/fake/nmap")
    monkeypatch.setattr(subprocess, "Popen", Process)
    return calls


@pytest.mark.parametrize(
    "target",
    [
        "192.0.2.0/24",
        "example.test",
        "1.1.1.1,2.2.2.2",
        "-sV",
        "::%eth0",
        "224.0.0.1",
        "255.255.255.255",
    ],
)
def test_scope_rejects_non_single_targets(target):
    with pytest.raises(nmap.ExecutionError):
        nmap.plan(target)


def test_dry_run_and_confirmation_do_not_execute(tmp_path):
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    dry = runner.invoke(app, ["scan", "192.0.2.10", "--dry-run", "-w", str(root)])
    assert dry.exit_code == 0 and "no tool executed" in dry.output
    no = runner.invoke(app, ["scan", "192.0.2.10", "-w", str(root)], input="n\n")
    assert no.exit_code == 0 and "cancelled" in no.output
    assert not list((root / "evidence").iterdir())
    assert "-sV" not in nmap.plan("192.0.2.10").arguments
    assert "--disable-arp-ping" in nmap.plan("192.0.2.10").arguments
    assert "-6" in nmap.plan("2001:db8::10").arguments
    with pytest.raises(nmap.ExecutionError):
        nmap.plan("192.0.2.10", "arbitrary")


def test_scan_import_and_audit(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_process(monkeypatch)
    result = CliRunner().invoke(app, ["scan", "192.0.2.10", "-w", str(root)], input="y\n")
    assert result.exit_code == 0, (result.output, result.exception)
    assert len(calls) == 2 and all(call[1]["shell"] is False for call in calls)
    assert calls[1][0][-1] == "192.0.2.10"
    assert original_evidence(root, 1) == XML
    event = [e for e in read_events(root) if e.get("operation") == "tcp-basic"][0]
    assert event["status"] == "completed" and event["version"] == "Nmap version 7.95"
    assert event["stdout"].encode() == XML and event["return_code"] == 0
    assert event["import_id"] == 1 and event["import_sha256"] == digest(XML)
    for entry in event["generated_files"]:
        assert digest(Path(entry["path"]).read_bytes()) == entry["sha256"]
    package = tmp_path / "private.zip"
    export_package(root, package, private=True)
    with zipfile.ZipFile(package) as archive:
        for entry in event["generated_files"]:
            assert (
                archive.read("evidence/external/" + Path(entry["path"]).name)
                == Path(entry["path"]).read_bytes()
            )


@pytest.mark.parametrize("mode", ["timeout", "interrupt", "failed"])
def test_failed_operation_preserves_output(tmp_path, monkeypatch, mode):
    root = init_workspace(tmp_path / "work")
    fake_process(monkeypatch, mode=mode)
    result = CliRunner().invoke(app, ["scan", "192.0.2.10", "-w", str(root)], input="y\n")
    assert result.exit_code != 0
    event = [e for e in read_events(root) if e.get("operation") == "tcp-basic"][0]
    assert (
        event["status"]
        == {"timeout": "timeout", "interrupt": "interrupted", "failed": "failed"}[mode]
    )
    assert len(event["generated_files"]) == 2
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_missing_dependency_and_scope_violation(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    monkeypatch.setattr(nmap, "executable", lambda: None)
    result = CliRunner().invoke(app, ["doctor", "-w", str(root)])
    assert result.exit_code != 0 and "not available" in result.output
    fake_process(monkeypatch, scan_output=XML.replace(b"192.0.2.10", b"192.0.2.11"))
    result = CliRunner().invoke(app, ["scan", "192.0.2.10", "-w", str(root)], input="y\n")
    assert result.exit_code != 0 and "outside the authorized target" in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_cannot_start_without_execution_audit(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_process(monkeypatch)

    def fail(*args, **kwargs):
        raise OSError("audit unavailable")

    monkeypatch.setattr(nmap, "record_event", fail)
    with pytest.raises(nmap.ExecutionError, match="not started"):
        nmap.run_operation(root, "tcp-basic", target="192.0.2.10", authorized=True)
    assert calls == []


def test_execution_requires_workspace_and_authorization(tmp_path, monkeypatch):
    calls = fake_process(monkeypatch)
    with pytest.raises(nmap.ExecutionError, match="Invalid workspace"):
        nmap.run_operation(tmp_path / "missing", "tcp-basic", target="192.0.2.10", authorized=True)
    root = init_workspace(tmp_path / "work")
    with pytest.raises(nmap.ExecutionError, match="authorization"):
        nmap.run_operation(root, "tcp-basic", target="192.0.2.10")
    assert calls == []


def test_doctor_and_workspace_creation(tmp_path, monkeypatch):
    root = tmp_path / "new-work"
    calls = fake_process(monkeypatch)
    runner = CliRunner()
    preview = runner.invoke(
        app, ["scan", "192.0.2.10", "--dry-run", "--create-workspace", "-w", str(root)]
    )
    assert preview.exit_code == 0 and not root.exists() and not calls
    result = runner.invoke(
        app, ["scan", "192.0.2.10", "--create-workspace", "-w", str(root)], input="y\n"
    )
    assert result.exit_code == 0, (result.output, result.exception)
    doctor = runner.invoke(app, ["doctor", "-w", str(root)])
    assert doctor.exit_code == 0 and "Nmap version 7.95" in doctor.output
    assert any(event.get("operation") == "create-workspace" for event in read_events(root))


def test_outside_profile_is_not_imported(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_process(monkeypatch, scan_output=XML.replace(b'portid="22"', b'portid="12345"'))
    result = CliRunner().invoke(app, ["scan", "192.0.2.10", "-w", str(root)], input="y\n")
    assert result.exit_code != 0 and "outside the selected profile" in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_unexpected_version_and_nse_are_not_imported(tmp_path):
    root = init_workspace(tmp_path / "work")
    result = nmap.Result(
        XML.replace(b'name="ssh"', b'name="ssh" product="Unknown"'),
        b"",
        0,
        "completed",
        "fake",
        (),
    )
    with pytest.raises(nmap.ExecutionError, match="Unexpected product"):
        nmap.import_result(root, nmap.plan("192.0.2.10"), result)
    result = nmap.Result(
        XML.replace(b"</port>", b'<script id="x" output="y"/></port>'),
        b"",
        0,
        "completed",
        "fake",
        (),
    )
    with pytest.raises(nmap.ExecutionError, match="Unexpected NSE"):
        nmap.import_result(root, nmap.plan("192.0.2.10"), result)
