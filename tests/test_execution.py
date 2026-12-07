import subprocess
import time
import zipfile
from pathlib import Path

import pytest
from conftest import fake_binary
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import health, nmap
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

    monkeypatch.setattr(nmap, "executable", lambda: fake_binary("nmap"))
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


def test_dry_run_does_not_execute(tmp_path):
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    dry = runner.invoke(
        app, ["scan", "192.0.2.10", "--profile", "tcp-basic", "--dry-run", "-w", str(root)]
    )
    assert dry.exit_code == 0 and "no tool executed" in dry.output
    assert not list((root / "evidence").iterdir())
    assert "-sV" not in nmap.plan("192.0.2.10").arguments
    assert "--disable-arp-ping" in nmap.plan("192.0.2.10").arguments
    assert "-6" in nmap.plan("2001:db8::10").arguments
    with pytest.raises(nmap.ExecutionError):
        nmap.plan("192.0.2.10", "arbitrary")


def test_scan_import_and_audit(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_process(monkeypatch)
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--profile", "tcp-basic", "--ports-only", "-w", str(root)]
    )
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
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--profile", "tcp-basic", "--ports-only", "-w", str(root)]
    )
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
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--profile", "tcp-basic", "--ports-only", "-w", str(root)]
    )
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


@pytest.mark.parametrize(
    ("profile", "selection", "limit"),
    [
        ("tcp-basic", ("-p", nmap.PORTS), 300),
        ("tcp-common", ("--top-ports", "1000"), 1800),
        ("tcp-full", ("-p", "1-65535"), 7200),
    ],
)
def test_closed_profile_plans(profile, selection, limit):
    plan = nmap.plan("192.0.2.10", profile)
    assert all(value in plan.arguments for value in selection)
    assert plan.arguments[-1] == "192.0.2.10"
    assert nmap.PROFILES[profile][1] == limit
    assert "-sV" not in plan.arguments and "--script" not in plan.arguments


def test_new_profile_execution_and_import(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    xml = XML.replace(
        b"<host>",
        b'<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/><host>',
    )
    calls = fake_process(monkeypatch, scan_output=xml)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--ports-only",
            "--profile",
            "tcp-common",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert "tcp-common" in result.output and "Nmap status: completed" in result.output
    assert "elapsed" in result.output and "Recorded 1 TCP" in result.output
    assert "%" not in result.output
    event = next(e for e in read_events(root) if e.get("operation") == "tcp-common")
    assert event["arguments"] == calls[1][0][1:]
    assert event["timeout_seconds"] == nmap.PROFILES["tcp-common"][1]
    assert original_evidence(root, 1) == xml


def block_xml(arguments):
    """What Nmap would answer for one block of a full scan: port 22 open, the rest closed."""
    selection = arguments[arguments.index("-p") + 1]
    low, high = (int(value) for value in selection.split("-"))
    count = high - low + 1
    port = (
        '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
        if low <= 22 <= high
        else ""
    )
    return (
        f'<nmaprun scanner="nmap"><scaninfo type="connect" protocol="tcp" '
        f'numservices="{count}" services="{selection}"/><host><status state="up"/>'
        f'<address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        f'<extraports state="closed" count="{count - bool(port)}"/>{port}</ports></host>'
        f'<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


def test_full_profile_execution_and_import(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = []

    class Process:
        returncode = 0

        def __init__(self, args, **kwargs):
            calls.append(args)
            self.args = args

        def communicate(self, timeout=None):
            if "--version" in self.args:
                return b"Nmap version 7.95\n", b""
            return block_xml(self.args), b""

    monkeypatch.setattr(nmap, "executable", lambda: fake_binary("nmap"))
    monkeypatch.setattr(subprocess, "Popen", Process)
    monkeypatch.setattr(health, "accepts", lambda target, port: True)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--ports-only",
            "--profile",
            "tcp-full",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert "tcp-full" in result.output and "Nmap status: completed" in result.output
    assert "elapsed" in result.output and "Recorded 1 TCP" in result.output
    assert "%" not in result.output
    events = [e for e in read_events(root) if e.get("operation") == "tcp-full"]
    assert [e["arguments"] for e in events] == [call[1:] for call in calls[1:]]
    assert all(e["timeout_seconds"] == nmap.PROFILES["tcp-full"][1] for e in events)
    asked = [call[call.index("-p") + 1] for call in calls[1:]]
    assert asked[0] == "1-8192" and asked[-1] == "57345-65535" and len(asked) == 8
    assert original_evidence(root, 1) == block_xml(calls[1])


def test_port_label_provenance_in_views_and_findings(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_process(monkeypatch)
    runner = CliRunner()
    assert (
        runner.invoke(
            app, ["scan", "192.0.2.10", "--profile", "tcp-basic", "--ports-only", "-w", str(root)]
        ).exit_code
        == 0
    )
    services = runner.invoke(app, ["services", "-w", str(root)])
    target = runner.invoke(app, ["target", "show", "192.0.2.10", "-w", str(root)])
    dashboard = runner.invoke(app, ["dashboard", "-w", str(root)])
    report = runner.invoke(app, ["report", "-w", str(root)])
    assert "port-based label" in services.output
    assert "port-based label" in target.output
    assert "etiqueta por puerto" in report.output
    assert "Reported service names" in dashboard.output
    assert runner.invoke(app, ["analyze", "-w", str(root)]).exit_code == 0
    findings = runner.invoke(app, ["findings", "-w", str(root), "--verbose"])
    assert "port-based labels" in findings.output


def test_web_findings_describe_port_labels():
    from zeroscope.findings.rules import multiple_web

    rows = [
        {
            "target": "192.0.2.10",
            "import_id": 1,
            "id": index,
            "table": "ports",
            "protocol": "tcp",
            "number": number,
            "state": "open",
            "service": "http",
            "port_based_label": True,
        }
        for index, number in enumerate((80, 8080), 1)
    ]
    result = list(multiple_web({"ports": rows}))
    assert result[0].title == "Multiple web port labels"


def test_common_import_checks_recorded_ports(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    xml = XML.replace(
        b"<host>",
        b'<scaninfo type="connect" protocol="tcp" numservices="1000" services="1000-1999"/><host>',
    )
    fake_process(monkeypatch, scan_output=xml)
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--ports-only", "--profile", "tcp-common", "-w", str(root)]
    )
    assert result.exit_code != 0 and "outside the selected profile" in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


@pytest.mark.parametrize("services", ["1-999", "1-65535", "1-1000,1-1000"])
def test_common_rejects_bad_scaninfo(tmp_path, monkeypatch, services):
    root = init_workspace(tmp_path / "work")
    scaninfo = (
        f'<scaninfo type="connect" protocol="tcp" numservices="1000" services="{services}"/>'
    ).encode()
    fake_process(monkeypatch, scan_output=XML.replace(b"<host>", scaninfo + b"<host>"))
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--ports-only", "--profile", "tcp-common", "-w", str(root)]
    )
    assert result.exit_code != 0 and "Invalid profile scaninfo" in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_full_rejects_incomplete_scaninfo(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    scaninfo = b'<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/>'
    fake_process(monkeypatch, scan_output=XML.replace(b"<host>", scaninfo + b"<host>"))
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--ports-only", "--profile", "tcp-full", "-w", str(root)]
    )
    assert result.exit_code != 0 and "Invalid profile scaninfo" in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


@pytest.mark.parametrize("profile", ["tcp-common", "tcp-full"])
def test_new_profile_dry_run_does_not_execute(tmp_path, profile):
    root = init_workspace(tmp_path / "work")
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--profile", profile, "--dry-run", "-w", str(root)]
    )
    assert result.exit_code == 0 and "no tool executed" in result.output
    assert not list((root / "evidence").iterdir())


def test_periodic_elapsed_callback(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = []

    class Process:
        returncode = 0

        def __init__(self, *args, **kwargs):
            pass

        def communicate(self, timeout=None):
            time.sleep(0.03)
            return XML, b""

    monkeypatch.setattr(nmap, "executable", lambda: fake_binary("nmap"))
    monkeypatch.setattr(subprocess, "Popen", Process)
    monkeypatch.setattr(nmap, "PROGRESS_INTERVAL", 0.002)
    nmap.run_operation(
        root, "tcp-basic", target="192.0.2.10", authorized=True, progress=calls.append
    )
    assert calls and all(value >= 0 for value in calls)


@pytest.mark.parametrize("profile", ["tcp-common", "tcp-full"])
def test_new_profile_timeout_preserves_partial_evidence(tmp_path, monkeypatch, profile):
    root = init_workspace(tmp_path / "work")
    fake_process(monkeypatch, mode="timeout")
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--ports-only", "--profile", profile, "-w", str(root)]
    )
    assert result.exit_code != 0 and "timed out" in result.output
    event = next(e for e in read_events(root) if e.get("operation") == profile)
    assert event["status"] == "timeout" and event["stdout"] == "partial"
    assert "SHA-256" in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_doctor_and_workspace_creation(tmp_path, monkeypatch):
    root = tmp_path / "new-work"
    calls = fake_process(monkeypatch)
    runner = CliRunner()
    preview = runner.invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--dry-run",
            "--create-workspace",
            "-w",
            str(root),
        ],
    )
    assert preview.exit_code == 0 and not root.exists() and not calls
    result = runner.invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--create-workspace",
            "--ports-only",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    doctor = runner.invoke(app, ["doctor", "-w", str(root)])
    assert doctor.exit_code == 0 and "Nmap version 7.95" in doctor.output
    assert any(event.get("operation") == "create-workspace" for event in read_events(root))


def test_outside_profile_is_not_imported(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_process(monkeypatch, scan_output=XML.replace(b'portid="22"', b'portid="12345"'))
    result = CliRunner().invoke(
        app, ["scan", "192.0.2.10", "--profile", "tcp-basic", "--ports-only", "-w", str(root)]
    )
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
    result = nmap.Result(
        XML.replace(b'name="ssh"', b'name="ssh" method="probed"'),
        b"",
        0,
        "completed",
        "fake",
        (),
    )
    with pytest.raises(nmap.ExecutionError, match="Unexpected probe-derived"):
        nmap.import_result(root, nmap.plan("192.0.2.10"), result)
