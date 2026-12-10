"""Local-only checks of conservative execution guards and audit warnings."""

import zipfile

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap, probes
from zeroscope.execution.runtime import ExecutionError

TARGET = "192.0.2.10"


@pytest.mark.parametrize(
    "extra",
    [
        ["--service-detection"],
        ["--udp"],
        ["--web-url", "http://192.0.2.10"],
        ["--tls-port", "443"],
        ["--get"],
        ["--check-references"],
        ["--wordlist", "missing.txt"],
        ["--domain", "example.invalid"],
        ["--skip", "web"],
        ["--resume"],
    ],
)
@pytest.mark.parametrize("dry_run", [False, True])
def test_ports_only_rejects_incompatible_options_before_execution(tmp_path, extra, dry_run):
    workspace = tmp_path / "not-created"
    args = ["scan", TARGET, "--ports-only", "--workspace", str(workspace), *extra]
    if dry_run:
        args.append("--dry-run")
    result = CliRunner().invoke(app, args)
    assert result.exit_code != 0
    assert "--ports-only cannot be combined" in " ".join(result.output.split())
    assert not workspace.exists()


def test_ports_only_dry_run_has_no_follow_up_or_udp(tmp_path):
    result = CliRunner().invoke(
        app, ["scan", TARGET, "--ports-only", "--dry-run", "-w", str(tmp_path / "w")]
    )
    assert result.exit_code == 0, result.output
    assert "Follow-up queries disabled" in result.output
    assert "Planned command (UDP)" not in result.output
    assert not (tmp_path / "w").exists()


def test_low_level_udp_and_nfs_are_refused_before_any_process_or_socket(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "w")
    monkeypatch.setattr(nmap, "executable", lambda: pytest.fail("must not look up Nmap"))
    with pytest.raises(ExecutionError, match="UDP scanning is disabled"):
        nmap.run_operation(root, nmap.UDP, target=TARGET, authorized=True)
    with pytest.raises(ExecutionError, match="NFS export enumeration is disabled"):
        probes.run(root, TARGET, 20048, "nfs", authorized=True, variant="3")


def test_snmp_is_refused_before_any_workspace_write_process_or_socket(tmp_path, monkeypatch):
    import socket
    import subprocess

    root = init_workspace(tmp_path / "w")

    def forbidden(*_args, **_kwargs):
        pytest.fail("no socket or process may be created for SNMP")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    audit = root / ".zeroscope" / "audit"
    before = sorted(path.name for path in audit.rglob("*")) if audit.exists() else []
    with pytest.raises(ExecutionError, match="SNMP queries are disabled"):
        probes.run(root, TARGET, 161, "snmp", authorized=True)
    after = sorted(path.name for path in audit.rglob("*")) if audit.exists() else []
    assert before == after


def test_audit_warns_even_when_integrity_check_is_clean(tmp_path):
    root = init_workspace(tmp_path / "w")
    runner = CliRunner()
    checked = runner.invoke(app, ["audit", "check", "-w", str(root)])
    assert checked.exit_code == 0, checked.output
    assert "cannot guarantee that all original outputs" in " ".join(checked.output.split())
    archive = tmp_path / "audit.zip"
    exported = runner.invoke(
        app, ["audit", "export", "--private", "-o", str(archive), "-w", str(root)]
    )
    assert exported.exit_code == 0, exported.output
    assert "cannot guarantee that all original outputs" in " ".join(exported.output.split())
    with zipfile.ZipFile(archive) as package:
        assert b"cannot guarantee that all original outputs" in package.read("README.txt")


def test_nfs_is_not_exposed_in_rpc_preview():
    from zeroscope.cli.session import describe
    from zeroscope.execution.selection import Step

    lines = describe(Step("rpc", 111), TARGET, domain=None, words=None, options=None)
    assert "NFS exports are not queried" in " ".join(lines)
    assert "export list" not in " ".join(lines)


def test_doctor_reports_the_actual_blocks(monkeypatch, tmp_path):
    from zeroscope.execution import nmapdata

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(nmap, "executable", lambda: "/fictional/nmap")
    monkeypatch.setattr(nmapdata, "verify", lambda _: (_ for _ in ()).throw(ExecutionError("test")))
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    output = " ".join(result.output.split())
    assert "Nmap UDP scan: disabled" in output
    assert "NFS export listing" in output
    assert "UDP scan (optional)" not in output
