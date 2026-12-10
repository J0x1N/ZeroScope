import subprocess
from pathlib import Path

import pytest
from conftest import fake_binary
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import tls, web
from zeroscope.execution.nmap import ExecutionError
from zeroscope.reporting.audit import digest, read_events
from zeroscope.reporting.package import export_package
from zeroscope.storage.database import original_evidence

NMAP = b"""<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="80">
<state state="open"/><service name="http"/></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""
HEAD = (
    b"HTTP/1.1 302 Found\r\nLocation: http://outside.test/\r\n"
    b"Content-Length: 42\r\nContent-Type: text/html\r\n\r\n"
)
DIRS = b"/admin (Status: 301) [Size: 0] [--> http://outside.test/]\n"


def fake_tools(monkeypatch, *, fail_nmap=False, fail_curl=False):
    calls = []

    class Process:
        def __init__(self, args, **kwargs):
            calls.append((args, kwargs))
            self.args = args
            self.returncode = 0

        def communicate(self, timeout=None):
            tool = Path(self.args[0]).stem
            if "--version" in self.args or self.args[1:] == ["version"]:
                return f"{tool} version 1.0\n".encode(), b""
            if tool == "nmap":
                self.returncode = 2 if fail_nmap else 0
                return NMAP, b"nmap failed" if fail_nmap else b""
            if tool == "curl":
                self.returncode = 7 if fail_curl else 0
                return HEAD, b"curl failed" if fail_curl else b""
            return DIRS, b""

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr("shutil.which", fake_binary)
    monkeypatch.setattr(subprocess, "Popen", Process)
    return calls


@pytest.mark.parametrize(
    "url",
    [
        "http://outside.test/",
        "http://192.0.2.11/",
        "http://u:p@192.0.2.10/",
        "http://192.0.2.10/?token=x",
        "http://192.0.2.10%2f@outside.test/",
        "file:///etc/passwd",
    ],
)
def test_reject_out_of_scope_origins(url):
    with pytest.raises(ExecutionError):
        web.endpoint("192.0.2.10", url)


@pytest.mark.parametrize(
    "word", [b"../secret\n", b"//outside\n", b"%2e%2e\n", b"test?x=1\n", b"a\\b\n"]
)
def test_reject_unsafe_wordlist(tmp_path, word):
    path = tmp_path / "words.txt"
    path.write_bytes(word)
    with pytest.raises(ExecutionError):
        web.read_wordlist(path)


def test_dry_run_does_not_execute(tmp_path):
    root = init_workspace(tmp_path / "work")
    words = tmp_path / "words.txt"
    words.write_text("admin\nassets\n")
    runner = CliRunner()
    args = [
        "web",
        "192.0.2.10",
        "--url",
        "http://192.0.2.10",
        "--wordlist",
        str(words),
        "-w",
        str(root),
    ]
    result = runner.invoke(app, [*args, "--dry-run"])
    assert result.exit_code == 0 and "no tool executed" in result.output
    assert not list((root / "evidence").iterdir())


def test_unified_flow_preserves_scope_evidence_and_results(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    words = tmp_path / "words.txt"
    words.write_text("admin\nassets\n")
    calls = fake_tools(monkeypatch)
    monkeypatch.setenv("HTTP_PROXY", "http://outside.test:8080")
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--web-url",
            "http://192.0.2.10",
            "--wordlist",
            str(words),
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert [original_evidence(root, number) for number in (1, 2, 3)] == [NMAP, HEAD, DIRS]
    events = read_events(root)
    curl_event = next(
        e for e in events if e.get("tool") == "curl" and e.get("operation") == "headers"
    )
    gobuster_event = next(
        e for e in events if e.get("tool") == "gobuster" and e.get("operation") == "directories"
    )
    assert curl_event["return_code"] == gobuster_event["return_code"] == 0
    assert curl_event["arguments"][-1] == "http://192.0.2.10"
    nmap_event = next(
        e for e in events if e.get("tool") == "nmap" and e.get("operation") == "tcp-basic"
    )
    assert nmap_event["arguments"][nmap_event["arguments"].index("--max-parallelism") + 1] == "32"
    assert (
        "--location" not in curl_event["arguments"]
        and "--follow-redirect" not in gobuster_event["arguments"]
    )
    assert "--method" in gobuster_event["arguments"] and "HEAD" in gobuster_event["arguments"]
    assert all(call[1].get("shell") is False for call in calls)
    web_calls = [call for call in calls if Path(call[0][0]).stem in {"curl", "gobuster"}]
    assert all("HTTP_PROXY" not in call[1]["env"] for call in web_calls)
    assert digest(
        next(
            Path(f["path"]).read_bytes()
            for f in gobuster_event["generated_files"]
            if f["type"] == "wordlist"
        )
    ) == digest(b"admin\nassets\n")
    output = tmp_path / "audit.zip"
    export_package(root, output, private=True)
    assert output.exists()


def test_partial_results_survive_tool_failure(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    fake_tools(monkeypatch, fail_curl=True)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--web-url",
            "http://192.0.2.10",
            "--wordlist",
            str(words),
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 1
    assert original_evidence(root, 1) == NMAP and original_evidence(root, 2) == DIRS


def test_nmap_failure_does_not_block_explicit_web_operation(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, fail_nmap=True)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--web-url",
            "http://192.0.2.10",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 1 and "Nmap failed" in result.output
    assert original_evidence(root, 1) == HEAD


def test_web_timeout_retains_partial_output(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch)

    class Process:
        returncode = None
        killed = False

        def __init__(self, *args, **kwargs):
            pass

        def communicate(self, timeout=None):
            if not self.killed:
                raise subprocess.TimeoutExpired("curl", timeout)
            return b"partial", b"timeout"

        def kill(self):
            self.killed = True
            self.returncode = -9

    monkeypatch.setattr(subprocess, "Popen", Process)
    with pytest.raises(ExecutionError, match="timed out"):
        web.run(root, "192.0.2.10", "curl", "headers", url="http://192.0.2.10", authorized=True)
    event = next(e for e in read_events(root) if e.get("operation") == "headers")
    assert event["status"] == "timeout" and event["stdout"] == "partial"


def test_scope_rejection_precedes_all_execution(tmp_path):
    root = init_workspace(tmp_path / "work")
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--web-url",
            "http://192.0.2.11",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code != 0 and not list((root / "evidence").iterdir())


def test_audit_failure_prevents_web_process(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch)
    monkeypatch.setattr(
        web, "record_event", lambda *a, **k: (_ for _ in ()).throw(OSError("audit"))
    )
    with pytest.raises(ExecutionError, match="not started"):
        web.run(root, "192.0.2.10", "curl", "headers", url="http://192.0.2.10", authorized=True)
    assert not calls


def fake_tls(monkeypatch, *, timeout=False):
    calls = []

    class Socket:
        def __init__(self, *args):
            calls.append(("socket", args))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def settimeout(self, value):
            calls.append(("timeout", value))

        def connect(self, address):
            calls.append(("connect", address))
            if timeout:
                raise TimeoutError("timeout")

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self, binary_form=False):
            assert binary_form
            return b"fictional-public-certificate"

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TEST-CIPHER", "TLSv1.3", 128)

    class Context:
        def __init__(self, protocol):
            self.check_hostname = True
            self.verify_mode = None

        def wrap_socket(self, raw, server_hostname=None):
            assert not self.check_hostname and self.verify_mode == tls.ssl.CERT_NONE
            assert server_hostname is None
            return Connection()

    monkeypatch.setattr(tls.socket, "socket", Socket)
    monkeypatch.setattr(tls.ssl, "SSLContext", Context)
    return calls


def test_tls_descriptive_observation_and_evidence(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tls(monkeypatch)
    runner = CliRunner()
    result = runner.invoke(app, ["tls", "192.0.2.10", "--port", "443", "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert ("connect", ("192.0.2.10", 443)) in calls
    assert original_evidence(root, 1) == b"fictional-public-certificate"
    event = next(e for e in read_events(root) if e.get("operation") == "tls-handshake")
    assert event["certificate_verification"] is False and event["status"] == "completed"
    assert event["result"]["certificate_sha256"] == digest(b"fictional-public-certificate")
    target = runner.invoke(app, ["target", "show", "192.0.2.10", "-w", str(root)])
    assert "TLSv1.3" in target.output and "not verified" in target.output
    report = runner.invoke(app, ["report", "-w", str(root)])
    assert r"TLSv1\.3" in report.output and "no verificado" in report.output
    findings = runner.invoke(app, ["findings", "--verbose", "-w", str(root)])
    assert "TLS negotiation" in findings.output
    output = tmp_path / "private.zip"
    export_package(root, output, private=True)
    assert output.exists()
    Path(event["generated_files"][0]["path"]).write_bytes(b"modified")
    with pytest.raises(ImportDataError, match="failed integrity"):
        export_package(root, tmp_path / "tampered.zip", private=True)
    assert original_evidence(root, 1) == b"fictional-public-certificate"


def test_tls_dry_run_and_timeout(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    result = runner.invoke(
        app, ["tls", "192.0.2.10", "--port", "443", "--dry-run", "-w", str(root)]
    )
    assert result.exit_code == 0 and "no connection" in result.output
    fake_tls(monkeypatch, timeout=True)
    result = runner.invoke(app, ["tls", "192.0.2.10", "--port", "443", "-w", str(root)])
    assert result.exit_code == 1 and "timed out" in result.output
    event = next(e for e in read_events(root) if e.get("operation") == "tls-handshake")
    assert event["status"] == "timeout"


def test_audit_failure_prevents_tls_connection(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tls(monkeypatch)
    monkeypatch.setattr(
        tls, "record_event", lambda *a, **k: (_ for _ in ()).throw(OSError("audit"))
    )
    with pytest.raises(ExecutionError, match="not started"):
        tls.run(root, "192.0.2.10", 443, authorized=True)
    assert not calls


def test_unified_scan_includes_tls_and_web(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch)
    tls_calls = fake_tls(monkeypatch)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--web-url",
            "http://192.0.2.10",
            "--tls-port",
            "443",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert ("connect", ("192.0.2.10", 443)) in tls_calls
    assert calls and original_evidence(root, 1) == NMAP and original_evidence(root, 2) == HEAD
    assert original_evidence(root, 3) == b"fictional-public-certificate"
    # The compact scan view no longer prints "N additional imports saved"; each step names its
    # import and the evidence block reports their verification.
    assert "import #1" in result.output and "import #2" in result.output
    assert "import #3" in result.output
    assert "3/3 imports verified by SHA-256" in result.output


def test_tls_failure_keeps_prior_scan_and_web_results(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch)
    fake_tls(monkeypatch, timeout=True)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--web-url",
            "http://192.0.2.10",
            "--tls-port",
            "443",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 1 and "timed out" in result.output
    assert original_evidence(root, 1) == NMAP and original_evidence(root, 2) == HEAD


def test_tls_scope_is_explicit_and_dry_run_makes_no_connection(tmp_path):
    root = init_workspace(tmp_path / "work")
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            "192.0.2.10",
            "--profile",
            "tcp-basic",
            "--tls-port",
            "443",
            "--dry-run",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0 and "no tool executed" in result.output
    result = runner.invoke(app, ["tls", "example.test", "--port", "443", "-w", str(root)])
    assert result.exit_code != 0 and not list((root / "evidence").iterdir())
