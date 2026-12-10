"""Integrated flow, new integrations and regressions for failures observed on Kali."""

import io
import struct
import subprocess
import uuid
import zipfile
from pathlib import Path

import pytest
from conftest import fake_binary
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import probes, protocols, selection, tls, web, wordlist
from zeroscope.execution.lock import execution_lock
from zeroscope.execution.nmap import ExecutionError
from zeroscope.findings.engine import analyze, read_findings
from zeroscope.parsers import gobuster, nmap
from zeroscope.reporting import audit
from zeroscope.reporting.audit import digest, read_events
from zeroscope.reporting.package import export_package
from zeroscope.storage.database import list_rows, original_evidence, save_import
from zeroscope.storage.views import read_view, summary

TARGET = "192.0.2.10"

# Output as written by Gobuster 3.8.2: padded words without a leading slash.
GOBUSTER_382 = b"""===============================================================
Gobuster v3.8.2
by OJ Reeves (@TheColonial) & Christian Mehlmauer (@firefart)
===============================================================
[+] Url:                     http://192.0.2.10
[+] Method:                  HEAD
[+] Negative Status codes:   404
===============================================================
Starting gobuster in directory enumeration mode
===============================================================
admin                (Status: 301) [Size: 0] [--> http://outside.test/admin/]
.htaccess            (Status: 403) [Size: 0]
Finished             (Status: 200) [Size: 0]
a-very-long-directory-name (Status: 500) [Size: 0]
===============================================================
Finished
===============================================================
"""
HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: lab\r\n\r\n"
GET = HEAD + b"hello"
ROBOTS = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
OPTIONS = b"HTTP/1.1 501 Unsupported\r\nContent-Length: 0\r\nAllow: GET, HEAD\r\n\r\n"
DIG = b"""; <<>> DiG 9.20 <<>>
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242
;; QUESTION SECTION:
;10.2.0.192.in-addr.arpa.\tIN\tPTR

;; ANSWER SECTION:
10.2.0.192.in-addr.arpa.\t300\tIN\tPTR\tlab.example.test.

;; Query time: 1 msec
"""
LDIF = (
    b"dn:\nnamingContexts: DC=lab,DC=test\nsupportedLDAPVersion: 3\n"
    b"dnsHostName:: ZGMubGFiLnRlc3Q=\nunrequested: ignored\n\n"
)


def smb_response(mode=3, dialect=0x0302):
    header = probes.SMB_HEADER.pack(b"\xfeSMB", 64, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, bytes(16))
    body = struct.pack(
        "<HHHH16sIIIIQQHHI",
        65,
        mode,
        dialect,
        0,
        uuid.UUID(int=1).bytes_le,
        0,
        65536,
        65536,
        65536,
        133_000_000_000_000_000,
        0,
        128,
        0,
        0,
    )
    message = header + body
    return len(message).to_bytes(4, "big") + message


def nmap_xml(open_ports, closed=(), *, common=False):
    scaninfo = (
        '<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/>'
        if common
        else ""
    )
    ports = "".join(
        f'<port protocol="tcp" portid="{number}"><state state="{state}"/>'
        f'<service name="{name}" method="table" conf="3"/></port>'
        for state, items in (("open", open_ports), ("closed", closed))
        for number, name in items
    )
    return (
        f'<?xml version="1.0"?><nmaprun scanner="nmap">{scaninfo}<host><status state="up"/>'
        f'<address addr="{TARGET}" addrtype="ipv4"/><ports>{ports}</ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


def fake_tools(monkeypatch, xml, *, missing=(), behaviour=None):
    """Replace process creation with a double that imitates each external tool."""
    calls = []

    class Process:
        def __init__(self, args, **kwargs):
            calls.append((args, kwargs))
            self.args = args
            self.tool = Path(args[0]).stem
            self.returncode = 0
            self.killed = False

        def communicate(self, timeout=None):
            arguments = self.args[1:]
            if behaviour:
                result = behaviour(self, arguments)
                if result is not None:
                    return result
            if self.tool == "nmap":
                return (b"Nmap version 7.99\n" if "--version" in arguments else xml), b""
            if self.tool == "curl":
                if "--version" in arguments:
                    return b"curl 8.15.0 (x86_64-pc-linux-gnu)\n", b""
                if "--head" in arguments:
                    return HEAD, b""
                if "OPTIONS" in arguments:
                    return OPTIONS, b""
                return (ROBOTS if arguments[-1].endswith("/robots.txt") else GET), b""
            if self.tool == "gobuster":
                if arguments == ["--version"]:
                    return b"gobuster version 3.8.2\nBuild info:\n", b""
                if arguments == ["version"]:
                    self.returncode = 3
                    return b"", b"No help topic for 'version'\n"
                return GOBUSTER_382, b""
            if self.tool == "dig":
                return (b"", b"DiG 9.20.4-Debian\n") if arguments == ["-v"] else (DIG, b"")
            if self.tool == "ldapsearch":
                if arguments == ["-VV"]:
                    return b"", b"ldapsearch: @(#) $OpenLDAP: ldapsearch 2.6.9 (x) $\n"
                return LDIF, b""
            raise AssertionError(f"Unexpected tool {self.tool}")

        def kill(self):
            self.killed = True
            self.returncode = -9

    def which(tool):
        if tool in missing:
            return None
        return fake_binary(tool)

    monkeypatch.setattr("shutil.which", which)
    monkeypatch.setattr(subprocess, "Popen", Process)
    return calls


def fake_sockets(monkeypatch, responses):
    """Serve canned bytes per port and record every connection and byte sent."""
    log = []

    class Socket:
        def __init__(self, *args):
            self.pending = b""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def settimeout(self, value):
            pass

        def connect(self, address):
            log.append(("connect", address))
            value = responses.get(address[1], TimeoutError())
            if isinstance(value, BaseException):
                raise value
            self.pending = value

        def sendall(self, data):
            log.append(("send", data))

        def recv(self, size):
            chunk, self.pending = self.pending[:size], self.pending[size:]
            return chunk

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getpeercert(self, binary_form=False):
            return b"fictional-certificate"

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TEST-CIPHER", "TLSv1.3", 128)

    class Context:
        def __init__(self, protocol):
            pass

        def wrap_socket(self, raw, server_hostname=None):
            return Connection()

    monkeypatch.setattr(probes.socket, "socket", Socket)
    monkeypatch.setattr(tls.ssl, "SSLContext", Context)
    return log


def invoke(args, **kwargs):
    """Run the CLI. These flows were written for the 16-port profile without version detection.

    ``scan`` now defaults to all 65,535 ports followed by ``nmap -sV`` (covered in
    test_exhaustive_scan.py), so a scan here that does not choose keeps the old pair.
    """
    args = list(args)
    if args[:1] == ["scan"]:
        if "--profile" not in args:
            args += ["--profile", "tcp-basic"]
        if "--service-detection" not in args and "--no-service-detection" not in args:
            args.append("--no-service-detection")
    return CliRunner().invoke(app, args, **kwargs)


def verify_package(path):
    with zipfile.ZipFile(path) as archive:
        lines = archive.read("SHA256SUMS").decode().splitlines()
        assert len(lines) == len(archive.namelist()) - 1
        for line in lines:
            expected, name = line.split("  ", 1)
            assert digest(archive.read(name)) == expected
        return archive.namelist()


# --- Regression: audit completion on Kali ---------------------------------------------


def test_explicit_command_records_complete_audit_without_prompts(tmp_path, monkeypatch):
    """No prompt is shown; the command output is captured and its completion recorded."""
    root = init_workspace(tmp_path / "work")
    fake_sockets(monkeypatch, {443: b""})
    result = invoke(["tls", TARGET, "--port", "443", "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "audit completion could not be recorded" not in result.stderr
    assert "[y/N]" not in result.output and "Proceed" not in result.output
    event = read_events(root)[0]
    assert event["status"] == "completed" and event["return_code"] == 0
    assert "this command is the authorization" in event["stdout"]


def test_tee_records_only_accepted_writes():
    text = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    tee = audit._Tee(text)
    with pytest.raises(TypeError):
        tee.write(b"")
    tee.write("shown")
    assert tee.parts == ["shown"]
    binary = audit._Tee(io.BytesIO())
    binary.write(b"")
    binary.write(b"raw\xff")
    assert "".join(binary.parts) == "raw\\xff"


def test_evidence_listing_failure_is_reported_not_hidden(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")

    def broken(*args):
        raise ImportDataError("database unreadable")

    monkeypatch.setattr(audit, "list_rows", broken)
    result = invoke(["analyze", "--help", "-w", str(root)])
    assert result.exit_code == audit.AUDIT_FAILURE_EXIT
    assert "NOT fully documented" in result.stderr
    event = read_events(root)[0]
    assert event["status"] == "audit-incomplete" and "database unreadable" in event["audit_error"]


# --- Regression: Gobuster 3.8.2 --------------------------------------------------------


def test_gobuster_382_version_detection(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    assert web.detect_version(root, TARGET, "gobuster") == "gobuster version 3.8.2"
    assert [call[0][1:] for call in calls] == [["--version"]]
    event = read_events(root)[0]
    assert event["arguments"] == ["--version"] and event["version"] == "gobuster version 3.8.2"


def test_gobuster_legacy_version_fallback_and_unknown_version(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")

    def legacy(process, arguments):
        if arguments == ["--version"]:
            process.returncode = 1
            return b"", b"Error: unknown flag: --version\n"
        if arguments == ["version"]:
            process.returncode = 0
            return b"3.6\n", b""

    fake_tools(monkeypatch, b"", behaviour=legacy)
    assert web.detect_version(root, TARGET, "gobuster") == "3.6"

    def unknown(process, arguments):
        process.returncode = 3
        return b"", b"No help topic for 'version'\n"

    fake_tools(monkeypatch, b"", behaviour=unknown)
    with pytest.raises(ExecutionError, match="Cannot determine gobuster version"):
        web.detect_version(root, TARGET, "gobuster")


def test_gobuster_382_output_is_imported_without_head_sizes(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    parsed = gobuster.parse(GOBUSTER_382, f"http://{TARGET}")
    assert [item.path for item in parsed.resources] == [
        "/admin",
        "/.htaccess",
        "/Finished",
        "/a-very-long-directory-name",
    ]
    assert parsed.resources[0].redirect == "http://outside.test/admin/"
    assert all(item.url.startswith(f"http://{TARGET}/") for item in parsed.resources)
    with pytest.raises(ImportDataError):
        gobuster.parse(b"http://outside.test/x (Status: 200) [Size: 1]\n", f"http://{TARGET}")
    fake_tools(monkeypatch, b"")
    result = web.run(
        root,
        TARGET,
        "gobuster",
        "directories",
        url=f"http://{TARGET}",
        words=b"admin\n",
        authorized=True,
    )
    outcome = web.import_result(root, "gobuster", f"http://{TARGET}", result)
    assert original_evidence(root, outcome.identifier) == GOBUSTER_382
    assert [row[2] for row in list_rows(root, "resources")] == [""] * 4
    assert "--quiet" not in read_events(root)[0]["arguments"]


def test_gobuster_arguments_are_closed():
    origin = "https://192.0.2.10"
    options = web.DirOptions(
        method="GET", threads=5, extensions=("php",), exclude_status=(403,), exclude_length=(12,)
    )
    arguments = web.plan("gobuster", "directories", origin, Path("words"), options)
    assert arguments[arguments.index("--status-codes-blacklist") + 1] == "403,404"
    assert arguments[arguments.index("--exclude-length") + 1] == "12"
    assert "--no-tls-validation" in arguments and "--follow-redirect" not in arguments
    for invalid in (
        web.DirOptions(method="POST"),
        web.DirOptions(threads=web.MAX_THREADS + 1),
        web.DirOptions(threads=0),
        web.DirOptions(delay_ms=-1),
        web.DirOptions(extensions=("php;id",)),
        web.DirOptions(exclude_length=(0,)),
        web.DirOptions(exclude_status=(9999,)),
    ):
        with pytest.raises(ExecutionError):
            invalid.validate()
    with pytest.raises(ExecutionError, match="max-requests"):
        web.DirOptions(extensions=("a", "b"), max_requests=100_000).requests(40_000)
    assert web.DirOptions(extensions=("a", "b")).requests(40_000) == 120_000
    assert web.DirOptions().timeout(1) == web.AUTO_TIMEOUT[0]
    assert web.DirOptions(threads=1).timeout(1_000_000) == web.AUTO_TIMEOUT[1]
    assert web.DirOptions(time_limit=900).timeout(5) == 900


def test_gobuster_request_errors_and_timeout_keep_partial_results(tmp_path, monkeypatch):
    words = tmp_path / "words.txt"
    words.write_text("admin\n")

    def errors(process, arguments):
        if process.tool == "gobuster" and arguments[0] == "dir":
            return b"admin (Status: 200) [Size: 0]\n", b"[ERROR] error on word x: refused\n"

    fake_tools(monkeypatch, b"", behaviour=errors)
    root = init_workspace(tmp_path / "errors")
    args = ["web", TARGET, "--url", f"http://{TARGET}", "--wordlist", str(words), "-w"]
    result = invoke([*args, str(root)])
    assert result.exit_code == 1 and "results are incomplete" in result.output
    assert "partial" in result.output and len(list_rows(root, "imports")) == 2

    def timeout(process, arguments):
        if process.tool == "gobuster" and arguments[0] == "dir":
            if not process.killed:
                raise subprocess.TimeoutExpired("gobuster", 1)
            return b"admin (Status: 200) [Size: 0]\ntrunc", b""

    fake_tools(monkeypatch, b"", behaviour=timeout)
    root = init_workspace(tmp_path / "timeout")
    result = invoke([*args, str(root)])
    assert result.exit_code == 1 and "timed out" in result.output
    assert original_evidence(root, 2).endswith(b"trunc")
    assert [row[0] for row in list_rows(root, "resources")] == [
        f"http://{TARGET}",
        f"http://{TARGET}/admin",
    ]
    event = next(e for e in read_events(root) if e.get("operation") == "directories")
    assert event["status"] == "timeout" and event["import_status"] == "partial"


def test_wordlists_accept_common_formats_and_bound_size(tmp_path):
    path = tmp_path / "words.txt"
    path.write_bytes(b"# comment\n\nadmin\ncgi-bin/\n.git/HEAD\n@\n")
    assert web.read_wordlist(path) == b"admin\ncgi-bin/\n.git/HEAD\n@\n"
    path.write_bytes(b"admin\nProgram Files\n../x\n")
    with pytest.raises(ExecutionError, match="line 3"):
        web.read_wordlist(path)
    prepared = wordlist.prepare(path)
    assert prepared.entries == 2 and prepared.rejected_total == 1
    path.write_bytes(b"a\n" * 3 + b"b\n" * 3)
    assert wordlist.prepare(path).entries == 2
    path.write_bytes(b"".join(b"w%d\n" % number for number in range(60_000)))
    assert wordlist.prepare(path).entries == 60_000
    with pytest.raises(ExecutionError, match="max-requests"):
        wordlist.prepare(path, max_requests=50_000)


# --- Selection and protocol parsing ------------------------------------------------------


def test_selection_uses_only_open_ports_and_limits_activity():
    observations = nmap.parse(
        nmap_xml([(80, "http"), (443, "https"), (22, "ssh")], [(445, "microsoft-ds")])
    )
    ports = selection.open_tcp_ports(observations, TARGET)
    assert [number for number, _ in ports] == [22, 80, 443]
    assert selection.open_tcp_ports(observations, "192.0.2.99") == []
    steps, omitted = selection.select(ports)
    assert [(step.kind, step.port, step.scheme) for step in steps] == [
        ("web", 80, "http"),
        ("web", 443, "https"),
        ("tls", 443, None),
        ("greeting", 22, None),
    ]
    assert not omitted
    steps, _ = selection.select(
        ports, skip=frozenset({"greeting"}), covered=frozenset({("web", 80), ("tls", 443)})
    )
    assert [(step.kind, step.port) for step in steps] == [("web", 443)]
    many = [(number, "http") for number in range(1000, 1054)]
    steps, omitted = selection.select(many)
    assert len(steps) == selection.MAX_PER_KIND and len(omitted) == 22


@pytest.mark.parametrize(
    "domain", ["-x", "+trace", "@192.0.2.99", "a b.test", "example.test;id", "a..b", ""]
)
def test_dns_domain_cannot_inject_options(domain):
    with pytest.raises(ExecutionError):
        protocols.plan(TARGET, "dns", "soa", 53, domain or None)


def test_protocol_plans_and_parsers():
    arguments = protocols.plan(TARGET, "dns", "reverse", 53)
    assert arguments[:2] == ("-r", f"@{TARGET}") and "+norecurse" in arguments
    assert "AXFR" not in " ".join(protocols.plan(TARGET, "dns", "ns", 53, "example.test"))
    with pytest.raises(ExecutionError):
        protocols.plan(TARGET, "dns", "axfr", 53, "example.test")
    ldap = protocols.plan("2001:db8::10", "ldap", "rootdse", 389)
    assert "ldap://[2001:db8::10]:389" in ldap and ldap[ldap.index("-s") + 1] == "base"
    assert "-D" not in ldap and "-w" not in ldap
    assert ("answer", "10.2.0.192.in-addr.arpa. 300 IN PTR lab.example.test.") in (
        protocols.parse_dig(DIG)
    )
    assert protocols.parse_ldif(LDIF) == [
        ("namingContexts", "DC=lab,DC=test"),
        ("supportedLDAPVersion", "3"),
        ("dnsHostName", "dc.lab.test"),
    ]
    with pytest.raises(ImportDataError):
        protocols.parse_dig(b"connection timed out")


def test_smb_negotiation_and_greeting_parsing():
    request = probes.smb_request(bytes(16))
    assert int.from_bytes(request[:4], "big") == len(request) - 4 == 64 + 36 + 8
    attributes = dict(probes.parse_smb(smb_response()))
    assert attributes["dialect"] == "SMB 3.0.2" and attributes["signing_required"] == "yes"
    assert dict(probes.parse_smb(smb_response(mode=1)))["signing_required"] == "no"
    with pytest.raises(ImportDataError):
        probes.parse_smb(b"\x00\x00\x00\x04\xffSMB")
    greeting = dict(probes.parse_greeting(b"SSH-2.0-Lab\x1b\r\n"))
    assert greeting["greeting"] == "SSH-2.0-Lab." and greeting["protocol_from_greeting"] == "SSH"
    assert "protocol_from_greeting" not in dict(probes.parse_greeting(b"220 ready\r\n"))


def test_socket_queries_require_authorization_and_audit(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    log = fake_sockets(monkeypatch, {22: b"SSH-2.0-Lab\r\n"})
    with pytest.raises(ExecutionError, match="authorization"):
        probes.run(root, TARGET, 22, "greeting")
    monkeypatch.setattr(
        probes, "record_event", lambda *a, **k: (_ for _ in ()).throw(OSError("audit"))
    )
    with pytest.raises(ExecutionError, match="not started"):
        probes.run(root, TARGET, 22, "greeting", authorized=True)
    assert not log


def test_greeting_sends_nothing_and_repeats_are_not_failures(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    log = fake_sockets(monkeypatch, {22: b"SSH-2.0-Lab\r\n"})
    args = ["banner", TARGET, "--port", "22", "-w", str(root)]
    for _ in range(2):
        result = invoke(args)
        assert result.exit_code == 0, (result.output, result.exception)
    assert "identical to import #1" in " ".join(result.output.split())
    assert not [item for item in log if item[0] == "send"]
    assert original_evidence(root, 1) == b"SSH-2.0-Lab\r\n"
    assert len(list_rows(root, "imports")) == 1


def test_repeated_tls_query_reuses_the_import(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_sockets(monkeypatch, {443: b""})
    args = ["tls", TARGET, "--port", "443", "-w", str(root)]
    for _ in range(2):
        result = invoke(args)
        assert result.exit_code == 0, (result.output, result.exception)
    assert len(list_rows(root, "imports")) == 1


# --- Integrated scan ---------------------------------------------------------------------

ALL_OPEN = [(22, "ssh"), (53, "domain"), (80, "http"), (389, "ldap"), (445, "microsoft-ds")]
SOCKETS = {22: b"SSH-2.0-Lab\r\n", 445: smb_response()}


def test_integrated_scan_from_any_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LDAPURI", "ldap://outside.test")
    monkeypatch.setenv("https_proxy", "http://outside.test:3128")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    words = tmp_path / "words.txt"
    words.write_text("admin\n")
    calls = fake_tools(monkeypatch, nmap_xml(ALL_OPEN, [(443, "https")], common=True))
    log = fake_sockets(monkeypatch, SOCKETS)
    result = invoke(["scan", TARGET, "--profile", "tcp-common", "--wordlist", str(words)])
    assert result.exit_code == 0, (result.output, result.exception, result.stderr)
    root = tmp_path / "home" / f"ip-{TARGET}"
    assert not list(elsewhere.iterdir())
    kinds = [row[1] for row in list_rows(root, "imports")]
    assert sorted(kinds) == sorted(
        # HEAD, GET /, robots.txt and OPTIONS. No content file, script or source map is read.
        ["nmap", *["curl"] * 4, "gobuster", "greeting", "smb", "ldap", "dns"]
    )
    # Every request stays on the authorized address, without proxies or client LDAP settings.
    # 137 is the NetBIOS node status request that goes with an open SMB port.
    assert {item[1] for item in log if item[0] == "connect"} == {
        (TARGET, 22),
        (TARGET, 137),
        (TARGET, 445),
    }
    for command, options in calls:
        assert options["shell"] is False and "outside.test" not in " ".join(command)
        if Path(command[0]).stem != "nmap":
            assert not {key.lower() for key in options["env"]} & {"https_proxy", "ldapuri"}
    events = read_events(root)
    invocation = events[1] if events[0].get("operation") == "create-workspace" else events[0]
    command = next(e for e in events if e.get("arguments", [None])[0] == "scan")
    assert invocation and command["status"] == "completed" and command["return_code"] == 0
    assert "Follow-up queries selected" in command["stdout"]
    assert len(command["evidence"]) == 10
    approvals = [e for e in events if e.get("operation") == "authorization"]
    assert [e["authorization"] for e in approvals] == ["explicit-command"] * 2
    assert all(e["plan"] for e in approvals)
    for event in events:
        if event.get("tool") not in (None, "ZeroScope"):
            # The NetBIOS request gets no answer from the double; silence is not a failed scan.
            expected = "timeout" if event.get("operation") == "netbios" else "completed"
            assert event["status"] == expected and event["arguments"], event
            for entry in event["generated_files"]:
                assert digest(Path(entry["path"]).read_bytes()) == entry["sha256"]
    view = read_view(root, TARGET)
    assert view.freshness == "Up to date"
    counts = summary(view)
    # SSH, DNS, HTTP, LDAP and SMB2 answered in their protocol: identified, not just labelled.
    assert counts["Identified services"] == 5 and counts["Port-based labels (open ports)"] == 0
    assert counts["Service query responses"] == 4
    shown = invoke(["target", "show", TARGET, "-w", str(root)])
    assert "SSH-2.0-Lab" in shown.output and "SMB 3.0.2" in shown.output
    assert "DC=lab,DC=test" in shown.output
    assert "Respuestas de consultas" in invoke(["report", "-w", str(root)]).output
    listed = invoke(["findings", "-w", str(root)])
    assert listed.exit_code == 0 and "SMB2 negotiation" in listed.output
    for private in (True, False):
        package = tmp_path / f"audit-{private}.zip"
        export_package(root, package, private=private)
        names = verify_package(package)
        assert any(name.startswith("evidence/external/greeting-") for name in names) == private


def test_dry_run_makes_no_connection_and_creates_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    # conftest blocks sockets and processes; any attempt would fail this test.
    for args in (
        ["scan", TARGET],
        ["web", TARGET, "--url", f"http://{TARGET}", "--get"],
        ["tls", TARGET, "--port", "443"],
        ["banner", TARGET, "--port", "21"],
        ["smb", TARGET],
        ["dns", TARGET, "--domain", "example.test"],
        ["ldap", TARGET],
    ):
        result = invoke([*args, "--dry-run"])
        assert result.exit_code == 0, (args, result.output, result.exception)
        assert "Dry run" in result.output
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "target", ["192.0.2.0/24", "example.test", "192.0.2.10,192.0.2.11", "192.0.2.10 -sV"]
)
def test_refused_scan_creates_nothing(tmp_path, monkeypatch, target):
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    result = invoke(["scan", target])
    assert result.exit_code != 0
    assert not list(tmp_path.iterdir())


def test_scan_never_asks_questions_and_authorizes_each_stage_by_command(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    fake_sockets(monkeypatch, SOCKETS)
    # An empty stdin would abort any prompt; the flow must not need one.
    result = invoke(["scan", TARGET, "-w", str(root)], input="")
    assert result.exit_code == 0, (result.output, result.exception)
    for text in ("[y/N]", "[Y/n]", "Proceed", "Authorize?", "cancelled", "not authorized"):
        assert text not in result.output
    assert {Path(call[0][0]).stem for call in calls} >= {"nmap", "curl"}
    decisions = [
        e["authorization"] for e in read_events(root) if e.get("operation") == "authorization"
    ]
    assert decisions == ["explicit-command", "explicit-command"]


def test_ports_only_and_skip(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN[:3]))
    result = invoke(["scan", TARGET, "--ports-only", "-w", str(root)])
    assert result.exit_code == 0 and "Follow-up queries selected" not in result.output
    other = init_workspace(tmp_path / "other")
    result = invoke(
        ["scan", TARGET, "--skip", "web", "--skip", "greeting", "--skip", "dns", "-w", str(other)],
    )
    assert result.exit_code == 0 and "No additional descriptive queries" in result.output
    assert invoke(["scan", TARGET, "--skip", "exploit", "-w", str(other)]).exit_code != 0


def test_one_failure_and_missing_dependency_keep_other_results(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, nmap_xml(ALL_OPEN, common=True), missing=("dig",))
    fake_sockets(monkeypatch, {445: smb_response()})  # the SSH greeting times out
    result = invoke(["scan", TARGET, "--profile", "tcp-common", "-w", str(root)])
    assert result.exit_code == 1, (result.output, result.exception)
    assert "dig is not available" in result.output and "timed out" in result.output
    assert sorted({row[1] for row in list_rows(root, "imports")}) == [
        "curl",
        "ldap",
        "nmap",
        "smb",
    ]
    assert "skipped" in result.output


def test_missing_optional_dependency_alone_is_not_a_failure(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, nmap_xml([(53, "domain")]), missing=("dig",))
    result = invoke(["scan", TARGET, "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "skipped" in result.output


def test_https_is_identified_by_response(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")

    def only_tls(process, arguments):
        if process.tool == "curl" and arguments[-1].startswith("http://"):
            process.returncode = 52
            return b"", b"curl: (52) Empty reply from server\n"

    calls = fake_tools(monkeypatch, nmap_xml([(8080, "http-proxy")]), behaviour=only_tls)
    fake_sockets(monkeypatch, {8080: b""})  # HTTPS on an unusual port also gets a TLS handshake
    result = invoke(["scan", TARGET, "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "8080/tcp" in result.output and "Protocol confirmed" in result.output
    assert f"https://{TARGET}:8080" in result.output
    assert any(e.get("operation") == "tls-handshake" for e in read_events(root))
    urls = [call[0][-1] for call in calls if Path(call[0][0]).stem == "curl" and "--" in call[0]]
    assert urls[0] == f"http://{TARGET}:8080"
    assert all(url.startswith(f"https://{TARGET}:8080") for url in urls[1:])
    assert all("--insecure" in call[0] for call in calls if call[0][-1].startswith("https://"))


def test_interrupted_follow_up_retains_earlier_results(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    fake_tools(monkeypatch, nmap_xml([(22, "ssh"), (445, "microsoft-ds")]))
    log = fake_sockets(monkeypatch, {22: KeyboardInterrupt(), 445: smb_response()})
    result = invoke(["scan", TARGET, "-w", str(root)])
    assert result.exit_code == 130, (result.output, result.exception)
    assert "Interrupted" in result.output
    assert {item[1][1] for item in log if item[0] == "connect"} == {22}
    assert [row[1] for row in list_rows(root, "imports")] == ["nmap"]
    command = read_events(root)[0]
    assert command["status"] == "interrupted" and command["return_code"] == 130
    assert read_view(root).freshness == "Up to date"


def test_one_open_port_produces_little_noise(tmp_path):
    root = init_workspace(tmp_path / "work")
    closed = [(number, "label") for number in (21, 25, 53, 80, 110, 139, 143, 443, 445)]
    xml = nmap_xml([(22, "ssh")], closed)
    save_import(
        root, "nmap", tmp_path / "scan.xml", xml, "zeroscope:port-label:tcp-basic", nmap.parse(xml)
    )
    assert analyze(root) == 2
    assert {row["rule"] for row in read_findings(root)} == {"open_ports", "identified_services"}
    counts = summary(read_view(root))
    assert counts["Identified services"] == 0 and counts["Port-based labels (open ports)"] == 1
    assert len(read_view(root).data["ports"]) == 10  # the inventory itself is complete


def test_concurrent_executions_are_refused(tmp_path):
    root = init_workspace(tmp_path / "work")
    with execution_lock(root):
        with pytest.raises(ExecutionError, match="Another ZeroScope execution"):
            with execution_lock(root):
                pass
    with execution_lock(root):
        pass


def test_doctor_without_workspace_runs_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    calls = fake_tools(monkeypatch, b"")
    result = invoke(["doctor"])
    assert result.exit_code == 0, (result.output, result.exception)
    assert not calls and "Disabled by design" in result.output and not list(tmp_path.iterdir())
    root = init_workspace(tmp_path / "work")
    result = invoke(["doctor", "-w", str(root)])
    assert result.exit_code == 0 and "gobuster version 3.8.2" in result.output
    assert "DiG 9.20.4" in result.output and "ldapsearch 2.6.9" in result.output
