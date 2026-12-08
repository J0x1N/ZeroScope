"""Controlled identification, UDP, protocol metadata, load budget, resume and derived views.

Tools and sockets are doubles; scripts/lab exercises the same operations against real services.
"""

import struct
from pathlib import Path

import pytest
from conftest import FICTIONAL_PROBES
from test_exhaustive_scan import (
    OPEN,
    SERVICES,
    invoke,
    lab,
    nmap_runs,
    probed,
    scanner,
    summary_event,
)
from test_integrated import TARGET

from zeroscope.cli.session import Record, settle
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import budget, metadata, nmapdata, ports, selection, sensitive
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution.nmap import ExecutionError, Result
from zeroscope.overview import webcontent, windows
from zeroscope.overview.build import build
from zeroscope.overview.model import PortRow, WebOrigin


@pytest.fixture
def root(tmp_path):
    return init_workspace(tmp_path / "work")


# --- Controlled version detection -------------------------------------------------------------


def test_only_reviewed_probes_reach_the_data_directory():
    text, kept, removed = nmapdata.reduce(
        FICTIONAL_PROBES.replace("match ssh", "fallback GetRequest,DistCCD\nmatch ssh")
        + "Probe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\n"
    )
    assert "Exclude T:9100-9107" in text and "Probe TCP NULL" in text
    assert "DistCCD" not in text and "SNMPv1public" not in text and "compile" not in text
    assert "fallback GetRequest\n" in text
    assert len(kept) == 2 and len(removed) == 2


def test_prepared_data_directory_has_no_script(root):
    directory = nmapdata.prepare(root, "nmap")
    script_db = Path(directory.path) / "scripts" / "script.db"
    lines = script_db.read_text().splitlines()
    assert all(line.startswith("--") for line in lines if line)
    assert "DistCCD" not in (Path(directory.path) / "nmap-service-probes").read_text("latin-1")


def test_identification_is_refused_if_nmap_still_finds_a_script(root, monkeypatch):
    def behaviour(process, arguments):
        if "--script-help" in arguments:
            return b"Starting Nmap\n\nrpc-grind\nCategories: version\n", b""
        return scanner(OPEN, SERVICES)(process, arguments)

    calls = lab(monkeypatch, behaviour)
    result = invoke("scan", TARGET, "-w", str(root))
    assert "Nmap still finds version scripts" in " ".join(result.output.split())
    assert nmap_runs(calls, versions=True) == []
    steps = {item["step"]: item["status"] for item in summary_event(root)["steps"]}
    assert steps["nmap service-detection"] == "failed"


def test_version_detection_and_udp_use_the_reduced_data(root, monkeypatch):
    calls = lab(monkeypatch, scanner(OPEN, SERVICES))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    version = [args for args, _ in calls if "-sV" in args]
    assert version and all("--datadir" in args for args in version)
    assert all("--script" not in args and "-sC" not in args for args, _ in calls if "-sV" in args)


# --- Sensitive services -----------------------------------------------------------------------


def test_sensitive_services_get_no_follow_up_query():
    for number in (9100, 502, 1883):
        assert sensitive.reason(number)
    assert sensitive.reason(8080, "jetdirect")
    assert sensitive.reason(22, "ssh") is None
    open_ports = [(22, "ssh"), (9100, "jetdirect"), (5000, "upnp")]
    steps, omitted = selection.select(
        open_ports,
        skip=frozenset(),
        covered=frozenset(),
        identified={5000: "modbus"},
        probe_unknown=True,
    )
    assert {step.port for step in [*steps, *omitted]} == {22}
    left = selection.left_alone(open_ports, {5000: "modbus"})
    assert sorted(port for port, _ in left) == [5000, 9100]


# --- UDP --------------------------------------------------------------------------------------


def udp_xml(states: dict[int, str]) -> bytes:
    listed = "".join(
        f'<port protocol="udp" portid="{number}"><state state="{state}"/></port>'
        for number, state in states.items()
    )
    spec = ",".join(map(str, nmap_execution.UDP_PORTS))
    return (
        '<nmaprun scanner="nmap" start="1900000000">'
        f'<scaninfo type="udp" protocol="udp" numservices="{len(nmap_execution.UDP_PORTS)}" '
        f'services="{spec}"/><host><status state="up"/>'
        f'<address addr="{TARGET}" addrtype="ipv4"/><ports>{listed}</ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


STATES = {53: "open", 123: "closed", 161: "open|filtered", 500: "filtered"}


@pytest.mark.parametrize(
    ("port", "name", "expected"),
    [
        (445, "netbios-ssn", True),  # how Nmap names Samba
        (445, "microsoft-ds", True),
        (4445, "netbios-ssn", True),
        (139, "netbios-ssn", False),
        (445, "http", False),
    ],
)
def test_smb_follows_what_answered(port, name, expected):
    steps, _ = selection.select(
        [(port, "x")],
        skip=frozenset(),
        covered=frozenset(),
        identified={port: name},
        probe_unknown=False,
    )
    assert any(step.kind == "smb" for step in steps) is expected


def test_udp_plan_is_bounded_and_never_detects_versions():
    selected = nmap_execution.plan(TARGET, "udp-common")
    arguments = list(selected.arguments)
    assert "-sU" in arguments and "-sV" not in arguments and "-sC" not in arguments
    spec = arguments[arguments.index("-p") + 1]
    assert ports.count(ports.parse(spec)) == len(nmap_execution.UDP_PORTS) <= 30
    assert int(arguments[arguments.index("--max-rate") + 1]) <= nmap_execution.UDP_MAX_RATE


def test_udp_states_stay_apart_and_silence_is_not_closed(root, monkeypatch):
    def behaviour(process, arguments):
        if process.tool == "nmap" and "-sU" in arguments:
            return udp_xml(STATES), b""
        return scanner(OPEN, SERVICES)(process, arguments)

    lab(monkeypatch, behaviour)
    result = invoke("scan", TARGET, "--udp", "-w", str(root))
    assert result.exit_code == 0, result.output
    coverage = summary_event(root)["udp"]
    assert coverage["status"] == "completed" and coverage["open"] == [53]
    assert coverage["states"] == {state: 1 for state in STATES.values()}
    data = build(root)
    states = {row.number: row.state for row in data.ports if row.protocol == "udp"}
    assert states == STATES
    assert data.stats.closed != 0 and not any(row.step == "UDP ports" for row in data.coverage)
    text = " ".join(invoke("summary", "-w", str(root)).output.split())
    assert "2 tcp · 1 udp" in text and "53/udp" in text
    assert "1 open|filtered (161)" in text and "it is not closed" in text


def test_udp_without_privileges_is_skipped_with_a_manual_command(root, monkeypatch):
    def behaviour(process, arguments):
        if process.tool == "nmap" and "-sU" in arguments:
            process.returncode = 1
            return b"", b"You requested a scan type which requires root privileges.\nQUITTING!\n"
        return None

    calls = lab(monkeypatch, behaviour)
    monkeypatch.setattr(nmap_execution, "needs_privileges", lambda result: True)
    result = invoke("udp", TARGET, "-w", str(root))
    assert "ZeroScope does not elevate" in " ".join(result.output.split())
    assert not any("sudo" in str(item) for args, _ in calls for item in args)
    assert summary_event(root)["udp"]["status"] == "skipped"


def test_the_privilege_refusal_is_recognised():
    refused = Result(b"", b"... requires root privileges.", 1, "failed", "e", ())
    assert nmap_execution.needs_privileges(refused)
    assert not nmap_execution.needs_privileges(Result(b"", b"", 0, "completed", "e", ()))


# --- Protocol metadata ------------------------------------------------------------------------


class Conversation:
    """A socket that answers each read with the next prepared bytes."""

    def __init__(self, *replies: bytes) -> None:
        self.replies = list(replies)
        self.sent = bytearray()

    def sendall(self, data):
        self.sent += data

    send = sendall

    def recv(self, size):
        return self.replies.pop(0) if self.replies else b""

    def settimeout(self, value):
        pass


def test_netbios_names_are_read_from_a_node_status_reply():
    names = b"FILESRV".ljust(15) + bytes([0]) + b"\x04\x00"
    names += b"LAB".ljust(15) + bytes([0]) + b"\x84\x00"
    reply = struct.pack(">H", 7) + b"\x84\x00" + bytes(8) + bytes(34) + bytes(10) + bytes([2])
    attributes = metadata.parse_netbios(reply + names + bytes.fromhex("0a0b0c0d0e0f"), 7)
    values = [value for name, value in attributes if name == "netbios_name"]
    assert values[0].startswith("FILESRV <00>") and "group" in values[1]
    assert ("mac_address", "0a-0b-0c-0d-0e-0f") in attributes
    with pytest.raises(metadata.ProtocolError):
        metadata.parse_netbios(reply + names, 8)


def test_rpc_dump_lists_programs_and_rejects_another_reply():
    entry = struct.pack(">5I", 1, 100003, 3, 6, 2049)
    reply = struct.pack(">6I", 9, 1, 0, 0, 0, 0) + entry + struct.pack(">I", 0)
    attributes = metadata.parse_rpc_dump(reply, 9)
    assert attributes == [("rpc_program", "nfs v3 tcp/2049")]
    with pytest.raises(metadata.ProtocolError):
        metadata.parse_rpc_dump(reply, 10)


def test_starttls_sends_only_the_capability_and_upgrade_commands():
    server = Conversation(
        b"220 mail.lab ESMTP\r\n",
        b"250-mail.lab\r\n250-AUTH PLAIN\r\n250 SIZE 1000\r\n",
    )
    exchange = metadata.Exchange()
    metadata.starttls(exchange, server, "smtp")
    assert bytes(server.sent).startswith(b"EHLO client.invalid\r\n")
    assert b"STARTTLS" not in server.sent and b"AUTH" not in server.sent
    assert exchange.tls is None


def test_rdp_negotiation_reads_the_selected_security_without_a_logon():
    confirm = bytes.fromhex("030000130ed000000000000200080000000000")
    server = Conversation(confirm)
    exchange = metadata.Exchange()
    metadata.rdp(exchange, server)
    assert ("rdp_security_selected", "standard RDP security") in exchange.attributes
    assert bytes(server.sent) == metadata.RDP_REQUEST


# --- Ledger, budget and resume ----------------------------------------------------------------


def test_one_status_per_operation():
    def records(*statuses):
        return [Record("step", status, "why") for status in statuses]

    assert settle(records("completed", "completed")) == ("completed", "")
    assert settle(records("completed", "failed"))[0] == "partial"
    assert settle(records("failed"))[0] == "failed"
    assert settle(records("completed", "interrupted"))[0] == "interrupted"
    assert settle(records("no response"))[0] == "no response"
    assert settle([])[0] == "pending"


def test_one_budget_gives_every_tool_its_ceiling():
    normal = budget.resolve()
    assert (normal.rate, normal.parallelism, normal.threads, normal.delay_ms) == (500, 32, 5, 10)
    low = budget.resolve("low")
    assert low.rate < normal.rate and low.connections <= 8 and low.pause > 0
    capped = budget.resolve(connections=2)
    assert capped.parallelism == 2 and capped.threads == 2
    # Workers never exceed the shared rate.
    slow = budget.resolve(rate=10, threads=5)
    assert slow.threads * 1000 / slow.delay_ms <= slow.rate
    for bad in ({"load": "turbo"}, {"connections": 0}, {"rate": 0}):
        with pytest.raises(ExecutionError):
            budget.resolve(**bad)


def test_low_load_reaches_nmap_and_is_recorded(root, monkeypatch):
    calls = lab(monkeypatch, scanner(OPEN, SERVICES))
    result = invoke("scan", TARGET, "--load", "low", "--max-connections", "3", "-w", str(root))
    assert result.exit_code == 0, result.output
    scans = [args for args, _ in calls if "-p" in args]
    assert all(args[args.index("--max-rate") + 1] == "100" for args in scans)
    assert all(args[args.index("--max-parallelism") + 1] == "3" for args in scans)
    assert summary_event(root)["load"]["nmap_parallelism"] == 3


def test_resume_keeps_identifications_through_a_second_resume(root, monkeypatch):
    calls = lab(monkeypatch, scanner(OPEN, SERVICES))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    first = summary_event(root)["discovery"]["service_detection"]["imports"]
    for _ in range(2):
        before = len(calls)
        result = invoke("scan", TARGET, "--resume", "-w", str(root))
        assert result.exit_code == 0, result.output
        assert nmap_runs(calls[before:]) == [] and nmap_runs(calls[before:], versions=True) == []
        assert summary_event(root)["discovery"]["service_detection"]["imports"] == first


def test_history_shows_what_changed_between_two_runs(root, monkeypatch):
    lab(monkeypatch, scanner(OPEN, SERVICES))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert build(root).changes is None
    lab(monkeypatch, scanner({**OPEN, 8000: "http-alt"}, {**SERVICES, 8000: probed("http")}))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    differences = build(root).changes
    assert any(line.startswith("tcp/8000 is open") for line in differences)
    assert "SINCE THE PREVIOUS RUN" in invoke("summary", "-w", str(root)).output


def test_unidentified_open_ports_make_the_enumeration_incomplete(root, monkeypatch):
    lab(monkeypatch, scanner({40000: "unknown"}))
    invoke("scan", TARGET, "-w", str(root))
    warnings = " ".join(build(root).warnings)
    assert "not identified (40000)" in warnings and "not complete" in warnings


# --- Web content ------------------------------------------------------------------------------


PAGE = b"""<html><head><meta name="generator" content="Fictional 1.0">
<script src="/js/jquery-3.1.0.min.js"></script></head><body>
<!-- remember the staging copy -->
<a href="/known">k</a> <a href="admin/?id=3">a</a> <a href="javascript:alert(1)">j</a>
<a href="http://intranet.lab.example/x">o</a>
<form method="post" action="/login"><input name="user"><input type="password" name="pw"></form>
<script>fetch('/api/v2/items'); eval("never run")</script></body></html>"""


def content():
    response = webcontent.Response(
        f"http://{TARGET}/",
        200,
        "text/html",
        PAGE,
        headers=(("Set-Cookie", "PHPSESSID=topsecret; Path=/; HttpOnly"),),
    )
    return webcontent.analyze(f"http://{TARGET}", TARGET, [response], {"/": "200", "/known": "403"})


def test_references_are_kept_apart_from_observed_paths():
    found = content()
    links = {item.value: item.observed for item in found.links}
    assert links == {"/known": "403", "/admin/?id=3": None}
    assert [item.value for item in found.api] == ["/api/v2/items"]
    assert [item.value for item in found.external] == ["http://intranet.lab.example/x"]
    assert found.hostnames == [("intranet.lab.example", "URL on /")]
    form = found.forms[0]
    assert (form.method, form.action, form.asks_password) == ("POST", "/login", True)
    assert set(found.parameters) == {"id", "user", "pw"}
    assert ("generator", "Fictional 1.0") in found.metadata
    assert found.comments == [("/", "remember the staging copy")]


def test_indications_name_their_evidence_and_cookie_values_are_dropped():
    found = content()
    indications = dict(found.indications)
    assert indications["PHP"] == "cookie name PHPSESSID" and "jquery 3.1.0" in indications
    assert found.cookies == [("PHPSESSID", "HttpOnly; no Secure; Path=/")]
    assert "topsecret" not in repr(found)


def test_broken_or_binary_bodies_do_not_stop_the_analysis():
    for body in (b"<a href='/x'><![bogus", b"\x00\x01\x02", b"<" * 5000):
        response = webcontent.Response(f"http://{TARGET}/", 200, "text/html", body)
        webcontent.analyze(f"http://{TARGET}", TARGET, [response], {})


def test_imported_responses_are_analysed_locally(root, tmp_path):
    source = tmp_path / "manual.txt"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + PAGE)
    assert (
        invoke(
            "import", "curl", str(source), "--url", f"http://{TARGET}/", "-w", str(root)
        ).exit_code
        == 0
    )
    data = build(root)
    assert data.web[0].content.forms
    assert any(item.kind == "form" for item in data.highlights)
    assert "referenced, unverified" in invoke("summary", "-w", str(root)).output


# --- Windows and directory view ---------------------------------------------------------------


def row(number: int, confirmed: bool = False) -> PortRow:
    return PortRow(number, "tcp", "open", "x", confirmed)


def answer(probe: str, port: int, name: str, value: str) -> dict:
    return {"probe": probe, "port": port, "name": name, "value": value}


def test_ports_alone_never_make_a_domain_controller():
    found = windows.build([row(88), row(389), row(445)], [], [], [])
    assert "do not establish" in found.statement and not found.domains
    assert any("tcp/88" in item for item in found.pending)
    assert windows.build([row(22), row(80)], [], [], [WebOrigin("http://x", 80)]) is None


def test_directory_facts_come_from_declared_attributes():
    responses = [
        answer("ldap-rootdse", 389, "defaultNamingContext", "DC=lab,DC=example"),
        answer("ldap-rootdse", 389, "namingContexts", "CN=Configuration,DC=lab,DC=example"),
        answer("ldap-rootdse", 389, "dnsHostName", "dc1.lab.example"),
        answer("ldap-rootdse", 389, "domainControllerFunctionality", "7"),
        answer("smb2-negotiate", 445, "signing_required", "yes"),
    ]
    found = windows.build([row(389, True), row(445, True)], responses, [], [])
    assert [fact.value for fact in found.domains] == ["lab.example"]
    assert [fact.value for fact in found.computers] == ["dc1.lab.example"]
    assert "declares" in found.statement and "not verified" in found.statement
    assert found.smb == [("signing required", "yes")]


def test_a_plain_directory_server_is_not_called_a_controller():
    responses = [answer("ldap-rootdse", 389, "namingContexts", "dc=lab,dc=test")]
    found = windows.build([row(389, True)], responses, [], [])
    assert found.statement.startswith("A directory server answered")
    assert [fact.value for fact in found.domains] == ["lab.test"]


def test_windows_command_reads_only_the_workspace(root, monkeypatch):
    lab(monkeypatch, scanner({88: "kerberos-sec"}), sockets={})
    invoke("scan", TARGET, "--ports-only", "-w", str(root))
    result = invoke("windows", "-w", str(root))
    assert result.exit_code == 0, result.output
    assert "do not establish" in result.output.replace("\n", " ")
