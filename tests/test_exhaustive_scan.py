"""Exhaustive port discovery, version detection, load limits and honest coverage.

Every tool and socket is a double (see test_integrated); real services are exercised by
scripts/lab.
"""

import itertools
import subprocess
import sys
import time
import uuid

import pytest
from test_integrated import TARGET, fake_sockets, fake_tools
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import health, lock, ports, runtime, selection, web, wordlist
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution.nmap import ExecutionError
from zeroscope.findings.engine import read_findings
from zeroscope.overview.build import build
from zeroscope.parsers import nmap
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import list_rows, save_import
from zeroscope.ui import overview as overview_ui

SSH = (b"SSH-2.0-OpenSSH_9.6p1\r\n",)
BLOCKS = [
    "1-8192",
    "8193-16384",
    "16385-24576",
    "24577-32768",
    "32769-40960",
    "40961-49152",
    "49153-57344",
    "57345-65535",
]


STARTS = itertools.count(1_800_000_000)  # real XML carries its start time


def parse_ports(spec: str) -> list[int]:
    found = []
    for item in spec.split(","):
        low, _, high = item.partition("-")
        found.extend(range(int(low), int(high or low) + 1))
    return found


def document(spec: str, listed: str, closed: int = 0) -> bytes:
    count = len(parse_ports(spec))
    extra = f'<extraports state="closed" count="{closed}"/>' if closed else ""
    return (
        f'<nmaprun scanner="nmap" start="{next(STARTS)}">'
        f'<scaninfo type="connect" protocol="tcp" '
        f'numservices="{count}" services="{spec}"/><host><status state="up"/>'
        f'<address addr="{TARGET}" addrtype="ipv4"/><ports>{extra}{listed}</ports></host>'
        f'<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


def port_xml(number: int, service: str) -> str:
    return f'<port protocol="tcp" portid="{number}"><state state="open"/>{service}</port>'


def discovery_xml(spec: str, open_ports: dict[int, str]) -> bytes:
    inside = set(parse_ports(spec))
    listed = "".join(
        port_xml(number, f'<service name="{name}" method="table" conf="3"/>')
        for number, name in sorted(open_ports.items())
        if number in inside
    )
    found = sum(number in inside for number in open_ports)
    return document(spec, listed, len(inside) - found)


def version_xml(spec: str, services: dict[int, str]) -> bytes:
    listed = "".join(
        port_xml(number, services.get(number, '<service name="unknown" method="table"/>'))
        for number in parse_ports(spec)
    )
    return document(spec, listed)


def probed(name: str, extra: str = "") -> str:
    return f'<service name="{name}" method="probed" conf="10" {extra}/>'


def scanner(open_ports, services=None, *, block=None, version=None):
    """What the fake Nmap answers: one document per requested port list."""

    def behaviour(process, arguments):
        if process.tool != "nmap" or "--version" in arguments:
            return None
        if process.killed:
            return b"", b""
        spec = arguments[arguments.index("-p") + 1] if "-p" in arguments else "1-1000"
        if "-sV" in arguments:
            if version is not None:
                return version(process, spec)
            return version_xml(spec, services or {}), b""
        if block is not None:
            answer = block(process, spec)
            if answer is not None:
                return answer
        return discovery_xml(spec, open_ports), b""

    return behaviour


def invoke(*args):
    return CliRunner().invoke(app, list(args))


def nmap_runs(calls, *, versions=False):
    """The -p value of every Nmap scan, discovery or version detection."""
    return [
        args[args.index("-p") + 1]
        for args, _ in calls
        if "-p" in args and ("-sV" in args) is versions
    ]


def summary_event(root):
    return [e for e in read_events(root) if e.get("operation") == "run-summary"][-1]


def step(root, name):
    return next(item for item in summary_event(root)["steps"] if item["step"] == name)


@pytest.fixture
def root(tmp_path):
    return init_workspace(tmp_path / "work")


@pytest.fixture
def answering(monkeypatch):
    monkeypatch.setattr(health, "accepts", lambda target, port, timeout=5: True)


def lab(monkeypatch, behaviour, sockets=None):
    calls = fake_tools(monkeypatch, b"", behaviour=behaviour)
    fake_sockets(monkeypatch, sockets if sockets is not None else {2222: SSH[0]})
    return calls


OPEN = {2222: "EtherNetIP-1", 3000: "ppp"}
SERVICES = {
    2222: probed("ssh", 'product="OpenSSH" version="9.6p1"'),
    3000: probed("http", 'product="Node.js Express framework"'),
}


# --- Port ranges ------------------------------------------------------------------------------


def test_port_ranges_arithmetic():
    assert ports.from_ports([3, 1, 2, 9]) == ((1, 3), (9, 9))
    assert ports.merge([(5, 9), (1, 4), (20, 30), (25, 26)]) == ((1, 9), (20, 30))
    assert ports.subtract(ports.ALL, [(1, 8192), (100, 200)]) == ((8193, 65535),)
    assert ports.subtract([(1, 10)], [(3, 4), (8, 20)]) == ((1, 2), (5, 7))
    assert ports.subtract((), [(1, 5)]) == ()
    assert ports.count(ports.ALL) == 65535
    assert ports.spell(((1, 1), (3, 5), (9, 9)), limit=2) == "1,3-5,+1 more ranges"
    blocks = ports.split(ports.ALL, 8192)
    assert [ports.spell(block) for block in blocks] == BLOCKS
    assert sum(ports.count(block) for block in blocks) == 65535
    for bad in ((), ((0, 5),), ((5, 4),), ((1, 70000),), ((5, 9), (7, 12)), ((1.5, 2),)):
        with pytest.raises(ValueError):
            ports.check(bad)


# --- Closed Nmap operations -------------------------------------------------------------------


def test_every_nmap_plan_has_ceilings_and_no_minimum_rate():
    selected = nmap_execution.plan(TARGET, "tcp-full")
    arguments = selected.arguments
    assert arguments[arguments.index("--max-rate") + 1] == "500"
    assert arguments[arguments.index("--max-parallelism") + 1] == "32"
    assert not any(item.startswith(("--min-", "-T", "--script", "-sC", "-A")) for item in arguments)
    limited = nmap_execution.plan(TARGET, "tcp-basic", limits=nmap_execution.Limits(50, 4))
    assert limited.arguments[limited.arguments.index("--max-rate") + 1] == "50"
    for bad in (nmap_execution.Limits(0, 4), nmap_execution.Limits(10, 1000)):
        with pytest.raises(ExecutionError):
            nmap_execution.plan(TARGET, limits=bad)


def test_port_lists_are_only_for_blocks_and_version_detection():
    block = nmap_execution.plan(TARGET, "tcp-full", ports=((1, 8192),))
    assert "-sV" not in block.arguments and "1-8192" in block.arguments
    version = nmap_execution.plan(TARGET, "service-detection", ports=((22, 22), (3000, 3000)))
    assert "-sV" in version.arguments and "22,3000" in version.arguments
    assert "--script" not in version.arguments and "-sC" not in version.arguments
    with pytest.raises(ExecutionError, match="needs the open ports"):
        nmap_execution.plan(TARGET, "service-detection")
    with pytest.raises(ExecutionError, match="take a port list"):
        nmap_execution.plan(TARGET, "tcp-basic", ports=((1, 5),))
    with pytest.raises(ExecutionError, match="Invalid port list"):
        nmap_execution.plan(TARGET, "tcp-full", ports=((9, 1),))


def test_version_detection_is_not_a_scan_profile(root):
    result = invoke("scan", TARGET, "--profile", "service-detection", "-w", str(root))
    assert result.exit_code == 1 and "Unsupported scan profile" in result.output


# --- The default scan -------------------------------------------------------------------------


def test_default_scan_examines_every_port_and_identifies_unusual_ones(root, monkeypatch, answering):
    calls = lab(monkeypatch, scanner(OPEN, SERVICES))
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert nmap_runs(calls) == BLOCKS
    assert nmap_runs(calls, versions=True) == ["2222,3000"]
    requested = [args[-1] for args, _ in calls if "--head" in args]
    assert requested == [f"http://{TARGET}:3000"]  # 2222 is SSH: no web request there
    coverage = summary_event(root)["discovery"]
    assert (coverage["requested"], coverage["examined"]) == (65535, 65535)
    assert coverage["not_examined_ports"] == "" and len(coverage["imports"]) == 8
    assert coverage["service_detection"]["status"] == "completed"
    assert step(root, "greeting tcp/2222")["status"] == "completed"
    authorized = [
        line
        for event in read_events(root)
        if event.get("operation") == "authorization"
        for line in event["plan"]
    ]
    assert any("-sV" in line and "-p 2222,3000" in line for line in authorized)
    assert sum("-p " in line and "-sV" not in line for line in authorized) == 8
    data = build(root)
    assert data.stats.not_examined == 0 and data.stats.scanned == 65535
    assert data.stats.open == 2 and data.stats.closed == 65533
    rows = {row.number: row for row in data.ports}
    assert rows[3000].confirmed and rows[3000].product == "Node.js Express framework"
    assert rows[2222].confirmed and rows[2222].version == "9.6p1"
    assert not data.warnings
    # The discovery labels (EtherNetIP-1, ppp) giving way to probed names is not a change.
    rules = {finding["rule"] for finding in read_findings(root)}
    assert "identified_services" in rules
    assert not rules & {"changes", "contradictions"}
    shown = invoke("target", "show", TARGET, "-w", str(root))
    assert shown.exit_code == 0 and "Port difference" not in shown.output


def test_dry_run_lists_every_block_and_runs_nothing(tmp_path):
    result = invoke("scan", TARGET, "--dry-run", "-w", str(tmp_path / "new"))
    assert result.exit_code == 0, (result.output, result.exception)
    flat = " ".join(result.output.split())
    assert "tcp-full" in flat and "for each of 8 blocks" in flat
    assert "at most 500 probes/s and 32 waiting" in flat
    assert "-p 1-8192" in flat and "-p 57345-65535" in flat
    assert "-sV" in flat and "<open ports>" in flat
    assert not (tmp_path / "new").exists()


def test_load_options_reach_nmap(root, monkeypatch, answering):
    calls = lab(monkeypatch, scanner({}))
    result = invoke(
        "scan",
        TARGET,
        "--ports-only",
        "--max-rate",
        "100",
        "--max-parallelism",
        "4",
        "-w",
        str(root),
    )
    assert result.exit_code == 0, (result.output, result.exception)
    scans = [args for args, _ in calls if "-p" in args]
    assert all(args[args.index("--max-rate") + 1] == "100" for args in scans)
    assert all(args[args.index("--max-parallelism") + 1] == "4" for args in scans)
    assert not nmap_runs(calls, versions=True)  # --ports-only
    assert "answered as open" in " ".join(result.output.split())  # nothing open: say so
    assert invoke("scan", TARGET, "--max-rate", "0", "-w", str(root)).exit_code != 0


# --- Failures, interruptions and a target that stops answering --------------------------------


def timing_out(*first_ports):
    def block(process, spec):
        if parse_ports(spec)[0] in first_ports:
            raise subprocess.TimeoutExpired("nmap", 1)

    return block


def test_a_failed_block_stays_listed_as_not_examined(root, monkeypatch, answering):
    calls = lab(monkeypatch, scanner(OPEN, SERVICES, block=timing_out(16385)))
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 1, (result.output, result.exception)
    assert nmap_runs(calls) == BLOCKS  # the following blocks still run
    coverage = summary_event(root)["discovery"]
    assert coverage["examined"] == 57343 and coverage["not_examined_ports"] == "16385-24576"
    assert step(root, "nmap tcp-full")["status"] == "partial"
    assert "Their state is unknown, not closed" in " ".join(result.output.split())
    data = build(root)
    assert data.stats.not_examined == 8192 and data.stats.closed == 57341
    assert any("16385-24576" in text for text in data.warnings)
    assert "coverage incomplete" in result.output
    assert "TCP ranges not examined: 16385-24576" in result.output


def test_two_failed_blocks_in_a_row_stop_the_scan(root, monkeypatch, answering):
    calls = lab(monkeypatch, scanner(OPEN, SERVICES, block=timing_out(8193, 16385)))
    result = invoke("scan", TARGET, "--ports-only", "-w", str(root))
    assert result.exit_code == 1, (result.output, result.exception)
    assert nmap_runs(calls) == BLOCKS[:3]
    coverage = summary_event(root)["discovery"]
    assert coverage["not_examined_ports"] == "8193-65535" and "in a row" in coverage["stopped"]
    assert len(coverage["imports"]) == 1


def test_interrupting_a_full_scan_keeps_the_finished_blocks(root, monkeypatch, answering):
    def block(process, spec):
        if spec == BLOCKS[2]:
            raise KeyboardInterrupt

    lab(monkeypatch, scanner(OPEN, block=block))
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 130, (result.output, result.exception)
    assert [row[1] for row in list_rows(root, "imports")] == ["nmap", "nmap"]
    event = summary_event(root)
    assert event["outcome"] == "interrupted"
    assert event["discovery"]["examined"] == 16384
    assert event["discovery"]["not_examined_ports"] == "16385-65535"
    interrupted = [e for e in read_events(root) if e.get("status") == "interrupted"]
    assert any(e.get("operation") == "tcp-full" for e in interrupted)
    assert any("16385-65535" in text for text in build(root).warnings)


def silence(monkeypatch, answers):
    """Each health check consumes one answer; the last one repeats."""
    remaining = list(answers)
    checked = []

    def accepts(target, port, timeout=5):
        checked.append(port)
        return remaining.pop(0) if len(remaining) > 1 else remaining[0]

    monkeypatch.setattr(health, "accepts", accepts)
    return checked


def test_a_silent_target_stops_the_scan_and_marks_the_block(root, monkeypatch):
    silence(monkeypatch, [True, False])
    calls = lab(monkeypatch, scanner({22: "ssh"}))
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 1, (result.output, result.exception)
    assert nmap_runs(calls) == BLOCKS[:2] and not nmap_runs(calls, versions=True)
    coverage = summary_event(root)["discovery"]
    assert coverage["unreliable_ports"] == "8193-16384" and coverage["examined"] == 8192
    assert coverage["not_examined_ports"] == "16385-65535"
    assert step(root, "follow-ups")["status"] == "not run"
    assert any("stopped answering" in text for text in build(root).warnings)
    checks = [e for e in read_events(root) if e.get("operation") == "health-check"]
    assert checks and checks[0]["arguments"] == ["connect", TARGET, "22"]


def test_a_block_is_examined_again_after_a_pause(root, monkeypatch):
    silence(monkeypatch, [True, False, True])
    calls = lab(monkeypatch, scanner({22: "ssh"}))
    result = invoke("scan", TARGET, "--ports-only", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert nmap_runs(calls) == [*BLOCKS[:2], BLOCKS[1], *BLOCKS[2:]]
    assert summary_event(root)["discovery"]["examined"] == 65535


def test_health_check_rejects_bad_ports(root):
    for bad in ([], [0], ["22"]):
        with pytest.raises(ExecutionError):
            health.still_answers(root, TARGET, bad)


def test_nmap_giving_up_on_ports_is_reported(root, monkeypatch, answering):
    def block(process, spec):
        warning = b"Warning: 10.0.0.1 giving up on port because retransmission cap hit.\n"
        return discovery_xml(spec, {}), warning

    lab(monkeypatch, scanner({}, block=block))
    result = invoke("scan", TARGET, "--ports-only", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert "may be open" in " ".join(result.output.split())
    assert summary_event(root)["discovery"]["gave_up"] is True
    assert any("may be open" in text for text in build(root).warnings)


# --- Version detection ------------------------------------------------------------------------


def test_sensitive_ports_are_never_given_to_version_detection(root, monkeypatch, answering):
    open_ports = {22: "ssh", 102: "iso-tsap", 1883: "mqtt", 9100: "jetdirect"}
    calls = lab(monkeypatch, scanner(open_ports), {22: SSH[0]})
    result = invoke("scan", TARGET, "--skip", "web", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert nmap_runs(calls, versions=True) == ["22"]
    assert "leaves these ports alone" in result.output
    detection = summary_event(root)["discovery"]["service_detection"]
    assert detection["not_queried"] == "102,1883,9100"


def test_failed_version_detection_falls_back_to_port_numbers(root, monkeypatch, answering):
    def broken(process, spec):
        process.returncode = 1
        return b"", b"nmap: failure\n"

    calls = lab(monkeypatch, scanner({22: "ssh"}, version=broken), {22: SSH[0]})
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 1, (result.output, result.exception)
    assert "follow-ups rely on port numbers" in " ".join(result.output.split())
    assert step(root, "nmap service-detection")["status"] == "failed"
    assert step(root, "greeting tcp/22")["status"] == "completed"
    assert nmap_runs(calls, versions=True) == ["22"]


def test_version_detection_can_be_turned_off(root, monkeypatch, answering):
    calls = lab(monkeypatch, scanner({22: "ssh"}), {22: SSH[0]})
    result = invoke("scan", TARGET, "--no-service-detection", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert not nmap_runs(calls, versions=True)
    assert not any("-sV" in args for args, _ in calls)


def run_result(root, xml: bytes):
    path = root / "evidence" / f"nmap-{uuid.uuid4().hex}-stdout.bin"
    path.write_bytes(xml)
    return nmap_execution.Result(
        xml, b"", 0, "completed", uuid.uuid4().hex, ({"type": "stdout", "path": str(path)},)
    )


def test_version_detection_output_stays_within_what_was_asked(root):
    selected = nmap_execution.plan(TARGET, "service-detection", ports=((22, 22),))
    outside = version_xml("23", {23: probed("telnet")})
    with pytest.raises(ExecutionError, match="outside the selected profile"):
        nmap_execution.import_result(root, selected, run_result(root, outside))
    host_script = version_xml("22", {22: probed("ssh")}).replace(
        b"</host>", b'<hostscript><script id="x" output="y"/></hostscript></host>'
    )
    with pytest.raises(ExecutionError, match="NSE"):
        nmap_execution.import_result(root, selected, run_result(root, host_script))
    scripted = version_xml("22", {22: probed("ssh") + '<script id="rpcinfo" output="declared"/>'})
    assert nmap_execution.import_result(root, selected, run_result(root, scripted))
    # ZeroScope gives Nmap no script to run, so any output here is reported to the user.
    assert nmap_execution.script_names(scripted) == ["rpcinfo"]
    # A discovery run must not carry version or script data.
    block = nmap_execution.plan(TARGET, "tcp-full", ports=((22, 22),))
    with pytest.raises(ExecutionError):
        nmap_execution.import_result(root, block, run_result(root, scripted))
    blocks = {item.protocol: item for item in build(root).blocks}
    assert blocks["Nmap scripts"].lines == [("rpcinfo", "declared")]


# --- Choosing follow-ups ----------------------------------------------------------------------


def kinds(steps):
    return [(item.kind, item.port, item.scheme, item.tentative) for item in steps]


def test_unrecognised_ports_are_looked_at_tentatively():
    steps, omitted = selection.select([(80, "http"), (4444, "krb524")], probe_unknown=True)
    assert kinds(steps) == [
        ("web", 80, "http", False),
        ("greeting", 4444, None, True),
        ("web", 4444, "http", True),
    ]
    assert not omitted
    assert kinds(selection.select([(4444, "krb524")])[0]) == []


def test_the_service_that_answered_wins_over_the_port_number():
    found = [(80, "http"), (2222, "EtherNetIP-1"), (3000, "ppp"), (5000, "upnp"), (9000, "x")]
    identified = {80: "ssh", 2222: "ssh", 3000: "ssl/http", 5000: "upnp", 9000: "microsoft-ds"}
    steps, _ = selection.select(found, identified=identified, probe_unknown=True)
    assert kinds(steps) == [
        ("web", 3000, "https", False),
        ("tls", 3000, None, False),
        ("greeting", 80, None, False),
        ("greeting", 2222, None, False),
        ("smb", 9000, None, False),
        ("netbios", 137, None, False),  # one node status request, because SMB answered
    ]


def test_a_greeting_rules_out_http_on_an_unrecognised_port(root, monkeypatch, answering):
    calls = lab(monkeypatch, scanner({4444: "krb524"}), {4444: b"220 hello\r\n"})
    result = invoke("scan", TARGET, "--no-service-detection", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert not any("--head" in args for args, _ in calls)
    assert step(root, "web tcp/4444")["status"] == "skipped"


def test_silence_on_an_unrecognised_port_is_not_a_failure(root, monkeypatch, answering):
    def mute(process, arguments):
        if process.tool == "curl" and "--version" not in arguments:
            process.returncode = 28
            return b"", b"curl: (28) Operation timed out\n"
        return scanner({4444: "krb524"})(process, arguments)

    lab(monkeypatch, mute, {4444: b""})
    result = invoke("scan", TARGET, "--no-service-detection", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert step(root, "web tcp/4444")["status"] == "no response"


def test_follow_ups_stop_when_the_target_stops_answering(root, monkeypatch):
    silence(monkeypatch, [False])
    found = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3"}
    lab(monkeypatch, scanner(found), {})  # every connection times out
    result = invoke(
        "scan", TARGET, "--profile", "tcp-common", "--no-service-detection", "-w", str(root)
    )
    assert result.exit_code == 1, (result.output, result.exception)
    assert step(root, "target health")["status"] == "failed"
    assert step(root, "greeting tcp/110")["status"] == "not run"
    assert step(root, "greeting tcp/23")["status"] != "not run"


# --- Load: Gobuster and curl ------------------------------------------------------------------


def lines(status: int, count: int) -> bytes:
    return b"".join(b"w%d (Status: %d) [Size: 0]\n" % (n, status) for n in range(count))


def test_load_watch_stops_on_rate_limits_errors_and_unavailability():
    now = [0.0]
    watch = web.LoadWatch(clock=lambda: now[0])
    assert not watch(lines(429, 9), b"")
    assert watch(lines(429, 10), b"") and "HTTP 429" in watch.reason
    watch = web.LoadWatch(clock=lambda: now[0])
    errors = b"[ERROR] timeout\n" * 25
    assert watch(b"", errors) and "failed requests" in watch.reason
    watch = web.LoadWatch(clock=lambda: now[0])
    assert not watch(lines(503, 24), b"")
    assert watch(lines(503, 25), b"")


def test_load_watch_forgets_old_events_and_reports_progress():
    now = [0.0]
    seen = []
    watch = web.LoadWatch(progress=seen.append, clock=lambda: now[0])
    data = lines(429, 6)
    assert not watch(data, b"")
    now[0] = 40.0  # outside the window
    data += lines(429, 6)
    assert not watch(data, b"")
    assert seen == [12]
    partial = data + b"unfinished (Status: 429)"  # no line end yet: not counted
    assert not watch(partial, b"")


def test_a_running_process_is_stopped_by_the_watch(real_processes):
    code = (
        "import sys, time\n"
        "while True:\n"
        "    sys.stderr.write('[ERROR] refused\\n'); sys.stderr.flush(); time.sleep(0.005)\n"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    bounded = runtime.Bounded(child)
    started = time.monotonic()
    watch = web.LoadWatch()
    _, stderr = bounded.communicate(timeout=60, watch=watch)
    assert bounded.stopped and stderr.count(b"[ERROR]") >= 25
    assert child.poll() is not None and time.monotonic() - started < 30


@pytest.fixture
def words(tmp_path):
    path = tmp_path / "words.txt"
    path.write_text("admin\nlogin\n")
    return path


def test_gobuster_stopped_early_keeps_what_it_found(root, monkeypatch, words):
    def flooded(process, arguments):
        if process.tool == "gobuster" and arguments[0] == "dir":
            process.returncode = -9
            return lines(429, 12), b""

    lab(monkeypatch, flooded)
    result = invoke(
        "web", TARGET, "--url", f"http://{TARGET}", "--wordlist", str(words), "-w", str(root)
    )
    assert result.exit_code == 1, (result.output, result.exception)
    assert "stopped early" in result.output and "12 HTTP 429" in " ".join(result.output.split())
    assert "gobuster" in [row[1] for row in list_rows(root, "imports")]
    event = next(
        e
        for e in read_events(root)
        if e.get("tool") == "gobuster"
        and e.get("operation") != "x"
        and e.get("status") == "stopped"
    )
    assert event["generated_files"]


@pytest.mark.parametrize(
    "response",
    [
        b"HTTP/1.1 429 Too Many Requests\r\n\r\n",
        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\n\r\n",
    ],
)
def test_a_rate_limiting_server_is_left_alone(root, monkeypatch, words, response):
    def limited(process, arguments):
        if process.tool == "curl" and "--version" not in arguments:
            return response, b""

    calls = lab(monkeypatch, limited)
    result = invoke(
        "web",
        TARGET,
        "--url",
        f"http://{TARGET}",
        "--get",
        "--wordlist",
        str(words),
        "-w",
        str(root),
    )
    assert result.exit_code == 1, (result.output, result.exception)
    assert sum(args[-1].startswith("http") for args, _ in calls) == 1  # only the HEAD
    assert not any("dir" in args for args, _ in calls)
    assert "nothing more is sent" in " ".join(result.output.split())


def test_an_ordinary_503_does_not_stop_the_queries():
    assert web.rate_limited(b"HTTP/1.1 503 Service Unavailable\r\n\r\nretry-after: 1") is None
    assert web.rate_limited(b"HTTP/1.1 200 OK\r\nRetry-After: 1\r\n\r\n") is None
    assert web.rate_limited(b"") is None


def test_web_request_limits():
    arguments = web.plan("curl", "headers", f"http://{TARGET}")
    assert arguments[arguments.index("--connect-timeout") + 1] == "10"
    assert arguments[arguments.index("--max-time") + 1] == "30"
    assert web.PROCESS_TIMEOUT > web.REQUEST_TIMEOUT
    assert web.DirOptions().threads == 5


# --- One run per target -----------------------------------------------------------------------


def test_a_second_run_against_the_same_target_is_refused(root, monkeypatch):
    log = fake_sockets(monkeypatch, {22: SSH[0]})
    with lock.target_lock(TARGET):
        result = invoke("banner", TARGET, "--port", "22", "-w", str(root))
        assert result.exit_code == 1
        assert "already querying" in " ".join(result.output.split()) and not log
        other = invoke("banner", "192.0.2.11", "--port", "22", "-w", str(root))
        assert "already querying" not in other.output
    assert invoke("banner", TARGET, "--port", "22", "-w", str(root)).exit_code == 0


# --- Default wordlist -------------------------------------------------------------------------


def test_default_wordlist_choice(tmp_path, monkeypatch):
    listed = tmp_path / "default.txt"
    listed.write_text("admin\n")
    monkeypatch.setenv(wordlist.ENVIRONMENT, str(listed))
    assert wordlist.default_path() == (listed, "from ZEROSCOPE_WORDLIST")
    monkeypatch.setenv(wordlist.ENVIRONMENT, "none")
    assert wordlist.default_path()[0] is None
    monkeypatch.delenv(wordlist.ENVIRONMENT)
    monkeypatch.setattr(wordlist, "DEFAULT_CANDIDATES", (str(listed),))
    assert wordlist.default_path() == (listed, "installed dirb list")
    monkeypatch.setattr(wordlist, "DEFAULT_CANDIDATES", (str(tmp_path / "absent"),))
    assert wordlist.default_path() == (None, "no default list installed")


@pytest.mark.parametrize("flags", [(), ("--no-wordlist",)])
def test_scan_enumerates_paths_with_the_default_list(root, monkeypatch, answering, words, flags):
    monkeypatch.setenv(wordlist.ENVIRONMENT, str(words))
    calls = lab(monkeypatch, scanner(OPEN, SERVICES))
    result = invoke("scan", TARGET, *flags, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    ran = [args for args, _ in calls if "dir" in args]
    if flags:
        assert not ran and step(root, "gobuster paths")["detail"] == "--no-wordlist"
        return
    assert [args[args.index("--url") + 1] for args in ran] == [f"http://{TARGET}:3000"]
    assert ran[0][ran[0].index("--threads") + 1] == "5"
    assert "Default: from ZEROSCOPE_WORDLIST" in " ".join(result.output.split())


def test_doctor_names_the_default_wordlist(monkeypatch, words):
    monkeypatch.setenv(wordlist.ENVIRONMENT, str(words))
    monkeypatch.setattr(nmap_execution, "executable", lambda: sys.executable)
    result = invoke("doctor")
    assert "Default web wordlist" in result.output and "words.txt" in "".join(result.output.split())


# --- Presentation -----------------------------------------------------------------------------


def test_the_title_comes_from_a_served_page_only(root, monkeypatch, answering):
    def pages(process, arguments):
        if process.tool == "curl" and "--version" not in arguments:
            if "--head" in arguments:
                return b"HTTP/1.1 200 OK\r\n\r\n", b""
            if "OPTIONS" in arguments:
                return (
                    b"HTTP/1.1 405 Method Not Allowed\r\n\r\n<title>405 Not Allowed</title>",
                    b"",
                )
            if arguments[-1].endswith("robots.txt"):
                return b"HTTP/1.1 404 Not Found\r\n\r\n<title>404</title>", b""
            return b"HTTP/1.1 200 OK\r\n\r\n<title>Real page</title>", b""
        return scanner(OPEN, SERVICES)(process, arguments)

    lab(monkeypatch, pages)
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    origin = build(root).web[0]
    assert origin.title == "Real page"
    assert origin.unique_paths == 2  # "/" (HEAD, GET, OPTIONS) and "/robots.txt"
    assert "2 recorded paths" in result.output


def test_open_ports_from_earlier_runs_are_told_apart(root, monkeypatch, answering):
    lab(monkeypatch, scanner(OPEN, SERVICES))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    time.sleep(0.05)
    lab(monkeypatch, scanner({22: "ssh"}), {22: SSH[0]})
    result = invoke("scan", TARGET, "--profile", "tcp-basic", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    data = build(root)
    rows = {row.number: row for row in data.ports if row.state == "open"}
    assert rows[3000].earlier and rows[2222].earlier and not rows[22].earlier
    assert data.stats.scanned == 16 and data.stats.not_examined == 65519
    assert any("tcp-basic examined 16 of 65535" in text for text in data.warnings)
    assert "open (earlier)" in result.output
    assert any("3000/tcp" in note for note in data.footnotes)
    assert any(row.earlier for row in data.coverage)


def test_tcp_evidence_is_not_applied_to_a_udp_port(root, monkeypatch, answering):
    lab(monkeypatch, scanner({22: "ssh"}), {22: SSH[0]})
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    before = build(root)
    assert any(row.step == "UDP ports" for row in before.coverage)
    xml = (
        f'<nmaprun scanner="nmap"><scaninfo type="udp" protocol="udp" numservices="1" '
        f'services="22"/><host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/>'
        '<ports><port protocol="udp" portid="22"><state state="open"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()
    source = root / "udp.xml"
    source.write_bytes(xml)
    save_import(root, "nmap", source, xml, str(source), nmap.parse(xml))
    data = build(root)
    rows = {row.protocol: row for row in data.ports if row.number == 22}
    assert rows["udp"].service is None and rows["udp"].product is None
    assert rows["tcp"].confirmed and rows["tcp"].stale_by is None
    assert data.stats.scanned == 65535  # a UDP file does not replace the TCP coverage
    assert not any(row.step == "UDP ports" for row in data.coverage)


def test_overview_puts_gaps_and_highlights_before_services(root, monkeypatch, answering):
    lab(monkeypatch, scanner(OPEN, SERVICES, block=timing_out(16385)))
    invoke("scan", TARGET, "-w", str(root))
    result = invoke("summary", "-w", str(root))
    text = result.output
    assert result.exit_code == 0, (result.output, result.exception)
    first, ports = text.split("PORTS AND SERVICES")
    assert "coverage incomplete" in first and "16385-24576" in first
    assert first.index("EXECUTIVE SUMMARY") < first.index("KEY HIGHLIGHTS")
    assert "2222/tcp" in ports and "3000/tcp" in ports
    assert f"zeroscope udp {TARGET}" not in text
    assert overview_ui.HIGHLIGHTS_SHOWN == 10
