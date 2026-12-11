"""Why a port is not identified, what stays tentative, and proof that no NSE script is loaded."""

import hashlib
from pathlib import Path

import pytest
from conftest import FICTIONAL_PROBES
from test_integrated import TARGET, fake_tools, invoke

from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import nmapdata
from zeroscope.overview import identify
from zeroscope.overview.build import build
from zeroscope.reporting.audit import read_events
from zeroscope.reporting.reports import report
from zeroscope.storage.views import read_view, summary

# As written by Nmap 7.991 for a server whose answers match no signature (shortened).
SAME = (
    r"SF-Port40001-TCP:V=7.991%I=7%D=12/8%Time=6B17FFFC%P=x86_64-pc-linux-gnu"
    r'%r(NULL,E,"\0\x17\?\?ok\x20maybe\0\n")%r(GenericLines,E,"\0\x17\?\?ok\x20maybe\0\n")'
    r'%r(GetRequest,E,"\0\x17\?\?ok\x20maybe\0\n")'
)
PORTAL = (
    r"SF-Port8081-TCP:V=7.991%I=7%r(GetRequest,288,"
    '"HTTP/1\\.0\\x20200\\x20OK\\r\\nServer:\\x20\\"x\\"\\r\\n\\r\\n")'
)


def test_fingerprints_are_read_back_as_bytes():
    answers = identify.fingerprint_answers(SAME)
    assert [name for name, _ in answers] == ["NULL", "GenericLines", "GetRequest"]
    assert answers[0][1] == b"\x00\x17??ok maybe\x00\n"
    assert identify.fingerprint_answers(PORTAL)[0][1].startswith(b'HTTP/1.0 200 OK\r\nServer: "x"')
    assert identify.fingerprint_answers("garbage %r(") == []


@pytest.mark.parametrize(
    "arguments, cause, tentative",
    [
        ({"probed": True, "fingerprint": SAME}, identify.UNMATCHED, None),
        ({"probed": True, "fingerprint": PORTAL}, identify.UNMATCHED, "http"),
        ({"probed": True, "nmap_name": "tcpwrapped"}, identify.CLOSED_ON_CONNECT, None),
        ({"greeting": b"hello after a while\r\n"}, identify.UNNAMED_GREETING, None),
        ({"probed": True}, identify.SILENT, None),
        ({}, identify.NOT_PROBED, None),
    ],
)
def test_each_cause(arguments, cause, tentative):
    found = identify.diagnose_tcp(40001, **arguments)
    assert (found.cause, found.tentative) == (cause, tentative)
    assert found.explanation


def test_sensitive_ports_and_udp():
    assert identify.diagnose_tcp(9100).cause == identify.EXCLUDED
    udp = identify.diagnose_udp(2049, ["nfs v3 udp/2049", "nfs v3 tcp/2049"])
    assert udp.tentative == "nfs" and "portmapper" in udp.basis
    assert identify.diagnose_udp(161, []).tentative is None


def scan_xml(fingerprint):
    escaped = fingerprint.replace("&", "&amp;").replace('"', "&quot;")
    return (
        '<?xml version="1.0"?><nmaprun scanner="nmap">'
        '<scaninfo type="connect" protocol="tcp" numservices="1000" services="1-1000"/>'
        f'<host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="4000"><state state="open"/>'
        f'<service name="remoteanything" method="table" conf="3" servicefp="{escaped}"/></port>'
        '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


def test_a_tentative_name_is_never_counted_as_identified(tmp_path):
    root = tmp_path / "w"
    assert invoke(["init", str(root)]).exit_code == 0
    source = tmp_path / "scan.xml"
    source.write_bytes(scan_xml(PORTAL))
    assert invoke(["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    data = build(root)
    (row,) = data.open_ports
    assert row.tentative == "http" and not row.confirmed and row.cause == identify.UNMATCHED
    assert data.confirmed == 0
    assert summary(read_view(root, TARGET))["Identified services"] == 0
    shown = " ".join(invoke(["summary", "-w", str(root)]).output.split())
    assert "http? (tentative)" in shown and "Not identified (1 open)" in shown
    rendered = report(root, TARGET, language="en")
    (service,) = [line for line in rendered.splitlines() if "| 4000 | tcp |" in line]
    assert "| Tentative |" in service and "| Protocol confirmed |" not in service
    assert "[#1](#evidence-1)" in service
    assert "**Manual review.** 1 unidentified open port" in rendered
    decorated = report(root, TARGET, language="en", obsidian=True)
    assert "| 🟡 Tentative |" in decorated and "🟢 Protocol confirmed" not in decorated


def detect(root, monkeypatch, log, xml=None, report=None):
    """Run service detection with a double that writes the XML file and prints ``log``."""
    xml = xml or scan_xml(SAME)

    def behaviour(process, arguments):
        if "--script-help" in arguments:
            process.returncode = 1
            return b"", b"'version' did not match a category"
        if "-sV" in arguments:
            assert "-v" in arguments
            Path(arguments[arguments.index("-oX") + 1]).write_bytes(xml)
            used = arguments[arguments.index("--datadir") + 1]
            return log + (report or "Read data files from: {}\r\n").format(used).encode(), b""
        return None

    fake_tools(monkeypatch, xml, behaviour=behaviour)
    return nmap_execution.run_operation(
        root,
        nmap_execution.SERVICE_DETECTION,
        target=TARGET,
        authorized=True,
        ports=((4000, 4000),),
    )


def test_detection_is_accepted_only_when_nmap_says_it_loaded_no_script(tmp_path, monkeypatch):
    root = tmp_path / "w"
    init_workspace(root)
    log = b"Starting Nmap\r\nNSE: Loaded 0 scripts for scanning.\r\nDone\r\n"
    result = detect(root, monkeypatch, log)
    assert result.stdout == scan_xml(SAME)
    files = {item["type"]: Path(item["path"]) for item in result.files}
    assert (
        files["log"].read_bytes().startswith(log) and files["stdout"].read_bytes() == result.stdout
    )
    assert not list((root / "evidence").glob("*-result.xml"))
    (event,) = [e for e in read_events(root) if e.get("operation") == "service-detection"]
    data = event["nmap_data"]
    written = Path(data["datadir"])
    assert written.parent == root / ".zeroscope" / "nmap-data"
    assert (
        data["probes_sha256"]
        == hashlib.sha256((written / "nmap-service-probes").read_bytes()).hexdigest()
    )
    assert (
        data["script_db_sha256"]
        == hashlib.sha256((written / "scripts" / "script.db").read_bytes()).hexdigest()
    )


@pytest.mark.parametrize(
    "log",
    [
        b"NSE: Loaded 48 scripts for scanning.\n",
        b"Starting Nmap\n",
        b"NSE: Loaded 0 scripts for scanning.\nNSE: Loaded 3 scripts for scanning.\n",
    ],
)
def test_detection_without_that_confirmation_is_rejected(tmp_path, monkeypatch, log):
    root = tmp_path / "w"
    init_workspace(root)
    with pytest.raises(nmap_execution.ExecutionError, match="NSE script"):
        detect(root, monkeypatch, log)


def test_a_probe_whose_payload_changed_is_not_used():
    changed = FICTIONAL_PROBES + "Probe TCP GetRequest q|DELETE / HTTP/1.0\\r\\n\\r\\n|\n"
    text, kept, removed = nmapdata.reduce(changed)
    assert kept == ("TCP NULL",) and "TCP GetRequest" in removed
    assert "DELETE" not in text
    directory = nmapdata.DataDirectory(Path("x"), "source", "hash", kept, removed)
    assert directory.changed == ("TCP GetRequest",)


def test_every_reviewed_probe_has_a_pinned_payload():
    expected = {
        f"{protocol} {name}" for protocol, names in nmapdata.REVIEWED.items() for name in names
    }
    assert set(nmapdata.PAYLOADS) == expected
    assert all(len(d) == 64 for digests in nmapdata.PAYLOADS.values() for d in digests)


@pytest.mark.parametrize(
    "code, stdout, stderr, passes",
    [
        (1, b"Starting Nmap", b"x.lua:829: 'version' did not match a category, filename", True),
        (1, b"Starting Nmap", b"NSE: failed to initialize: cannot open nse_main.lua", False),
        (0, b"smtp-banner" + b"\nCategories: version safe\n", b"", False),
    ],
)
def test_the_script_check_passes_only_when_nmap_finds_nothing(
    tmp_path, monkeypatch, code, stdout, stderr, passes
):
    def behaviour(process, arguments):
        if "--script-help" in arguments:
            process.returncode = code
            return stdout, stderr
        return None

    fake_tools(monkeypatch, b"", behaviour=behaviour)
    root = init_workspace(tmp_path / "w")
    if passes:
        nmap_execution._check_no_scripts(root, "Nmap version 7.991")
    else:
        with pytest.raises(nmap_execution.ExecutionError, match=r"not\s+started"):
            nmap_execution._check_no_scripts(root, "Nmap version 7.991")
    event = [e for e in read_events(root) if e.get("status") != "started"][-1]
    assert event["return_code"] == code
    assert event["status"] == ("completed" if passes else "failed")
    assert ("expected answer" in event.get("interpretation", "")) is passes


def test_lab_evaluator_keeps_recorded_partial_http_tentative(tmp_path):
    from scripts.lab.advanced_evaluate import compare

    root = tmp_path / "w"
    assert invoke(["init", str(root)]).exit_code == 0
    source = tmp_path / "scan.xml"
    source.write_bytes(scan_xml(PORTAL).replace(b'portid="4000"', b'portid="19006"'))
    assert invoke(["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    (row,) = build(root).open_ports
    assert row.tentative == "http" and not row.confirmed
    report = compare([row])
    item = next(item for item in report["services"] if item["port"] == 19006)
    assert item["protocol_verdict"] == "tentative-compatible"
    assert item["identified"] is None and item["tentative"] == "http"
    assert 19006 not in report["false_identifications"]
