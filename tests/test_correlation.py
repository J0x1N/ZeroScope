"""Every view and report must say the same thing about a port (overview.correlate)."""

import pytest
from test_integrated import TARGET, invoke

from zeroscope.core.observations import (
    Observations,
    ServiceObservation,
    TLSObservation,
    WebResource,
)
from zeroscope.execution import selection
from zeroscope.findings.engine import analyze, read_findings
from zeroscope.overview.build import _gaps, build
from zeroscope.overview.model import CoverageRow, PortStats, RunInfo
from zeroscope.reporting.audit import record_event
from zeroscope.storage.database import original_evidence, save_import
from zeroscope.storage.views import read_view, summary

# What a port-table-only discovery reports for unusual ports: guesses, or nothing.
DISCOVERY = f"""<?xml version="1.0"?><nmaprun scanner="nmap">
<scaninfo type="connect" protocol="tcp" numservices="65535" services="1-65535"/>
<host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="2222"><state state="open"/>
<service name="EtherNetIP-1" method="table" conf="3"/></port>
<port protocol="tcp" portid="3000"><state state="open"/>
<service name="ppp" method="table" conf="3"/></port>
<port protocol="tcp" portid="61234"><state state="open"/></port>
</ports></host><runstats><finished exit="success"/></runstats></nmaprun>""".encode()


def workspace(tmp_path):
    root = tmp_path / "w"
    assert invoke(["init", str(root)]).exit_code == 0
    source = tmp_path / "discovery.xml"
    source.write_bytes(DISCOVERY)
    assert invoke(["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    greeting = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
    save_import(
        root,
        "greeting",
        tmp_path / "greeting.txt",
        (greeting + "\r\n").encode(),
        "zeroscope:greeting",
        Observations(
            services=[ServiceObservation(TARGET, 2222, "greeting", [("greeting", greeting)])]
        ),
    )
    for port, server in ((3000, "Werkzeug/3.0.1"), (61234, None)):
        headers = [("Server", server)] if server else []
        url = f"http://{TARGET}:{port}/"
        save_import(
            root,
            "curl",
            tmp_path / f"{port}.http",
            f"HTTP/1.1 200 OK {port}".encode(),
            url,
            Observations(resources=[WebResource(url, "/", 200, headers=headers)]),
        )
    return root


def flat(*arguments):
    result = invoke(list(arguments))
    assert result.exit_code == 0, (result.output, result.exception)
    text = result.output.replace("│", " ").replace("┃", " ")
    if arguments[0] == "report":
        text = text.replace(chr(92), "")  # Markdown escapes
    return " ".join(text.split())


def test_views_report_and_observations_agree(tmp_path):
    root = workspace(tmp_path)
    before = original_evidence(root, 1)
    assert summary(read_view(root, TARGET))["Identified services"] == 3
    for command in (
        ("summary", "-w", str(root)),
        ("target", "show", TARGET, "-w", str(root)),
        ("services", "-w", str(root)),
        ("report", "-w", str(root)),
    ):
        shown = flat(*command)
        assert "OpenSSH" in shown and "9.6p1" in shown, command
        assert "Werkzeug" in shown, command
    shown = flat("target", "show", TARGET, "-w", str(root))
    assert "ppp?" not in shown and "service not reported" not in shown
    assert "tcp/61234: version not reported" in shown

    analyze(root)
    rows = read_findings(root)
    named = {row["service"] for row in rows if row["rule"] == "identified_services"}
    assert named == {"SSH", "http"}
    unversioned = [row for row in rows if row["rule"] == "missing_versions"]
    assert len(unversioned) == 1 and "61234" in unversioned[0]["values_json"]
    assert not [row for row in rows if row["title"] == "Service not identified"]
    assert any(row["rule"] == "multiple_web" for row in rows)
    listed = flat("findings", "-w", str(root), "--verbose")
    assert "tcp/2222 open SSH OpenSSH 9.6p1" in listed
    # What was imported is exactly what it was.
    assert original_evidence(root, 1) == before
    assert "EtherNetIP-1" in flat("target", "show", TARGET, "--verbose", "-w", str(root))


def test_a_finished_run_is_not_a_complete_reconnaissance(tmp_path):
    root = workspace(tmp_path)
    gaps = build(root, TARGET).gaps
    assert gaps.verdict == "limited" and not gaps.unfinished
    assert "UDP not scanned" in gaps.not_requested
    assert "no path enumeration on 2 web origins" in gaps.not_requested
    assert "coverage limited" in flat("summary", "-w", str(root))
    assert "Not requested" in flat("target", "show", TARGET, "-w", str(root))
    assert "Scope and coverage" in flat("report", "--language", "en", "-w", str(root))

    silent = DISCOVERY.replace(
        b"</ports>", b'<port protocol="tcp" portid="9999"><state state="open"/></port></ports>'
    )
    source = tmp_path / "later.xml"
    source.write_bytes(silent)
    assert invoke(["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    gaps = build(root, TARGET).gaps
    assert gaps.verdict == "incomplete"
    assert gaps.unfinished == ("1 open port without an identified service",)
    assert "coverage incomplete" in flat("summary", "-w", str(root))


def test_a_tentative_probe_without_answer_is_not_an_unfinished_step():
    run = RunInfo(None, None, None, None, "test")
    stats = PortStats(import_id=1, scanned=65535)
    silent = [CoverageRow("web tcp/464", "no response")]
    assert not _gaps(run, stats, silent, [], [], False, ()).unfinished
    failed = [*silent, CoverageRow("web tcp/80", "failed")]
    gaps = _gaps(run, stats, failed, [], [], False, ())
    assert gaps.unfinished == ("1 step did not finish",)


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        ("failed", "the run failed"),
        ("partial", "the run was partial"),
        ("interrupted", "the run was interrupted"),
    ],
)
def test_incomplete_execution_cannot_produce_a_no_known_gaps_verdict(outcome, reason):
    run = RunInfo(None, None, None, outcome, "test")
    stats = PortStats(import_id=1, scanned=65535)
    gaps = _gaps(run, stats, [], [], [], True, ())
    assert gaps.verdict == "incomplete"
    assert gaps.unfinished == (reason,)


def test_failed_run_without_step_records_is_shown_in_views_and_report(tmp_path):
    root = workspace(tmp_path)
    record_event(
        root,
        {"operation": "run-summary", "target": TARGET, "profile": "tcp-full", "outcome": "failed"},
    )
    assert "the run failed" in build(root, TARGET).gaps.unfinished
    terminal = flat("summary", "-w", str(root))
    assert "Run failed" in terminal and "coverage incomplete" in terminal
    for command in (("target", "show", TARGET), ("report", "--language", "en")):
        assert "the run failed" in flat(*command, "-w", str(root)).casefold()


# As Nmap 7.991 reported real Dovecot, NFS-Ganesha and rpcbind (no NSE scripts).
REAL = f"""<?xml version="1.0"?><nmaprun scanner="nmap">
<scaninfo type="connect" protocol="tcp" numservices="3" services="993,2049,40000"/>
<host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="993"><state state="open"/>
<service name="imap" product="Dovecot imapd" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="2049"><state state="open"/>
<service name="rpcbind" method="probed" conf="10"/></port>
<port protocol="tcp" portid="40000"><state state="open"/>
<service name="rpcbind" method="probed" conf="10"/></port>
</ports></host><runstats><finished exit="success"/></runstats></nmaprun>""".encode()


def test_real_server_names_survive_the_correlation(tmp_path):
    root = tmp_path / "w"
    assert invoke(["init", str(root)]).exit_code == 0
    source = tmp_path / "real.xml"
    source.write_bytes(REAL)
    assert invoke(["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    save_import(
        root,
        "tls",
        tmp_path / "cert.der",
        b"not a certificate",
        "zeroscope:tls",
        Observations(tls=[TLSObservation(TARGET, 993, "TLSv1.3", "cipher", "0" * 64)]),
    )
    listing = "nfs v3 tcp/2049"
    save_import(
        root,
        "rpc",
        tmp_path / "dump.bin",
        listing.encode(),
        "zeroscope:rpc",
        Observations(
            services=[ServiceObservation(TARGET, 111, "rpc-dump", [("rpc_program", listing)])]
        ),
    )
    rows = {row.number: row for row in build(root, TARGET).ports}
    assert rows[993].service == "imap" and "TLS" in rows[993].source
    assert rows[2049].service == "nfs" and "portmapper list" in rows[2049].source
    assert rows[40000].service == "rpc"  # speaks RPC, and nothing says which program


def test_the_portmapper_query_goes_to_the_portmapper(tmp_path):
    identified = {111: "rpcbind", 2049: "rpcbind", 20048: "rpcbind"}
    ports = [(number, "rpcbind") for number in identified]
    steps, _ = selection.select(ports, identified=identified)
    assert [step.port for step in steps if step.kind == "rpc"] == [111]
    elsewhere, _ = selection.select([(32771, "rpcbind")], identified={32771: "rpcbind"})
    assert [step.port for step in elsewhere if step.kind == "rpc"] == [32771]


def smtp_workspace(tmp_path, *, probe, nmap_service="smtp"):
    root = tmp_path / "smtp-work"
    assert invoke(["init", str(root)]).exit_code == 0
    data = f'''<?xml version="1.0"?><nmaprun scanner="nmap">
    <scaninfo type="connect" protocol="tcp" numservices="1" services="8443"/>
    <host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="8443"><state state="open"/>
    <service name="{nmap_service}" method="probed" conf="10"/></port>
    </ports></host><runstats><finished exit="success"/></runstats></nmaprun>'''.encode()
    source = tmp_path / "smtp-scan.xml"
    source.write_bytes(data)
    assert invoke(["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    greeting = b"220 mail.invalid ESMTP QuillMail 4.2\r\n"
    identifier = save_import(
        root,
        probe,
        tmp_path / "mail.bin",
        greeting,
        f"zeroscope:{probe}",
        Observations(
            services=[
                ServiceObservation(TARGET, 8443, probe, [("greeting", greeting.decode().strip())])
            ]
        ),
    )
    return root, identifier, greeting


@pytest.mark.parametrize(
    "probe, expected_source", [("greeting", "banner"), ("starttls", "STARTTLS greeting")]
)
def test_smtp_declaration_is_correlated_with_exact_provenance(tmp_path, probe, expected_source):
    from scripts.lab.advanced_evaluate import compare

    root, identifier, original = smtp_workspace(tmp_path, probe=probe)
    row = next(row for row in build(root, TARGET).ports if row.number == 8443)
    assert (row.service.lower(), row.product, row.version) == ("smtp", "QuillMail", "4.2")
    assert row.confirmed and row.product_source == f"{expected_source} #{identifier}"
    assert "Nmap probe" in row.source
    assert original_evidence(root, identifier) == original
    lab_entry = next(item for item in compare([row])["services"] if item["port"] == 8443)
    assert lab_entry["version_verdict"] == "correct"
    assert lab_entry["product_source"] == f"{expected_source} #{identifier}"
    for command in (
        ("summary",),
        ("target", "show", TARGET),
        ("services",),
        ("report", "--language", "en"),
    ):
        text = flat(*command, "-w", str(root))
        assert "QuillMail" in text and "4.2" in text
        declaration = "declared by" if command[0] == "summary" else "product/version declared"
        assert declaration in text and expected_source in text
        assert f"#{identifier}" in text


def test_conflicting_starttls_greeting_does_not_attach_smtp_version_to_http(tmp_path):
    root, _, _ = smtp_workspace(tmp_path, probe="starttls", nmap_service="http")
    data = build(root, TARGET)
    row = next(row for row in data.ports if row.number == 8443)
    assert row.service == "http" and row.product is None and row.version is None
    assert row.product_source is None
    assert any(
        "conflicts with the STARTTLS SMTP greeting" in item.title for item in data.highlights
    )


def test_latest_greeting_product_is_attributed_to_its_own_import(tmp_path):
    root, first, _ = smtp_workspace(tmp_path, probe="greeting")
    greeting = b"220 mail.invalid ESMTP SecondMail 8.6\r\n"
    second = save_import(
        root,
        "greeting",
        tmp_path / "second.bin",
        greeting,
        "zeroscope:second-greeting",
        Observations(
            services=[
                ServiceObservation(
                    TARGET, 8443, "greeting", [("greeting", greeting.decode().strip())]
                )
            ]
        ),
    )
    row = next(item for item in build(root, TARGET).ports if item.number == 8443)
    assert (row.product, row.version, row.product_source) == (
        "SecondMail",
        "8.6",
        f"banner #{second}",
    )
    assert first in row.imports and second in row.imports
