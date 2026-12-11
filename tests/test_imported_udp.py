"""Verify retained UDP records through the offline import and presentation entry points."""

from pathlib import Path

import overview_data as synthetic
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import Observations, ServiceObservation
from zeroscope.core.workspace import init_workspace
from zeroscope.overview.build import build
from zeroscope.reporting.audit import digest
from zeroscope.storage.database import original_evidence
from zeroscope.storage.views import read_view, summary

TARGET = synthetic.TARGET
XML = (
    '<nmaprun version="7.99"><scaninfo protocol="tcp" services="53"/>'
    '<scaninfo protocol="udp" services="53,136-138,161"/>'
    f'<host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/><ports>'
    '<port protocol="tcp" portid="53"><state state="open"/>'
    '<service name="unknown" method="table"/></port>'
    '<port protocol="udp" portid="53"><state state="open"/>'
    '<service name="domain" method="probed" product="Synthetic DNS" version="3.1"/></port>'
    '<port protocol="udp" portid="136"><state state="closed"/></port>'
    '<port protocol="udp" portid="137"><state state="open"/>'
    '<script id="nbstat" output="Stored NetBIOS response"/></port>'
    '<port protocol="udp" portid="138"><state state="filtered"/></port>'
    '<port protocol="udp" portid="161"><state state="open|filtered"/>'
    '<service name="snmp" method="probed" product="Synthetic SNMP" version="2"/>'
    '<script id="snmp-info" output="Stored SNMP response"/></port>'
    '</ports><hostscript><script id="nbstat" output="Host-level NetBIOS response"/>'
    '</hostscript></host><runstats><finished exit="success"/></runstats></nmaprun>'
).encode()
DIG = (
    b";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 100\n"
    b";; ANSWER SECTION:\nlab.invalid. 60 IN A 192.0.2.23\n\n"
)


def invoke(root: Path, *args: str) -> str:
    result = CliRunner().invoke(app, [*args, "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    return result.output


def test_udp_import_preserves_transport_status_provenance_and_originals(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "mixed.xml"
    source.write_bytes(XML)
    dns = tmp_path / "udp-dns.txt"
    dns_bytes = DIG + b";; SERVER: 192.0.2.10#53(192.0.2.10) (UDP)\n"
    dns.write_bytes(dns_bytes)
    invoke(root, "import", "nmap", str(source))
    invoke(root, "import", "dns", str(dns), "--target", TARGET)
    view = read_view(root, TARGET)
    ports = {(r["protocol"], r["number"]): r for r in view.data["ports"]}
    assert [ports["udp", port]["state"] for port in (53, 136, 138, 161)] == [
        "open",
        "closed",
        "filtered",
        "open|filtered",
    ]
    assert ports["udp", 161]["product"] == "Synthetic SNMP"
    assert ports["udp", 161]["version"] == "2"
    assert {row["transport"] for row in view.data["responses"]} == {"udp"}
    assert summary(view)["Identified services"] == 1
    assert original_evidence(root, 1) == XML
    assert original_evidence(root, 2) == dns_bytes
    assert [item["sha256"] for item in view.imports] == [digest(XML), digest(dns_bytes)]

    overview = build(root, TARGET)
    tcp = next(row for row in overview.ports if row.protocol == "tcp")
    snmp = next(row for row in overview.ports if row.number == 161)
    udp_dns = next(row for row in overview.ports if (row.protocol, row.number) == ("udp", 53))
    assert not tcp.confirmed and tcp.imports == (1,)
    assert udp_dns.imports == (1, 2)
    assert udp_dns.product == "Synthetic DNS" and udp_dns.version == "3.1"
    assert snmp.tentative == "snmp" and not snmp.confirmed and not snmp.reported

    console = " ".join(invoke(root, "summary", "--all").split())
    assert "161/udp" in console and "open|filtered" in console and "Tentative" in console
    assert "Synthetic" in console and "3.1" in console and "Stored SNMP response" in console
    assert "UDP #1: ranges 53,136-138,161; examined 5" in console
    inventory = " ".join(invoke(root, "inventory").split())
    assert "136/udp closed" in inventory and "138/udp filtered" in inventory
    assert "UDP #1: ranges" in inventory
    shown = " ".join(invoke(root, "target", "show", TARGET, "--verbose").split())
    assert "udp/53" in shown and "Stored NetBIOS response" in shown
    assert "transport=udp" in shown and "examined 5" in shown
    assert "examined 5" in invoke(root, "import-info", "1")
    listed = " ".join(invoke(root, "services").split())
    assert "udp/161" in listed and "Synthetic SNMP" in listed
    dashboard = invoke(root, "dashboard")
    assert "TCP open ports" in dashboard and "UDP open ports" in dashboard
    assert "UDP open|filtered ports" in dashboard

    markdown = invoke(root, "report", "--language", "en")
    assert "Stored NetBIOS response" in markdown and "Stored SNMP response" in markdown
    assert r"Host\-level NetBIOS response" in markdown and "Host, transport unrecorded" in markdown
    assert "lab.invalid" in markdown or r"lab\.invalid" in markdown
    assert "UDP coverage is limited to the ranges of each import" in markdown
    vault = tmp_path / "vault"
    vault.mkdir()
    invoke(root, "report", "export", "--format", "obsidian", "--vault", str(vault))
    note = next(vault.rglob("Overview.md")).read_text(encoding="utf-8")
    manifest = next(vault.rglob("manifest.md")).read_text(encoding="utf-8")
    assert "Stored SNMP response" in note and "Evidence/manifest.md#evidence-1" in note
    assert digest(XML) in manifest and digest(dns_bytes) in manifest


def test_query_only_does_not_claim_udp_port_coverage(tmp_path):
    root = init_workspace(tmp_path / "work")
    dns = tmp_path / "without-footer.txt"
    dns.write_bytes(DIG)
    invoke(root, "import", "dns", str(dns), "--target", TARGET, "--transport", "udp")
    assert "UDP not examined (no port inventory recorded)" in invoke(root, "summary")
    assert "UDP no examinado" in invoke(root, "report")


def test_unknown_and_legacy_dns_transport_are_distinct_from_tcp_and_udp(tmp_path):
    root = init_workspace(tmp_path / "work")
    dns = tmp_path / "without-footer.txt"
    dns.write_bytes(DIG)
    invoke(root, "import", "dns", str(dns), "--target", TARGET)
    legacy = synthetic.store(
        root,
        "dns",
        DIG,
        f"manual:dns-imported:{TARGET}:53",
        Observations(
            services=[ServiceObservation(TARGET, 53, "dns-imported", [("status", "NOERROR")])]
        ),
    )
    assert {row["transport"] for row in read_view(root, TARGET).data["responses"]} == {"unknown"}
    assert original_evidence(root, legacy) == DIG
    dns.write_bytes(DIG + b";; SERVER: 192.0.2.10#53(192.0.2.10) (TCP)\n")
    result = CliRunner().invoke(
        app, ["import", "dns", str(dns), "--target", TARGET, "--transport", "udp", "-w", str(root)]
    )
    assert result.exit_code == 1 and "conflicts with the saved dig transport" in result.output
    assert len(read_view(root, TARGET).imports) == 2


def test_mixed_xml_counts_are_preserved_without_assigning_a_transport(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "mixed.xml"
    source.write_bytes(XML.replace(b"<ports>", b'<ports><extraports state="closed" count="14"/>'))
    invoke(root, "import", "nmap", str(source))

    view = build(root, TARGET)
    ((_, coverage),) = view.udp_coverage
    assert coverage.states["closed"] == 1
    assert coverage.unassigned_states == {"closed": 14}
    assert view.stats.closed == 0
    info = " ".join(invoke(root, "import-info", "1").split())
    assert "mixed XML counts with unknown transport: 14 closed" in info
    rendered = invoke(root, "report", "--language", "en")
    assert "Counts with unknown transport" in rendered and "14 closed" in rendered


def test_retained_udp_without_scaninfo_does_not_infer_examined_ranges(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "legacy.xml"
    source.write_bytes(XML.replace(b'<scaninfo protocol="udp" services="53,136-138,161"/>', b""))
    invoke(root, "import", "nmap", str(source))

    ((_, coverage),) = build(root, TARGET).udp_coverage
    assert coverage.ranges == () and not coverage.complete
    assert coverage.states["open|filtered"] == 1
    assert "ranges unknown; examined unknown" in invoke(root, "import-info", "1")
