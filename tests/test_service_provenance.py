import sqlite3

from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.findings.engine import read_findings
from zeroscope.parsers.nmap import parse
from zeroscope.storage.database import original_evidence

XML = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95" args="nmap -sV 192.0.2.10">
<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="Example" version="1.2" method="probed" conf="7"/></port>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https" method="probed" conf="2"/></port>
<port protocol="tcp" portid="445"><state state="open"/>
<service name="other" method="unrecognized" conf="bad"/></port>
<port protocol="tcp" portid="8080"><state state="open"/>
<service product="Example" method="probed" conf="1"/></port>
</ports></host><runstats><finished exit="success"/></runstats></nmaprun>"""


def test_imported_nmap_provenance_and_original_evidence(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "input.xml"
    source.write_bytes(XML)
    runner = CliRunner()
    result = runner.invoke(app, ["import", "nmap", str(source), "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert original_evidence(root, 1) == XML
    details = runner.invoke(app, ["import-info", "1", "-w", str(root)])
    assert details.exit_code == 0
    assert "7.95" in details.output and "nmap -sV 192.0.2.10" in details.output
    assert "Component-level" in details.output and "not established" in details.output
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as connection:
        rows = connection.execute(
            "SELECT p.number, m.method, m.confidence FROM ports p "
            "LEFT JOIN nmap_service_metadata m ON m.port_id = p.id ORDER BY p.number"
        ).fetchall()
        assert rows == [
            (22, "table", 3),
            (80, "probed", 7),
            (443, "probed", 2),
            (445, None, None),
            (8080, "probed", 1),
        ]
        assert connection.execute(
            "SELECT reported_version, reported_arguments FROM nmap_import_metadata"
        ).fetchone() == ("7.95", "nmap -sV 192.0.2.10")
    target = runner.invoke(app, ["target", "show", "192.0.2.10", "-w", str(root)])
    assert "port-based label" in target.output
    assert "probe-reported by Nmap" in target.output
    assert "confidence 7/10" in target.output
    assert "product or version incomplete" in target.output
    assert "method unknown" in target.output
    assert "service name missing" in target.output
    services = runner.invoke(app, ["services", "-w", str(root)])
    assert "probe-reported by Nmap" in services.output
    report = runner.invoke(app, ["report", "-w", str(root)])
    assert "sondas según Nmap" in report.output
    assert "producto o versión incompletos" in report.output
    assert runner.invoke(app, ["analyze", "-w", str(root)]).exit_code == 0
    findings = read_findings(root)
    assert any(row["title"] == "Nmap probe-reported service" for row in findings)


def test_unsupported_version_profile_cannot_execute(tmp_path):
    root = init_workspace(tmp_path / "work")
    result = CliRunner().invoke(
        app,
        ["scan", "192.0.2.10", "--profile", "service-version", "-w", str(root)],
        input="y\n",
    )
    assert result.exit_code != 0 and "Unsupported scan profile" in result.output
    assert not list((root / "evidence").iterdir())


def test_legacy_workspace_metadata_is_unknown_and_evidence_unchanged(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "input.xml"
    source.write_bytes(XML)
    runner = CliRunner()
    assert runner.invoke(app, ["import", "nmap", str(source), "-w", str(root)]).exit_code == 0
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as connection:
        connection.execute("DROP TABLE nmap_service_metadata")
        connection.execute("DROP TABLE nmap_import_metadata")
    details = runner.invoke(app, ["import-info", "1", "-w", str(root)])
    assert details.exit_code == 0 and "unknown" in details.output
    target = runner.invoke(app, ["target", "show", "192.0.2.10", "-w", str(root)])
    assert target.exit_code == 0 and "method unknown" in target.output
    assert original_evidence(root, 1) == XML


def test_invalid_confidence_remains_unknown():
    result = parse(XML.replace(b'method="probed" conf="7"', b'method="probed" conf="999"'))
    item = next(port for port in result.hosts[0].ports if port.number == 80)
    assert item.service_method == "probed" and item.service_confidence is None
