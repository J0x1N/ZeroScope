"""Prevent port-table labels from turning into invented product or version facts."""

import json

import overview_data as lab
import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.findings.engine import analyze, read_findings
from zeroscope.overview.build import build
from zeroscope.parsers import nmap
from zeroscope.reporting.reports import report
from zeroscope.storage.database import original_evidence


def document(service):
    return (
        '<nmaprun scanner="nmap"><host><status state="up"/>'
        f'<address addr="{lab.TARGET}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="3306"><state state="open"/>'
        f'<service name="{service}" method="table" product="UnverifiedDB" version="99.99"/>'
        '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


@pytest.mark.parametrize(
    "service", ["mysql", "postgresql", "ms-sql-s", "redis", "mongodb", "memcache", "oracle"]
)
def test_port_table_product_and_version_remain_unidentified(tmp_path, service):
    root = init_workspace(tmp_path / "work")
    xml = document(service)
    identifier = lab.store(root, "nmap", xml, "fixture:table", nmap.parse(xml))
    (port,) = build(root, lab.TARGET).open_ports
    assert not port.confirmed and port.source == "port label"
    assert port.product is None and port.version is None
    assert original_evidence(root, identifier) == xml


def consolidated(rendered: str) -> str:
    """Ports, services, products and versions, without the raw claims kept for comparison."""
    start = rendered.split("## Ports and services", 1)[1]
    chapter = start.split("### Additional source claims", 1)[0]
    return chapter.split("\n## Key findings", 1)[0].split("\n## Evidence and references", 1)[0]


def test_port_label_does_not_promote_fields_into_views_or_findings(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("mysql")
    lab.store(root, "nmap", xml, "fixture:table", nmap.parse(xml))
    runner = CliRunner()
    for args in (("summary",), ("target", "show", lab.TARGET)):
        result = runner.invoke(app, [*args, "-w", str(root)])
        assert result.exit_code == 0, (args, result.output, result.exception)
        assert "UnverifiedDB" not in result.output and "99.99" not in result.output
    analyze(root)
    finding = next(row for row in read_findings(root) if row["rule"] == "identified_services")
    values = json.loads(finding["values_json"])
    assert all(value.get("product") is None and value.get("version") is None for value in values)
    rendered = report(root, lab.TARGET, language="en")
    # The original import is still shown explicitly as raw, port-table evidence.
    assert "UnverifiedDB" in rendered and r"port\-based label" in rendered


def test_conflicting_greeting_preserves_the_disagreement_without_trusting_either_source(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("mysql")
    lab.store(root, "nmap", xml, "fixture:table", nmap.parse(xml))
    lab.greeting(root, 3306, b"220 (vsFTPd 3.0.5)\r\n")
    overview = build(root, lab.TARGET)
    (port,) = overview.open_ports
    assert (port.service, port.product, port.version) == ("FTP", "vsFTPd", "3.0.5")
    contradiction = next(item for item in overview.highlights if item.kind == "contradiction")
    assert "review the sources" in contradiction.why
    assert "UnverifiedDB" not in contradiction.title


def test_unrelated_http_response_does_not_inherit_the_nmap_product(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("postgresql").replace(b'method="table"', b'method="probed"')
    lab.store(root, "nmap", xml, "fixture:probed", nmap.parse(xml))
    lab.web(
        root,
        f"http://{lab.TARGET}:3306/",
        b"HTTP/1.1 200 OK\r\nServer: ExampleWeb/1.2\r\nContent-Length: 0\r\n\r\n",
    )
    overview = build(root, lab.TARGET)
    (port,) = overview.open_ports
    assert (port.service, port.product, port.version) == ("http", "ExampleWeb", "1.2")
    assert any(
        "postgresql" in item.title and "HTTP" in item.title
        for item in overview.highlights
        if item.kind == "contradiction"
    )
    runner = CliRunner()
    for args in (("summary",), ("target", "show", lab.TARGET)):
        shown = runner.invoke(app, [*args, "-w", str(root)])
        assert shown.exit_code == 0, (args, shown.output, shown.exception)
        assert "UnverifiedDB" not in shown.output
    analyze(root)
    finding = next(row for row in read_findings(root) if row["rule"] == "identified_services")
    values = json.loads(finding["values_json"])
    assert all(value.get("product") != "UnverifiedDB" for value in values)
    rendered = report(root, lab.TARGET, language="en")
    services = consolidated(rendered)
    assert "ExampleWeb" in services and "UnverifiedDB" not in services


def test_nmap_reported_product_is_preserved_when_no_evidence_conflicts(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("postgresql").replace(b'method="table"', b'method="probed"')
    lab.store(root, "nmap", xml, "fixture:probed", nmap.parse(xml))
    (port,) = build(root, lab.TARGET).open_ports
    assert (port.product, port.version, port.source) == ("UnverifiedDB", "99.99", "Nmap probe")


def test_unknown_method_product_is_not_attributed_to_unbranded_greeting(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("mysql").replace(b'method="table" ', b"")
    lab.store(root, "nmap", xml, "fixture:unknown-method", nmap.parse(xml))
    payload = b"\x0a8.0.36-compatible\x00" + bytes(30)
    lab.greeting(root, 3306, len(payload).to_bytes(3, "little") + b"\x00" + payload)
    (port,) = build(root, lab.TARGET).open_ports
    assert port.confirmed and port.service == "MySQL protocol"
    assert port.product is None and port.version is None
    assert "banner" in port.source


def test_conflicting_product_markers_do_not_assign_a_product_in_views(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("mysql")
    lab.store(root, "nmap", xml, "fixture:table", nmap.parse(xml))
    payload = b"\x0a8.0.36-MariaDB-MySQL\x00" + bytes(30)
    lab.greeting(root, 3306, len(payload).to_bytes(3, "little") + b"\x00" + payload)
    (port,) = build(root, lab.TARGET).open_ports
    assert port.product is None and port.version is None
    runner = CliRunner()
    for args in (("summary",), ("target", "show", lab.TARGET)):
        shown = runner.invoke(app, [*args, "-w", str(root)])
        assert shown.exit_code == 0, (args, shown.output, shown.exception)
        assert "UnverifiedDB" not in shown.output
    analyze(root)
    finding = next(row for row in read_findings(root) if row["rule"] == "identified_services")
    values = json.loads(finding["values_json"])
    assert all(value.get("product") is None and value.get("version") is None for value in values)
    rendered = report(root, lab.TARGET, language="en")
    services = consolidated(rendered)
    assert "UnverifiedDB" not in services and "MariaDB" not in services


@pytest.mark.parametrize("method", ["table", "probed"])
def test_ambiguous_greeting_is_flagged_without_changing_independent_report(tmp_path, method):
    root = init_workspace(tmp_path / "work")
    xml = document("mysql").replace(b'method="table"', f'method="{method}"'.encode())
    nmap_id = lab.store(root, "nmap", xml, "fixture:method", nmap.parse(xml))
    payload = b"\x0a8.0.36-MariaDB-MySQL\x00" + bytes(30)
    greeting = len(payload).to_bytes(3, "little") + b"\x00" + payload
    greeting_id = lab.greeting(root, 3306, greeting)

    overview = build(root, lab.TARGET)
    (port,) = overview.open_ports
    if method == "table":
        assert port.product is None and port.version is None
    else:
        assert (port.product, port.version) == ("UnverifiedDB", "99.99")
    warning = next(
        item for item in overview.highlights if "conflicting product markers" in item.title
    )
    assert warning.kind == "contradiction"
    assert f"#{greeting_id}" in warning.source
    assert "other tool reports remain separate" in warning.why
    assert original_evidence(root, nmap_id) == xml
    assert original_evidence(root, greeting_id) == greeting

    shown = CliRunner().invoke(app, ["summary", "--all", "-w", str(root)])
    assert shown.exit_code == 0, (shown.output, shown.exception)
    assert "conflicting product markers" in " ".join(shown.output.split())
