"""Conservative presentation of Nmap's existing, fictional service evidence."""

import overview_data as lab
import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.overview.build import build
from zeroscope.overview.model import PortRow
from zeroscope.overview.windows import build as build_inventory
from zeroscope.parsers import nmap
from zeroscope.reporting.reports import report
from zeroscope.storage.database import original_evidence


def document(method, fingerprint=""):
    attribute = f' servicefp="{fingerprint}"' if fingerprint else ""
    return (
        '<nmaprun scanner="nmap"><host><status state="up"/>'
        f'<address addr="{lab.TARGET}" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="88"><state state="open"/>'
        f'<service name="kerberos-sec" method="{method}"{attribute}/></port>'
        '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


@pytest.mark.parametrize("fingerprint", ["", "opaque-unparsed-fingerprint"])
def test_nmap_report_is_not_mistaken_for_decoded_kerberos_response(tmp_path, fingerprint):
    root = init_workspace(tmp_path / "work")
    xml = document("probed", fingerprint)
    import_id = lab.store(root, "nmap", xml, "fixture:nmap", nmap.parse(xml))
    found = build(root, lab.TARGET).windows
    assert found and found.controller_status == "unknown" and not found.realms
    assert len(found.evidence_limits) == 1
    note = found.evidence_limits[0]
    assert f"#{import_id}" in note and "not independently decoded" in note
    assert original_evidence(root, import_id) == xml

    runner = CliRunner()
    for args in (("windows",), ("summary",), ("target", "show", lab.TARGET)):
        result = runner.invoke(app, [*args, "-w", str(root)])
        assert result.exit_code == 0, (args, result.output, result.exception)
        assert "not independently decoded" in " ".join(result.output.split())
    assert "not independently decoded" in report(root, lab.TARGET, language="en")


def test_port_table_label_is_not_presented_as_probed_evidence(tmp_path):
    root = init_workspace(tmp_path / "work")
    xml = document("table")
    lab.store(root, "nmap", xml, "fixture:nmap", nmap.parse(xml))
    found = build(root, lab.TARGET).windows
    assert found and not found.evidence_limits and not found.realms
    assert found.controller_status == "unknown"
    assert found.protocols[0][2] == "open; protocol not identified"


def test_nmap_limit_is_visible_when_other_evidence_shares_the_port():
    row = PortRow(88, "tcp", "open", "kerberos-sec", True, source="Nmap probe + TLS")
    found = build_inventory([row], [], [], [])
    assert found and len(found.evidence_limits) == 1
    assert "not independently decoded" in found.evidence_limits[0]
