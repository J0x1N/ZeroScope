"""Conservative handling of already recorded realm and clock evidence."""

import overview_data as lab
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.overview import windows
from zeroscope.overview.build import build
from zeroscope.reporting.reports import report


def response(probe, port, name, value, import_id):
    return {"probe": probe, "port": port, "name": name, "value": value, "import_id": import_id}


def test_ldap_realm_values_preserve_case_and_each_source():
    rows = [
        response("ldap-rootdse", 389, "ldapServiceName", "x@LAB.TEST", 2),
        response("ldap-rootdse", 636, "ldapServiceName", "x@lab.test", 3),
        response("ldap-rootdse", 636, "ldapServiceName", "y@LAB.TEST", 4),
    ]
    found = windows.build([], rows, [], [])
    assert [fact.value for fact in found.realms] == ["LAB.TEST", "lab.test"]
    assert "#2" in found.realms[0].source and "#4" in found.realms[0].source
    assert "#3" in found.realms[1].source
    assert found.controller_status == "unknown"


def test_smb_clock_estimate_does_not_claim_to_know_kerberos_policy():
    rows = [response("smb2-negotiate", 445, "server_time", "2026-12-08T12:06:00+00:00", 7)]
    found = windows.build([], rows, [], [], imported_at={7: "2026-12-08T12:00:00+00:00"})
    assert len(found.system) == 1
    assert "common 300 s default" in found.system[0].value
    assert "policy and transit delay are unknown" in found.system[0].value
    assert "#7" in found.system[0].source


def test_missing_realm_is_unknown_in_all_views(tmp_path):
    root = lab.populate(tmp_path / "work", runs=False)
    found = build(root, lab.TARGET).windows
    assert found is not None and not found.realms
    runner = CliRunner()
    for args in (("windows",), ("summary", "--all"), ("target", "show", lab.TARGET)):
        result = runner.invoke(app, [*args, "-w", str(root)])
        assert result.exit_code == 0, (args, result.output, result.exception)
        assert "unknown" in result.output.lower()
        assert "no LDAP realm recorded" in " ".join(result.output.split())
    rendered = report(root, lab.TARGET, language="en")
    assert "no LDAP realm recorded" in rendered and "unknown" in rendered


def test_declared_realms_keep_sources_in_summary_and_report(tmp_path):
    root = lab.populate(tmp_path / "work", runs=False)
    lab.service(root, "ldap", 389, "ldap-rootdse", [("ldapServiceName", "host@LAB.TEST")])
    runner = CliRunner()
    result = runner.invoke(app, ["summary", "--all", "-w", str(root)])
    assert result.exit_code == 0, result.output
    assert "LAB.TEST" in result.output and "LDAP rootDSE" in result.output
    assert "realm" in report(root, lab.TARGET, language="en")
