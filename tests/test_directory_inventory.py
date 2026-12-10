"""Offline inventory regressions using the existing fictional workspace lab."""

import overview_data as lab
import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.overview import windows
from zeroscope.overview.build import build
from zeroscope.overview.model import PortRow
from zeroscope.reporting.reports import report


def response(probe, port, name, value, import_id=1):
    return {"probe": probe, "port": port, "name": name, "value": value, "import_id": import_id}


@pytest.mark.parametrize("status", ["REFUSED", "SERVFAIL", "NXDOMAIN"])
def test_unsuccessful_dns_does_not_create_a_hostname(status):
    rows = [
        response("dns-reverse", 53, "status", status),
        response("dns-reverse", 53, "answer", "10.2.0.192.in-addr.arpa. 60 IN PTR dc.lab.test."),
    ]
    ports = [PortRow(445, "tcp", "open", "smb", False)]
    found = windows.build(ports, rows, [], [], target="192.0.2.10")
    assert not found.computers and found.controller_status == "unknown"
    assert found.dns  # preserve the contradictory original data for review


def test_contexts_are_preserved_without_guessing_complex_dns_names():
    rows = [
        response("ldap-rootdse", 389, "defaultNamingContext", "DC=,DC=test", 2),
        response("ldap-rootdse", 389, "namingContexts", r"DC=lab\,inc,DC=test", 2),
        response("ldap-rootdse", 389, "namingContexts", "CN=Configuration,DC=lab,DC=test", 2),
    ]
    found = windows.build([], rows, [], [])
    assert len(found.naming_contexts) == 3 and not found.domains
    assert all("#2" in fact.source for fact in found.naming_contexts)


def test_realm_comparison_is_local_to_same_import_and_not_a_role_inference():
    rows = [
        response("ldap-rootdse", 389, "defaultNamingContext", "DC=lab,DC=test", 2),
        response("ldap-rootdse", 389, "ldapServiceName", "lab.test:host$@OTHER.TEST", 2),
    ]
    found = windows.build([], rows, [], [])
    assert found.controller_status == "unknown"
    assert any("may be intentional" in text and "#2" in text for text in found.conflicts)
    rows[1]["import_id"] = 3
    assert not windows.build([], rows, [], []).conflicts
    rows[1]["import_id"] = 2
    rows[1]["value"] = "lab.test:host$@LAB.TEST."
    assert not windows.build([], rows, [], []).conflicts


def test_smb_sources_are_kept_when_repeated_and_do_not_prove_windows():
    rows = [
        response("smb2-negotiate", 445, "dialect", "SMB 3.0.2", 4),
        response("smb2-negotiate", 445, "signing_required", "no", 4),
        response("smb2-negotiate", 445, "signing_required", "no", 5),
    ]
    found = windows.build([], rows, [], [])
    assert found.controller_status == found.windows_status == "unknown"
    signing = next(f for f in found.smb_facts if f.value == "signing required: no")
    assert "#4" in signing.source and "#5" in signing.source


def test_fictional_workspace_presents_recorded_inventory_in_all_requested_views(tmp_path):
    root = lab.populate(tmp_path / "work", runs=False)
    lab.service(
        root,
        "ldap",
        389,
        "ldap-rootdse",
        [
            ("defaultNamingContext", "DC=lab,DC=test"),
            ("ldapServiceName", "lab.test:host$@OTHER.TEST"),
        ],
    )
    lab.service(
        root,
        "netbios",
        137,
        "netbios-status",
        [
            ("netbios_name", "LAB <00> domain or workgroup"),
            ("netbios_name", "HOST <00> workstation"),
        ],
    )
    found = build(root, lab.TARGET).windows
    assert found.naming_contexts and found.smb_facts and found.conflicts
    runner = CliRunner()
    for args in (("windows",), ("summary", "--all"), ("target", "show", lab.TARGET)):
        result = runner.invoke(app, [*args, "-w", str(root)])
        assert result.exit_code == 0, (args, result.output, result.exception)
        assert "OTHER.TEST" in result.output and "declared" in result.output.lower()
        assert "signing" in result.output.lower()
    output = report(root, lab.TARGET, language="en")
    assert "Windows and directory inventory" in output
    assert "SMB negotiation" in output and "naming context" in output
    assert "may be intentional" in output and "declared" in output
