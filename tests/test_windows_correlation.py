"""Correlate the existing fictional lab evidence without sending network traffic."""

import overview_data as lab
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.overview import windows
from zeroscope.overview.build import build
from zeroscope.overview.model import PortRow


def response(probe, port, name, value, import_id=1):
    return {"probe": probe, "port": port, "name": name, "value": value, "import_id": import_id}


def test_ports_and_samba_never_establish_windows_or_a_controller():
    ports = [
        PortRow(port, "tcp", "open", name, confirmed)
        for port, name, confirmed in (
            (88, "kerberos-sec", True),
            (389, "ldap", True),
            (445, "smb2", True),
        )
    ]
    found = windows.build(ports, [response("smb2-negotiate", 445, "dialect", "SMB 3.1.1")], [], [])
    assert found.controller_status == found.windows_status == "unknown"
    assert "do not establish" in found.statement
    assert any("kerberos-sec" in evidence for _, _, evidence in found.protocols)


def test_identified_windows_product_is_tentative_and_not_a_controller():
    port = PortRow(
        1234,
        "tcp",
        "open",
        "rpc",
        True,
        product="Microsoft Windows RPC",
        source="Nmap probe",
        imports=(8,),
    )
    found = windows.build([port], [], [], [])
    assert found.windows_status == "tentative" and found.controller_status == "unknown"
    assert "#8" in found.windows_indicators[0].source
    port.confirmed = False
    assert windows.build([port], [], [], []) is None


def test_ldaps_and_netbios_are_separate_from_forest_and_domain():
    responses = [
        response("ldap-rootdse", 636, "defaultNamingContext", "DC=child,DC=lab,DC=test", 2),
        response("ldap-rootdse", 636, "rootDomainNamingContext", "DC=lab,DC=test", 2),
        response("ldap-rootdse", 636, "namingContexts", "DC=other,DC=lab,DC=test", 2),
        response("ldap-rootdse", 636, "dnsHostName", "dc.child.lab.test", 2),
        response("ldap-rootdse", 636, "domainControllerFunctionality", "7", 2),
        response("ldap-rootdse", 636, "ldapServiceName", "child.lab.test:dc$@CHILD.LAB.TEST", 2),
        response("netbios-status", 137, "netbios_name", "CHILD <00> domain or workgroup", 3),
        response("netbios-status", 137, "netbios_name", "DC <00> workstation", 3),
        response("netbios-status", 137, "netbios_name", "CHILD <1c> domain controllers group", 3),
    ]
    found = windows.build([], responses, [], [])
    assert found.controller_status == "declared" and found.windows_status == "tentative"
    assert [f.value for f in found.domains] == ["child.lab.test"]
    assert [f.value for f in found.forests] == ["lab.test"]
    assert [f.value for f in found.netbios_domains] == ["CHILD"]
    assert [f.value for f in found.realms] == ["CHILD.LAB.TEST"]
    assert not found.conflicts
    assert "#2" in found.domains[0].source and "#3" in found.netbios_domains[0].source


def test_dns_srv_needs_matching_host_and_remains_tentative():
    records = [
        response("dns-imported", 53, "answer", "10.2.0.192.in-addr.arpa. 60 IN PTR dc.lab.test."),
        response(
            "dns-imported",
            53,
            "answer",
            "_ldap._tcp.dc._msdcs.lab.test. 60 IN SRV 0 100 389 dc.lab.test.",
        ),
    ]
    found = windows.build([], records, [], [], target="192.0.2.10")
    assert found.controller_status == "tentative"
    assert [f.value for f in found.computers] == ["dc.lab.test"]
    assert "tentative" in found.statement
    other = windows.build([], records, [], [], target="192.0.2.11")
    assert other.controller_status == "unknown" and not other.computers
    records[1]["name"] = "additional"
    assert windows.build([], records, [], [], target="192.0.2.10").controller_status == "unknown"


def test_netbios_group_and_certificate_do_not_establish_a_controller():
    responses = [
        response("netbios-status", 137, "netbios_name", "LAB <1c> domain controllers group")
    ]
    found = windows.build([], responses, [(636, "dc.lab.test", ())], [])
    assert found.controller_status == "unknown" and not found.computers
    assert found.certificates[0].value == "dc.lab.test"


def test_multiple_ldap_naming_contexts_are_not_reported_as_conflicting_domains():
    responses = [
        response("ldap-rootdse", 389, "namingContexts", "DC=lab,DC=test"),
        response("ldap-rootdse", 389, "namingContexts", "DC=child,DC=lab,DC=test"),
    ]
    found = windows.build([], responses, [], [])
    assert len(found.domains) == 2 and not found.conflicts


def test_disagreement_and_udp_kerberos_remain_visible():
    ports = [PortRow(88, "udp", "open", "kerberos-sec", True, source="Nmap probe")]
    responses = [
        response("ldap-rootdse", 389, "dnsHostName", "dc.lab.test"),
        response("dns-reverse", 53, "answer", "10.2.0.192.in-addr.arpa. 60 IN PTR other.lab.test."),
    ]
    found = windows.build(ports, responses, [], [], target="192.0.2.10")
    assert found.datagrams == [(88, "Kerberos", "confirmed as kerberos-sec (Nmap probe)")]
    assert found.controller_status == "unknown"
    assert any("dc.lab.test" in item and "other.lab.test" in item for item in found.conflicts)


def test_recorded_lab_evidence_reaches_all_views(tmp_path):
    root = lab.populate(tmp_path / "work", runs=False)
    lab.service(
        root,
        "ldap",
        636,
        "ldap-rootdse",
        [
            ("dnsHostName", "dc.lab.test"),
            ("defaultNamingContext", "DC=lab,DC=test"),
            ("domainControllerFunctionality", "7"),
        ],
    )
    lab.service(root, "netbios", 137, "netbios-status", [("netbios_name", "DC <00> workstation")])
    lab.service(
        root,
        "dns",
        53,
        "dns-reverse",
        [("answer", "10.2.0.192.in-addr.arpa. 60 IN PTR dc.lab.test.")],
    )
    found = build(root, lab.TARGET).windows
    assert found.controller_status == "declared"
    assert "LDAP rootDSE tcp/636" in found.computers[0].source
    assert "DNS reverse" in found.computers[0].source
    runner = CliRunner()
    # The default summary is the compact dashboard; the full detail is `summary --all`.
    for args in (("windows",), ("summary", "--all"), ("target", "show", lab.TARGET), ("map",)):
        result = runner.invoke(app, [*args, "-w", str(root)])
        assert result.exit_code == 0, (args, result.output, result.exception)
        assert "declared" in result.output and "dc.lab.test" in result.output
