"""AD DNS planning, recorded evidence and correlation against the fictional DNS lab."""

import re
from pathlib import Path

import pytest
from test_integrated import DIG, TARGET, fake_tools, invoke

from zeroscope.core.workspace import init_workspace
from zeroscope.execution import protocols
from zeroscope.execution.nmap import ExecutionError
from zeroscope.overview import windows
from zeroscope.overview.build import build
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import list_rows, original_evidence
from zeroscope.storage.views import read_view

DOMAIN = "lab.test"
RECORDS = {
    "_ldap._tcp.dc._msdcs.lab.test.": ("dc1.lab.test.", 389, 0, 100),
    "_kerberos._tcp.dc._msdcs.lab.test.": ("dc2.lab.test.", 88, 10, 50),
    "_ldap._tcp.gc._msdcs.lab.test.": ("gc.lab.test.", 3268, 5, 25),
}


def dig_response(owner, host, port, priority, weight):
    return (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        ";; ANSWER SECTION:\n"
        f"{owner} 60 IN SRV {priority} {weight} {port} {host}\n\n"
        ";; ADDITIONAL SECTION:\n"
        f"{host} 60 IN A 203.0.113.99\n\n"
    ).encode()


def assert_srv_views_are_tentative(root):
    """Check where the views show AD DNS SRV evidence and that it stays tentative.

    `windows` lists every record under its tentative heading; the default `summary` is the
    compact dashboard, which points to `summary --all`, where each record is labelled tentative.
    """
    windows_text = " ".join(invoke(["windows", "-w", str(root)]).output.split()).lower()
    heading = "ad dns services (tentative; hosts not contacted)"
    assert heading in windows_text
    section = windows_text[windows_text.index(heading) :]
    full = invoke(["summary", "--all", "-w", str(root)])
    assert full.exit_code == 0, (full.output, full.exception)
    full_text = " ".join(full.output.split()).lower()
    for host, port, priority, weight in RECORDS.values():
        shown = f"{host.rstrip('.')}:{port}"
        detail = f"priority {priority}; weight {weight}"
        assert shown in section and detail in section
        assert re.search(rf"dns srv \(tentative\): [^;]*{re.escape(shown)}; {detail}", full_text)
    compact = invoke(["summary", "-w", str(root)])
    assert compact.exit_code == 0, (compact.output, compact.exception)
    assert "summary --all" in " ".join(compact.output.split())


@pytest.mark.parametrize("operation,prefix", protocols.AD_SRV_OPERATIONS.items())
def test_ad_srv_query_is_fixed_and_scoped(operation, prefix):
    args = protocols.plan(TARGET, "dns", operation, 5353, DOMAIN + ".")
    assert args == (
        "-r",
        f"@{TARGET}",
        "-p",
        "5353",
        "+norecurse",
        "+nosearch",
        "+tcp",
        "+time=5",
        "+tries=1",
        f"{prefix}.{DOMAIN}.",
        "SRV",
    )
    for domain in (None, "@203.0.113.9", "-x", "lab.test +trace", "a..b"):
        with pytest.raises(ExecutionError):
            protocols.plan(TARGET, "dns", operation, 53, domain)
    with pytest.raises(ExecutionError):
        protocols.plan(TARGET, "dns", operation, 53, ".".join(["a" * 63] * 4))


def test_srv_parser_rejects_malformed_and_unavailable_records():
    source = "DNS srv-ldap-dc tcp/53 #3 (answer)"
    owner, fields = next(iter(RECORDS.items()))
    response = dig_response(owner, *fields)
    attributes = protocols.parse_dig(response)
    answer = next(value for key, value in attributes if key == "answer")
    item = windows.parse_ad_srv(answer, source)
    assert (item.kind, item.domain, item.hostname, item.port, item.priority, item.weight) == (
        "LDAP domain controller (TCP)",
        "lab.test",
        "dc1.lab.test",
        389,
        0,
        100,
    )
    assert item.source == source
    for bad in (
        answer.replace("389 dc1", "65536 dc1"),
        answer.replace("389 dc1", "0 dc1"),
        answer.replace("0 100 389", "-1 100 389"),
        answer.replace("dc1.lab.test.", "."),
        answer.replace(" SRV ", " TXT "),
        answer.replace(" 60 IN ", " xyz IN "),
        answer.replace(".dc._msdcs.", ".other._msdcs."),
    ):
        assert windows.parse_ad_srv(bad, source) is None


def test_srv_other_hosts_are_references_not_the_dns_server():
    records = [
        {
            "probe": "dns-srv-ldap-gc",
            "port": 53,
            "name": "answer",
            "import_id": 4,
            "value": "_ldap._tcp.gc._msdcs.lab.test. 60 IN SRV 5 25 3268 gc.lab.test.",
        },
        {
            "probe": "dns-srv-ldap-gc",
            "port": 53,
            "name": "additional",
            "import_id": 4,
            "value": "_ldap._tcp.dc._msdcs.lab.test. 60 IN SRV 0 1 389 other.lab.test.",
        },
    ]
    found = windows.build([], records, [], [], target=TARGET)
    assert found.controller_status == "unknown" and not found.computers
    assert len(found.ad_services) == 1 and found.ad_services[0].hostname == "gc.lab.test"
    assert found.ad_services[0].kind == "LDAP global catalog (TCP)"
    records.append(
        {
            "probe": "dns-srv-ldap-gc",
            "port": 53,
            "name": "status",
            "import_id": 4,
            "value": "SERVFAIL",
        }
    )
    assert windows.build([], records, [], [], target=TARGET) is None


def test_fictional_dns_lab_serves_the_tested_srv_records():
    lab = (Path(__file__).parent.parent / "scripts" / "lab" / "real-services.sh").read_text()
    for owner, (host, port, priority, weight) in RECORDS.items():
        assert f"--srv-host={owner[:-1]},{host[:-1]},{port},{priority},{weight}" in lab


def test_multiple_srv_answers_correlate_only_the_matching_target():
    probe = "dns-srv-ldap-dc"
    rows = [
        {"probe": probe, "port": 53, "name": "status", "import_id": 4, "value": "NOERROR"},
        {
            "probe": probe,
            "port": 53,
            "name": "answer",
            "import_id": 4,
            "value": "_ldap._tcp.dc._msdcs.lab.test. 60 IN SRV 0 100 389 dc1.lab.test.",
        },
        {
            "probe": probe,
            "port": 53,
            "name": "answer",
            "import_id": 4,
            "value": "_ldap._tcp.dc._msdcs.lab.test. 60 IN SRV 10 5 1389 dc2.lab.test.",
        },
        {
            "probe": "ldap-rootdse",
            "port": 389,
            "name": "dnsHostName",
            "import_id": 5,
            "value": "DC1.LAB.TEST",
        },
    ]
    found = windows.build([], rows, [], [], target=TARGET)
    assert found.controller_status == "tentative"
    assert len(found.ad_services) == 2
    assert found.ad_services[1].port == 1389 and found.ad_services[1].weight == 5
    assert [item.value for item in found.computers] == ["DC1.LAB.TEST"]


def test_dns_cli_requires_opt_in_and_explicit_domain(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROSCOPE_HOME", str(tmp_path / "home"))
    result = invoke(["dns", TARGET, "--ad-srv", "--dry-run"])
    assert result.exit_code != 0 and "requires an explicit --domain" in result.output
    plain = invoke(["dns", TARGET, "--domain", DOMAIN, "--dry-run"])
    assert plain.exit_code == 0 and "_msdcs" not in plain.output
    selected = invoke(["dns", TARGET, "--domain", DOMAIN, "--ad-srv", "--dry-run"])
    assert selected.exit_code == 0, (selected.output, selected.exception)
    for owner in RECORDS:
        assert owner in selected.output


def test_too_long_srv_name_is_rejected_before_any_tool_runs(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    domain = ".".join(["a" * 63] * 3 + ["b" * 40])
    result = invoke(["dns", TARGET, "--domain", domain, "--ad-srv", "-w", str(root)])
    assert result.exit_code != 0 and "too long" in result.output
    assert not calls


def test_dns_ad_srv_end_to_end_preserves_evidence_and_never_contacts_returned_hosts(
    tmp_path,
    monkeypatch,
):
    root = init_workspace(tmp_path / "work")

    def behaviour(process, arguments):
        if process.tool == "dig" and arguments and arguments[-1] == "SRV":
            return dig_response(arguments[-2], *RECORDS[arguments[-2]]), b""
        return None

    calls = fake_tools(monkeypatch, b"", behaviour=behaviour)
    result = invoke(["dns", TARGET, "--domain", DOMAIN, "--ad-srv", "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    queries = [args[1:] for args, _ in calls if args[1:] != ["-v"]]
    assert len(queries) == 6 and all(args[1] == f"@{TARGET}" for args in queries)
    assert {args[-2] for args in queries if args[-1] == "SRV"} == set(RECORDS)
    assert all(Path(args[0][0]).stem == "dig" for args in calls)
    assert all("AXFR" not in args and "+norecurse" in args for args in queries)
    assert all(options["shell"] is False for _, options in calls)
    assert all("203.0.113.99" not in " ".join(args) for args, _ in calls)

    imports = list_rows(root, "imports")
    assert len(imports) == 6
    assert any(original_evidence(root, row[0]) == DIG for row in imports)
    for owner, values in RECORDS.items():
        assert any(
            original_evidence(root, row[0]) == dig_response(owner, *values) for row in imports
        )
    srv_events = [
        event for event in read_events(root) if event.get("operation", "").startswith("srv-")
    ]
    assert len(srv_events) == 3
    assert all(
        event["target"] == TARGET and event["authorization"] == "explicit-command"
        for event in srv_events
    )
    assert all(event["status"] == "completed" and event["generated_files"] for event in srv_events)
    found = build(root, TARGET).windows
    assert len(found.ad_services) == 3 and found.controller_status == "unknown"
    assert all("#" in item.source for item in found.ad_services)
    assert read_view(root).known_targets == {TARGET}
    # The default summary is the compact dashboard; the full detail is `summary --all`.
    for command in (("windows",), ("summary", "--all"), ("target", "show", TARGET)):
        shown = invoke([*command, "-w", str(root)])
        assert shown.exit_code == 0, (command, shown.output, shown.exception)
        assert "tentative" in shown.output.lower() and "dc1.lab.test" in shown.output
        assert "gc.lab.test" in shown.output and "3268" in shown.output
    assert_srv_views_are_tentative(root)
