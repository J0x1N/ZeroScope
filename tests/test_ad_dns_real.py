"""Real dig against the existing lab's DNS records on disposable loopback dnsmasq.

This test needs the same dig and dnsmasq already used by the Kali lab. It never starts
the lab's LDAP, SMB or other daemons, and does not change the normal network guard.
"""

import os
import re
import shutil
import socket
import subprocess
import time
from collections import Counter
from pathlib import Path

import overview_data as lab
import pytest
from conftest import REAL_POPEN
from test_ad_dns import DOMAIN, RECORDS, assert_srv_views_are_tentative
from test_integrated import invoke

from zeroscope.core.observations import Observations, ServiceObservation
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import protocols
from zeroscope.overview.build import build
from zeroscope.reporting.audit import digest, read_events
from zeroscope.storage.database import original_evidence
from zeroscope.storage.views import read_view

LAB_SCRIPT = Path(__file__).parent.parent / "scripts" / "lab" / "real-services.sh"
TARGET = "127.0.0.1"


def _queries(log):
    return re.findall(r"\b(?:query|auth)\[([^]]+)\]\s+(\S+)\s+from\s+(\S+)", log)


def _assert_scope(log):
    expected = [
        ("PTR", "1.0.0.127.in-addr.arpa", TARGET),
        ("SOA", DOMAIN, TARGET),
        ("NS", DOMAIN, TARGET),
    ]
    expected += [("SRV", owner.rstrip("."), TARGET) for owner in RECORDS]
    assert Counter(_queries(log)) == Counter(expected), log


@pytest.mark.parametrize("kind", ["query", "auth"])
def test_dnsmasq_log_formats_keep_strict_query_scope(kind):
    names = [("PTR", "1.0.0.127.in-addr.arpa"), ("SOA", DOMAIN), ("NS", DOMAIN)]
    names += [("SRV", owner.rstrip(".")) for owner in RECORDS]
    lines = [f"dnsmasq[42]: {kind}[{qtype}] {name} from {TARGET}" for qtype, name in names]
    _assert_scope("\n".join(lines))
    for changed in (
        lines[:-1],
        [*lines, lines[0]],
        [*lines, f"dnsmasq[42]: {kind}[A] dc1.lab.test from {TARGET}"],
        [lines[0].replace(TARGET, "127.0.0.2"), *lines[1:]],
    ):
        with pytest.raises(AssertionError):
            _assert_scope("\n".join(changed))


def test_dnsmasq_log_accepts_mixed_query_and_auth_records():
    names = [("PTR", "1.0.0.127.in-addr.arpa"), ("SOA", DOMAIN), ("NS", DOMAIN)]
    names += [("SRV", owner.rstrip(".")) for owner in RECORDS]
    lines = [
        f"dnsmasq[42]: {'query' if index % 2 else 'auth'}[{qtype}] {name} from {TARGET}"
        for index, (qtype, name) in enumerate(names)
    ]
    _assert_scope("\n".join(lines))


def test_refused_ptr_is_not_shown_as_a_resolved_hostname(tmp_path):
    root = init_workspace(tmp_path / "work")
    refused = (
        b";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n"
        b";; QUESTION SECTION:\n;1.0.0.127.in-addr.arpa. IN PTR\n\n"
    )
    attributes = protocols.parse_dig(refused)
    assert attributes == [("status", "REFUSED")]
    lab.store(
        root,
        "dns",
        refused,
        "lab:reverse",
        Observations(services=[ServiceObservation(TARGET, 53, "dns-reverse", attributes)]),
    )
    srv = (
        b";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n"
        b";; ANSWER SECTION:\n"
        b"_ldap._tcp.dc._msdcs.lab.test. 60 IN SRV 0 100 389 dc1.lab.test.\n\n"
    )
    lab.store(
        root,
        "dns",
        srv,
        "lab:srv",
        Observations(
            services=[ServiceObservation(TARGET, 53, "dns-srv-ldap-dc", protocols.parse_dig(srv))]
        ),
    )
    found = build(root, TARGET).windows
    assert found and not found.computers and found.controller_status == "unknown"
    for command in (("windows",), ("summary",)):
        shown = invoke([*command, "-w", str(root)])
        assert shown.exit_code == 0, (command, shown.output, shown.exception)
        assert "computer names (declared)" not in shown.output.lower()
        assert "hosts (declared)" not in shown.output.lower()
    summary = invoke(["summary", "-w", str(root)])
    assert "status REFUSED" in " ".join(summary.output.split())


def _srv_options():
    script = LAB_SCRIPT.read_text(encoding="utf-8")
    options = re.findall(r"--srv-host=[^\s\\]+", script)
    assert len(options) == 3
    return options


@pytest.fixture
def local_dns(tmp_path):
    """Start just dnsmasq from the lab, on a fresh high port and loopback only."""
    if os.name == "nt":
        pytest.skip("the existing dnsmasq lab runs on Linux")
    dnsmasq = shutil.which("dnsmasq")
    if not dnsmasq or not shutil.which("dig"):
        pytest.skip("requires the existing lab's dnsmasq and dig executables")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((TARGET, 0))
        port = listener.getsockname()[1]
    log = tmp_path / "dnsmasq.log"
    command = [
        dnsmasq,
        "--conf-file=/dev/null",
        "--no-daemon",
        "--bind-interfaces",
        f"--listen-address={TARGET}",
        f"--port={port}",
        "--no-resolv",
        "--no-hosts",
        f"--auth-server=ns.{DOMAIN},{TARGET}",
        f"--auth-zone={DOMAIN}",
        f"--host-record=ns.{DOMAIN},{TARGET}",
        "--log-queries",
        f"--log-facility={log}",
        *_srv_options(),
    ]
    if os.geteuid() == 0:
        command.append("--user=root")

    with REAL_POPEN(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as daemon:
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if log.exists() and "started, version" in log.read_text(errors="replace"):
                    break
                if daemon.poll() is not None:
                    pytest.fail(f"dnsmasq exited before starting: {daemon.stderr.read()!r}")
                time.sleep(0.05)
            else:
                pytest.fail("dnsmasq did not start within 10 seconds")
            yield port, log
        finally:
            if daemon.poll() is None:
                daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)


def test_real_dns_ad_srv_preserves_scope_evidence_and_views(tmp_path, monkeypatch, local_dns):
    port, log = local_dns
    dig = Path(shutil.which("dig")).resolve()
    root = init_workspace(tmp_path / "work")
    common = (
        "-r",
        f"@{TARGET}",
        "-p",
        str(port),
        "+norecurse",
        "+nosearch",
        "+tcp",
        "+time=5",
        "+tries=1",
    )
    expected_commands = {
        "reverse": (*common, "-x", TARGET),
        "soa": (*common, DOMAIN, "SOA"),
        "ns": (*common, DOMAIN, "NS"),
        "srv-ldap-dc": (*common, "_ldap._tcp.dc._msdcs.lab.test.", "SRV"),
        "srv-kerberos-dc": (*common, "_kerberos._tcp.dc._msdcs.lab.test.", "SRV"),
        "srv-ldap-gc": (*common, "_ldap._tcp.gc._msdcs.lab.test.", "SRV"),
    }
    allowed = set(expected_commands.values())
    launched = []

    def scoped_popen(args, *positional, **kwargs):
        assert not positional and Path(args[0]).resolve() == dig
        assert kwargs.get("shell") is False
        assert tuple(args[1:]) in allowed | {("-v",)}
        launched.append(tuple(args[1:]))
        return REAL_POPEN(args, **kwargs)

    # Keep the autouse socket blocks; temporarily allow only the exact dig command vectors.
    with monkeypatch.context() as scoped:
        scoped.setattr(subprocess, "Popen", scoped_popen)
        result = invoke(
            ["dns", TARGET, "--domain", DOMAIN, "--ad-srv", "--port", str(port), "-w", str(root)]
        )
    assert result.exit_code == 0, (result.output, result.exception)
    assert Counter(launched) == Counter([("-v",), *allowed])

    inventory = build(root, TARGET).windows
    services = inventory.ad_services
    assert len(services) == 3
    for owner, (host, srv_port, priority, weight) in RECORDS.items():
        service = next(item for item in services if item.owner == owner.rstrip("."))
        assert (service.hostname, service.port, service.priority, service.weight) == (
            host.rstrip("."),
            srv_port,
            priority,
            weight,
        )
        assert f"tcp/{port}" in service.source and "#" in service.source
    assert read_view(root).known_targets == {TARGET}

    # The default summary is the compact dashboard; the full detail is `summary --all`.
    for command in (("windows",), ("summary", "--all")):
        shown = invoke([*command, "-w", str(root)])
        assert shown.exit_code == 0, (command, shown.output, shown.exception)
        text = " ".join(shown.output.split()).lower()
        assert "tentative" in text
        for host, srv_port, priority, weight in RECORDS.values():
            assert f"{host.rstrip('.')}:{srv_port}" in text
            assert f"priority {priority}" in text and f"weight {weight}" in text
    assert_srv_views_are_tentative(root)

    events = [event for event in read_events(root) if event.get("operation") in expected_commands]
    assert len(events) == 6
    assert {event["operation"] for event in events} == set(expected_commands)
    for event in events:
        assert event["status"] == "completed" and event["target"] == TARGET
        assert event["authorization"] == "explicit-command"
        assert tuple(event["arguments"]) == expected_commands[event["operation"]]
        output = next(item for item in event["generated_files"] if item["type"] == "stdout")
        data = Path(output["path"]).read_bytes()
        assert digest(data) == output["sha256"] == event["import_sha256"]
        assert original_evidence(root, event["import_id"]) == data

    reverse = next(event for event in events if event["operation"] == "reverse")
    reverse_attributes = protocols.parse_dig(original_evidence(root, reverse["import_id"]))
    if ("status", "REFUSED") in reverse_attributes:
        assert not any(name == "answer" for name, _ in reverse_attributes)
        assert not any("DNS reverse" in fact.source for fact in inventory.computers)

    # The DNS log catches lookups for returned names; the subprocess allowlist also fixes
    # every destination to the literal loopback IP and forbids any extra external tool.
    lines = log.read_text(errors="replace")
    _assert_scope(lines)
