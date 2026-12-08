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

import pytest
from conftest import REAL_POPEN
from test_ad_dns import DOMAIN, RECORDS
from test_integrated import invoke

from zeroscope.core.workspace import init_workspace
from zeroscope.overview.build import build
from zeroscope.reporting.audit import digest, read_events
from zeroscope.storage.database import original_evidence
from zeroscope.storage.views import read_view

LAB_SCRIPT = Path(__file__).parent.parent / "scripts" / "lab" / "real-services.sh"
TARGET = "127.0.0.1"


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

    services = build(root, TARGET).windows.ad_services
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

    for command in (("windows",), ("summary",)):
        shown = invoke([*command, "-w", str(root)])
        assert shown.exit_code == 0, (command, shown.output, shown.exception)
        text = " ".join(shown.output.split()).lower()
        assert "tentative" in text
        for host, srv_port, priority, weight in RECORDS.values():
            assert f"{host.rstrip('.')}:{srv_port}" in text
            assert f"priority {priority}" in text and f"weight {weight}" in text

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

    # The DNS log catches lookups for returned names; the subprocess allowlist also fixes
    # every destination to the literal loopback IP and forbids any extra external tool.
    lines = log.read_text(errors="replace")
    queries = re.findall(r"query\[([^]]+)\]\s+(\S+)\s+from\s+(\S+)", lines)
    expected = [
        ("PTR", "1.0.0.127.in-addr.arpa", TARGET),
        ("SOA", DOMAIN, TARGET),
        ("NS", DOMAIN, TARGET),
    ]
    expected += [("SRV", owner.rstrip("."), TARGET) for owner in RECORDS]
    assert Counter(queries) == Counter(expected), lines
