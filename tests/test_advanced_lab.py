"""Tests for the isolated fictional lab and its conservative evaluator."""

import hashlib
import os
import shutil
import ssl
import stat
import subprocess
import types
from pathlib import Path

import pytest

from scripts.lab import advanced_evaluate, advanced_services
from zeroscope.overview.model import PortRow


def test_inventory_is_fixed_to_loopback_and_has_difficult_cases():
    assert advanced_services.HOST == "127.0.0.1"
    assert len(advanced_services.INVENTORY) == 10
    assert all(1024 < port < 32768 for port in advanced_services.INVENTORY)
    protocols = {item["protocol"] for item in advanced_services.INVENTORY.values()}
    assert {"http", "https", "ssh", "smtp", None} <= protocols
    assert any(not item["identifiable"] for item in advanced_services.INVENTORY.values())


def test_server_refuses_other_client_addresses():
    server = object.__new__(advanced_services.Server)
    assert server.verify_request(None, ("127.0.0.1", 1234))
    assert not server.verify_request(None, ("192.0.2.1", 1234))


@pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL executable is not installed")
def test_temporary_tls_material_is_private_unique_and_removed(
    tmp_path, monkeypatch, real_processes
):
    temporary_root = tmp_path / "temporary"
    temporary_root.mkdir()
    monkeypatch.setattr(advanced_services.tempfile, "tempdir", str(temporary_root))
    real_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    certificates = []

    def load(certificate, key):
        assert certificate.parent == key.parent
        if os.name == "posix":
            assert stat.S_IMODE(certificate.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(certificate.stat().st_mode) == 0o600
            assert stat.S_IMODE(key.stat().st_mode) == 0o600
        certificates.append(hashlib.sha256(certificate.read_bytes()).hexdigest())
        real_context.load_cert_chain(certificate, key)

    wrapper = types.SimpleNamespace(load_cert_chain=load)
    monkeypatch.setattr(advanced_services.ssl, "SSLContext", lambda protocol: wrapper)
    previous_umask = os.umask(0) if os.name == "posix" else None
    try:
        assert advanced_services.ephemeral_tls_context() is wrapper
        assert list(temporary_root.iterdir()) == []
        assert advanced_services.ephemeral_tls_context() is wrapper
        assert list(temporary_root.iterdir()) == []
    finally:
        if previous_umask is not None:
            os.umask(previous_umask)
    assert certificates[0] != certificates[1]


def test_tls_lab_without_openssl_refuses_before_binding(monkeypatch):
    monkeypatch.setattr(advanced_services.shutil, "which", lambda name: None)
    monkeypatch.setattr(advanced_services, "Server", lambda *args: pytest.fail("must not bind"))
    with pytest.raises(RuntimeError, match="requires the OpenSSL executable"):
        advanced_services.start_servers()


@pytest.mark.parametrize(
    "error",
    [
        subprocess.CalledProcessError(1, "openssl"),
        subprocess.TimeoutExpired("openssl", 60),
        OSError("OpenSSL unavailable"),
    ],
)
def test_failed_tls_generation_removes_temporary_files_before_binding(tmp_path, monkeypatch, error):
    temporary_root = tmp_path / "temporary"
    temporary_root.mkdir()
    monkeypatch.setattr(advanced_services.tempfile, "tempdir", str(temporary_root))
    monkeypatch.setattr(advanced_services.shutil, "which", lambda name: "/fictional/openssl")
    monkeypatch.setattr(advanced_services, "Server", lambda *args: pytest.fail("must not bind"))

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(advanced_services.subprocess, "run", fail)
    with pytest.raises(RuntimeError, match="Unable to generate"):
        advanced_services.start_servers()
    assert list(temporary_root.iterdir()) == []


def test_invalid_tls_material_is_removed_before_binding(tmp_path, monkeypatch):
    temporary_root = tmp_path / "temporary"
    temporary_root.mkdir()
    monkeypatch.setattr(advanced_services.tempfile, "tempdir", str(temporary_root))
    monkeypatch.setattr(advanced_services.shutil, "which", lambda name: "/fictional/openssl")
    monkeypatch.setattr(advanced_services.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(advanced_services, "Server", lambda *args: pytest.fail("must not bind"))
    with pytest.raises(RuntimeError, match="Unable to generate"):
        advanced_services.start_servers()
    assert list(temporary_root.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission modes")
def test_tls_generation_rejects_insecure_files_before_binding(tmp_path, monkeypatch):
    temporary_root = tmp_path / "temporary"
    temporary_root.mkdir()
    monkeypatch.setattr(advanced_services.tempfile, "tempdir", str(temporary_root))
    monkeypatch.setattr(advanced_services.shutil, "which", lambda name: "/fictional/openssl")
    monkeypatch.setattr(advanced_services, "Server", lambda *args: pytest.fail("must not bind"))

    def insecure(arguments, **kwargs):
        Path(arguments[arguments.index("-keyout") + 1]).chmod(0o644)

    monkeypatch.setattr(advanced_services.subprocess, "run", insecure)
    with pytest.raises(RuntimeError, match="private regular files"):
        advanced_services.start_servers()
    assert list(temporary_root.iterdir()) == []


class FakeConnection:
    def __init__(self, data):
        self.data = data
        self.output = b""

    def settimeout(self, value):
        pass

    def recv(self, size):
        return self.data

    def sendall(self, value):
        self.output += value

    def setsockopt(self, *args):
        pass


@pytest.mark.parametrize(
    "port, payload, expected",
    [
        (2525, b"GET / HTTP/1.1\r\n\r\n", b"Server: AsterHTTP/9.3"),
        (18222, b"", b"SSH-2.0-LumenSSH_7.4"),
        (8443, b"EHLO test\r\n", b"220 mail.invalid ESMTP QuillMail 4.2"),
        (19001, b"", b"220 Ready"),
        (19002, b"GET /", b"HTTP/1.1 xyz"),
        (19003, b"", b""),
        (19004, b"", b"SSH-2.0-Delayed_0.4"),
        (19005, b"", b""),
        (19006, b"GET /", b"HTTP/1.1 200 OK\r\nServer: Partial/0.8"),
    ],
)
def test_handlers_return_the_fictional_behaviour(port, payload, expected, monkeypatch):
    monkeypatch.setattr(advanced_services.time, "sleep", lambda seconds: None)
    connection = FakeConnection(payload)
    metrics = advanced_services.Metrics()
    server = types.SimpleNamespace(server_address=("127.0.0.1", port), metrics=metrics, tls=None)
    advanced_services.Handler(connection, ("127.0.0.1", 1234), server)
    assert expected in connection.output
    row = metrics.snapshot()[str(port)]
    assert row["connections"] == 1 and row["active"] == 0
    assert row["sent_bytes"] == len(connection.output)


def test_evaluator_keeps_unidentified_ambiguous_evidence_distinct_from_error():
    rows = [
        PortRow(2525, "tcp", "open", "http", True, version="9.3", source="HTTP"),
        PortRow(18222, "tcp", "open", "ssh", False, tentative="ssh"),
        PortRow(8443, "tcp", "open", "ssh", True, version="7.4"),
        PortRow(18777, "tcp", "open", "http", True),
        PortRow(19001, "tcp", "open", None, False),
        PortRow(19002, "tcp", "open", "smtp", True),
        PortRow(19003, "tcp", "open", None, False),
        PortRow(19006, "tcp", "open", None, False, tentative="http"),
        PortRow(9999, "tcp", "open", "http", True),
    ]
    result = advanced_evaluate.compare(rows)
    matrix = {row["port"]: row for row in result["services"]}
    assert result["omitted_ports"] == [19004, 19005]
    assert result["other_open_ports"] == [9999]
    assert result["false_identifications"] == [8443]
    assert result["unsupported_identifications"] == [19002]
    assert result["unidentified_ports"] == [19001, 19003]
    assert result["tentative_compatible_ports"] == [18222, 19006]
    assert result["ambiguous_cases"] == [19001, 19002, 19003, 19005, 19006]
    assert matrix[19001]["protocol_verdict"] == "unknown-insufficient-evidence"
    assert matrix[19006]["protocol_verdict"] == "tentative-compatible"
    assert matrix[19006]["identified"] is None and matrix[19006]["tentative"] == "http"
    assert matrix[18777]["protocol_verdict"] == "partial-http-tls-unconfirmed"
    assert matrix[18222]["protocol_verdict"] == "tentative-compatible"
    assert matrix[2525]["version_verdict"] == "correct"
    assert matrix[8443]["version_verdict"] == "incorrect"
    assert matrix[18222]["version_verdict"] == "unknown"


def test_greeting_versions_are_not_invented_when_port_is_only_a_label():
    row = PortRow(18222, "tcp", "open", "ssh", False, version="7.4")
    result = advanced_evaluate.compare([row])
    entry = next(item for item in result["services"] if item["port"] == 18222)
    assert entry["identified"] is None and entry["version"] is None
    assert entry["protocol_verdict"] == entry["version_verdict"] == "unknown"


def test_evaluator_writes_reports_with_coverage_and_load(tmp_path, monkeypatch):
    import json
    import sys

    stats = tmp_path / "load.json"
    stats.write_text(
        json.dumps(
            {
                "host": "127.0.0.1",
                "services": {
                    "2525": {
                        "connections": 12,
                        "peak_active": 3,
                        "peak_connections_per_second": 7,
                        "received_bytes": 321,
                        "sent_bytes": 654,
                    },
                    "19001": {"connections": 1},
                },
            }
        )
    )
    data = types.SimpleNamespace(
        ports=[PortRow(2525, "tcp", "open", "http", True, version="9.3", source="HTTP")],
        run=types.SimpleNamespace(outcome="partial", seconds=10.5),
        stats=types.SimpleNamespace(profile="tcp-full", scanned=2000),
        gaps=types.SimpleNamespace(verdict="incomplete", unfinished=("ports",)),
        evidence=types.SimpleNamespace(imports=1, verified=1, damaged=()),
    )
    monkeypatch.setattr(advanced_evaluate, "workspace_root", lambda path: path)
    monkeypatch.setattr(advanced_evaluate, "build", lambda root, target: data)
    output, markdown = tmp_path / "result.json", tmp_path / "result.md"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "advanced_evaluate",
            str(tmp_path),
            "--stats",
            str(stats),
            "--json",
            str(output),
            "--markdown",
            str(markdown),
        ],
    )
    advanced_evaluate.main()
    result = json.loads(output.read_text())
    assert result["target"] == "127.0.0.1"
    assert result["coverage"]["ports_examined"] == 2000
    assert result["load"]["2525"]["connections"] == 12
    text = markdown.read_text()
    assert "| 2525 | 12 | 3 | 7 | 321 | 654 |" in text
    assert "| 19001 | 1 | not recorded | not recorded | not recorded | not recorded |" in text
    assert "Peak concurrent handlers and peak connections per second" in text
    assert "TLS handshake bytes" in text and "not necessarily missed" in text


def test_incompatible_tentative_remains_inconclusive_and_does_not_count_as_false():
    row = PortRow(19006, "tcp", "open", None, False, tentative="smtp")
    result = advanced_evaluate.compare([row])
    entry = next(item for item in result["services"] if item["port"] == 19006)
    assert entry["protocol_verdict"] == "tentative-inconclusive"
    assert entry["identified"] is None and entry["tentative"] == "smtp"
    assert result["tentative_inconclusive_ports"] == [19006]
    assert 19006 not in result["false_identifications"]


def test_markdown_preserves_tentative_and_declared_provenance():
    rows = [
        PortRow(19006, "tcp", "open", None, False, tentative="http"),
        PortRow(
            8443,
            "tcp",
            "open",
            "SMTP",
            True,
            product="QuillMail",
            version="4.2",
            source="Nmap probe + STARTTLS greeting",
            product_source="STARTTLS greeting #7",
        ),
    ]
    report = advanced_evaluate.compare(rows)
    report.update(run_outcome="completed", duration_seconds=10, load={})
    markdown = advanced_evaluate.render(report)
    assert "http? (tentative)" in markdown and "tentative-compatible" in markdown
    assert "product/version declared: STARTTLS greeting #7" in markdown
    assert "Tentative indications are not confirmed identifications." in markdown
