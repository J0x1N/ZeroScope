"""Conservative HTTP flows and capture omission do not persist response bodies."""

import hashlib
import json
import re
import sqlite3
import zipfile
from pathlib import Path

import pytest
from test_integrated import HEAD, TARGET, fake_tools, nmap_xml
from test_webmap import burp, exchange, har
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import read_events, record_event


@pytest.mark.parametrize("command", ["scan", "web"])
def test_metadata_only_dry_run_only_plans_head(tmp_path, monkeypatch, command):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, nmap_xml([(80, "http")]))
    args = [command, TARGET, "--metadata-only", "--dry-run", "-w", str(root)]
    if command == "web":
        args += ["--url", f"http://{TARGET}/catalog"]
    else:
        args += ["--profile", "tcp-basic", "--web-url", f"http://{TARGET}/catalog"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, (result.output, result.exception)
    assert "--head" in result.output and not calls
    assert not re.search(r"\b(?:GET|OPTIONS|gobuster)\b", result.output, re.IGNORECASE)
    assert "Wordlist entries" not in result.output


@pytest.mark.parametrize("kind", ["har", "burp"])
def test_capture_body_omission_including_request(tmp_path, kind):
    root = init_workspace(tmp_path / "work")
    response_body = "fictional-response-secret-64972"
    request_body = "fictional-request-secret-92871"
    url = f"http://{TARGET}/"
    if kind == "har":
        data = har(
            [exchange(url, method="POST", body=response_body, postData={"text": request_body})]
        )
    else:
        data = burp(
            url,
            b"POST / HTTP/1.1\r\n\r\n" + request_body.encode(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + response_body.encode(),
        )
    source = tmp_path / f"capture.{kind}"
    source.write_bytes(data)
    result = CliRunner().invoke(
        app, ["import", kind, str(source), "--url", url, "--omit-body", "-w", str(root)]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as connection:
        assert connection.execute("SELECT original FROM imports").fetchone()[0] == b""
        assert connection.execute("SELECT body FROM web_resources").fetchone()[0] is None
        bodies = json.loads(
            connection.execute("SELECT bodies_json FROM evidence_omissions").fetchone()[0]
        )
        assert bodies[0]["scope"] == "parsed-prefix"
        assert bodies[0]["sha256"] == hashlib.sha256(response_body.encode()).hexdigest()
    assert source.read_bytes() == data
    contents = b"".join(file.read_bytes() for file in root.rglob("*") if file.is_file())
    assert response_body.encode() not in contents and request_body.encode() not in contents
    inventory = CliRunner().invoke(app, ["retention", "-w", str(root)])
    assert inventory.exit_code == 0 and "omitted by choice" in inventory.output


@pytest.mark.parametrize("extra", [["--get"], ["--check-references"], ["--gobuster-method", "GET"]])
def test_metadata_only_rejects_body_fetch_options_before_execution(tmp_path, monkeypatch, extra):
    calls = fake_tools(monkeypatch, b"")
    root = init_workspace(tmp_path / "work")
    result = CliRunner().invoke(
        app,
        ["web", TARGET, "--url", f"http://{TARGET}", "--metadata-only", *extra, "-w", str(root)],
    )
    assert result.exit_code != 0 and not calls


def test_metadata_only_web_discards_unsolicited_stdout_and_stderr(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    secret = b"fictional-unsolicited-body-82031"

    def behaviour(process, arguments):
        if process.tool == "curl" and "--head" in arguments:
            return HEAD + secret, secret
        return None

    calls = fake_tools(monkeypatch, b"", behaviour=behaviour)
    result = CliRunner().invoke(
        app, ["web", TARGET, "--url", f"http://{TARGET}", "--metadata-only", "-w", str(root)]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    curl_calls = [args for args, _ in calls if Path(args[0]).stem == "curl" and "--head" in args]
    assert len(curl_calls) == 1
    assert all("--head" in args or "--version" in args for args, _ in calls)
    contents = b"".join(file.read_bytes() for file in root.rglob("*") if file.is_file())
    assert secret not in contents
    event = next(e for e in read_events(root) if e.get("operation") == "headers")
    assert event["output_retention"]["policy"] == "http-headers-only"
    assert event["output_retention"]["stdout_sha256"] == hashlib.sha256(HEAD + secret).hexdigest()


def test_scan_metadata_only_disables_service_detection_and_web_get(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, nmap_xml([(80, "http")]))
    result = CliRunner().invoke(
        app,
        ["scan", TARGET, "--profile", "tcp-basic", "--metadata-only", "-w", str(root)],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert all("-sV" not in args for args, _ in calls)
    curl_calls = [args for args, _ in calls if Path(args[0]).stem == "curl"]
    assert any("--head" in args for args in curl_calls)
    assert all("--head" in args or "--version" in args for args in curl_calls)
    assert not any("gobuster" in args[0] for args, _ in calls)


def test_metadata_only_scan_rejects_explicit_service_detection(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    calls = fake_tools(monkeypatch, b"")
    result = CliRunner().invoke(
        app, ["scan", TARGET, "--metadata-only", "--service-detection", "-w", str(root)]
    )
    assert result.exit_code != 0 and not calls


def test_metadata_only_discards_malformed_head_output(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    secret = b"sensitive incomplete header content 39046"

    def behaviour(process, arguments):
        if process.tool == "curl" and "--head" in arguments:
            return secret, secret
        return None

    fake_tools(monkeypatch, b"", behaviour=behaviour)
    result = CliRunner().invoke(
        app, ["web", TARGET, "--url", f"http://{TARGET}", "--metadata-only", "-w", str(root)]
    )
    assert result.exit_code != 0
    contents = b"".join(file.read_bytes() for file in root.rglob("*") if file.is_file())
    assert secret not in contents
    event = next(e for e in read_events(root) if e.get("operation") == "headers")
    assert event["output_retention"]["stdout"] == "omitted"


def test_sanitized_copy_preserves_source_and_omits_raw_data(tmp_path):
    root = init_workspace(tmp_path / "work")
    secret = b"fictional-body-copy-secret-11847"
    source = tmp_path / "response.http"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + secret)
    runner = CliRunner()
    imported = runner.invoke(
        app, ["import", "curl", str(source), "--url", f"http://{TARGET}/", "-w", str(root)]
    )
    assert imported.exit_code == 0
    inventory = runner.invoke(app, ["retention", "-w", str(root)])
    assert inventory.exit_code == 0 and "retained; may include bodies" in inventory.output
    (root / "evidence" / "other.bin").write_bytes(secret)
    record_event(root, {"event_id": "old", "command": "curl", "stdout": secret.decode()})
    database = root / ".zeroscope" / "zeroscope.sqlite3"
    before = database.read_bytes()
    destination = tmp_path / "sanitized"
    result = runner.invoke(app, ["sanitize-workspace", str(destination), "-w", str(root)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert database.read_bytes() == before
    assert (root / "evidence" / "other.bin").read_bytes() == secret
    contents = b"".join(file.read_bytes() for file in destination.rglob("*") if file.is_file())
    assert secret not in contents
    with sqlite3.connect(destination / ".zeroscope" / "zeroscope.sqlite3") as connection:
        assert connection.execute("SELECT original FROM imports").fetchone()[0] == b""
        assert connection.execute("SELECT body FROM web_resources").fetchone()[0] is None
        body = json.loads(
            connection.execute("SELECT bodies_json FROM evidence_omissions").fetchone()[0]
        )[0]
        assert body["sha256"] == hashlib.sha256(secret).hexdigest()
        assert body["scope"] == "stored-prefix"
    assert any(event.get("command") == "curl" for event in read_events(destination))
    package = tmp_path / "copy.zip"
    exported = runner.invoke(
        app, ["audit", "export", "--private", "--output", str(package), "-w", str(destination)]
    )
    assert exported.exit_code == 0, (exported.output, exported.exception)
    with zipfile.ZipFile(package) as archive:
        assert "evidence/1.bin" not in archive.namelist()
        assert all(secret not in archive.read(name) for name in archive.namelist())


def test_sanitized_copy_rejects_unknown_database_tables_without_partial_destination(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "response.http"
    source.write_bytes(b"HTTP/1.1 200 OK\r\n\r\nhello")
    runner = CliRunner()
    assert runner.invoke(app, ["import", "curl", str(source), "-w", str(root)]).exit_code == 0
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as connection:
        connection.execute("CREATE TABLE unexpected_data (secret BLOB)")
    destination = tmp_path / "sanitized"
    result = runner.invoke(app, ["sanitize-workspace", str(destination), "-w", str(root)])
    assert result.exit_code != 0 and not destination.exists()
