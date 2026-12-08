"""Evidence omission is explicit, transactional, and reflected in exports."""

import hashlib
import json
import sqlite3
import zipfile

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError, Observations, WebResource
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import evidence_state, save_import


def test_manual_http_omission_keeps_metadata_and_exports_without_body(tmp_path):
    root = init_workspace(tmp_path / "work")
    body = b"private fictional document retained nowhere in the workspace"
    response = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )
    source = tmp_path / "response.http"
    source.write_bytes(response)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "import",
            "curl",
            str(source),
            "--url",
            "http://192.0.2.10/",
            "--omit-body",
            "-w",
            str(root),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert "omitted" in result.output
    assert source.read_bytes() == response
    database = root / ".zeroscope" / "zeroscope.sqlite3"
    with sqlite3.connect(database) as db:
        original, sha = db.execute("SELECT original, sha256 FROM imports").fetchone()
        assert original == b"" and sha == hashlib.sha256(response).hexdigest()
        assert db.execute("SELECT body, size FROM web_resources").fetchone() == (None, len(body))
        source_size, bodies_json = db.execute(
            "SELECT source_size, bodies_json FROM evidence_omissions"
        ).fetchone()
        assert source_size == len(response)
        assert json.loads(bodies_json) == [
            {"size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        ]
    assert body not in database.read_bytes()
    events = read_events(root)
    assert "--omit-body" in events[0]["arguments"]
    assert events[0]["evidence"][0]["sha256"] == sha
    assert events[0]["import_ids"] == [1]

    info = runner.invoke(app, ["import-info", "1", "-w", str(root)])
    assert info.exit_code == 0 and "omitted by choice" in info.output
    assert hashlib.sha256(body).hexdigest() in "".join(info.output.split())
    report = runner.invoke(app, ["report", "--language", "en", "-w", str(root)])
    assert report.exit_code == 0
    output = " ".join(report.output.split())
    assert "The original marked omitted was not stored" in output
    assert "SHA-256 hash is not verifiable from this workspace" in output
    spanish = runner.invoke(app, ["report", "--language", "es", "-w", str(root)])
    assert spanish.exit_code == 0
    output_es = " ".join(spanish.output.split())
    assert "El original indicado como omitido no se almacenó" in output_es
    assert "no puede verificarse desde este workspace" in output_es
    restored = runner.invoke(
        app, ["evidence", "1", "--output", str(tmp_path / "out"), "-w", str(root)]
    )
    assert restored.exit_code != 0 and "intentionally omitted" in restored.output
    assert not (tmp_path / "out").exists()
    for private in (False, True):
        package = tmp_path / f"export-{private}.zip"
        args = ["audit", "export", "--output", str(package), "-w", str(root)]
        if private:
            args.append("--private")
        exported = runner.invoke(app, args)
        assert exported.exit_code == 0, (exported.output, exported.exception)
        with zipfile.ZipFile(package) as archive:
            manifest = json.loads(archive.read("evidence/manifest.json"))
            assert manifest[0]["integrity"] == "omitted"
            exported_report = archive.read("reports/overview.md").decode("utf-8")
            assert "El original indicado como omitido no se almacenó" in exported_report
            assert "no puede verificarse desde este workspace" in exported_report
            assert ("source" in manifest[0]) is private
            assert manifest[0]["bodies"][0]["sha256"] == hashlib.sha256(body).hexdigest()
            assert "evidence/1.bin" not in archive.namelist()
            assert all(body not in archive.read(name) for name in archive.namelist())
    assert body not in b"".join(p.read_bytes() for p in root.rglob("*") if p.is_file())


def test_omission_notice_only_applies_to_relevant_target(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "response.http"
    source.write_bytes(b"HTTP/1.1 200 OK\r\n\r\nbody")
    runner = CliRunner()
    for target, option in (("192.0.2.10", ["--omit-body"]), ("192.0.2.20", [])):
        imported = runner.invoke(
            app,
            ["import", "curl", str(source), "--url", f"http://{target}/", *option, "-w", str(root)],
        )
        assert imported.exit_code == 0, (imported.output, imported.exception)
    for target, expected in (("192.0.2.10", True), ("192.0.2.20", False)):
        shown = runner.invoke(
            app, ["report", "--language", "en", "--target", target, "-w", str(root)]
        )
        assert shown.exit_code == 0, (shown.output, shown.exception)
        assert ("original marked omitted" in " ".join(shown.output.split())) is expected


def test_incomplete_response_never_creates_import(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "partial.http"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
    result = CliRunner().invoke(
        app, ["import", "curl", str(source), "--omit-body", "-w", str(root)]
    )
    assert result.exit_code != 0
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_omission_import_rolls_back_on_invalid_observation(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "response.http"
    observations = Observations(
        resources=[WebResource(url=None, path=None, status=200, headers=[("Bad", object())])]
    )
    with pytest.raises(ImportDataError):
        save_import(root, "curl", source, b"private", "", observations, omit_http_body=True)
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("SELECT name FROM sqlite_master WHERE name='imports'").fetchone() is None


def test_omitted_evidence_with_unexpected_bytes_is_not_reported_as_valid(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "response.http"
    save_import(root, "curl", source, b"private", "", Observations(), omit_http_body=True)
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as db:
        db.execute("UPDATE imports SET original = ?", (b"unexpected",))
    with pytest.raises(ImportDataError, match="unexpected bytes"):
        evidence_state(root, 1)


def test_omitted_evidence_cannot_hide_a_stored_body(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = tmp_path / "response.http"
    observations = Observations(resources=[WebResource(url=None, path=None, status=200, body=b"x")])
    save_import(root, "curl", source, b"private", "", observations, omit_http_body=True)
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as db:
        db.execute("UPDATE web_resources SET body = ?", (b"unexpected",))
    with pytest.raises(ImportDataError, match="unexpected bytes"):
        evidence_state(root, 1)
