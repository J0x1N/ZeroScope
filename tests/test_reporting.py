import re
import sqlite3
from contextlib import closing
from pathlib import Path

import overview_data as synthetic
import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import read_events
from zeroscope.reporting.reports import BEGIN, END, export_obsidian, md, report, write_managed
from zeroscope.storage.database import DATABASE


def test_report_legacy_import_and_integrity(tmp_path):
    root = init_workspace(tmp_path / "work")
    source = Path(__file__).parent / "fixtures" / "nmap.xml"
    result = CliRunner().invoke(app, ["import", "nmap", str(source), "-w", str(root)])
    assert result.exit_code == 0, result.output
    output = report(root)
    assert "Historial y evidencias" in output
    assert "| OK |" in output
    assert "históricos" in output
    with sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3") as connection:
        connection.execute("UPDATE imports SET original = ?", (b"altered",))
    assert "| ERROR |" in report(root)
    assert "Descriptive report" in report(root, language="en")


def test_report_starts_with_incidents_and_links_evidence_without_rewriting_it(tmp_path):
    root = synthetic.populate(tmp_path / "work")
    with closing(sqlite3.connect(root / DATABASE)) as connection:
        before = tuple(connection.iterdump())
        events = read_events(root)
        document = report(root, synthetic.TARGET, language="en")
        assert tuple(connection.iterdump()) == before
    assert read_events(root) == events
    assert re.findall(r"^## (.+)$", document, re.M)[:4] == [
        "Executive summary",
        "Scope and objective",
        "Execution and coverage",
        "Services from all the evidence",
    ]
    assert "HTTP Server \\#7" in document and "product/version declared" in document
    assert "3 failed requests" in document and "coverage" in document
    assert "scan --udp" not in document and "not run 2" not in document
    anchors = re.findall(r'<a id="evidence-(\d+)"></a>', document)
    links = re.findall(r"\[#(\d+)\]\(#evidence-(\d+)\)", document)
    assert links and len(set(anchors)) == len(anchors) == 11
    assert all(label == identifier and identifier in anchors for label, identifier in links)
    assert "Imported port records" not in document and "Service query responses" not in document
    assert "OSCP+" in document and "may lack original output" in document


def test_report_omits_empty_chapters_and_sensitive_http_values(tmp_path):
    root = init_workspace(tmp_path / "work")
    empty = report(root, language="en")
    assert re.findall(r"^## (.+)$", empty, re.M) == ["Executive summary", "Limitations"]
    synthetic.web(
        root,
        f"http://{synthetic.TARGET}/admin?ordinary=private-query",
        b"HTTP/1.1 302 Found\r\n"
        b"Location: /next?ordinary=private-redirect\r\n"
        b"Authorization: opaque-credential\r\nSet-Cookie: sid=opaque-cookie\r\n"
        b'WWW-Authenticate: Basic realm="private-realm"\r\n'
        b"Content-Type: text/html\r\n\r\n",
        headers_only=True,
    )
    synthetic.web(
        root,
        f"http://{synthetic.TARGET}/login?ordinary=private-login",
        b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="private-realm"\r\n\r\n',
        headers_only=True,
    )
    document = report(root, language="en")
    for private in (
        "private-query",
        "private-redirect",
        "private-login",
        "opaque-credential",
        "opaque-cookie",
        "private-realm",
    ):
        assert private not in document
    assert "/next" in document and "[#1](#evidence-1)" in document


def test_managed_notes_and_unmanaged_files(tmp_path):
    path = tmp_path / "note.md"
    write_managed(path, "first")
    path.write_text("manual before\n" + path.read_text() + "manual after\n")
    write_managed(path, "second")
    text = path.read_text()
    assert "manual before" in text and "manual after" in text
    assert text.count(BEGIN) == text.count(END) == 1
    assert "second" in text and "first" not in text
    path.write_text("someone else's document")
    with pytest.raises(ImportDataError):
        write_managed(path, "replacement")
    assert path.read_text() == "someone else's document"


def test_escaping_and_vault_paths(tmp_path):
    assert "<script>" not in md("<script>|\n[click](evil)")
    assert "\\|" in md("a|b")
    root = init_workspace(tmp_path / "work")
    vault = tmp_path / "vault"
    vault.mkdir()
    destination = export_obsidian(root, vault, None, "es")
    assert destination.resolve().is_relative_to(vault.resolve())
    with pytest.raises(ImportDataError):
        export_obsidian(root, vault, "../../escape", "es")


def test_cli_report_export(tmp_path):
    root = init_workspace(tmp_path / "work")
    output = tmp_path / "report.md"
    result = CliRunner().invoke(app, ["report", "export", "--output", str(output), "-w", str(root)])
    assert result.exit_code == 0, result.output
    assert "Informe descriptivo" in output.read_text(encoding="utf-8")
