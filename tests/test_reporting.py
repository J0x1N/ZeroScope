import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.reports import BEGIN, END, export_obsidian, md, report, write_managed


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
