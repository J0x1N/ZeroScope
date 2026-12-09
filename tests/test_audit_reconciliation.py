import json
import sqlite3
import zipfile

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import Observations
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting import reconciliation
from zeroscope.reporting.audit import read_events, record_event
from zeroscope.reporting.package import export_package
from zeroscope.storage.database import DATABASE, save_import


def make_import(root):
    return save_import(root, "nmap", root / "input", b"original", "", Observations())


def kinds(result):
    return {item["kind"] for item in result["issues"]}


def test_missing_import_recovery_is_append_only_and_repeatable(tmp_path):
    root = init_workspace(tmp_path / "work")
    identifier = make_import(root)
    assert "missing-import-audit" in kinds(reconciliation.inspect(root))
    result = reconciliation.reconcile(root)
    original_log = (root / ".zeroscope/audit/events.jsonl").read_bytes()
    assert result["status"] == "discrepancies"
    assert result["issues"][0]["recovered"] is True
    assert read_events(root)[0]["recovered_import_id"] == identifier
    reconciliation.reconcile(root)
    assert (root / ".zeroscope/audit/events.jsonl").read_bytes() == original_log
    with sqlite3.connect(root / DATABASE) as db:
        assert db.execute("SELECT original FROM imports").fetchone()[0] == b"original"


def test_unfinished_operation_remains_uncertain_and_late_completion_is_respected(tmp_path):
    root = init_workspace(tmp_path / "work")
    record_event(root, {"event_id": "one", "status": "started"})
    first = reconciliation.reconcile(root)
    assert first["issues"][0]["kind"] == "unfinished-operation"
    assert first["issues"][0]["recovered"]
    assert read_events(root)[0]["status"] == "started"
    reconciliation.reconcile(root)
    assert len(read_events(root)) == 2
    record_event(root, {"event_id": "one", "status": "completed", "return_code": 0})
    assert reconciliation.inspect(root)["status"] == "no-discrepancies-detected"


def test_recovery_write_failure_retries_without_losing_originals(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    make_import(root)
    record_event(root, {"event_id": "one", "status": "started"})
    before = (root / ".zeroscope/audit/events.jsonl").read_bytes()
    original = reconciliation.record_event
    monkeypatch.setattr(
        reconciliation, "record_event", lambda *a, **k: (_ for _ in ()).throw(OSError("full"))
    )
    with pytest.raises(OSError, match="full"):
        reconciliation.reconcile(root)
    assert (root / ".zeroscope/audit/events.jsonl").read_bytes() == before
    monkeypatch.setattr(reconciliation, "record_event", original)
    result = reconciliation.reconcile(root)
    assert all(item["recovered"] for item in result["issues"])
    assert len(read_events(root)) == 3


def test_integrity_locates_bad_hashes_missing_references_and_damaged_line(tmp_path):
    root = init_workspace(tmp_path / "work")
    identifier = make_import(root)
    record_event(
        root,
        {"event_id": "one", "status": "failed", "import_id": identifier, "import_sha256": "wrong"},
    )
    with sqlite3.connect(root / DATABASE) as db:
        db.execute("UPDATE imports SET original = ? WHERE id = ?", (b"altered", identifier))
        db.execute("INSERT INTO hosts(import_id, state) VALUES (999, 'up')")
    with (root / ".zeroscope/audit/events.jsonl").open("ab") as stream:
        stream.write(b'{"broken"')
    result = reconciliation.inspect(root)
    assert {
        "evidence-integrity",
        "missing-reference",
        "malformed-audit-line",
        "import-hash-reference",
    } <= kinds(result)
    assert (
        next(item for item in result["issues"] if item["kind"] == "missing-reference")["table"]
        == "hosts"
    )


def test_cli_and_archive_show_discrepancies(tmp_path):
    root = init_workspace(tmp_path / "work")
    make_import(root)
    runner = CliRunner()
    result = runner.invoke(app, ["audit", "check", "-w", str(root)])
    assert result.exit_code == 1 and "missing-import-audit" in result.output
    result = runner.invoke(app, ["audit", "reconcile", "-w", str(root)])
    assert result.exit_code == 1 and "discrepancies" in result.output
    output = tmp_path / "audit.zip"
    export_package(root, output)
    with zipfile.ZipFile(output) as archive:
        assert json.loads(archive.read("audit/integrity.json"))["status"] == "discrepancies"


def test_failed_import_audit_write_is_detected_and_recovered(tmp_path, monkeypatch):
    from zeroscope.execution import process
    from zeroscope.execution.nmap import Result

    root = init_workspace(tmp_path / "work")
    result = Result(
        b"data",
        b"",
        0,
        "completed",
        "operation",
        ({"type": "stdout", "path": str(root / "evidence/out")},),
    )
    record_event(root, {"event_id": "operation", "status": "completed"})

    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(process, "record_event", fail)
    with pytest.raises(process.ExecutionError, match="was saved"):
        process.store(root, "nmap", result, b"data", "", Observations())
    assert "missing-import-audit" in kinds(reconciliation.inspect(root))
    assert reconciliation.reconcile(root)["issues"][0]["recovered"]


def test_partial_reconciliation_can_be_retried(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    make_import(root)
    record_event(root, {"event_id": "operation", "status": "started"})
    original = reconciliation.record_event
    calls = 0

    def fail_second(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("disk full")
        return original(*args, **kwargs)

    monkeypatch.setattr(reconciliation, "record_event", fail_second)
    with pytest.raises(OSError, match="disk full"):
        reconciliation.reconcile(root)
    monkeypatch.setattr(reconciliation, "record_event", original)
    result = reconciliation.reconcile(root)
    assert len(result["issues"]) == 2
    assert all(item["recovered"] for item in result["issues"])
    assert len(read_events(root)) == 3


def test_structurally_damaged_event_is_located(tmp_path):
    root = init_workspace(tmp_path / "work")
    record_event(root, {"event_id": [], "status": "started", "import_id": {}})
    assert {"invalid-event-id", "invalid-import-reference"} <= kinds(reconciliation.inspect(root))


def test_source_and_generated_file_integrity(tmp_path):
    root = init_workspace(tmp_path / "work")
    evidence = root / "evidence" / "out.bin"
    evidence.write_bytes(b"output")
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(evidence), "sha256": "incorrect"},
            ],
        },
        {"source.py": b"source"},
    )
    snapshot = next((root / ".zeroscope/audit/sources").iterdir()) / "source.py"
    snapshot.unlink()
    result = reconciliation.inspect(root)
    assert {"file-integrity", "source-integrity"} <= kinds(result)


def test_checks_all_partial_records_for_same_operation(tmp_path):
    root = init_workspace(tmp_path / "work")
    first = save_import(root, "nmap", root / "a", b"one", "", Observations())
    second = save_import(root, "nmap", root / "b", b"two", "", Observations())
    record_event(root, {"event_id": "one", "status": "started"})
    record_event(root, {"event_id": "one", "import_id": first})
    record_event(root, {"event_id": "one", "import_id": second})
    record_event(root, {"event_id": "one", "status": "completed"})
    assert reconciliation.inspect(root)["status"] == "no-discrepancies-detected"
