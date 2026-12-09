import json
import os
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

SAFE_FILE_VERIFICATION = (
    os.name == "posix"
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
)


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
                {"path": str(evidence), "sha256": "0" * 64},
            ],
        },
        {"source.py": b"source"},
    )
    snapshot = next((root / ".zeroscope/audit/sources").iterdir()) / "source.py"
    snapshot.unlink()
    result = reconciliation.inspect(root)
    expected = "file-integrity" if SAFE_FILE_VERIFICATION else "unverified-file-reference"
    assert {expected, "source-integrity"} <= kinds(result)


def test_checks_all_partial_records_for_same_operation(tmp_path):
    root = init_workspace(tmp_path / "work")
    first = save_import(root, "nmap", root / "a", b"one", "", Observations())
    second = save_import(root, "nmap", root / "b", b"two", "", Observations())
    record_event(root, {"event_id": "one", "status": "started"})
    record_event(root, {"event_id": "one", "import_id": first})
    record_event(root, {"event_id": "one", "import_id": second})
    record_event(root, {"event_id": "one", "status": "completed"})
    assert reconciliation.inspect(root)["status"] == "no-discrepancies-detected"


@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_real_external_report_requires_explicit_verification(tmp_path, monkeypatch):
    root = init_workspace(tmp_path / "work")
    report = tmp_path / "report.md"
    runner = CliRunner()
    result = runner.invoke(app, ["report", "export", "--output", str(report), "-w", str(root)])
    assert result.exit_code == 0, result.output
    recorded = read_events(root)[-1]
    assert recorded["status"] == "completed" and recorded["return_code"] == 0
    before = (root / ".zeroscope/audit/events.jsonl").read_bytes()
    original = reconciliation._file_status
    checked = []

    def track(path, expected):
        checked.append(path)
        return original(path, expected)

    monkeypatch.setattr(reconciliation, "_file_status", track)
    result = reconciliation.inspect(root)
    assert not checked
    assert result["file_references"][0]["category"] == "external-generated"
    assert result["file_references"][0]["status"] == "unverified"
    assert "unverified-file-reference" in kinds(result)
    reconciliation.reconcile(root)
    reconciliation.reconcile(root)
    assert (root / ".zeroscope/audit/events.jsonl").read_bytes() == before
    result = runner.invoke(app, ["audit", "check", "-w", str(root), "--verify-file", str(report)])
    assert result.exit_code == 0, result.output
    assert "status: verified" in result.output
    assert checked == [report]
    assert (root / ".zeroscope/audit/events.jsonl").read_bytes() == before


@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_internal_generated_report_and_internal_evidence_are_distinct(tmp_path):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    report = root / "reports" / "report.md"
    evidence = root / "evidence" / "output.bin"
    report.write_bytes(b"report")
    evidence.write_bytes(b"evidence")
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(report), "sha256": digest(b"report")},
                {"path": str(evidence), "sha256": digest(b"evidence")},
            ],
        },
    )
    refs = reconciliation.inspect(root, verify_files=(report,))["file_references"]
    assert [(r["category"], r["status"]) for r in refs] == [
        ("workspace-generated", "verified"),
        ("internal-evidence", "verified"),
    ]


@pytest.mark.parametrize("case, status", [("missing", "missing"), ("changed", "hash-mismatch")])
@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_external_file_missing_and_changed_are_distinct(tmp_path, case, status):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    path = tmp_path / "report.md"
    if case == "changed":
        path.write_bytes(b"changed")
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(path), "sha256": digest(b"original")},
            ],
        },
    )
    result = reconciliation.inspect(root, verify_files=(path,))
    assert result["file_references"][0]["status"] == status
    assert f"generated-file-{status}" in kinds(result)


@pytest.mark.parametrize("component", ["file", "parent"])
@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_explicit_verification_rejects_symbolic_links(tmp_path, component):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / "report.md"
    target.write_bytes(b"report")
    if component == "file":
        path = tmp_path / "report.md"
        path.symlink_to(target)
    else:
        link = tmp_path / "linked"
        link.symlink_to(target_dir, target_is_directory=True)
        path = link / "report.md"
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(path), "sha256": digest(b"report")},
            ],
        },
    )
    result = reconciliation.inspect(root, verify_files=(path,))
    assert result["file_references"][0]["status"] == "unsafe"
    assert "generated-file-unsafe" in kinds(result)


@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_only_selected_paths_are_opened_and_unmatched_requests_are_reported(tmp_path, monkeypatch):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    first, second = tmp_path / "one", tmp_path / "two"
    first.write_bytes(b"same")
    second.write_bytes(b"same")
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(first), "sha256": digest(b"same")},
                {"path": str(second), "sha256": digest(b"same")},
            ],
        },
    )
    original = reconciliation._file_status
    checked = []

    def track(path, expected):
        checked.append(path)
        return original(path, expected)

    monkeypatch.setattr(reconciliation, "_file_status", track)
    result = reconciliation.inspect(root, verify_files=(first, tmp_path / "not-recorded"))
    assert checked == [first]
    assert [r["status"] for r in result["file_references"]] == ["verified", "unverified"]
    assert "requested-file-not-recorded" in kinds(result)


def test_unsupported_platform_reports_unverified(tmp_path, monkeypatch):
    monkeypatch.delattr(reconciliation.os, "O_NOFOLLOW", raising=False)
    status, detail = reconciliation._file_status(tmp_path / "file", "0" * 64)
    assert status == "unverified" and "unavailable" in detail


@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_selected_directory_is_rejected_without_reading_it(tmp_path):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    path = tmp_path / "directory"
    path.mkdir()
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(path), "sha256": digest(b"")},
            ],
        },
    )
    result = reconciliation.inspect(root, verify_files=(path,))
    assert result["file_references"][0]["status"] == "unsafe"


def test_traversal_in_record_is_rejected(tmp_path):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(root / "reports" / ".." / "secret"), "sha256": digest(b"secret")},
            ],
        },
    )
    assert "invalid-file-reference" in kinds(reconciliation.inspect(root))


def test_invalid_path_bytes_in_record_are_reported(tmp_path):
    root = init_workspace(tmp_path / "work")
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(root / "evidence") + "/bad\x00name", "sha256": "0" * 64}
            ],
        },
    )
    assert "invalid-file-reference" in kinds(reconciliation.inspect(root))


@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_reconcile_does_not_record_an_unverified_missing_export(tmp_path):
    from zeroscope.reporting.audit import digest

    root = init_workspace(tmp_path / "work")
    path = tmp_path / "missing-report.md"
    record_event(
        root,
        {
            "event_id": "one",
            "status": "completed",
            "generated_files": [
                {"path": str(path), "sha256": digest(b"report")},
            ],
        },
    )
    log = root / ".zeroscope/audit/events.jsonl"
    before = log.read_bytes()
    for _ in range(2):
        result = reconciliation.reconcile(root)
        assert kinds(result) == {"unverified-file-reference"}
        assert result["file_references"][0]["status"] == "unverified"
        assert log.read_bytes() == before
    result = reconciliation.inspect(root, verify_files=(path,))
    assert result["file_references"][0]["status"] == "missing"
    assert log.read_bytes() == before


@pytest.mark.skipif(not SAFE_FILE_VERIFICATION, reason="Safe descriptor verification unavailable")
def test_file_changed_while_hashing_is_unsafe(tmp_path, monkeypatch):
    from zeroscope.reporting.audit import digest

    path = tmp_path / "report.md"
    path.write_bytes(b"first")
    original_read = os.read
    changed = False

    def read_and_change(descriptor, size):
        nonlocal changed
        data = original_read(descriptor, size)
        if data and not changed:
            changed = True
            path.write_bytes(b"changed contents")
        return data

    monkeypatch.setattr(reconciliation.os, "read", read_and_change)
    status, detail = reconciliation._file_status(path, digest(b"first"))
    assert status == "unsafe" and "changed" in detail
