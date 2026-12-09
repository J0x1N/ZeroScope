"""Private creation, inspection and symlink protection; no network operations."""

import json
import os
import sqlite3
import stat
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.observations import ImportDataError, Observations
from zeroscope.core.privacy import inspect_permissions
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import record_event
from zeroscope.reporting.package import export_package
from zeroscope.reporting.reports import write_managed
from zeroscope.storage.database import DATABASE, original_evidence, save_import, write_connection

POSIX = os.name == "posix"


def permissions(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_new_artifacts_are_private_even_with_permissive_umask(tmp_path):
    old = os.umask(0)
    try:
        root = init_workspace(tmp_path / "work")
        save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
        record_event(root, {"event_id": "one", "status": "completed"}, {"a/file.py": b"source"})
        report = tmp_path / "output" / "report.md"
        write_managed(report, "sensitive report")
        for directory in (
            root,
            root / ".zeroscope",
            root / "evidence",
            root / "reports",
            root / ".zeroscope/audit",
            report.parent,
        ):
            assert permissions(directory) == 0o700
        for path in (
            root / ".zeroscope/workspace.json",
            root / DATABASE,
            root / ".zeroscope/audit/events.jsonl",
            root / ".zeroscope/audit/events.lock",
            report,
        ):
            assert permissions(path) == 0o600
        sources = root / ".zeroscope/audit/sources"
        assert all(
            permissions(path) == (0o700 if path.is_dir() else 0o600) for path in sources.rglob("*")
        )
    finally:
        os.umask(old)


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_sqlite_journal_wal_and_shared_memory_are_private(tmp_path):
    old = os.umask(0)
    try:
        root = init_workspace(tmp_path / "work")
        save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
        db = root / DATABASE
        connection = write_connection(db)
        try:
            assert connection.execute("PRAGMA temp_store").fetchone()[0] == 2
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("UPDATE imports SET context = 'private'")
            journal = Path(str(db) + "-journal")
            assert journal.exists() and permissions(journal) == 0o600
            connection.commit()
            assert connection.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("UPDATE imports SET context = 'wal-private'")
            for suffix in ("-wal", "-shm"):
                auxiliary = Path(str(db) + suffix)
                assert auxiliary.exists() and permissions(auxiliary) == 0o600
            connection.rollback()
        finally:
            connection.close()
    finally:
        os.umask(old)


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_legacy_modes_are_reported_and_never_automatically_changed(tmp_path):
    root = init_workspace(tmp_path / "work")
    save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
    record_event(root, {"event_id": "one", "status": "completed"})
    db = root / DATABASE
    db.chmod(0o644)
    (root / "evidence").chmod(0o755)
    log = root / ".zeroscope/audit/events.jsonl"
    before = log.read_bytes()
    inspection = inspect_permissions(root)
    assert {str(db), str(root / "evidence")} <= {issue["path"] for issue in inspection["issues"]}
    result = CliRunner().invoke(app, ["audit", "permissions", "-w", str(root)])
    assert result.exit_code == 1 and "insecure-mode" in result.output
    assert permissions(db) == 0o644 and permissions(root / "evidence") == 0o755
    assert log.read_bytes() == before
    with pytest.raises(ImportDataError, match="Insecure SQLite permissions"):
        save_import(root, "nmap", tmp_path / "other", b"new", "", Observations())
    with pytest.raises(ImportDataError, match="Insecure SQLite permissions"):
        original_evidence(root, 1)
    assert permissions(db) == 0o644


def test_symlinks_are_reported_and_cannot_redirect_audit_or_export(tmp_path):
    root = init_workspace(tmp_path / "work")
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root / "evidence" / "link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    assert any(issue["kind"] == "symbolic-link" for issue in inspect_permissions(root)["issues"])
    with pytest.raises(ImportDataError, match="symbolic link"):
        write_managed(link / "report.md", "sensitive")
    with pytest.raises(ImportDataError, match="symbolic link"):
        export_package(root, link / "private.zip", private=True)
    assert not list(outside.iterdir())
    audit = root / ".zeroscope/audit"
    audit.mkdir()
    (audit / "events.lock").symlink_to(outside / "lock")
    with pytest.raises(OSError, match="symbolic link"):
        record_event(root, {"event_id": "one"})
    assert not (outside / "lock").exists()


def test_database_and_sqlite_sidecar_symlinks_are_rejected(tmp_path):
    root = init_workspace(tmp_path / "work")
    outside = tmp_path / "outside.sqlite"
    outside.write_bytes(b"outside")
    db = root / DATABASE
    try:
        db.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    with pytest.raises(ImportDataError, match="symbolic link"):
        save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
    assert outside.read_bytes() == b"outside"
    db.unlink()
    save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
    sidecar = Path(str(db) + "-journal")
    sidecar.symlink_to(outside)
    with pytest.raises(ImportDataError, match="symbolic link"):
        save_import(root, "nmap", tmp_path / "new", b"new", "", Observations())
    assert outside.read_bytes() == b"outside"


def test_private_and_redacted_exports_are_separate_and_never_overwrite(tmp_path):
    root = init_workspace(tmp_path / "work")
    record_event(root, {"event_id": "one", "status": "completed", "stdout": "password=hunter2"})
    private, redacted = tmp_path / "private.zip", tmp_path / "redacted.zip"
    export_package(root, private, private=True)
    export_package(root, redacted, private=False)
    with zipfile.ZipFile(private) as archive:
        assert "hunter2" in archive.read("audit/events.json").decode()
    with zipfile.ZipFile(redacted) as archive:
        assert "hunter2" not in archive.read("audit/events.json").decode()
        assert json.loads(archive.read("inventory.json"))["mode"] == "redacted"
    original = private.read_bytes()
    with pytest.raises(ImportDataError, match="Cannot write audit archive"):
        export_package(root, private, private=False)
    assert private.read_bytes() == original
    if POSIX:
        assert permissions(private) == permissions(redacted) == 0o600


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_old_insecure_audit_and_managed_report_are_not_modified(tmp_path):
    root = init_workspace(tmp_path / "work")
    record_event(root, {"event_id": "one", "status": "completed"})
    log = root / ".zeroscope/audit/events.jsonl"
    before = log.read_bytes()
    log.chmod(0o644)
    with pytest.raises(OSError, match="Insecure existing file permissions"):
        record_event(root, {"event_id": "two", "status": "completed"})
    assert log.read_bytes() == before and permissions(log) == 0o644
    report = tmp_path / "report.md"
    write_managed(report, "original")
    report.chmod(0o644)
    original = report.read_bytes()
    with pytest.raises(ImportDataError, match="Insecure existing file permissions"):
        write_managed(report, "replacement")
    assert report.read_bytes() == original and permissions(report) == 0o644


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_insecure_sqlite_sidecar_is_reported_and_left_untouched(tmp_path):
    root = init_workspace(tmp_path / "work")
    save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
    sidecar = Path(str(root / DATABASE) + "-wal")
    sidecar.write_bytes(b"not a real WAL")
    sidecar.chmod(0o644)
    assert any(
        issue["path"] == str(sidecar) and issue["kind"] == "insecure-mode"
        for issue in inspect_permissions(root)["issues"]
    )
    with pytest.raises(ImportDataError, match="Insecure SQLite permissions"):
        save_import(root, "nmap", tmp_path / "other", b"new", "", Observations())
    assert sidecar.read_bytes() == b"not a real WAL" and permissions(sidecar) == 0o644


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_nmap_temporary_xml_is_private_before_child_starts(tmp_path, monkeypatch):
    from test_identification import detect

    from zeroscope.execution import nmap

    root = init_workspace(tmp_path / "work")
    original = nmap.open_private
    seen = []

    def track(path, **kwargs):
        stream = original(path, **kwargs)
        if path.name.endswith("-result.xml"):
            seen.append(permissions(path))
        return stream

    monkeypatch.setattr(nmap, "open_private", track)
    old = os.umask(0)
    try:
        detect(root, monkeypatch, b"NSE: Loaded 0 scripts for scanning.\n")
    finally:
        os.umask(old)
    assert seen == [0o600]
    assert not list((root / "evidence").glob("*-result.xml"))
    assert all(permissions(path) == 0o600 for path in (root / "evidence").iterdir())


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_child_outputs_and_input_evidence_are_private(tmp_path, real_processes):
    import sys

    from zeroscope.execution.process import execute

    root = init_workspace(tmp_path / "work")
    input_path = root / "evidence" / "input.bin"
    old = os.umask(0)
    try:
        result = execute(
            root,
            tool="local-test",
            binary=sys.executable,
            arguments=("-c", "print('local test')"),
            operation="test",
            target=None,
            timeout=10,
            inputs=(("input", input_path, b"fixture"),),
        )
    finally:
        os.umask(old)
    assert all(permissions(Path(entry["path"])) == 0o600 for entry in result.files)


def test_workspace_symlink_is_rejected_before_audit_write(tmp_path):
    root = init_workspace(tmp_path / "work")
    link = tmp_path / "workspace-link"
    try:
        link.symlink_to(root, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    result = CliRunner().invoke(app, ["status", str(link)])
    assert result.exit_code != 0 and "symbolic link" in result.output
    assert not (root / ".zeroscope/audit/events.jsonl").exists()


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_sanitized_copy_database_and_directories_are_private(tmp_path):
    from zeroscope.storage.sanitized import sanitized_copy

    root = init_workspace(tmp_path / "work")
    save_import(root, "nmap", tmp_path / "input", b"sensitive", "", Observations())
    old = os.umask(0)
    try:
        destination = sanitized_copy(root, tmp_path / "sanitized")
    finally:
        os.umask(old)
    assert permissions(destination) == 0o700
    assert permissions(destination / DATABASE) == 0o600
    assert permissions(destination / ".zeroscope") == 0o700
    with sqlite3.connect(destination / DATABASE) as db:
        assert db.execute("SELECT original FROM imports").fetchone()[0] == b""


@pytest.mark.skipif(not POSIX, reason="POSIX permission modes")
def test_reading_wal_does_not_create_public_shared_memory(tmp_path):
    from zeroscope.core.privacy import open_private
    from zeroscope.storage.database import read_connection

    root = init_workspace(tmp_path / "work")
    save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
    source = root / DATABASE
    other = tmp_path / "copy"
    other.mkdir(mode=0o700)
    copied = other / "database.sqlite"
    old = os.umask(0)
    writer = write_connection(source)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("UPDATE imports SET context = 'wal-committed'")
        writer.commit()
        for original, destination in (
            (source, copied),
            (Path(str(source) + "-wal"), Path(str(copied) + "-wal")),
        ):
            with open_private(destination) as stream:
                stream.write(original.read_bytes())
        reader = read_connection(copied)
        try:
            assert reader.execute("SELECT context FROM imports").fetchone()[0] == "wal-committed"
            shared = Path(str(copied) + "-shm")
            if shared.exists():
                assert permissions(shared) == 0o600
        finally:
            reader.close()
    finally:
        writer.close()
        os.umask(old)


def test_unsafe_sidecar_prevents_creating_new_database(tmp_path):
    root = init_workspace(tmp_path / "work")
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside")
    sidecar = Path(str(root / DATABASE) + "-journal")
    try:
        sidecar.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    with pytest.raises(ImportDataError, match="symbolic link"):
        save_import(root, "nmap", tmp_path / "input", b"original", "", Observations())
    assert outside.read_bytes() == b"outside"
    assert not (root / DATABASE).exists()


@pytest.mark.skipif(not POSIX, reason="POSIX named pipes")
def test_permission_inspection_reports_special_files_without_opening_them(tmp_path):
    root = init_workspace(tmp_path / "work")
    fifo = root / "evidence" / "pipe"
    os.mkfifo(fifo, 0o600)
    result = inspect_permissions(root)
    assert {"path": str(fifo), "kind": "special-file"} in result["issues"]
