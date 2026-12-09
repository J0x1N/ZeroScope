"""Read-only audit checks and append-only observations of gaps in the record."""

import sqlite3
import threading
import uuid
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core import filelock
from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import private_directory
from zeroscope.reporting.audit import digest, fingerprint, read_records, record_event
from zeroscope.storage.database import DATABASE, evidence_state, list_rows

_LOCK = threading.Lock()


def inspect(root: Path) -> dict:
    """Describe observable gaps; a start without a finish may still be running."""
    events = read_records(root)
    issues = []

    def issue(kind, **fields):
        issues.append({"kind": kind, **fields})

    db = root / DATABASE
    rows = []
    if db.exists():
        try:
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as connection:
                for (message,) in connection.execute("PRAGMA integrity_check"):
                    if message != "ok":
                        issue("sqlite-integrity", detail=message)
                for table, rowid, parent, index in connection.execute("PRAGMA foreign_key_check"):
                    issue("missing-reference", table=table, rowid=rowid, parent=parent, index=index)
            rows = list_rows(root, "imports")
        except (sqlite3.Error, ImportDataError, OSError) as exc:
            issue("database-unreadable", detail=str(exc))
    imports = {row[0]: row for row in rows}
    for identifier in imports:
        try:
            _, state = evidence_state(root, identifier)
            if state["state"] == "omitted":
                issue("evidence-omitted", import_id=identifier)
        except (ImportDataError, OSError) as exc:
            issue("evidence-integrity", import_id=identifier, detail=str(exc))

    linked = set()
    recovered_imports = set()
    recovered_operations = set()
    unfinished = set()
    for event in events:
        if event.get("status") == "malformed-audit-line":
            issue("malformed-audit-line", line=event.get("line"), sha256=event.get("sha256"))
        if event.get("event_id") is not None and not isinstance(event["event_id"], str):
            issue("invalid-event-id")
        if event.get("status") == "started" and not event.get("event_id"):
            issue("invalid-event-id")
        if event.get("recovery_kind") == "missing-import":
            identifier = event.get("recovered_import_id")
            if type(identifier) is int:
                recovered_imports.add(identifier)
            else:
                issue("invalid-recovery-reference")
        if event.get("recovery_kind") == "unfinished-operation":
            identifier = event.get("recovered_event_id")
            if isinstance(identifier, str):
                recovered_operations.add(identifier)
            else:
                issue("invalid-recovery-reference")
        ids = event.get("import_ids", [])
        if not isinstance(ids, list):
            issue("invalid-import-reference", value=repr(ids))
        ids = ids if isinstance(ids, list) else []
        if event.get("import_id") is not None:
            ids = [*ids, event["import_id"]]
        for identifier in ids:
            if type(identifier) is not int:
                issue("invalid-import-reference", value=repr(identifier))
            elif identifier not in imports:
                issue("missing-import-reference", import_id=identifier)
            else:
                linked.add(identifier)
                expected = event.get("import_sha256")
                if expected is not None and expected != imports[identifier][4]:
                    issue("import-hash-reference", import_id=identifier)
        evidence_entries = event.get("evidence", [])
        if not isinstance(evidence_entries, list):
            issue("invalid-evidence-reference")
            evidence_entries = []
        for evidence in evidence_entries:
            if not isinstance(evidence, dict) or type(evidence.get("id")) is not int:
                issue("invalid-evidence-reference")
            elif evidence["id"] not in imports:
                issue("missing-import-reference", import_id=evidence["id"])
            elif evidence.get("sha256") != imports[evidence["id"]][4]:
                issue("import-hash-reference", import_id=evidence["id"])
        event_id = event.get("event_id")
        status = event.get("status")
        if isinstance(event_id, str) and event_id:
            if status == "started":
                unfinished.add(event_id)
            elif status in (
                "completed",
                "failed",
                "interrupted",
                "timeout",
                "stopped",
                "audit-incomplete",
            ):
                unfinished.discard(event_id)
        if event.get("status") == "audit-incomplete":
            issue("audit-incomplete", event_id=event.get("event_id"))
        identity = event.get("source_fingerprint")
        if identity:
            if (
                not isinstance(identity, str)
                or len(identity) != 64
                or any(c not in "0123456789abcdef" for c in identity)
            ):
                issue("invalid-source-fingerprint", event_id=event.get("event_id"))
            else:
                directory = root / ".zeroscope" / "audit" / "sources" / identity
                try:
                    if not directory.is_dir() or directory.is_symlink():
                        raise OSError("snapshot missing or unsafe")
                    paths = sorted(directory.rglob("*"))
                    if any(p.is_symlink() for p in paths):
                        raise OSError("snapshot contains a symlink")
                    snapshot = {
                        p.relative_to(directory).as_posix(): p.read_bytes()
                        for p in paths
                        if p.is_file()
                    }
                    if fingerprint(snapshot) != identity:
                        raise OSError("snapshot hash mismatch")
                except OSError as exc:
                    issue("source-integrity", fingerprint=identity, detail=str(exc))
        entries = event.get("generated_files", [])
        if not isinstance(entries, list):
            issue("invalid-file-reference", event_id=event.get("event_id"))
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                    issue("invalid-file-reference", event_id=event.get("event_id"))
                    continue
                path = Path(entry["path"])
                # Only read workspace evidence, never arbitrary paths from an untrusted log.
                if path.parent != root / "evidence":
                    issue("unverified-file-reference", path=str(path))
                    continue
                try:
                    if (
                        (root / "evidence").is_symlink()
                        or path.is_symlink()
                        or digest(path.read_bytes()) != entry.get("sha256")
                    ):
                        raise OSError("missing, unsafe, or hash mismatch")
                except OSError as exc:
                    issue("file-integrity", path=str(path), detail=str(exc))
    for identifier in imports.keys() - linked:
        issue(
            "missing-import-audit", import_id=identifier, recovered=identifier in recovered_imports
        )
    for event_id in sorted(unfinished):
        issue("unfinished-operation", event_id=event_id, recovered=event_id in recovered_operations)
    return {"status": "discrepancies" if issues else "no-discrepancies-detected", "issues": issues}


def reconcile(root: Path) -> dict:
    """Append observations of gaps once; do not infer a result or repair original records."""
    directory = root / ".zeroscope" / "audit"
    private_directory(directory.parent)
    private_directory(directory)
    with _LOCK, (directory / "reconcile.lock").open("a+b") as guard:
        filelock.acquire(guard, wait=True)
        try:
            result = inspect(root)
            for item in result["issues"]:
                if item["kind"] not in {"missing-import-audit", "unfinished-operation"}:
                    continue
                if item["recovered"]:
                    continue
                fields = (
                    {"recovery_kind": "missing-import", "recovered_import_id": item["import_id"]}
                    if item["kind"] == "missing-import-audit"
                    else {
                        "recovery_kind": "unfinished-operation",
                        "recovered_event_id": item["event_id"],
                    }
                )
                record_event(
                    root,
                    {
                        "event_id": uuid.uuid4().hex,
                        "status": "pending-reconciliation",
                        "observed_at": datetime.now(UTC).isoformat(),
                        **fields,
                    },
                )
            return inspect(root)
        finally:
            filelock.release(guard)
