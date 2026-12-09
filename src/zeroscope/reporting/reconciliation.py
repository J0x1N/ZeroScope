"""Read-only audit checks and append-only observations of gaps in the record."""

import errno
import hashlib
import os
import re
import sqlite3
import stat
import threading
import uuid
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core import filelock
from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_private, private_directory
from zeroscope.reporting.audit import fingerprint, read_records, record_event
from zeroscope.storage.database import DATABASE, evidence_state, list_rows, read_connection

_LOCK = threading.Lock()


def _file_status(path: Path, expected: str) -> tuple[str, str | None]:
    """Hash a regular file through no-follow directory descriptors where supported."""
    if not (
        os.name == "posix"
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
    ):
        return "unverified", "Safe no-follow file verification is unavailable on this platform"
    descriptors = []
    try:
        directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(directory)
        for index, name in enumerate(path.parts[1:]):
            last = index == len(path.parts) - 2
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                return "unsafe", "Symbolic link in path"
            if not (stat.S_ISREG(info.st_mode) if last else stat.S_ISDIR(info.st_mode)):
                return "unsafe", "Path component is not a regular file or directory"
            flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            if not last:
                flags |= os.O_DIRECTORY
            descriptor = os.open(name, flags, dir_fd=directory)
            descriptors.append(descriptor)
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                return "unsafe", "Path changed during verification"
            if last:
                if not stat.S_ISREG(opened.st_mode):
                    return "unsafe", "Not a regular file"
                hasher = hashlib.sha256()
                while block := os.read(descriptor, 1024 * 1024):
                    hasher.update(block)
                after = os.fstat(descriptor)
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (
                    after.st_dev,
                    after.st_ino,
                    after.st_size,
                    after.st_mtime_ns,
                    after.st_ctime_ns,
                ) != (
                    opened.st_dev,
                    opened.st_ino,
                    opened.st_size,
                    opened.st_mtime_ns,
                    opened.st_ctime_ns,
                ) or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                    return "unsafe", "File changed during verification"
                return (
                    ("verified", None)
                    if hasher.hexdigest() == expected
                    else ("hash-mismatch", None)
                )
            directory = descriptor
        return "unsafe", "Path is not a file"
    except FileNotFoundError:
        return "missing", "File or directory does not exist"
    except OSError as exc:
        return ("unsafe" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "unreadable", str(exc))
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def inspect(root: Path, verify_files: tuple[Path, ...] = ()) -> dict:
    """Describe observable gaps; a start without a finish may still be running."""
    events = read_records(root)
    issues = []
    references = []
    requested = {Path(os.path.abspath(os.path.expanduser(str(path)))) for path in verify_files}
    matched = set()

    def issue(kind, **fields):
        issues.append({"kind": kind, **fields})

    db = root / DATABASE
    rows = []
    if db.exists():
        try:
            with closing(read_connection(db)) as connection:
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
                if (
                    "\x00" in str(path)
                    or not path.is_absolute()
                    or ".." in path.parts
                    or path == Path(path.anchor)
                ):
                    issue("invalid-file-reference", event_id=event_id, path=str(path))
                    continue
                expected = entry.get("sha256")
                if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                    issue("invalid-file-reference", event_id=event_id, path=str(path))
                    continue
                internal_evidence = path.parent == root / "evidence"
                category = (
                    "internal-evidence"
                    if internal_evidence
                    else "workspace-generated"
                    if path.is_relative_to(root)
                    else "external-generated"
                )
                if path in requested:
                    matched.add(path)
                if internal_evidence or path in requested:
                    file_status, detail = _file_status(path, expected)
                else:
                    file_status, detail = "unverified", None
                reference = {
                    "path": str(path),
                    "category": category,
                    "status": file_status,
                    "event_id": event_id,
                    "sha256": expected,
                }
                if detail:
                    reference["detail"] = detail
                references.append(reference)
                if file_status != "verified":
                    kind = (
                        "unverified-file-reference"
                        if file_status == "unverified"
                        else "file-integrity"
                        if internal_evidence
                        else "generated-file-" + file_status
                    )
                    issue(kind, **reference)
    for path in sorted(requested - matched):
        issue("requested-file-not-recorded", path=str(path))
    for identifier in imports.keys() - linked:
        issue(
            "missing-import-audit", import_id=identifier, recovered=identifier in recovered_imports
        )
    for event_id in sorted(unfinished):
        issue("unfinished-operation", event_id=event_id, recovered=event_id in recovered_operations)
    return {
        "status": "discrepancies" if issues else "no-discrepancies-detected",
        "issues": issues,
        "file_references": references,
    }


def reconcile(root: Path) -> dict:
    """Append observations of gaps once; do not infer a result or repair original records."""
    directory = root / ".zeroscope" / "audit"
    private_directory(directory.parent)
    private_directory(directory)
    with _LOCK, open_private(directory / "reconcile.lock", append=True) as guard:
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
