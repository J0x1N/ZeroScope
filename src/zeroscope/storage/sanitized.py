"""Create a separate metadata-only workspace without writing original blobs to disk."""

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import uuid
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_private, reject_symlinks
from zeroscope.core.workspace import init_workspace
from zeroscope.reporting.audit import read_events, record_event
from zeroscope.storage.database import DATABASE, read_connection

COLUMNS = {
    "imports": "id kind source_path sha256 context imported_at original",
    "hosts": "id import_id state",
    "addresses": "id import_id host_id kind address",
    "hostnames": "id import_id host_id name",
    "ports": "id import_id host_id protocol number state service product version",
    "scripts": "id import_id host_id port_id name output",
    "web_resources": "id import_id url path status size redirect content_type body",
    "http_headers": "id import_id resource_id name value",
    "nmap_service_metadata": "port_id method confidence",
    "nmap_import_metadata": "import_id reported_version reported_arguments",
    "tls_observations": "id import_id target port protocol cipher certificate_sha256",
    "service_observations": "id import_id target port transport probe name value",
    "evidence_omissions": "import_id source_size bodies_json",
    "web_request_metadata": "resource_id method parameters",
    "findings": "id rule target service category title description values_json sources_json "
    "created_at review_state active",
    "analysis_state": "id last_import_id analyzed_at",
}
EVENT_FIELDS = {
    "event_id",
    "status",
    "command",
    "arguments",
    "tool",
    "version",
    "operation",
    "target",
    "url",
    "started_at",
    "duration_seconds",
    "return_code",
    "import_id",
    "import_ids",
    "import_sha256",
    "import_status",
    "authorization",
    "timeout_seconds",
}


def _scrub(connection: sqlite3.Connection) -> None:
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    tables = {
        row[0]
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        if not row[0].startswith("sqlite_")
    }
    if version not in (1, 2, 3) or not tables <= COLUMNS.keys():
        raise ImportDataError("Unsupported database schema; refusing to create a copy.")
    if connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('trigger', 'view') LIMIT 1"
    ).fetchone():
        raise ImportDataError("Unsupported database objects; refusing to create a copy.")
    for table in tables:
        columns = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        if columns != set(COLUMNS[table].split()):
            raise ImportDataError(f"Unsupported columns in {table}; refusing to create a copy.")
    connection.execute("PRAGMA temp_store=MEMORY")
    connection.execute(
        "CREATE TABLE IF NOT EXISTS evidence_omissions ("
        "import_id INTEGER PRIMARY KEY REFERENCES imports(id), "
        "source_size INTEGER NOT NULL, bodies_json TEXT NOT NULL)"
    )
    for identifier, original, expected in connection.execute(
        "SELECT id, original, sha256 FROM imports ORDER BY id"
    ).fetchall():
        previous = connection.execute(
            "SELECT source_size, bodies_json FROM evidence_omissions WHERE import_id=?",
            (identifier,),
        ).fetchone()
        if previous:
            stored = connection.execute(
                "SELECT 1 FROM web_resources WHERE import_id=? AND body IS NOT NULL LIMIT 1",
                (identifier,),
            ).fetchone()
            if original != b"" or stored:
                raise ImportDataError(f"Omitted evidence #{identifier} contains unexpected bytes.")
            try:
                if type(previous[0]) is not int or previous[0] < 0:
                    raise ValueError
                bodies = json.loads(previous[1])
                if not isinstance(bodies, list):
                    raise ValueError
                for body in bodies:
                    if body is not None and (
                        not isinstance(body, dict)
                        or type(body.get("size")) is not int
                        or body["size"] < 0
                        or not isinstance(body.get("sha256"), str)
                        or len(body["sha256"]) != 64
                        or any(c not in "0123456789abcdef" for c in body["sha256"])
                        or body.get("scope") not in (None, "parsed-prefix", "stored-prefix")
                    ):
                        raise ValueError
            except (TypeError, ValueError) as exc:
                raise ImportDataError(
                    f"Invalid omission metadata for import #{identifier}."
                ) from exc
            continue
        if not isinstance(original, bytes) or hashlib.sha256(original).hexdigest() != expected:
            raise ImportDataError(f"Evidence #{identifier} failed integrity verification.")
        bodies = []
        for (body,) in connection.execute(
            "SELECT body FROM web_resources WHERE import_id=? ORDER BY id", (identifier,)
        ):
            if body is not None and not isinstance(body, bytes):
                raise ImportDataError(f"Invalid body in import #{identifier}.")
            bodies.append(
                {
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "scope": "stored-prefix",
                }
                if body is not None
                else None
            )
        connection.execute(
            "INSERT INTO evidence_omissions(import_id, source_size, bodies_json) VALUES (?, ?, ?)",
            (identifier, len(original), json.dumps(bodies, sort_keys=True)),
        )
    connection.execute("UPDATE imports SET original = x''")
    connection.execute("UPDATE web_resources SET body = NULL")
    # These can contain arbitrary server output or body-derived text, not just metadata.
    for table in ("scripts", "service_observations", "findings"):
        if table in tables:
            connection.execute(f"DELETE FROM {table}")
    if "analysis_state" in tables:
        connection.execute("UPDATE analysis_state SET last_import_id = -1")
    connection.commit()


def sanitized_copy(source: Path, destination: Path) -> Path:
    """Publish a new workspace; the source and its evidence files are never altered."""
    source = source.resolve()
    destination = destination.expanduser().absolute()
    try:
        reject_symlinks(destination)
    except OSError as exc:
        raise ImportDataError(f"Unsafe destination: {exc}") from exc
    parent = destination.parent.resolve()
    destination = parent / destination.name
    if destination.exists() or destination.is_symlink():
        raise ImportDataError("Destination must not already exist.")
    if destination == source or source in destination.parents:
        raise ImportDataError("Destination must be outside the source workspace.")
    source_db = source / DATABASE
    events = read_events(source)
    with closing(sqlite3.connect(":memory:")) as copy:
        if source_db.exists():
            try:
                with closing(read_connection(source_db)) as original:
                    original.backup(copy)
                _scrub(copy)
            except sqlite3.Error as exc:
                raise ImportDataError(f"Cannot sanitize workspace database: {exc}") from exc
        stage = Path(tempfile.mkdtemp(prefix=".zeroscope-sanitized-", dir=parent))
        published = False
        try:
            init_workspace(stage)
            if source_db.exists():
                with open_private(stage / DATABASE):
                    pass
                copy.execute("VACUUM INTO ?", (str(stage / DATABASE),))
            for event in events:
                filtered = {key: event[key] for key in EVENT_FIELDS if key in event}
                filtered["sanitized_copy"] = True
                filtered["omitted_fields"] = [
                    "stdout",
                    "stderr",
                    "generated_files",
                    "source_fingerprint",
                ]
                record_event(stage, filtered)
            record_event(
                stage,
                {
                    "event_id": uuid.uuid4().hex,
                    "status": "completed",
                    "operation": "sanitized-workspace-copy",
                    "started_at": datetime.now(UTC).isoformat(),
                    "source_workspace": str(source),
                    "omitted": [
                        "all original imports",
                        "HTTP bodies",
                        "raw scripts and service responses",
                        "findings",
                        "external files",
                        "audit output and source snapshots",
                    ],
                },
            )
            destination.mkdir(mode=0o700)
            published = True
            for name in ("results", "evidence", "reports", ".zeroscope"):
                os.rename(stage / name, destination / name)
            return destination
        except (OSError, sqlite3.Error) as exc:
            raise ImportDataError(f"Cannot create sanitized workspace: {exc}") from exc
        finally:
            # Only directories created above, verified as direct children of the chosen parent.
            for candidate in (stage, destination if published else None):
                if candidate is None or not candidate.exists():
                    continue
                if (
                    candidate == destination
                    and (candidate / ".zeroscope" / "workspace.json").exists()
                ):
                    continue
                if not candidate.is_symlink() and candidate.resolve().parent == parent:
                    shutil.rmtree(candidate)
