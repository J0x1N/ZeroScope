"""Transactional local storage of imports, source bytes, and observations."""

import hashlib
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core.observations import ImportDataError, Observations
from zeroscope.core.workspace import WorkspaceError, inspect_workspace

DATABASE = Path(".zeroscope") / "zeroscope.sqlite3"
MAX_INPUT_SIZE = 50 * 1024 * 1024

SCHEMA = (
    """CREATE TABLE imports (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, source_path TEXT NOT NULL,
        sha256 TEXT NOT NULL, context TEXT NOT NULL, imported_at TEXT NOT NULL,
        original BLOB NOT NULL, UNIQUE(kind, sha256, context)
    )""",
    """CREATE TABLE hosts (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        state TEXT NOT NULL
    )""",
    """CREATE TABLE addresses (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        host_id INTEGER NOT NULL REFERENCES hosts(id), kind TEXT NOT NULL, address TEXT NOT NULL
    )""",
    """CREATE TABLE hostnames (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        host_id INTEGER NOT NULL REFERENCES hosts(id), name TEXT NOT NULL
    )""",
    """CREATE TABLE ports (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        host_id INTEGER NOT NULL REFERENCES hosts(id), protocol TEXT NOT NULL,
        number INTEGER NOT NULL, state TEXT NOT NULL, service TEXT, product TEXT, version TEXT
    )""",
    """CREATE TABLE scripts (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        host_id INTEGER NOT NULL REFERENCES hosts(id), port_id INTEGER REFERENCES ports(id),
        name TEXT NOT NULL, output TEXT NOT NULL
    )""",
    """CREATE TABLE web_resources (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        url TEXT, path TEXT, status INTEGER NOT NULL, size INTEGER, redirect TEXT,
        content_type TEXT, body BLOB
    )""",
    """CREATE TABLE http_headers (
        id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
        resource_id INTEGER NOT NULL REFERENCES web_resources(id), name TEXT NOT NULL,
        value TEXT NOT NULL
    )""",
)


def workspace_root(path: Path) -> Path:
    root, _, missing = inspect_workspace(path)
    if missing:
        raise WorkspaceError("Workspace directories are missing: " + ", ".join(missing))
    return root


def read_source(path: Path) -> bytes:
    try:
        with path.open("rb") as file:
            data = file.read(MAX_INPUT_SIZE + 1)
    except OSError as exc:
        raise ImportDataError(f"Cannot read source file: {exc}") from exc
    if not data:
        raise ImportDataError("Source file is empty.")
    if len(data) > MAX_INPUT_SIZE:
        raise ImportDataError("Source file exceeds the 50 MiB limit.")
    return data


def save_import(
    root: Path, kind: str, source: Path, data: bytes, context: str, observations: Observations
) -> int:
    digest = hashlib.sha256(data).hexdigest()
    db = root / DATABASE
    try:
        with closing(sqlite3.connect(db)) as connection, connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
            if schema_version == 0:
                existing = connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                    " AND name NOT LIKE 'sqlite_%'"
                ).fetchone()
                if existing:
                    raise ImportDataError("Unrecognized database; refusing to alter it.")
                for statement in SCHEMA:
                    connection.execute(statement)
                connection.execute("PRAGMA user_version = 1")
            elif schema_version not in (1, 2, 3):
                raise ImportDataError(f"Unsupported database schema version: {schema_version}.")
            duplicate = connection.execute(
                "SELECT id FROM imports WHERE kind = ? AND sha256 = ? AND context = ?",
                (kind, digest, context),
            ).fetchone()
            if duplicate:
                raise ImportDataError(f"Duplicate import (existing import #{duplicate[0]}).")
            cursor = connection.execute(
                "INSERT INTO imports(kind, source_path, sha256, context, imported_at, original)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (kind, str(source.resolve()), digest, context, datetime.now(UTC).isoformat(), data),
            )
            import_id = cursor.lastrowid
            assert import_id is not None
            for host in observations.hosts:
                host_id = connection.execute(
                    "INSERT INTO hosts(import_id, state) VALUES (?, ?)", (import_id, host.state)
                ).lastrowid
                connection.executemany(
                    "INSERT INTO addresses(import_id, host_id, kind, address) VALUES (?, ?, ?, ?)",
                    ((import_id, host_id, kind, address) for kind, address in host.addresses),
                )
                connection.executemany(
                    "INSERT INTO hostnames(import_id, host_id, name) VALUES (?, ?, ?)",
                    ((import_id, host_id, name) for name in host.hostnames),
                )
                for name, output in host.scripts:
                    connection.execute(
                        "INSERT INTO scripts(import_id, host_id, name, output) VALUES (?, ?, ?, ?)",
                        (import_id, host_id, name, output),
                    )
                for port in host.ports:
                    port_id = connection.execute(
                        "INSERT INTO ports(import_id, host_id, protocol, number, state, service,"
                        " product, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            import_id,
                            host_id,
                            port.protocol,
                            port.number,
                            port.state,
                            port.service,
                            port.product,
                            port.version,
                        ),
                    ).lastrowid
                    connection.executemany(
                        "INSERT INTO scripts(import_id, host_id, port_id, name, output)"
                        " VALUES (?, ?, ?, ?, ?)",
                        (
                            (import_id, host_id, port_id, name, output)
                            for name, output in port.scripts
                        ),
                    )
            for resource in observations.resources:
                resource_id = connection.execute(
                    "INSERT INTO web_resources(import_id, url, path, status, size, redirect,"
                    " content_type, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        import_id,
                        resource.url,
                        resource.path,
                        resource.status,
                        resource.size,
                        resource.redirect,
                        resource.content_type,
                        resource.body,
                    ),
                ).lastrowid
                connection.executemany(
                    "INSERT INTO http_headers(import_id, resource_id, name, value)"
                    " VALUES (?, ?, ?, ?)",
                    ((import_id, resource_id, name, value) for name, value in resource.headers),
                )
            return import_id
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot store import: {exc}") from exc


QUERIES = {
    "targets": (
        "SELECT a.address, a.kind, h.state, COALESCE(group_concat(n.name, ', '), ''),"
        " h.import_id FROM hosts h JOIN addresses a ON a.host_id = h.id"
        " LEFT JOIN hostnames n ON n.host_id = h.id GROUP BY a.id ORDER BY h.import_id, a.id"
    ),
    "services": (
        "SELECT COALESCE((SELECT group_concat(address, ', ') FROM addresses"
        " WHERE host_id = p.host_id), ''), p.protocol || '/' || p.number, p.state,"
        " trim(COALESCE(p.service, '') || ' ' || COALESCE(p.product, '') || ' '"
        " || COALESCE(p.version, '')) || CASE WHEN i.context LIKE 'zeroscope:port-label:%'"
        " AND p.service IS NOT NULL AND p.service != '' THEN ' (port-based label)' ELSE '' END,"
        " p.import_id FROM ports p JOIN imports i ON i.id = p.import_id ORDER BY p.import_id, p.id"
    ),
    "resources": (
        "SELECT COALESCE(url, path, '(unknown)'), status, COALESCE(size, ''),"
        " COALESCE(redirect, ''), COALESCE(content_type, ''), import_id"
        " FROM web_resources ORDER BY import_id, id"
    ),
    "imports": (
        "SELECT id, kind, imported_at, source_path, sha256, context FROM imports ORDER BY id"
    ),
}


def list_rows(root: Path, kind: str) -> list[tuple]:
    db = root / DATABASE
    if not db.exists():
        return []
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] not in (1, 2, 3):
                raise ImportDataError("Unsupported or uninitialized database schema.")
            return connection.execute(QUERIES[kind]).fetchall()
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read database: {exc}") from exc


def original_evidence(root: Path, import_id: int) -> bytes:
    db = root / DATABASE
    if not db.exists():
        raise ImportDataError("No imports have been recorded.")
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] not in (1, 2, 3):
                raise ImportDataError("Unsupported or uninitialized database schema.")
            row = connection.execute(
                "SELECT original, sha256 FROM imports WHERE id = ?", (import_id,)
            ).fetchone()
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read evidence: {exc}") from exc
    if row is None:
        raise ImportDataError(f"Import #{import_id} not found.")
    data, expected = row
    if not isinstance(data, bytes) or hashlib.sha256(data).hexdigest() != expected:
        raise ImportDataError(f"Evidence hash mismatch for import #{import_id}.")
    return data
