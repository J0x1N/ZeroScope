"""Transactional local storage of imports, source bytes, and observations."""

import hashlib
import json
import os
import sqlite3
import stat
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core.observations import DuplicateImportError, ImportDataError, Observations
from zeroscope.core.privacy import open_private, reject_symlinks
from zeroscope.core.provenance import service_provenance
from zeroscope.core.workspace import WorkspaceError, inspect_workspace

DATABASE = Path(".zeroscope") / "zeroscope.sqlite3"
MAX_INPUT_SIZE = 50 * 1024 * 1024
SERVICE_KINDS = frozenset(
    {"greeting", "smb", "dns", "ldap", "starttls", "rdp", "rpc", "netbios", "nfs", "snmp"}
)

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


def _check_database_paths(db: Path) -> None:
    reject_symlinks(db)
    for path in (db, *(Path(str(db) + suffix) for suffix in ("-journal", "-wal", "-shm"))):
        reject_symlinks(path)
        if path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise OSError(f"Not a regular SQLite file: {path}")
            if os.name == "posix" and info.st_mode & 0o077:
                raise OSError(f"Insecure SQLite permissions: {path}; inspect and repair manually")


def write_connection(db: Path, *, create: bool = False) -> sqlite3.Connection:
    """Open a private SQLite database without silently changing old permissions."""
    _check_database_paths(db)
    if create and not db.exists():
        try:
            with open_private(db):
                pass
        except FileExistsError:
            pass
    _check_database_paths(db)
    connection = sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)
    try:
        connection.execute("PRAGMA temp_store = MEMORY")
    except BaseException:
        connection.close()
        raise
    return connection


def read_connection(db: Path) -> sqlite3.Connection:
    """Check privacy even for reads: SQLite can create WAL shared-memory sidecars."""
    try:
        _check_database_paths(db)
    except OSError as exc:
        raise sqlite3.OperationalError(str(exc)) from exc
    connection = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    try:
        connection.execute("PRAGMA temp_store = MEMORY")
    except BaseException:
        connection.close()
        raise
    return connection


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
    root: Path,
    kind: str,
    source: Path,
    data: bytes,
    context: str,
    observations: Observations,
    *,
    omit_http_body: bool = False,
) -> int:
    if omit_http_body and kind not in {"curl", "har", "burp"}:
        raise ImportDataError("Body omission is only supported for HTTP imports.")
    bodies = (
        [
            {"size": len(item.body), "sha256": hashlib.sha256(item.body).hexdigest()}
            if item.body is not None
            else None
            for item in observations.resources
        ]
        if omit_http_body
        else []
    )
    if omit_http_body and kind in {"har", "burp"}:
        for body in bodies:
            if body is not None:
                body["scope"] = "parsed-prefix"
    digest = hashlib.sha256(data).hexdigest()
    db = root / DATABASE
    try:
        with closing(write_connection(db, create=True)) as connection, connection:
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
                raise DuplicateImportError(duplicate[0])
            if kind == "nmap":
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS nmap_service_metadata ("
                    "port_id INTEGER PRIMARY KEY REFERENCES ports(id), "
                    "method TEXT, confidence INTEGER)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS nmap_import_metadata ("
                    "import_id INTEGER PRIMARY KEY REFERENCES imports(id), "
                    "reported_version TEXT, reported_arguments TEXT)"
                )
            if kind == "tls":
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS tls_observations ("
                    "id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id), "
                    "target TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, "
                    "cipher TEXT NOT NULL, certificate_sha256 TEXT NOT NULL)"
                )
            if kind in SERVICE_KINDS:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS service_observations ("
                    "id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id), "
                    "target TEXT NOT NULL, port INTEGER NOT NULL, transport TEXT NOT NULL, "
                    "probe TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL)"
                )
            if omit_http_body:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS evidence_omissions ("
                    "import_id INTEGER PRIMARY KEY REFERENCES imports(id), "
                    "source_size INTEGER NOT NULL, bodies_json TEXT NOT NULL)"
                )
            cursor = connection.execute(
                "INSERT INTO imports(kind, source_path, sha256, context, imported_at, original)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    kind,
                    str(source.resolve()),
                    digest,
                    context,
                    datetime.now(UTC).isoformat(),
                    b"" if omit_http_body else data,
                ),
            )
            import_id = cursor.lastrowid
            assert import_id is not None
            if omit_http_body:
                connection.execute(
                    "INSERT INTO evidence_omissions(import_id, source_size, bodies_json)"
                    " VALUES (?, ?, ?)",
                    (import_id, len(data), json.dumps(bodies, sort_keys=True)),
                )
            if kind == "nmap" and (
                observations.source_tool_version is not None
                or observations.source_arguments is not None
            ):
                connection.execute(
                    "INSERT INTO nmap_import_metadata(import_id, reported_version,"
                    " reported_arguments)"
                    " VALUES (?, ?, ?)",
                    (import_id, observations.source_tool_version, observations.source_arguments),
                )
            for item in observations.tls:
                if kind != "tls":
                    raise ImportDataError("TLS observations require a TLS import.")
                connection.execute(
                    "INSERT INTO tls_observations(import_id, target, port, protocol, cipher,"
                    " certificate_sha256) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        import_id,
                        item.target,
                        item.port,
                        item.protocol,
                        item.cipher,
                        item.certificate_sha256,
                    ),
                )
            for service in observations.services:
                if kind not in SERVICE_KINDS:
                    raise ImportDataError("Service observations require a service query import.")
                connection.executemany(
                    "INSERT INTO service_observations(import_id, target, port, transport, probe,"
                    " name, value) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        (
                            import_id,
                            service.target,
                            service.port,
                            service.transport,
                            service.probe,
                            name,
                            value,
                        )
                        for name, value in service.attributes
                    ),
                )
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
                    if kind == "nmap":
                        connection.execute(
                            "INSERT INTO nmap_service_metadata(port_id, method, confidence)"
                            " VALUES (?, ?, ?)",
                            (port_id, port.service_method, port.service_confidence),
                        )
                    connection.executemany(
                        "INSERT INTO scripts(import_id, host_id, port_id, name, output)"
                        " VALUES (?, ?, ?, ?, ?)",
                        (
                            (import_id, host_id, port_id, name, output)
                            for name, output in port.scripts
                        ),
                    )
            if any(resource.method for resource in observations.resources):
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS web_request_metadata ("
                    "resource_id INTEGER PRIMARY KEY REFERENCES web_resources(id), "
                    "method TEXT NOT NULL, parameters TEXT NOT NULL)"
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
                        None if omit_http_body else resource.body,
                    ),
                ).lastrowid
                connection.executemany(
                    "INSERT INTO http_headers(import_id, resource_id, name, value)"
                    " VALUES (?, ?, ?, ?)",
                    ((import_id, resource_id, name, value) for name, value in resource.headers),
                )
                if resource.method:
                    connection.execute(
                        "INSERT INTO web_request_metadata(resource_id, method, parameters)"
                        " VALUES (?, ?, ?)",
                        (resource_id, resource.method, "\n".join(resource.parameters)),
                    )
            return import_id
    except (sqlite3.Error, OSError) as exc:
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
        " p.import_id, p.id, p.service, p.product, p.version"
        " FROM ports p JOIN imports i ON i.id = p.import_id"
        " ORDER BY p.import_id, p.id"
    ),
    "resources": (
        "SELECT COALESCE(url, path, '(unknown)'), status, COALESCE(size, ''),"
        " COALESCE(redirect, ''), COALESCE(content_type, ''), import_id"
        " FROM web_resources WHERE import_id NOT IN"
        " (SELECT id FROM imports WHERE context LIKE '%#NOTFOUND') ORDER BY import_id, id"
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
        with closing(read_connection(db)) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] not in (1, 2, 3):
                raise ImportDataError("Unsupported or uninitialized database schema.")
            rows = connection.execute(QUERIES[kind]).fetchall()
            if kind != "services":
                return rows
            has_metadata = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table'"
                " AND name = 'nmap_service_metadata'"
            ).fetchone()
            metadata = (
                {
                    row[0]: (row[1], row[2])
                    for row in connection.execute(
                        "SELECT port_id, method, confidence FROM nmap_service_metadata"
                    )
                }
                if has_metadata
                else {}
            )
            result = []
            for (
                address,
                port,
                state,
                description,
                import_id,
                port_id,
                service,
                product,
                service_version,
            ) in rows:
                method, confidence = metadata.get(port_id, (None, None))
                if port_id in metadata and description and "(port-based label)" not in description:
                    provenance = service_provenance(
                        {
                            "service_method": method,
                            "service_confidence": confidence,
                            "service": service,
                            "product": product,
                            "version": service_version,
                        }
                    )
                    description += f" ({provenance})"
                result.append((address, port, state, description, import_id))
            return result
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read database: {exc}") from exc


def evidence_state(root: Path, import_id: int) -> tuple[bytes | None, dict]:
    """Verify stored bytes, or explicitly describe an intentionally omitted original."""
    db = root / DATABASE
    if not db.exists():
        raise ImportDataError("No imports have been recorded.")
    try:
        with closing(read_connection(db)) as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] not in (1, 2, 3):
                raise ImportDataError("Unsupported or uninitialized database schema.")
            row = connection.execute(
                "SELECT original, sha256 FROM imports WHERE id = ?", (import_id,)
            ).fetchone()
            has_omissions = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'evidence_omissions'"
            ).fetchone()
            omitted = (
                connection.execute(
                    "SELECT source_size, bodies_json FROM evidence_omissions WHERE import_id = ?",
                    (import_id,),
                ).fetchone()
                if has_omissions
                else None
            )
            stored_bodies = (
                connection.execute(
                    "SELECT COUNT(*) FROM web_resources WHERE import_id=? AND body IS NOT NULL",
                    (import_id,),
                ).fetchone()[0]
                if omitted
                else 0
            )
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read evidence: {exc}") from exc
    if row is None:
        raise ImportDataError(f"Import #{import_id} not found.")
    data, expected = row
    if omitted:
        if data != b"" or stored_bodies:
            raise ImportDataError(f"Omitted evidence #{import_id} contains unexpected bytes.")
        try:
            bodies = json.loads(omitted[1])
            if not isinstance(bodies, list) or type(omitted[0]) is not int or omitted[0] < 0:
                raise ValueError("Invalid omission metadata")
            for body in bodies:
                if body is None:
                    continue
                if (
                    not isinstance(body, dict)
                    or type(body.get("size")) is not int
                    or body["size"] < 0
                    or not isinstance(body.get("sha256"), str)
                    or len(body["sha256"]) != 64
                    or any(c not in "0123456789abcdef" for c in body["sha256"])
                    or body.get("scope") not in (None, "parsed-prefix", "stored-prefix")
                ):
                    raise ValueError("Invalid body metadata")
        except (ValueError, TypeError) as exc:
            raise ImportDataError(f"Invalid omission metadata for import #{import_id}.") from exc
        return None, {"state": "omitted", "source_size": omitted[0], "bodies": bodies}
    if not isinstance(data, bytes) or hashlib.sha256(data).hexdigest() != expected:
        raise ImportDataError(f"Evidence hash mismatch for import #{import_id}.")
    return data, {"state": "verified", "source_size": len(data)}


def original_evidence(root: Path, import_id: int) -> bytes:
    data, state = evidence_state(root, import_id)
    if state["state"] == "omitted":
        raise ImportDataError(
            f"Evidence #{import_id} was intentionally omitted and cannot be restored."
        )
    assert data is not None
    return data


def body_inventory(root: Path) -> list[dict]:
    """List HTTP imports and observed body storage without changing any evidence."""
    db = root / DATABASE
    if not db.exists():
        return []
    try:
        with closing(read_connection(db)) as connection:
            rows = connection.execute(
                "SELECT i.id, i.kind, COUNT(r.id), "
                "SUM(CASE WHEN length(r.body) > 0 THEN 1 ELSE 0 END) "
                "FROM imports i LEFT JOIN web_resources r ON r.import_id = i.id "
                "WHERE i.kind IN ('curl', 'har', 'burp') GROUP BY i.id ORDER BY i.id"
            ).fetchall()
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot inspect body retention: {exc}") from exc
    result = []
    for identifier, kind, resources, bodies in rows:
        _, state = evidence_state(root, identifier)
        result.append(
            {
                "id": identifier,
                "kind": kind,
                "resources": resources,
                "stored_bodies": bodies,
                "original": state["state"],
            }
        )
    return result


def import_details(root: Path, import_id: int) -> dict:
    """Return private import provenance; older workspaces may lack Nmap metadata."""
    db = root / DATABASE
    if not db.exists():
        raise ImportDataError("No imports have been recorded.")
    try:
        with closing(read_connection(db)) as connection:
            connection.row_factory = sqlite3.Row
            if connection.execute("PRAGMA user_version").fetchone()[0] not in (1, 2, 3):
                raise ImportDataError("Unsupported or uninitialized database schema.")
            row = connection.execute(
                "SELECT id, kind, source_path, sha256, imported_at FROM imports WHERE id = ?",
                (import_id,),
            ).fetchone()
            if row is None:
                raise ImportDataError(f"Import #{import_id} not found.")
            result = dict(row)
            result.update(reported_version=None, reported_arguments=None)
            if connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nmap_import_metadata'"
            ).fetchone():
                metadata = connection.execute(
                    "SELECT reported_version, reported_arguments FROM nmap_import_metadata"
                    " WHERE import_id = ?",
                    (import_id,),
                ).fetchone()
                if metadata:
                    result.update(dict(metadata))
            return result
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read import provenance: {exc}") from exc
