"""Load stored records and persist deterministic findings transactionally."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.findings.model import canonical
from zeroscope.findings.rules import RULES, Snapshot
from zeroscope.overview.correlate import service_records
from zeroscope.storage.database import DATABASE, read_connection, write_connection

MIGRATION = (
    """CREATE TABLE findings (
        id TEXT PRIMARY KEY, rule TEXT NOT NULL, target TEXT, service TEXT,
        category TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
        values_json TEXT NOT NULL, sources_json TEXT NOT NULL, created_at TEXT NOT NULL,
        review_state TEXT NOT NULL DEFAULT 'unreviewed'
            CHECK(review_state IN ('unreviewed', 'reviewed')),
        active INTEGER NOT NULL DEFAULT 1
    )""",
)


def _target(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _rows(connection: sqlite3.Connection, query: str, table: str) -> list[dict]:
    records = []
    for row in connection.execute(query):
        record = dict(row)
        record["table"] = table
        records.append(record)
    return records


def snapshot(connection: sqlite3.Connection) -> Snapshot:
    """Read only normalized imported records, retaining record and import identifiers."""
    data: Snapshot = {
        "hosts": _rows(
            connection,
            "SELECT h.id, h.import_id, a.address AS target, h.state FROM hosts h"
            " JOIN addresses a ON a.host_id = h.id ORDER BY h.id, a.id",
            "hosts",
        ),
        "ports": _rows(
            connection,
            "SELECT p.id, p.import_id, a.address AS target, p.protocol, p.number, p.state,"
            " p.service, p.product, p.version, i.context AS import_context FROM ports p"
            " JOIN addresses a ON a.host_id = p.host_id"
            " JOIN imports i ON i.id = p.import_id ORDER BY p.id, a.id",
            "ports",
        ),
        "hostnames": _rows(
            connection,
            "SELECT n.id, n.import_id, a.address AS target, n.name FROM hostnames n"
            " JOIN addresses a ON a.host_id = n.host_id ORDER BY n.id, a.id",
            "hostnames",
        ),
        "scripts": _rows(
            connection,
            "SELECT s.id, s.import_id, a.address AS target, p.protocol, p.number, p.service,"
            " s.name, s.output FROM scripts s JOIN addresses a ON a.host_id = s.host_id"
            " LEFT JOIN ports p ON p.id = s.port_id ORDER BY s.id, a.id",
            "scripts",
        ),
        "resources": _rows(
            connection,
            "SELECT id, import_id, url, path, status, size, redirect, content_type"
            " FROM web_resources ORDER BY id",
            "web_resources",
        ),
        "headers": _rows(
            connection,
            "SELECT h.id, h.import_id, h.resource_id, r.url, r.path, h.name, h.value"
            " FROM http_headers h JOIN web_resources r ON r.id = h.resource_id ORDER BY h.id",
            "http_headers",
        ),
    }
    has_tls = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tls_observations'"
    ).fetchone()
    data["tls"] = (
        _rows(
            connection,
            "SELECT id, import_id, target, port, protocol, cipher,"
            " certificate_sha256 FROM tls_observations ORDER BY id",
            "tls_observations",
        )
        if has_tls
        else []
    )
    has_metadata = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nmap_service_metadata'"
    ).fetchone()
    has_services = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'service_observations'"
    ).fetchone()
    data["responses"] = (
        _rows(
            connection,
            "SELECT s.id, s.import_id, s.target, s.port,"
            " CASE WHEN s.probe = 'dns-imported' AND i.context LIKE 'manual:dns-imported:%'"
            " THEN 'unknown' ELSE s.transport END AS transport, s.probe, s.name, s.value"
            " FROM service_observations s JOIN imports i ON i.id = s.import_id ORDER BY s.id",
            "service_observations",
        )
        if has_services
        else []
    )
    options_imports = {
        row[0]
        for row in connection.execute(
            "SELECT id FROM imports WHERE kind = 'curl' AND context LIKE '%#OPTIONS'"
        )
    }
    for record in data["resources"]:
        if record["import_id"] in options_imports:
            record["request_method"] = "OPTIONS"
    if connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'web_request_metadata'"
    ).fetchone():
        captured = {
            row[0]: (row[1], row[2])
            for row in connection.execute(
                "SELECT resource_id, method, parameters FROM web_request_metadata"
            )
        }
        for record in data["resources"]:
            if record["id"] in captured:
                record["request_method"], names = captured[record["id"]]
                record["request_parameters"] = tuple(names.split("\n")) if names else ()
    metadata = (
        {
            row["port_id"]: dict(row)
            for row in connection.execute(
                "SELECT port_id, method, confidence FROM nmap_service_metadata"
            )
        }
        if has_metadata
        else {}
    )
    for record in data["ports"]:
        if record.pop("import_context").startswith("zeroscope:port-label:"):
            record["port_based_label"] = True
        provenance = metadata.get(record["id"])
        if provenance:
            record["service_method"] = provenance["method"] or "unknown"
            if provenance["confidence"] is not None:
                record["service_confidence"] = provenance["confidence"]
            if provenance["method"] == "table":
                record["port_based_label"] = True
    for kind in ("resources", "headers"):
        for record in data[kind]:
            record["target"] = _target(record["url"])
            resource_id = record["id"] if kind == "resources" else record["resource_id"]
            record["resource_key"] = (
                record["url"] if record["url"] else f"unknown:{record['import_id']}:{resource_id}"
            )
    # The answers to a path chosen not to exist describe the server, not a resource.
    missing = {
        row[0]
        for row in connection.execute("SELECT id FROM imports WHERE context LIKE '%#NOTFOUND'")
    }
    data["baselines"] = [row for row in data["resources"] if row["import_id"] in missing]
    for kind in ("resources", "headers"):
        data[kind] = [row for row in data[kind] if row["import_id"] not in missing]
    return data


def analyze(root: Path) -> int:
    db = root / DATABASE
    if not db.exists():
        raise ImportDataError("No imports have been recorded.")
    try:
        with closing(write_connection(db)) as connection, connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 1:
                for statement in MIGRATION:
                    connection.execute(statement)
            if version in (1, 2):
                connection.execute(
                    "CREATE TABLE analysis_state ("
                    "id INTEGER PRIMARY KEY CHECK(id = 1), "
                    "last_import_id INTEGER NOT NULL, analyzed_at TEXT NOT NULL)"
                )
                connection.execute("PRAGMA user_version = 3")
            elif version != 3:
                raise ImportDataError(f"Unsupported database schema version: {version}.")
            data = snapshot(connection)
            imports = [
                dict(row) for row in connection.execute("SELECT id, kind, context FROM imports")
            ]
            data["services"] = service_records(root, data, imports)
            findings = [finding for rule in RULES for finding in rule(data)]
            if len({item.id for item in findings}) != len(findings):
                raise ImportDataError("Rules produced duplicate finding identities.")
            connection.execute("UPDATE findings SET active = 0")
            now = datetime.now(UTC).isoformat()
            rows = [
                (
                    item.id,
                    item.rule,
                    item.target,
                    item.service,
                    item.category,
                    item.title,
                    item.description,
                    canonical(item.values),
                    canonical(sorted({(r["import_id"], r["table"], r["id"]) for r in item.values})),
                    now,
                )
                for item in findings
            ]
            connection.executemany(
                """INSERT INTO findings
                (id, rule, target, service, category, title, description, values_json,
                 sources_json, created_at, active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(id) DO UPDATE SET
                target=excluded.target, service=excluded.service,
                category=excluded.category, title=excluded.title,
                description=excluded.description,
                review_state=CASE WHEN findings.values_json != excluded.values_json
                    OR findings.sources_json != excluded.sources_json THEN 'unreviewed'
                    ELSE findings.review_state END,
                values_json=excluded.values_json, sources_json=excluded.sources_json, active=1
                """,
                rows,
            )
            last_import_id = connection.execute(
                "SELECT COALESCE(MAX(id), 0) FROM imports"
            ).fetchone()[0]
            connection.execute(
                "INSERT INTO analysis_state(id, last_import_id, analyzed_at) VALUES (1, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET last_import_id=excluded.last_import_id, "
                "analyzed_at=excluded.analyzed_at",
                (last_import_id, now),
            )
            return len(findings)
    except (sqlite3.Error, OSError) as exc:
        raise ImportDataError(f"Cannot analyze stored data: {exc}") from exc


def read_findings(root: Path, *, include_inactive: bool = False) -> list[dict]:
    db = root / DATABASE
    if not db.exists():
        return []
    try:
        with closing(read_connection(db)) as connection:
            connection.row_factory = sqlite3.Row
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 1:
                return []
            if version not in (2, 3):
                raise ImportDataError(f"Unsupported database schema version: {version}.")
            query = "SELECT * FROM findings"
            if not include_inactive:
                query += " WHERE active = 1"
            rows = connection.execute(query + " ORDER BY rule, id")
            return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read findings: {exc}") from exc


def evidence_metadata(root: Path, import_ids: set[int]) -> dict[int, dict]:
    try:
        with closing(read_connection(root / DATABASE)) as conn:
            conn.row_factory = sqlite3.Row
            return {
                row["id"]: dict(row)
                for import_id in sorted(import_ids)
                for row in conn.execute(
                    "SELECT id, kind, source_path, sha256, imported_at FROM imports WHERE id = ?",
                    (import_id,),
                )
            }
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read evidence metadata: {exc}") from exc


def review(root: Path, finding_id: str, state: str) -> None:
    if state not in ("reviewed", "unreviewed"):
        raise ImportDataError("Review status must be 'reviewed' or 'unreviewed'.")
    db = root / DATABASE
    if not db.exists():
        raise ImportDataError("Finding not found; run analyze first.")
    try:
        with closing(write_connection(db)) as conn, conn:
            if conn.execute("PRAGMA user_version").fetchone()[0] not in (2, 3):
                raise ImportDataError("Finding not found; run analyze first.")
            cursor = conn.execute(
                "UPDATE findings SET review_state = ? WHERE id = ? AND active = 1",
                (state, finding_id),
            )
            if cursor.rowcount != 1:
                raise ImportDataError("Finding not found.")
    except (sqlite3.Error, OSError) as exc:
        raise ImportDataError(f"Cannot update review state: {exc}") from exc
