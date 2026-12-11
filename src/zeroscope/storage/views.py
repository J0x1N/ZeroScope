"""Read consistent, local snapshots for terminal views."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

from zeroscope.core.observations import ImportDataError
from zeroscope.core.ports import latest_ports
from zeroscope.findings.engine import snapshot
from zeroscope.findings.rules import Snapshot
from zeroscope.overview.correlate import port_facts
from zeroscope.storage.database import DATABASE, read_connection


@dataclass
class ViewData:
    root: Path
    target: str | None
    known_targets: set[str]
    data: Snapshot
    findings: list[dict]
    imports: list[dict]
    last_import: dict | None
    freshness: str


@lru_cache(maxsize=8192)
def target_key(value: str) -> str:
    try:
        return str(ip_address(value))
    except ValueError:
        return value.casefold()


def read_view(
    root: Path, target: str | None = None, *, linked_imports: frozenset[int] = frozenset()
) -> ViewData:
    selected = target_key(target) if target is not None else None
    db = root / DATABASE
    empty = {
        name: []
        for name in (
            "hosts",
            "ports",
            "hostnames",
            "scripts",
            "resources",
            "baselines",
            "headers",
            "tls",
            "responses",
        )
    }
    if not db.exists():
        return ViewData(root, selected, set(), empty, [], [], None, "No imports")
    try:
        with closing(read_connection(db)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN")
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version not in (1, 2, 3):
                raise ImportDataError(f"Unsupported database schema version: {version}.")
            data = snapshot(conn)
            imports = [
                dict(row)
                for row in conn.execute(
                    "SELECT id, kind, source_path, sha256, imported_at, context"
                    " FROM imports ORDER BY id"
                )
            ]
            last_import = imports[-1] if imports else None
            findings = (
                [dict(row) for row in conn.execute("SELECT * FROM findings WHERE active = 1")]
                if version >= 2
                else []
            )
            if not imports:
                freshness = "No imports"
            elif version == 1:
                freshness = "Not analyzed"
            elif version == 2:
                freshness = "Unknown (legacy analysis; run analyze)"
            else:
                state = conn.execute(
                    "SELECT last_import_id FROM analysis_state WHERE id = 1"
                ).fetchone()
                if state is None:
                    raise ImportDataError("Analysis state is missing from the database.")
                freshness = (
                    "Up to date" if state[0] == last_import["id"] else "Outdated (run analyze)"
                )
    except sqlite3.Error as exc:
        raise ImportDataError(f"Cannot read workspace view: {exc}") from exc
    label_imports = {
        item["id"] for item in imports if item["context"].startswith("zeroscope:port-label:")
    }
    for row in data["ports"]:
        row["port_based_label"] = (
            row.get("port_based_label", False) or row["import_id"] in label_imports
        )
    known = {
        target_key(row["target"])
        for kind in ("hosts", "resources", "tls", "responses")
        for row in data[kind]
        if row["target"]
    }
    if selected is not None:
        foreign = (
            {
                row["import_id"]
                for rows in data.values()
                for row in rows
                if row["target"] and target_key(row["target"]) != selected
            }
            if linked_imports
            else set()
        )
        data = {
            kind: [row for row in rows if row["target"] and target_key(row["target"]) == selected]
            for kind, rows in data.items()
        }
        findings = [
            row for row in findings if row["target"] and target_key(row["target"]) == selected
        ]
        relevant = {row["import_id"] for rows in data.values() for row in rows}
        # A run can own an original that yielded no normalized rows. An import with rows only
        # for another target is never included.
        relevant |= linked_imports - foreign
        imports = [row for row in imports if row["id"] in relevant]
    return ViewData(root, selected, known, data, findings, imports, last_import, freshness)


def summary(view: ViewData) -> dict[str, int]:
    ports = latest_ports(view.data["ports"])
    facts = list(port_facts(view.root, view.data, view.imports).values())
    resources = {(row["target"], row["resource_key"]) for row in view.data["resources"]}
    result = {
        "Targets": len(view.known_targets)
        if view.target is None
        else int(view.target in view.known_targets),
        "Open ports": sum(row["state"] == "open" for row in ports),
        # Names taken from a port table are not identifications and are counted apart.
        "Identified services": sum(fact.confirmed or fact.reported for fact in facts),
        "Web resources": len(resources),
        "Observations": len(view.findings),
        "Pending review": sum(row["review_state"] == "unreviewed" for row in view.findings),
        "Reviewed": sum(row["review_state"] == "reviewed" for row in view.findings),
    }
    udp_rows = [row for row in ports if row["protocol"] == "udp"]
    if udp_rows:
        result["TCP open ports"] = sum(
            row["protocol"] == "tcp" and row["state"] == "open" for row in ports
        )
        for state in ("open", "closed", "filtered", "open|filtered"):
            result[f"UDP {state} ports"] = sum(row["state"] == state for row in udp_rows)
    if any(row.get("port_based_label") for row in ports):
        result["Port-based labels (open ports)"] = sum(
            fact.state == "open" and fact.source == "port label" for fact in facts
        )
    if view.data["tls"]:
        result["TLS observations"] = len(view.data["tls"])
    if view.data["responses"]:
        result["Service query responses"] = len(
            {
                (row["target"], row["transport"], row["port"], row["probe"])
                for row in view.data["responses"]
            }
        )
    return result
