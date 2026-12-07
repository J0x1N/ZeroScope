#!/usr/bin/env python3
"""Compare what a workspace records with the lab's known inventory.

Usage: python measure.py WORKSPACE MODE [MODE ...] [--stats LOG ...] [--syn REPORT]

MODE is a key of services.INVENTORY. Every number comes from the workspace, from the STATS line
the fictional services print on exit, or from the report syn_meter.py writes.
Exit status 1 when an expected open port is missing, a protocol is identified wrongly or stored
evidence does not match its hash.
"""

import argparse
import json
import sys
from pathlib import Path

from services import INVENTORY

from zeroscope.overview.build import build

TARGET = "127.0.0.1"
FAMILIES = {
    "ssh": "ssh",
    "http": "http",
    "ssl/http": "https",
    "https": "https",
    "smtp": "smtp",
    "ms-wbt-server": "rdp",
    "rdp": "rdp",
    "smb2": "smb",
    "smb": "smb",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "ldap": "ldap",
    "ldaps": "ldap",
    "domain": "dns",
    "dns": "dns",
    "rpcbind": "rpcbind",
}


def family(name: str | None) -> str:
    value = (name or "").lower()
    return FAMILIES.get(value, value or "-")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("workspace", type=Path)
    parser.add_argument("modes", nargs="+", choices=sorted(INVENTORY))
    parser.add_argument("--stats", type=Path, action="append", default=[])
    parser.add_argument("--syn", type=Path)
    parser.add_argument("--target", default=TARGET, help="The lab's own address.")
    options = parser.parse_args()
    data = build(options.workspace, options.target)
    expected: dict[int, str | None] = {}
    web: dict[int, list[str]] = {}
    udp: list[int] = []
    for mode in options.modes:
        expected.update(INVENTORY[mode]["ports"])
        web.update(INVENTORY[mode]["web"])
        udp += INVENTORY[mode].get("udp_open", [])
    rows = {row.number: row for row in data.ports if row.protocol == "tcp" and row.state == "open"}
    missing = sorted(set(expected) - set(rows))
    correct, wrong, unknown = [], [], []
    for number in sorted(set(expected) & set(rows)):
        row, wanted = rows[number], expected[number]
        if not row.confirmed:
            (correct if wanted is None else unknown).append(number)
            continue
        got = family(row.service)
        # A TLS web server answers as both; either name is right for it.
        acceptable = {wanted, "http"} if wanted == "https" else {wanted}
        if got in acceptable:
            correct.append(number)
        else:
            wrong.append(f"{number}: expected {wanted or 'unidentified'}, recorded {row.service}")
    result = {
        "ports_expected": len(expected),
        "ports_found": len(expected) - len(missing),
        "ports_missing": missing,
        "ports_other": sorted(set(rows) - set(expected)),
        "identified_correctly": len(correct),
        "identified_wrongly": wrong,
        "left_unidentified": unknown,
    }
    paths_known = paths_seen = 0
    unverified: list[str] = []
    for port, paths in web.items():
        observed = {
            row.path.split("?")[0]
            for origin in data.web
            if origin.port == port
            for row in origin.rows
        }
        paths_known += len(paths)
        paths_seen += len(observed & set(paths))
        for origin in data.web:
            if origin.port == port:
                unverified += [r.value for r in origin.content.links if r.observed is None]
    result["web_paths_known"] = paths_known
    result["web_paths_observed"] = paths_seen
    result["web_references_unverified"] = sorted(set(unverified))
    if udp:
        states = {row.number: row.state for row in data.ports if row.protocol == "udp"}
        result["udp_open_expected"] = udp
        result["udp_states"] = {str(port): states.get(port, "not recorded") for port in udp}
        result["udp_reported_closed_but_open"] = [p for p in udp if states.get(p) == "closed"]
    result["operations_incomplete"] = [
        f"{o['kind']} {o['transport']}/{o['port']}: {o['status']}"
        for o in data.run.operations
        if o.get("status") != "completed"
    ]
    result["duration_seconds"] = data.run.seconds
    result["outcome"] = data.run.outcome
    result["evidence"] = (
        f"{data.evidence.verified}/{data.evidence.imports} verified, "
        f"{len(data.evidence.damaged)} damaged"
    )
    for path in options.stats:
        for line in path.read_text().splitlines():
            if line.startswith("STATS "):
                result[f"server_load ({path.stem})"] = json.loads(line[6:])
    if options.syn and options.syn.is_file():
        result.update(json.loads(options.syn.read_text(encoding="utf-8")))
    print(json.dumps(result, indent=2))
    failed = missing or wrong or data.evidence.damaged
    failed = failed or result.get("udp_reported_closed_but_open")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
