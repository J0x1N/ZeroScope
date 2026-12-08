#!/usr/bin/env python3
"""Compare what a workspace records with the lab's known inventory.

Usage: python measure.py WORKSPACE MODE [MODE ...] [--stats LOG ...] [--syn REPORT]

MODE is a key of services.INVENTORY. Every number comes from the workspace, from the STATS line
the fictional services print on exit, or from the report syn_meter.py writes. The "matrix" entry
lists, port by port and path by path, what was expected and what was recorded.
Exit status 1 when an expected open port is missing, a protocol is identified wrongly or stored
evidence does not match its hash.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

# The interpreter may be started with -I or -P (pipx), which leaves this directory off sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from services import INVENTORY  # noqa: E402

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
    "ftp": "ftp",
    "pop3": "pop3",
    "pop3s": "pop3",
    "imap": "imap",
    "imaps": "imap",
    "mysql": "mysql",
    "mysql protocol": "mysql",
    "postgresql": "postgresql",
    "redis": "redis",
    "memcached": "memcached",
    "memcache": "memcached",
    "nfs": "nfs",
    "mountd": "mountd",
    "snmp": "snmp",
    "kerberos-sec": "kerberos",
    "msrpc": "msrpc",
    "globalcatldap": "ldap",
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
    data = build(options.workspace.resolve(), options.target)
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
    named = 0  # identifications ZeroScope claims
    matrix = []
    for number in sorted(set(expected) & set(rows)):
        row, wanted = rows[number], expected[number]
        matrix.append(
            {
                "port": number,
                "expected": wanted or "unidentified",
                "recorded": row.service if row.confirmed else None,
                "tentative": row.tentative,
                "product": " ".join(x for x in (row.product, row.version) if x) or None,
                "evidence": row.source,
                "cause": row.cause,
            }
        )
        if not row.confirmed:
            (correct if wanted is None else unknown).append(number)
            continue
        named += 1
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
        "claimed_identifications": named,
        "false_identifications": len(wrong),
    }
    paths_known = paths_seen = 0
    states: Counter = Counter()
    pending: list[str] = []
    for port, paths in web.items():
        resources = {
            item.path: item
            for origin in data.web
            if origin.port == port
            for item in origin.map.resources
        }
        for path in paths:
            found = resources.get(path)
            seen = found is not None and found.state in ("verified", "inaccessible")
            paths_known += 1
            paths_seen += seen
            matrix.append(
                {
                    "port": port,
                    "path": path,
                    "recorded": found.state if found else "not recorded",
                    "status": found.status if found else None,
                }
            )
        states.update(item.state for item in resources.values())
        pending += [item.path for item in resources.values() if item.state == "pending"]
    result["web_paths_known"] = paths_known
    result["web_paths_observed"] = paths_seen
    result["web_resource_states"] = dict(sorted(states.items()))
    result["web_resources_pending"] = sorted(set(pending))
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
    result["coverage"] = {
        "verdict": data.gaps.verdict,
        "unfinished": list(data.gaps.unfinished),
        "not_requested": list(data.gaps.not_requested),
    }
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
    result["matrix"] = matrix
    print(json.dumps(result, indent=2))
    failed = missing or wrong or data.evidence.damaged
    failed = failed or result.get("udp_reported_closed_but_open")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
