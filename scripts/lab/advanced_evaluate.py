#!/usr/bin/env python3
"""Compare a recorded ZeroScope workspace with the fixed loopback lab inventory."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from advanced_services import HOST, INVENTORY  # noqa: E402

from zeroscope.overview.build import build  # noqa: E402
from zeroscope.storage.database import workspace_root  # noqa: E402

FAMILIES = {"ssl/http": "https", "https": "https", "http": "http", "ssh": "ssh", "smtp": "smtp"}


def compare(rows, inventory=INVENTORY):
    """Score explicit findings, preserving insufficient evidence as unknown."""
    found = {row.number: row for row in rows if row.protocol == "tcp" and row.state == "open"}
    matrix = []
    for port, expected in sorted(inventory.items()):
        row = found.get(port)
        reported = row.service if row is not None and row.confirmed else None
        family = FAMILIES.get((reported or "").lower(), (reported or "").lower())
        wanted = expected["protocol"]
        if row is None:
            verdict = "port-not-observed"
        elif not reported:
            verdict = "unknown-insufficient-evidence" if not expected["identifiable"] else "unknown"
        elif wanted is None:
            verdict = "unsupported-identification"
        elif wanted == "https" and family == "http":
            verdict = "partial-http-tls-unconfirmed"
        elif family == wanted:
            verdict = "correct"
        else:
            verdict = "incorrect"
        version = row.version if row is not None and row.confirmed else None
        wanted_version = expected["version"]
        if row is None:
            version_verdict = "port-not-observed"
        elif not wanted_version:
            version_verdict = "unsupported-version" if version else "not-applicable"
        elif not version:
            version_verdict = "unknown"
        elif version == wanted_version:
            version_verdict = "correct"
        else:
            version_verdict = "incorrect"
        matrix.append(
            {
                "port": port,
                "case": expected["case"],
                "expected_protocol": wanted,
                "expected_version": wanted_version,
                "port_observed": row is not None,
                "identified": reported,
                "tentative": row.tentative if row else None,
                "product": row.product if row else None,
                "version": version,
                "protocol_verdict": verdict,
                "version_verdict": version_verdict,
                "evidence": row.source if row else None,
                "cause": row.cause if row else None,
            }
        )
    verdicts = Counter(row["protocol_verdict"] for row in matrix)
    versions = Counter(row["version_verdict"] for row in matrix)
    return {
        "expected_ports": len(inventory),
        "found_ports": sum(r["port_observed"] for r in matrix),
        "omitted_ports": [r["port"] for r in matrix if not r["port_observed"]],
        "other_open_ports": sorted(set(found) - set(inventory)),
        "other_open_ports_note": (
            "Not automatically false positives: other local processes may exist."
        ),
        "protocol_verdicts": dict(sorted(verdicts.items())),
        "version_verdicts": dict(sorted(versions.items())),
        "false_identifications": [
            r["port"] for r in matrix if r["protocol_verdict"] == "incorrect"
        ],
        "unsupported_identifications": [
            r["port"] for r in matrix if r["protocol_verdict"] == "unsupported-identification"
        ],
        "unidentified_ports": [
            r["port"]
            for r in matrix
            if r["protocol_verdict"] in ("unknown", "unknown-insufficient-evidence")
        ],
        "ambiguous_cases": [
            port for port, item in sorted(inventory.items()) if not item["identifiable"]
        ],
        "services": matrix,
    }


def render(report):
    lines = [
        "# Advanced loopback lab evaluation",
        "",
        f"Target: `{HOST}`",
        f"Run outcome: {report['run_outcome']}; recorded duration: {report['duration_seconds']} s",
        f"Expected open ports: {report['expected_ports']}; observed: {report['found_ports']}",
        f"Omitted ports: {report['omitted_ports']}",
        f"Other open ports (not automatically false positives): {report['other_open_ports']}",
        f"Protocol outcomes: {report['protocol_verdicts']}",
        f"Version outcomes: {report['version_verdicts']}",
        f"Unidentified open ports: {report['unidentified_ports']}",
        f"Ambiguous or insufficient-evidence cases: {report['ambiguous_cases']}",
        "",
        "| Port | Case | Expected | Observed | Protocol assessment | "
        "Version assessment | Evidence |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["services"]:
        lines.append(
            f"| {row['port']} | {row['case']} | {row['expected_protocol'] or 'ambiguous'} "
            f"{row['expected_version'] or ''} | {row['identified'] or 'unknown'} "
            f"{row['version'] or ''} | {row['protocol_verdict']} | "
            f"{row['version_verdict']} | {row['evidence'] or 'none'} |"
        )
    lines += [
        "",
        "Load per service: see the accompanying JSON. Counts represent accepted TCP "
        "connections, application bytes and peak concurrency, not packets sent to closed ports.",
        "Unknown is not counted as incorrect when the evidence is insufficient.",
        "Unobserved ports are not necessarily missed if coverage is incomplete.",
        "An HTTP identification on an HTTPS listener does not prove TLS was identified.",
        "Other open ports are not automatically false positives; "
        "they may belong to other processes.",
        "Synthetic services cannot establish performance on real implementations.",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--stats", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    options = parser.parse_args()
    if options.json.exists() or options.markdown.exists():
        parser.error("Output paths must not already exist")
    stats = json.loads(options.stats.read_text(encoding="utf-8"))
    if stats.get("host") != HOST:
        parser.error("Stats must come from the loopback lab")
    data = build(workspace_root(options.workspace), HOST)
    report = compare(data.ports)
    report.update(
        target=HOST,
        run_outcome=data.run.outcome,
        duration_seconds=data.run.seconds,
        coverage={
            "profile": data.stats.profile,
            "ports_examined": data.stats.scanned,
            "verdict": data.gaps.verdict,
            "unfinished": list(data.gaps.unfinished),
        },
        evidence={
            "imports": data.evidence.imports,
            "verified": data.evidence.verified,
            "damaged": list(data.evidence.damaged),
        },
        load=stats["services"],
    )
    with options.json.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    with options.markdown.open("x", encoding="utf-8") as stream:
        stream.write(render(report))


if __name__ == "__main__":
    main()
