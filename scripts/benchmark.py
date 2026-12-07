"""Offline timing of the heaviest ZeroScope operations on synthetic data.

Usage: python scripts/benchmark.py [--scale N]

Nothing here touches a network or an external tool. It creates a temporary workspace, fills it
through the same public functions the CLI uses, and prints wall-clock milliseconds, so two
versions of the code can be compared on the same machine. ``--scale`` multiplies every data
size (default 1). Results depend on the machine; compare runs from the same one.
"""

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from zeroscope.core.workspace import init_workspace
from zeroscope.execution import wordlist
from zeroscope.findings.engine import analyze
from zeroscope.parsers import gobuster, nmap
from zeroscope.reporting import audit
from zeroscope.reporting.package import export_package
from zeroscope.reporting.reports import report
from zeroscope.storage.database import save_import
from zeroscope.storage.views import read_view, summary

RESULTS: list[tuple[str, float, str]] = []


def measure(label: str, action, detail: str = ""):
    start = time.perf_counter()
    value = action()
    RESULTS.append((label, (time.perf_counter() - start) * 1000, detail))
    return value


def nmap_xml(ports: int) -> bytes:
    rows = "".join(
        f'<port protocol="tcp" portid="{number}"><state state="open"/>'
        f'<service name="http" method="table" conf="3"/></port>'
        for number in range(1, ports + 1)
    )
    return (
        '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95" args="nmap -sT">'
        '<scaninfo type="connect" protocol="tcp" numservices="65535" services="1-65535"/>'
        '<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        f"<ports>{rows}</ports></host>"
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


def gobuster_text(results: int) -> bytes:
    lines = [f"word{n:07d}               (Status: 200) [Size: {n % 5000}]" for n in range(results)]
    return ("\n".join(lines) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scale", type=float, default=1.0)
    scale = parser.parse_args().scale
    words, results, ports, events = (
        int(1_000_000 * scale),
        int(20_000 * scale),
        int(5_000 * scale),
        int(100 * scale),
    )
    with tempfile.TemporaryDirectory(prefix="zeroscope-bench-") as folder:
        base = Path(folder)
        listing = base / "words.txt"
        listing.write_text("\n".join(f"entry{n}" for n in range(words)) + "\n")
        prepared = measure(
            "wordlist: stream and validate", lambda: wordlist.prepare(listing), f"{words} lines"
        )
        url = "http://192.0.2.10:80"
        measure("wordlist: group for one origin", lambda: prepared.groups(url), f"{words} entries")
        measure("wordlist: group again (same origin)", lambda: prepared.groups(url), "repeat")

        root = init_workspace(base / "work")
        data = gobuster_text(results)
        observations = measure(
            "gobuster: parse", lambda: gobuster.parse(data, url), f"{results} results"
        )
        source = base / "gobuster.txt"
        source.write_bytes(data)
        measure(
            "sqlite: import gobuster",
            lambda: save_import(root, "gobuster", source, data, url, observations),
            f"{results} resources",
        )
        xml = nmap_xml(ports)
        parsed = measure("nmap: parse XML", lambda: nmap.parse(xml), f"{ports} ports")
        xml_file = base / "nmap.xml"
        xml_file.write_bytes(xml)
        measure(
            "sqlite: import nmap",
            lambda: save_import(
                root, "nmap", xml_file, xml, "zeroscope:port-label:tcp-full", parsed
            ),
            f"{ports} ports",
        )
        count = measure("analyze: deterministic rules", lambda: analyze(root), "")
        RESULTS[-1] = (RESULTS[-1][0], RESULTS[-1][1], f"{count} stored observations")
        view = measure("view: read snapshot", lambda: read_view(root, "192.0.2.10"), "")
        measure("view: summary counts", lambda: summary(view), "")
        measure("report: markdown", lambda: report(root), "")

        text = "x" * 200_000
        for number in range(events):
            audit.record_event(
                root,
                {
                    "event_id": f"{number:032x}",
                    "status": "completed",
                    "command": "bench",
                    "stdout": text,
                    "stderr": "",
                    "return_code": 0,
                },
            )
        size = (root / ".zeroscope" / "audit" / "events.jsonl").stat().st_size
        measure("audit: read whole log", lambda: audit.read_events(root), f"{size // 1024} KiB")
        previous = lambda: next(  # noqa: E731
            (
                e.get("source_fingerprint")
                for e in reversed(audit.read_events(root))
                if e.get("source_fingerprint")
            ),
            None,
        )
        measure("audit: find previous fingerprint (what every command does)", previous, "")
        output = base / "audit.zip"
        measure(
            "audit: export private archive", lambda: export_package(root, output, private=True), ""
        )
        RESULTS[-1] = (RESULTS[-1][0], RESULTS[-1][1], f"{output.stat().st_size // 1024} KiB")
    width = max(len(label) for label, _, _ in RESULTS)
    print(f"Python {sys.version.split()[0]} on {os.name}; scale {scale}")
    for label, milliseconds, detail in RESULTS:
        print(f"{label:<{width}}  {milliseconds:>9.1f} ms  {detail}")
    print(json.dumps({label: round(ms, 1) for label, ms, _ in RESULTS}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
