#!/usr/bin/env python3
"""Check a workspace after a UDP scan of 127.0.0.1: arguments, privileges, states and evidence.

Usage: udp_check.py WORKSPACE OPEN_PORT [OPEN_PORT ...]

Reads only what ZeroScope recorded (audit trail, database, evidence files) and prints one PASS or
FAIL line per check. Exit status 1 if any check failed. It never contacts anything.
"""

import hashlib
import sys
from pathlib import Path

from defusedxml import ElementTree

from zeroscope.reporting.audit import read_events
from zeroscope.storage.database import list_rows, original_evidence

UDP_OPERATIONS = ("udp-common", "udp-service-detection")
FORBIDDEN = ("-sV", "-sC", "--script", "-A", "-O", "-sT", "-sS")


class Checks:
    def __init__(self) -> None:
        self.failures = 0

    def __call__(self, ok: bool, text: str) -> bool:
        print(("PASS  " if ok else "FAIL  ") + text)
        self.failures += not ok
        return ok


def udp_states(root: Path, event: dict) -> dict[int, str]:
    """State of each UDP port in the XML Nmap wrote for this run, with extraports left out."""
    stdout = next(f for f in event["generated_files"] if f["type"] == "stdout")
    document = ElementTree.fromstring(Path(stdout["path"]).read_bytes())
    return {
        int(port.get("portid")): port.find("state").get("state")
        for port in document.findall("./host/ports/port")
        if port.get("protocol") == "udp"
    }


def check(root: Path, expected_open: set[int]) -> int:
    ok = Checks()
    events = read_events(root)
    runs = [e for e in events if e.get("operation") in UDP_OPERATIONS and "arguments" in e]
    scans = [e for e in runs if e["operation"] == "udp-common"]
    if not ok(bool(scans), "the UDP scan was started and audited"):
        return 1
    first = scans[-1]
    arguments = first["arguments"]
    ok("-sU" in arguments and "-Pn" in arguments, "phase 1 is a UDP scan without host discovery")
    ok(
        ("--top-ports" in arguments and arguments[arguments.index("--top-ports") + 1] == "1000")
        or "-p" in arguments,
        "phase 1 scans the 1,000 most common UDP ports, or the ports that were asked for",
    )
    ok(not [a for a in FORBIDDEN if a in arguments], "phase 1 has no -sV, script or TCP option")
    ok("--host-timeout" in arguments, "Nmap is given its own time limit (it ends by itself)")
    datadir = arguments[arguments.index("--datadir") + 1] if "--datadir" in arguments else ""
    ok(
        datadir == first.get("nmap_data", {}).get("datadir") and f"{root}" in datadir,
        "Nmap's data directory is the private one inside the workspace",
    )
    restriction = first.get("nmap_data_restriction") or {}
    ok(
        restriction.get("search_stops_at_datadir") is True
        and first["nmap_data"]["nse_scripts"] == "none",
        "the data restriction was verified before the run, and no NSE script exists",
    )
    ok(bool(first.get("nmap_programs")), "the SHA-256 of Nmap's program files is recorded")
    elevation = first.get("elevation") or {}
    mode = elevation.get("mode")
    ok(mode in ("root", "capabilities", "sudo"), f"privileges came from: {mode}")
    if mode == "sudo":
        ok(elevation["command"][1:] == ["-n", "--"], "only the Nmap process ran through sudo -n")
    if mode == "capabilities":
        ok("--privileged" in arguments, "Nmap with file capabilities runs with --privileged")
    elevated = [e for e in events if e.get("elevation")]
    ok(
        all(e.get("operation") in UDP_OPERATIONS for e in elevated),
        "nothing but the UDP Nmap processes was elevated",
    )
    ok(
        all(not e.get("elevation") for e in events if "-sT" in (e.get("arguments") or [])),
        "the TCP scan ran as the ordinary user",
    )
    for event in runs:
        files = event.get("generated_files") or []
        done = event.get("status") == "completed" and len(files) == 3
        ok(done, f"{event['operation']} completed and kept stdout, stderr and the log")
        ok(
            all(
                hashlib.sha256(Path(f["path"]).read_bytes()).hexdigest() == f["sha256"]
                for f in files
            ),
            f"{event['operation']}: the evidence files match their recorded SHA-256",
        )
        ok(event.get("import_status") == "imported", f"{event['operation']} was imported")
    imports = [row for row in list_rows(root, "imports") if "udp" in row[5] or "service" in row[5]]
    ok(
        all(
            hashlib.sha256(original_evidence(root, row[0])).hexdigest() == row[4] for row in imports
        ),
        "every imported XML is stored unchanged (SHA-256 of the original)",
    )
    states = udp_states(root, first)
    found = {n for n, state in states.items() if state == "open"}
    ok(
        found == expected_open,
        f"open UDP ports are exactly {sorted(expected_open)}: {sorted(found)}",
    )
    ok(
        not [n for n, state in states.items() if state == "open|filtered" and n in expected_open],
        "a port that answered is never left as open|filtered",
    )
    again = [e for e in runs if e["operation"] == "udp-service-detection"]
    if again:
        asked = again[-1]["arguments"][again[-1]["arguments"].index("-p") + 1]
        ok("-sV" in again[-1]["arguments"], "phase 2 runs version detection")
        ok(
            set(map(int, asked.split(","))) >= expected_open,
            f"phase 2 identifies the ports that answered ({asked})",
        )
    return ok.failures


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    raise SystemExit(1 if check(Path(sys.argv[1]), set(map(int, sys.argv[2:]))) else 0)
