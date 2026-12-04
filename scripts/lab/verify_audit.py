#!/usr/bin/env python3
"""Verify a private ZeroScope audit archive: hashes, completed records and tool evidence."""

import hashlib
import json
import sys
import zipfile


def main(path: str, expected: list[str]) -> int:
    problems = []
    with zipfile.ZipFile(path) as archive:
        listed = {}
        for line in archive.read("SHA256SUMS").decode().splitlines():
            expected_hash, name = line.split("  ", 1)
            listed[name] = expected_hash
        for name in archive.namelist():
            if name == "SHA256SUMS":
                continue
            if hashlib.sha256(archive.read(name)).hexdigest() != listed.get(name):
                problems.append(f"hash mismatch or unlisted file: {name}")
        events = json.loads(archive.read("audit/events.json"))
    completed = set()
    for event in events:
        operation = str(event.get("operation") or "")
        label = f"{event.get('tool')} {operation or event.get('arguments')}"
        status = event.get("status")
        if status in ("started", "audit-incomplete"):
            problems.append(f"incomplete record: {label}")
        elif status == "completed" and not operation.startswith("version"):
            completed.add(event.get("tool"))
        print(f"{status:>12}  exit={event.get('return_code')}  {label}  {event.get('version', '')}")
    problems += [f"no completed query by: {tool}" for tool in expected if tool not in completed]
    print(f"\n{len(events)} records, {len(listed)} hashed files")
    for problem in problems:
        print("PROBLEM:", problem)
    print("Audit archive verification:", "FAILED" if problems else "OK")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: verify_audit.py AUDIT.zip [EXPECTED_TOOL ...]")
    raise SystemExit(main(sys.argv[1], sys.argv[2:]))
