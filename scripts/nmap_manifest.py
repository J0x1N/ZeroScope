"""Print the SHA-256 listing of the installed Nmap, to compare it or to review a new build.

It only reads files. Adding the listing to ``execution/nmapreleases.py`` is a deliberate review
step: check where the build comes from first (package signature, official archive), what changed
since the reviewed one, and the version that ``nmap --version`` reports.

    python scripts/nmap_manifest.py [path-to-nmap]
"""

import shutil
import sys

from zeroscope.execution import nmapdata


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else shutil.which("nmap")
    if not binary:
        print("Nmap is not available on PATH.", file=sys.stderr)
        return 1
    try:
        data_root, programs, data = nmapdata.inventory(binary)
    except nmapdata.IntegrityError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"# nmap: {binary}\n# data directory: {data_root}\n# programs")
    for name, sha in programs.items():
        print(f"{sha}  {name}")
    print("# data files")
    for name, sha in data.items():
        print(f"{sha}  {name}")
    try:
        found = nmapdata.verify(binary)
        print(f"# matches the reviewed {found.release.name}", file=sys.stderr)
    except nmapdata.IntegrityError as exc:
        print(f"# NOT reviewed: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
