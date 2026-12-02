# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first foundation for organizing security assessment work. The current
release imports previously collected local Nmap XML, Gobuster text, and HTTP responses into
workspace-local SQLite storage. It performs no network connections, scanning, enumeration,
exploitation, vulnerability detection, credential attacks, or AI/API integration.

> **OSCP+ compliance is not confirmed.** An official response from OffSec is pending. Do not
> assume this tool is permitted in an exam; verify the current rules and obtain confirmation.

## Requirements and installation

Python 3.11 or newer is required. Kali Linux is the primary target; Windows and macOS are
development platforms. From the project root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

On Windows PowerShell, use `py -3.13 -m venv .venv` (or another installed Python 3.11+)
and activate it with `.\.venv\Scripts\Activate.ps1`. The executable can also be run directly
as `.\.venv\Scripts\zeroscope.exe` without activation.

## Usage

```sh
zeroscope --help
zeroscope --version
zeroscope init /path/to/workspace
zeroscope status /path/to/workspace
zeroscope import nmap /path/to/nmap.xml --workspace /path/to/workspace
zeroscope import gobuster /path/to/gobuster.txt --base-url https://example.test --workspace /path/to/workspace
zeroscope import curl /path/to/response.http --url https://example.test --workspace /path/to/workspace
zeroscope targets --workspace /path/to/workspace
zeroscope services --workspace /path/to/workspace
zeroscope resources --workspace /path/to/workspace
zeroscope imports --workspace /path/to/workspace
zeroscope evidence 1 --output /path/to/restored-file --workspace /path/to/workspace
```

The path is optional and defaults to the current directory. Initialization creates
`.zeroscope/workspace.json` and the `results/`, `evidence/`, and `reports/` directories.
Existing files are not overwritten. A workspace already containing the marker is not
reinitialized. Status is read-only and returns a nonzero exit code when the workspace is
invalid or required directories are missing.

Import commands read local files only. `--workspace` defaults to the current directory and
`--url` for curl is optional; no URL is contacted. Nmap inputs must contain a successful
finished run; NSE output is stored as text, never interpreted. Gobuster directory-mode output
must include status and size for each result; the supplied base URL is prepended to its paths.
Curl inputs must include HTTP response headers and a blank line followed by the body (including
an empty body). Bodyless informational/redirect header blocks followed immediately by another
HTTP status block are supported. HTTP response formats that interleave redirect bodies with
subsequent headers are not supported. Capture the full response, not `curl -I` output with a
nonzero Content-Length. Inputs must be at most 50 MiB.

The database `.zeroscope/zeroscope.sqlite3` is created on the first successful import. Each
import stores the exact original bytes, source path, UTC timestamp and SHA-256; parsed facts
retain their import ID. A duplicate means identical bytes, importer and URL context, regardless
of filename. Different contexts are retained independently. Contradictory observations are
preserved, not merged. `evidence` verifies the stored hash and restores bytes to a new file
without overwriting. HTTP headers, bodies and NSE text are also available in the SQLite database.
SHA-256 detects changes to stored bytes but is not a signature or protection against an attacker
modifying both the bytes and hash.

Workspaces may contain sensitive material. Keep them private and outside version control.
The supplied `.gitignore` is a safeguard, not a guarantee: review all changes before sharing.

## Development and design

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [OSCP+ compliance](docs/OSCP_COMPLIANCE.md)
- [Development guide](docs/DEVELOPMENT.md)
