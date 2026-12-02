# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first foundation for organizing security assessment work. The current
release provides only workspace initialization and status inspection; it performs no network
connections, scanning, enumeration, exploitation, vulnerability detection, credential attacks,
or AI/API integration.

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
```

The path is optional and defaults to the current directory. Initialization creates
`.zeroscope/workspace.json` and the `results/`, `evidence/`, and `reports/` directories.
Existing files are not overwritten. A workspace already containing the marker is not
reinitialized. Status is read-only and returns a nonzero exit code when the workspace is
invalid or required directories are missing.

Workspaces may contain sensitive material. Keep them private and outside version control.
The supplied `.gitignore` is a safeguard, not a guarantee: review all changes before sharing.

## Development and design

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [OSCP+ compliance](docs/OSCP_COMPLIANCE.md)
- [Development guide](docs/DEVELOPMENT.md)
